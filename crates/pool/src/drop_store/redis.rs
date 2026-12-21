// This file is part of Rundler.
//
// Rundler is free software: you can redistribute it and/or modify it under the
// terms of the GNU Lesser General Public License as published by the Free Software
// Foundation, either version 3 of the License, or (at your option) any later version.
//
// Rundler is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along with Rundler.
// If not, see https://www.gnu.org/licenses/.

use std::time::{Duration, Instant};

use alloy_primitives::B256;
use anyhow::Context;
use async_trait::async_trait;
use parking_lot::Mutex;
use redis::{
    Client, Cmd, FromRedisValue, IntoConnectionInfo, RedisError,
    aio::{ConnectionManager, ConnectionManagerConfig},
    cluster::{ClusterClient, ClusterConfig},
    cluster_async::ClusterConnection,
    io::tcp::{TcpSettings, socket2::TcpKeepalive},
};
use rundler_types::pool::DroppedOp;

use super::{DropStore, validate_ttl};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);
/// Bounds each reply; for a cluster, also the command with all its retries.
/// Waiting for a connection is bounded by the recorder's and reader's timeouts.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(1);
/// Minimum time between warnings about failing commands
const WARN_INTERVAL: Duration = Duration::from_secs(60);
/// Connection attempts per reconnect. A failed reconnect is retried on the next command.
const RECONNECT_RETRIES: usize = 1;
const CLUSTER_RETRIES: u32 = 1;

/// Drop store backed by Redis, on a single node or a cluster.
///
/// Best effort. Connects lazily, so an unreachable Redis does not fail
/// startup, and the client reconnects after connection errors. In these rare
/// cases records are not written or read until rundler restarts:
/// - single node: the server rejects the password (even once it is fixed)
/// - single node: the connection stays open but the server never replies
/// - single node: the endpoint moves to a new primary while the old connection
///   stays open, so writes fail with `READONLY`; reads still work, and records
///   whose delete fails are withheld
/// - cluster: every known node is replaced during a slot refresh
///
/// One key space per chain must be used by one pool only.
/// Keys are `rundler:<chain_id>:dropped:<uo_hash>`, written with `SET ... EX <ttl>`.
pub struct RedisDropStore {
    conn: Connection,
    last_warning: Mutex<Option<Instant>>,
    chain_id: u64,
    ttl_secs: u64,
}

#[derive(Clone)]
enum Connection {
    Single(ConnectionManager),
    Cluster(ClusterConnection),
}

impl RedisDropStore {
    /// Creates the store without connecting. Must be called within a Tokio runtime.
    pub fn new(uri: &str, cluster: bool, chain_id: u64, ttl: Duration) -> anyhow::Result<Self> {
        validate_ttl(ttl)?;
        let info = uri
            .into_connection_info()
            .context("invalid drop store redis uri")?
            .set_tcp_settings(tcp_settings());
        let conn = if cluster {
            let client = ClusterClient::builder([info])
                .retries(CLUSTER_RETRIES)
                .connection_timeout(CONNECTION_TIMEOUT)
                // also sets the overall timeout, which `ClusterConfig` does not
                .response_timeout(RESPONSE_TIMEOUT)
                .tcp_settings(tcp_settings())
                .build()
                .context("invalid drop store redis cluster config")?;
            let config = ClusterConfig::new()
                .set_connection_timeout(CONNECTION_TIMEOUT)
                .set_response_timeout(RESPONSE_TIMEOUT);
            Connection::Cluster(client.get_pending_async_connection_with_config(config))
        } else {
            let client = Client::open(info).context("invalid drop store redis uri")?;
            let config = ConnectionManagerConfig::new()
                .set_connection_timeout(Some(CONNECTION_TIMEOUT))
                .set_response_timeout(Some(RESPONSE_TIMEOUT))
                .set_number_of_retries(RECONNECT_RETRIES);
            Connection::Single(
                ConnectionManager::new_lazy_with_config(client, config)
                    .context("failed to create drop store redis connection")?,
            )
        };
        Ok(Self {
            conn,
            last_warning: Mutex::new(None),
            chain_id,
            ttl_secs: ttl.as_secs(),
        })
    }

    fn key(&self, hash: B256) -> String {
        format!("rundler:{}:dropped:{hash:?}", self.chain_id)
    }

    async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> anyhow::Result<T> {
        let result = match self.conn.clone() {
            Connection::Single(mut conn) => cmd.query_async(&mut conn).await,
            Connection::Cluster(mut conn) => cmd.query_async(&mut conn).await,
        };
        if let Err(error) = &result {
            self.warn_failure(error);
        }
        Ok(result?)
    }

    fn warn_failure(&self, error: &RedisError) {
        let mut last_warning = self.last_warning.lock();
        if last_warning.is_some_and(|last| last.elapsed() < WARN_INTERVAL) {
            return;
        }
        *last_warning = Some(Instant::now());
        tracing::warn!(
            "drop store redis command failed: {error}. Drop reasons are not recorded or served while this lasts. Check --pool.drop_store_redis_uri, and that --pool.drop_store_redis_cluster matches the endpoint (cluster or single node)."
        );
    }
}

/// A record that does not parse, for example one with a code this version does
/// not know, is treated as no record
fn parse_record(hash: B256, value: &str) -> Option<DroppedOp> {
    serde_json::from_str(value)
        .inspect_err(|error| {
            tracing::debug!("ignoring unreadable drop record for {hash:?}: {error}")
        })
        .ok()
}

fn tcp_settings() -> TcpSettings {
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    let settings = TcpSettings::default()
        .set_nodelay(true)
        .set_keepalive(keepalive);
    // bounds how long unacknowledged writes keep a dead socket open
    #[cfg(target_os = "linux")]
    let settings = settings.set_user_timeout(Duration::from_secs(30));
    settings
}

#[async_trait]
impl DropStore for RedisDropStore {
    async fn record(&self, hash: B256, op: DroppedOp) -> anyhow::Result<()> {
        let value = serde_json::to_string(&op)?;
        self.query(
            redis::cmd("SET")
                .arg(self.key(hash))
                .arg(value)
                .arg("EX")
                .arg(self.ttl_secs),
        )
        .await
    }

    async fn get(&self, hash: B256) -> anyhow::Result<Option<DroppedOp>> {
        let value: Option<String> = self.query(redis::cmd("GET").arg(self.key(hash))).await?;
        Ok(value.and_then(|v| parse_record(hash, &v)))
    }

    async fn delete(&self, hash: B256) -> anyhow::Result<()> {
        self.query(redis::cmd("DEL").arg(self.key(hash))).await
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::Address;
    use rundler_types::pool::DropReasonCode;

    use super::*;

    fn dropped_op() -> DroppedOp {
        DroppedOp {
            code: DropReasonCode::Replaced,
            message: Some("replaced by an operation with higher fees".to_string()),
            replaced_by: Some(B256::random()),
            expired_at: None,
            entry_point: Address::random(),
            dropped_at: 1_700_000_000,
            dropped_at_block: Some(123),
        }
    }

    fn expired_op() -> DroppedOp {
        DroppedOp {
            code: DropReasonCode::ExpiredOnChain,
            message: Some("valid time range ended at unix time 1699999990".to_string()),
            replaced_by: None,
            expired_at: Some(1_699_999_990),
            entry_point: Address::random(),
            dropped_at: 1_700_000_000,
            dropped_at_block: Some(123),
        }
    }

    #[test]
    fn unknown_code_is_no_record() {
        for op in [dropped_op(), expired_op()] {
            let json = serde_json::to_string(&op).unwrap();
            assert_eq!(parse_record(B256::ZERO, &json), Some(op));
        }
        assert!(
            serde_json::to_string(&expired_op())
                .unwrap()
                .contains("\"expiredAt\":1699999990")
        );

        // old codes, including the expiry codes written by earlier builds
        let json = serde_json::to_string(&expired_op()).unwrap();
        for code in [
            "expired",
            "sponsorshipExpired",
            "other",
            "rejected",
            "poolFull",
        ] {
            let unknown = json.replace("\"expiredOnChain\"", &format!("\"{code}\""));
            assert_ne!(unknown, json);
            assert_eq!(parse_record(B256::ZERO, &unknown), None, "{code}");
        }
        // a record in the format of an earlier build, without `expiredAt`
        let old = r#"{"code":"expired","message":"valid time range ended","entryPoint":"0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","droppedAt":1700000000}"#;
        assert_eq!(parse_record(B256::ZERO, old), None);
        assert_eq!(parse_record(B256::ZERO, "not json"), None);
    }

    #[tokio::test]
    async fn key_format() {
        let store = RedisDropStore::new(
            "redis://127.0.0.1:6379",
            false,
            8453,
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(
            store.key(B256::repeat_byte(0xab)),
            format!("rundler:8453:dropped:0x{}", "ab".repeat(32))
        );
    }

    #[tokio::test]
    async fn invalid_uri_rejected() {
        assert!(RedisDropStore::new("not a uri", false, 1, Duration::from_secs(60)).is_err());
        assert!(RedisDropStore::new("not a uri", true, 1, Duration::from_secs(60)).is_err());
        // TLS is not compiled in
        assert!(
            RedisDropStore::new("rediss://127.0.0.1:6379", false, 1, Duration::from_secs(60))
                .is_err()
        );
    }

    #[tokio::test]
    async fn invalid_ttl_rejected() {
        let uri = "redis://127.0.0.1:6379";
        assert!(RedisDropStore::new(uri, false, 1, Duration::from_millis(500)).is_err());
        assert!(RedisDropStore::new(uri, true, 1, Duration::ZERO).is_err());
    }

    /// A server that accepts connections and reads requests but never replies
    async fn silent_server() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
                });
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn silent_cluster_command_is_bounded() {
        let (port, server) = silent_server().await;
        let uri = format!("redis://127.0.0.1:{port}");
        let store = RedisDropStore::new(&uri, true, 1, Duration::from_secs(60)).unwrap();
        // the response timeout bounds the command with its retries, not each attempt
        let bound = RESPONSE_TIMEOUT + Duration::from_millis(600);
        let result = tokio::time::timeout(bound, store.get(B256::ZERO)).await;
        assert!(
            result
                .expect("should give up within the response timeout")
                .is_err()
        );
        server.abort();
    }

    #[tokio::test]
    async fn unreachable_redis_fails_fast() {
        for cluster in [false, true] {
            // nothing listens on port 1
            let store =
                RedisDropStore::new("redis://127.0.0.1:1", cluster, 1, Duration::from_secs(60))
                    .unwrap();
            for _ in 0..2 {
                let result =
                    tokio::time::timeout(Duration::from_secs(5), store.get(B256::ZERO)).await;
                assert!(
                    result.expect("should fail fast").is_err(),
                    "cluster {cluster}"
                );
            }
        }
    }

    /// Runs against a real Redis when `DROP_STORE_TEST_REDIS_URI` is set, for example
    /// `redis://127.0.0.1:6379`. Set `DROP_STORE_TEST_REDIS_CLUSTER=1` for a cluster.
    #[tokio::test]
    async fn real_redis_round_trip() {
        let Ok(uri) = std::env::var("DROP_STORE_TEST_REDIS_URI") else {
            return;
        };
        let cluster = std::env::var("DROP_STORE_TEST_REDIS_CLUSTER").is_ok_and(|v| v == "1");
        let store = RedisDropStore::new(&uri, cluster, 31337, Duration::from_secs(60)).unwrap();

        // Random keys land in different cluster slots, so a cluster run exercises routing
        for _ in 0..20 {
            let hash = B256::random();
            let op = dropped_op();

            assert_eq!(store.get(hash).await.unwrap(), None);
            store.record(hash, op.clone()).await.unwrap();
            assert_eq!(store.get(hash).await.unwrap(), Some(op));

            let ttl: i64 = store
                .query(redis::cmd("TTL").arg(store.key(hash)))
                .await
                .unwrap();
            assert!(ttl > 0 && ttl <= 60, "ttl {ttl}");

            store.delete(hash).await.unwrap();
            assert_eq!(store.get(hash).await.unwrap(), None);

            // an expiry record keeps `expiredAt`
            let expired = expired_op();
            store.record(hash, expired.clone()).await.unwrap();
            assert_eq!(store.get(hash).await.unwrap(), Some(expired));

            // a record from an earlier build with the old `expired` code reads as no record
            let unknown = serde_json::to_string(&expired_op())
                .unwrap()
                .replace("\"expiredOnChain\"", "\"expired\"");
            let _: () = store
                .query(
                    redis::cmd("SET")
                        .arg(store.key(hash))
                        .arg(unknown)
                        .arg("EX")
                        .arg(60),
                )
                .await
                .unwrap();
            assert_eq!(store.get(hash).await.unwrap(), None);
            store.delete(hash).await.unwrap();
        }
    }

    /// Keeps writing and reading for `DROP_STORE_TEST_REDIS_SOAK_SECS` seconds, logging
    /// failures, and requires the last operation to succeed. Restart or stop Redis while
    /// it runs to see the store recover without being recreated.
    #[tokio::test]
    async fn real_redis_soak() {
        let (Ok(uri), Ok(secs)) = (
            std::env::var("DROP_STORE_TEST_REDIS_URI"),
            std::env::var("DROP_STORE_TEST_REDIS_SOAK_SECS"),
        ) else {
            return;
        };
        let cluster = std::env::var("DROP_STORE_TEST_REDIS_CLUSTER").is_ok_and(|v| v == "1");
        let store = RedisDropStore::new(&uri, cluster, 31337, Duration::from_secs(60)).unwrap();
        let test_start = std::time::Instant::now();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs.parse().unwrap());

        let mut last_ok = false;
        while tokio::time::Instant::now() < deadline {
            let hash = B256::random();
            let op = dropped_op();
            let started = std::time::Instant::now();
            let result = async {
                store.record(hash, op.clone()).await?;
                anyhow::ensure!(store.get(hash).await? == Some(op), "record mismatch");
                Ok(())
            }
            .await;
            let elapsed = started.elapsed();
            let at = test_start.elapsed().as_secs_f32();
            match &result {
                Ok(()) if !last_ok => println!("{at:.1}s: ok again, took {elapsed:?}"),
                Err(error) => println!("{at:.1}s: failed, took {elapsed:?}: {error:#}"),
                Ok(()) => {}
            }
            last_ok = result.is_ok();
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(last_ok, "store did not recover before the soak ended");
    }
}
