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
    Client, Cmd, FromRedisValue, IntoConnectionInfo,
    aio::{ConnectionManager, ConnectionManagerConfig},
    cluster::{ClusterClient, ClusterConfig},
    cluster_async::ClusterConnection,
    io::tcp::{TcpSettings, socket2::TcpKeepalive},
};
use rundler_types::pool::DroppedOp;

use super::{DropStore, validate_ttl};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);
/// Shorter than the recorder's write timeout, so a slow command fails here first
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(1);
/// Connection attempts per reconnect. A failed reconnect is retried on the next command.
const RECONNECT_RETRIES: usize = 1;
const CLUSTER_RETRIES: u32 = 1;
/// Minimum time between replacing the connection after failed or abandoned commands
const MIN_REPLACE_INTERVAL: Duration = Duration::from_secs(5);

/// Drop store backed by Redis, on a single node or a cluster.
///
/// Connects lazily, so an unreachable Redis does not fail startup. The client
/// reconnects after I/O errors; TCP keepalive turns a silently dead socket
/// into an I/O error. A command that fails or is abandoned by its caller (for
/// example on the reader's timeout) also replaces the connection, at most once
/// per [`MIN_REPLACE_INTERVAL`]. That recovers from failures the client keeps
/// returning, such as a rejected `AUTH`, and drops the old connection with any
/// requests queued on it.
///
/// Keys are `rundler:<chain_id>:dropped:<uo_hash>`, written with `SET ... EX <ttl>`.
pub struct RedisDropStore {
    client: RedisClient,
    conn: Mutex<(Connection, Instant)>,
    chain_id: u64,
    ttl_secs: u64,
}

enum RedisClient {
    Single(Client),
    Cluster(Box<ClusterClient>),
}

#[derive(Clone)]
enum Connection {
    Single(ConnectionManager),
    Cluster(ClusterConnection),
}

impl RedisClient {
    /// Creates a connection without connecting
    fn connect(&self) -> anyhow::Result<Connection> {
        Ok(match self {
            Self::Single(client) => {
                let config = ConnectionManagerConfig::new()
                    .set_connection_timeout(Some(CONNECTION_TIMEOUT))
                    .set_response_timeout(Some(RESPONSE_TIMEOUT))
                    .set_number_of_retries(RECONNECT_RETRIES);
                Connection::Single(
                    ConnectionManager::new_lazy_with_config(client.clone(), config)
                        .context("failed to create drop store redis connection")?,
                )
            }
            Self::Cluster(client) => {
                let config = ClusterConfig::new()
                    .set_connection_timeout(CONNECTION_TIMEOUT)
                    .set_response_timeout(RESPONSE_TIMEOUT);
                Connection::Cluster(client.get_pending_async_connection_with_config(config))
            }
        })
    }
}

impl RedisDropStore {
    /// Creates the store without connecting. Must be called within a Tokio runtime.
    pub fn new(uri: &str, cluster: bool, chain_id: u64, ttl: Duration) -> anyhow::Result<Self> {
        validate_ttl(ttl)?;
        let info = uri
            .into_connection_info()
            .context("invalid drop store redis uri")?
            .set_tcp_settings(tcp_settings());
        let client = if cluster {
            RedisClient::Cluster(Box::new(
                ClusterClient::builder([info])
                    .retries(CLUSTER_RETRIES)
                    .tcp_settings(tcp_settings())
                    .build()
                    .context("invalid drop store redis cluster config")?,
            ))
        } else {
            RedisClient::Single(Client::open(info).context("invalid drop store redis uri")?)
        };
        let conn = client.connect()?;
        Ok(Self {
            client,
            conn: Mutex::new((conn, Instant::now())),
            chain_id,
            ttl_secs: ttl.as_secs(),
        })
    }

    fn key(&self, hash: B256) -> String {
        format!("rundler:{}:dropped:{hash:?}", self.chain_id)
    }

    async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> anyhow::Result<T> {
        let conn = self.conn.lock().0.clone();
        // replaces the connection unless the command succeeds, including when this future is dropped
        let mut on_failure = ReplaceOnDrop(Some(self));
        let result = match conn {
            Connection::Single(mut conn) => cmd.query_async(&mut conn).await,
            Connection::Cluster(mut conn) => cmd.query_async(&mut conn).await,
        };
        if result.is_ok() {
            on_failure.0 = None;
        }
        Ok(result?)
    }

    fn replace_connection(&self) {
        let mut conn = self.conn.lock();
        if conn.1.elapsed() < MIN_REPLACE_INTERVAL {
            return;
        }
        conn.1 = Instant::now();
        match self.client.connect() {
            Ok(new) => {
                conn.0 = new;
                tracing::info!("drop store redis connection replaced after a failed command");
            }
            Err(error) => {
                tracing::warn!("failed to replace drop store redis connection: {error:#}")
            }
        }
    }
}

struct ReplaceOnDrop<'a>(Option<&'a RedisDropStore>);

impl Drop for ReplaceOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(store) = self.0 {
            store.replace_connection();
        }
    }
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
        value
            .map(|v| serde_json::from_str(&v).context("invalid drop store record"))
            .transpose()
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
            entry_point: Address::random(),
            dropped_at: 1_700_000_000,
            dropped_at_block: Some(123),
        }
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

    /// Lets the next failure replace the connection without waiting
    fn allow_replace(store: &RedisDropStore) {
        store.conn.lock().1 = Instant::now() - MIN_REPLACE_INTERVAL;
    }

    #[tokio::test]
    async fn abandoned_command_replaces_stalled_connection() {
        // accepts connections and reads requests, but never replies
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted_tx, mut accepted) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                accepted_tx.send(()).unwrap();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
                });
            }
        });
        let uri = format!("redis://127.0.0.1:{port}");
        let store = RedisDropStore::new(&uri, false, 1, Duration::from_secs(60)).unwrap();
        let read = || tokio::time::timeout(Duration::from_millis(100), store.get(B256::ZERO));

        assert!(read().await.is_err());
        accepted.recv().await.unwrap();
        // within the interval, an abandoned read keeps the connection
        assert!(read().await.is_err());
        assert!(accepted.try_recv().is_err());

        allow_replace(&store);
        assert!(read().await.is_err());
        assert!(read().await.is_err());
        tokio::time::timeout(Duration::from_secs(1), accepted.recv())
            .await
            .expect("the next command should open a new connection")
            .unwrap();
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
        }
    }

    /// Runs when `DROP_STORE_TEST_REDIS_AUTH_URI` is set to a URI with a password that
    /// the Redis does not accept yet; the test sets it with `CONFIG SET requirepass`.
    #[tokio::test]
    async fn real_redis_recovers_after_rejected_auth() {
        let Ok(uri) = std::env::var("DROP_STORE_TEST_REDIS_AUTH_URI") else {
            return;
        };
        let password = uri
            .as_str()
            .into_connection_info()
            .unwrap()
            .redis_settings()
            .password()
            .expect("uri needs a password")
            .to_string();
        let store = RedisDropStore::new(&uri, false, 31337, Duration::from_secs(60)).unwrap();
        assert!(store.get(B256::ZERO).await.is_err());

        let addr = uri.split('@').next_back().unwrap();
        let mut admin = Client::open(format!("redis://{addr}"))
            .unwrap()
            .get_multiplexed_async_connection()
            .await
            .unwrap();
        let _: () = redis::cmd("CONFIG")
            .arg("SET")
            .arg("requirepass")
            .arg(&password)
            .query_async(&mut admin)
            .await
            .unwrap();

        // the failed handshake is cached by the client until the connection is replaced
        assert!(store.get(B256::ZERO).await.is_err());
        allow_replace(&store);
        assert!(store.get(B256::ZERO).await.is_err());
        assert_eq!(store.get(B256::ZERO).await.unwrap(), None);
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
