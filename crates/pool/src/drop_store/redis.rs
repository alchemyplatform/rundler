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

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use anyhow::Context;
use async_trait::async_trait;
use parking_lot::Mutex;
use redis::{
    AsyncConnectionConfig, Client, Cmd, ErrorKind, FromRedisValue, RedisError, RedisResult,
    aio::MultiplexedConnection, cluster::ClusterClientBuilder, cluster_async::ClusterConnection,
};
use rundler_types::pool::DroppedOp;
use tokio::sync::{Semaphore, watch};

use super::DropStore;

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(1);
const RECONNECT_BACKOFF: Duration = Duration::from_secs(1);
const CLUSTER_RETRIES: u32 = 2;
/// Upper bound on a read task, including time queued in the cluster client
const READ_TASK_TIMEOUT: Duration = Duration::from_secs(1);
/// Shorter than the recorder's write deadline so a stalled command can reset the connection.
const WRITE_COMMAND_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_READS_IN_FLIGHT: usize = 64;

/// Drop store backed by Redis.
///
/// Works with a single node and with a cluster: on connect it checks
/// `INFO cluster` and uses the cluster client when cluster mode is enabled.
/// Keys are `rundler:<chain_id>:dropped:<uo_hash>`, written with `SET ... EX <ttl>`.
pub struct RedisDropStore {
    chain_id: u64,
    ttl_secs: u64,
    conn: Arc<ConnectionManager>,
    read_permits: Arc<Semaphore>,
}

impl std::fmt::Debug for RedisDropStore {
    // The URI can carry a password, so it is left out
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisDropStore")
            .field("chain_id", &self.chain_id)
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Connection {
    Single(MultiplexedConnection),
    Cluster(ClusterConnection),
}

impl Connection {
    async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> RedisResult<T> {
        match self.clone() {
            Connection::Single(mut conn) => cmd.query_async(&mut conn).await,
            Connection::Cluster(mut conn) => cmd.query_async(&mut conn).await,
        }
    }
}

/// A connection and its generation, so an error only resets the connection that produced it
type Generation = u64;
type ConnectResult = Option<Result<(Generation, Connection), String>>;

/// Owns the connection. Connection setup runs in its own task, so a caller
/// that gives up (for example a status read hitting its deadline) does not
/// cancel it; the next caller finds the connection ready.
struct ConnectionManager {
    uri: String,
    state: Mutex<ConnectionState>,
}

#[derive(Default)]
struct ConnectionState {
    conn: Option<(Generation, Connection)>,
    next_generation: Generation,
    connecting: Option<watch::Receiver<ConnectResult>>,
    last_failure: Option<Instant>,
}

impl ConnectionManager {
    async fn get(self: &Arc<Self>) -> anyhow::Result<(Generation, Connection)> {
        let mut rx = {
            let mut state = self.state.lock();
            if let Some(conn) = &state.conn {
                return Ok(conn.clone());
            }
            match &state.connecting {
                Some(rx) => rx.clone(),
                None => {
                    if let Some(failed_at) = state.last_failure
                        && failed_at.elapsed() < RECONNECT_BACKOFF
                    {
                        anyhow::bail!("drop store redis connection failed recently, backing off");
                    }
                    let (tx, rx) = watch::channel(None);
                    state.connecting = Some(rx.clone());
                    tokio::spawn(self.clone().connect_task(tx));
                    rx
                }
            }
        };

        let result = rx
            .wait_for(Option::is_some)
            .await
            .map_err(|_| anyhow::anyhow!("drop store redis connection task ended"))?
            .clone();
        match result {
            Some(Ok(conn)) => Ok(conn),
            Some(Err(error)) => Err(anyhow::anyhow!(error)),
            None => unreachable!("waited for a result"),
        }
    }

    async fn connect_task(self: Arc<Self>, tx: watch::Sender<ConnectResult>) {
        let result = connect(&self.uri).await;
        let result = {
            let mut state = self.state.lock();
            state.connecting = None;
            match result {
                Ok(conn) => {
                    let generation = state.next_generation;
                    state.next_generation += 1;
                    state.conn = Some((generation, conn.clone()));
                    state.last_failure = None;
                    Ok((generation, conn))
                }
                Err(error) => {
                    state.last_failure = Some(Instant::now());
                    Err(format!("{error:#}"))
                }
            }
        };
        let _ = tx.send(Some(result));
    }

    fn reset(&self, generation: Generation) {
        let mut state = self.state.lock();
        if state.conn.as_ref().is_some_and(|(g, _)| *g == generation) {
            state.conn = None;
        }
    }
}

async fn connect(uri: &str) -> anyhow::Result<Connection> {
    let client = Client::open(uri)?;
    let mut conn = client
        .get_multiplexed_async_connection_with_config(
            &AsyncConnectionConfig::new()
                .set_connection_timeout(CONNECTION_TIMEOUT)
                .set_response_timeout(RESPONSE_TIMEOUT),
        )
        .await
        .context("should connect to drop store redis")?;

    let info: String = redis::cmd("INFO")
        .arg("cluster")
        .query_async(&mut conn)
        .await
        .context("should query drop store redis INFO cluster")?;

    if is_cluster_enabled(&info) {
        let cluster_conn = ClusterClientBuilder::new(vec![uri])
            .connection_timeout(CONNECTION_TIMEOUT)
            .response_timeout(RESPONSE_TIMEOUT)
            .retries(CLUSTER_RETRIES)
            .build()?
            .get_async_connection()
            .await
            .context("should connect to drop store redis cluster")?;
        tracing::info!("Connected to drop store redis in cluster mode");
        Ok(Connection::Cluster(cluster_conn))
    } else {
        tracing::info!("Connected to drop store redis in single-node mode");
        Ok(Connection::Single(conn))
    }
}

impl RedisDropStore {
    /// Creates a store. Only validates the URI; connects on first use.
    pub fn new(uri: &str, chain_id: u64, ttl: Duration) -> anyhow::Result<Self> {
        Client::open(uri).context("invalid drop store redis URI")?;
        Ok(Self {
            chain_id,
            ttl_secs: ttl.as_secs().max(1),
            conn: Arc::new(ConnectionManager {
                uri: uri.to_string(),
                state: Mutex::new(ConnectionState::default()),
            }),
            read_permits: Arc::new(Semaphore::new(MAX_READS_IN_FLIGHT)),
        })
    }

    fn key(&self, hash: B256) -> String {
        format!("rundler:{}:dropped:{hash:?}", self.chain_id)
    }

    /// Runs a command in the caller's task. Used for writes: the recorder runs them
    /// one at a time, and if it stops waiting the command (and any cluster retry) is
    /// cancelled, so an old write can never land after a newer one for the same key.
    async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> anyhow::Result<T> {
        let (generation, conn) = self.conn.get().await?;
        let result = match tokio::time::timeout(WRITE_COMMAND_TIMEOUT, conn.query(cmd)).await {
            Ok(result) => result,
            Err(_) => {
                self.conn.reset(generation);
                anyhow::bail!("drop store redis write timed out");
            }
        };
        if let Err(error) = &result
            && needs_reconnect(error)
        {
            self.conn.reset(generation);
        }
        result.map_err(Into::into)
    }

    /// Runs a read in its own task, bounded by `READ_TASK_TIMEOUT` and at most
    /// `MAX_READS_IN_FLIGHT` at a time. Status reads stop waiting after 100 ms, but the
    /// task still finishes (and resets a stalled connection) without piling up.
    async fn read<T: FromRedisValue + Send + 'static>(&self, cmd: &Cmd) -> anyhow::Result<T> {
        let permit = self
            .read_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("too many drop store redis reads in flight"))?;
        let (generation, conn) = self.conn.get().await?;
        let manager = self.conn.clone();
        let cmd = cmd.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match tokio::time::timeout(READ_TASK_TIMEOUT, conn.query(&cmd)).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(error)) => {
                    if needs_reconnect(&error) {
                        manager.reset(generation);
                    }
                    Err(error.into())
                }
                Err(_) => {
                    manager.reset(generation);
                    Err(anyhow::anyhow!("drop store redis read timed out"))
                }
            }
        })
        .await
        .context("drop store redis read task failed")?
    }
}

fn is_cluster_enabled(info: &str) -> bool {
    info.lines().any(|line| line.trim() == "cluster_enabled:1")
}

fn needs_reconnect(error: &RedisError) -> bool {
    // READONLY: still connected to a primary that was demoted by a failover
    error.kind() == ErrorKind::ReadOnly
        || error.is_io_error()
        || error.is_connection_dropped()
        || error.is_connection_refusal()
        || error.is_timeout()
}

#[async_trait]
impl DropStore for RedisDropStore {
    async fn record(&self, hash: B256, op: DroppedOp) -> anyhow::Result<()> {
        let value = serde_json::to_string(&op)?;
        let mut cmd = redis::cmd("SET");
        cmd.arg(self.key(hash))
            .arg(value)
            .arg("EX")
            .arg(self.ttl_secs);
        self.query::<()>(&cmd).await
    }

    async fn get(&self, hash: B256) -> anyhow::Result<Option<DroppedOp>> {
        let mut cmd = redis::cmd("GET");
        cmd.arg(self.key(hash));
        let value: Option<String> = self.read(&cmd).await?;
        value
            .map(|v| serde_json::from_str(&v).context("invalid drop store record"))
            .transpose()
    }

    async fn delete(&self, hash: B256) -> anyhow::Result<()> {
        let mut cmd = redis::cmd("DEL");
        cmd.arg(self.key(hash));
        self.query::<()>(&cmd).await
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::Address;
    use rundler_types::pool::DropReasonCode;
    use tokio::io::{self, AsyncWriteExt};

    use super::*;

    #[test]
    fn key_format() {
        let store =
            RedisDropStore::new("redis://127.0.0.1:6379", 8453, Duration::from_secs(60)).unwrap();
        assert_eq!(
            store.key(B256::repeat_byte(0xab)),
            format!("rundler:8453:dropped:0x{}", "ab".repeat(32))
        );
    }

    #[test]
    fn invalid_uri_rejected() {
        assert!(RedisDropStore::new("not a uri", 1, Duration::from_secs(60)).is_err());
    }

    #[test]
    fn cluster_detection() {
        assert!(is_cluster_enabled("# Cluster\r\ncluster_enabled:1\r\n"));
        assert!(!is_cluster_enabled("# Cluster\r\ncluster_enabled:0\r\n"));
    }

    #[tokio::test]
    async fn reads_fail_fast_when_too_many_in_flight() {
        let store = RedisDropStore::new("redis://127.0.0.1:1", 1, Duration::from_secs(60)).unwrap();
        let _held = store
            .read_permits
            .clone()
            .acquire_many_owned(MAX_READS_IN_FLIGHT as u32)
            .await
            .unwrap();
        let err = store.get(B256::ZERO).await.unwrap_err();
        assert!(err.to_string().contains("too many"), "{err}");
    }

    #[tokio::test]
    async fn stalled_write_resets_connection() {
        let uri = "redis://127.0.0.1:1";
        let store = RedisDropStore::new(uri, 1, Duration::from_secs(60)).unwrap();
        let client = Client::open(uri).unwrap();
        let (stream, mut server) = io::duplex(1024);
        // Answer Redis's two CLIENT SETINFO commands, then keep the socket open without replying.
        server.write_all(b"+OK\r\n+OK\r\n").await.unwrap();
        let (conn, driver) =
            MultiplexedConnection::new(&client.get_connection_info().redis, stream)
                .await
                .unwrap();
        let driver = tokio::spawn(driver);
        store.conn.state.lock().conn = Some((0, Connection::Single(conn)));

        let error = tokio::time::timeout(Duration::from_secs(2), store.delete(B256::ZERO))
            .await
            .expect("command should time out before the recorder")
            .unwrap_err();
        assert_eq!(error.to_string(), "drop store redis write timed out");
        assert!(store.conn.state.lock().conn.is_none());
        driver.abort();
    }

    #[test]
    fn readonly_error_needs_reconnect() {
        let error = RedisError::from((ErrorKind::ReadOnly, "READONLY"));
        assert!(needs_reconnect(&error));
        let error = RedisError::from((ErrorKind::TypeError, "WRONGTYPE"));
        assert!(!needs_reconnect(&error));
    }

    #[tokio::test]
    async fn unreachable_redis_errors_and_backs_off() {
        // nothing listens on port 1
        let store = RedisDropStore::new("redis://127.0.0.1:1", 1, Duration::from_secs(60)).unwrap();
        assert!(store.get(B256::ZERO).await.is_err());
        let err = store.get(B256::ZERO).await.unwrap_err();
        assert!(err.to_string().contains("backing off"));
    }

    /// Runs against a real Redis when `DROP_STORE_TEST_REDIS_URI` is set, for example
    /// `redis://127.0.0.1:6379` for a single node or any node of a cluster.
    #[tokio::test]
    async fn real_redis_round_trip() {
        let Ok(uri) = std::env::var("DROP_STORE_TEST_REDIS_URI") else {
            return;
        };
        let store = RedisDropStore::new(&uri, 31337, Duration::from_secs(60)).unwrap();

        // A read that gives up before the connection is set up does not cancel the setup
        let _ = tokio::time::timeout(Duration::from_nanos(1), store.get(B256::ZERO)).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while store.conn.state.lock().conn.is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("connection should be set up after the first read timed out");

        // An error from an older connection does not reset the current one
        let generation = store.conn.state.lock().conn.as_ref().unwrap().0;
        store.conn.reset(generation + 1);
        assert!(store.conn.state.lock().conn.is_some());
        store.conn.reset(generation);
        assert!(store.conn.state.lock().conn.is_none());

        // Random keys land in different cluster slots, so a cluster run exercises redirects
        for _ in 0..10 {
            let hash = B256::random();
            let op = DroppedOp {
                code: DropReasonCode::Replaced,
                message: Some("replaced by an operation with higher fees".to_string()),
                replaced_by: Some(B256::random()),
                entry_point: Address::random(),
                dropped_at: 1_700_000_000,
                dropped_at_block: Some(123),
            };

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
}
