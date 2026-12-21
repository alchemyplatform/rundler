# Rundler CLI

The Rundler Command Line Interface (CLI) offers a wide array of options and subcommands. Most options contain reasonable defaults that can be overridden.

## Subcommands

- `node`: Runs the Pool, Builder, and RPC servers in a single process.
- `rpc`: Runs the Rpc server.
- `pool`: Runs the Pool server.
- `builder`: Runs the Builder server.

The `pool` and `builder` commands will also start a gRPC endpoint to allow other processes to interact with each service.

## Common Options

These options are common to all subcommands and can be used globally:

### Chain Specification

See [chain spec](./architecture/chain_spec.md) for a detailed description of chain spec derivation from these options.

- `--network`: Network to look up a hardcoded chain spec. (default: None)
  - env: _NETWORK_
- `--chain_spec`: Path to a chain spec TOML file.
  - env: _CHAIN_SPEC_
- (env only): Chain specification overrides.
  - env: \*CHAIN\_\*\*

### Rundler Common

- `--node_http`: EVM Node HTTP URL to use. (**REQUIRED**)
  - env: _NODE_HTTP_
- `--max_verification_gas`: Maximum verification gas. (default: `5000000`).
  - env: _MAX_VERIFICATION_GAS_
- `--max_uo_cost`: Maximum cost of a UO that the mempool will accept. Optional, defaults to MAX (default: `None`).
  - env: _MAX_UO_COST_
- `--max_reservoir_uo_cost`: Maximum cost (in ETH) of a user operation in reservoir mode, whose preVerificationGas carries its EIP-8037 state gas. It replaces `--max_uo_cost` for those ops, and must be at least `--max_uo_cost` when both are set. (default: no cap)
  - env: _MAX_RESERVOIR_UO_COST_
- `--max_bundle_transaction_gas_limit_ratio`: Most computation gas a bundle may use (`max_bundle_execution_gas`), as a fraction of the chain's transaction gas limit. A bundle of one op may go over it by that op's EIP-8037 state gas (a self-paying sender's zero-deposit refund write, 97,920 with the Glamsterdam preset), which admission and gas estimation leave out. On a chain with Glamsterdam, the builder refuses to start unless the cap plus that state gas, with the 5% bundle gas overhead, fits within the transaction gas limit and 2^24: with a 2^24 transaction gas limit, the ratio can be at most about 0.946. (default: `0.9`)
  - env: _MAX_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO_
- `--min_stake_value`: Minimum stake value. (default: `1000000000000000000`).
  - env: _MIN_STAKE_VALUE_
- `--min_unstake_delay`: Minimum unstake delay. (default: `86400`).
  - env: _MIN_UNSTAKE_DELAY_
- `--tracer_timeout`: The timeout used for custom javascript tracers, the string must be in a valid parseable format that can be used in the `ParseDuration` function on an ethereum node. See Docs [Here](https://pkg.go.dev/time#ParseDuration). (default: `15s`)
  - env: _TRACER_TIMEOUT_
- `--enable_unsafe_fallback`: If set, allows the simulation code to fallback to an unsafe simulation if there is a tracer error. (default: `false`)
  - env: _ENABLE_UNSAFE_FALLBACK_
- `--user_operation_event_block_distance`: Number of blocks to search when calling `eth_getUserOperationByHash`/`eth_getUserOperationReceipt`. (default: all blocks)
  - env: _USER_OPERATION_EVENT_BLOCK_DISTANCE_
- `--user_operation_event_block_distance_fallback`: Number of blocks to search when falling back during `eth_getUserOperationByHash`/`eth_getUserOperationReceipt` upon initial failure using `user_operation_event_block_distance`. (default: None)
  - env: _USER_OPERATION_EVENT_BLOCK_DISTANCE_FALLBACK_
- `--verification_estimation_gas_fee`: The gas fee to use during verification estimation. (default: `1000000000000` 10K gwei).
  - env: _VERIFICATION_ESTIMATION_GAS_FEE_
  - See [RPC documentation](./architecture/rpc.md#verificationGasLimit-estimation) for details.
- `--bundle_base_fee_overhead_percent`: bundle transaction base fee overhead over network pending value. (default: `27`).
  - env: _BUNDLE_BASE_FEE_OVERHEAD_PERCENT_
- `--bundle_priority_fee_overhead_percent`: bundle transaction priority fee overhead over network value. (default: `0`).
  - env: _BUNDLE_PRIORITY_FEE_OVERHEAD_PERCENT_
- `--priority_fee_mode_kind`: Priority fee mode kind. Possible values are `base_fee_percent` and `priority_fee_increase_percent`. (default: `priority_fee_increase_percent`).
  - options: ["base_fee_percent", "priority_fee_increase_percent"]
  - env: _PRIORITY_FEE_MODE_KIND_
- `--priority_fee_mode_value`: Priority fee mode value. (default: `0`).
  - env: _PRIORITY_FEE_MODE_VALUE_
- `--base_fee_accept_percent`: Percentage of the current network fees a user operation must have in order to be accepted into the mempool. (default: `100`).
  - env: _BASE_FEE_ACCEPT_PERCENT_
- `--pre_verification_gas_accept_percent`: Percentage of the required PVG that a user operation must have in order to be accepted into the mempool. Only applies if there is dynamic PVG, else the full amount is required. (default: `50`)
  - env: _PRE_VERIFICATION_GAS_ACCEPT_PERCENT_
- `--execution_gas_limit_efficiency_reject_threshold`: The ratio of execution gas used to gas limit under which to reject UOs upon entry to the mempool (default: `0.0` disabled)
  - env: _EXECUTION_GAS_LIMIT_EFFICIENCY_REJECT_THRESHOLD_
- `--verification_gas_limit_efficiency_reject_threshold`: The ratio of verification gas used to gas limit under which to reject UOs upon entry to the mempool (default: `0.0` disabled)
  - env: _VERIFICATION_GAS_LIMIT_EFFICIENCY_REJECT_THRESHOLD_
- `--verification_gas_allowed_error_pct`: The allowed error percentage during verification gas estimation. (default: 15)
  - env: _VERIFICATION_GAS_ALLOWED_ERROR_PCT_
- `--call_gas_allowed_error_pct`: The allowed error percentage during call gas estimation. (default: 15)
  - env: _CALL_GAS_ALLOWED_ERROR_PCT_
- `--max_gas_estimation_gas`: The gas limit to use during the call to the gas estimation binary search helper functions. On a chain with Glamsterdam, it must be at most 2^24 (16777216), or rundler refuses to start: above it, most clients give the call an EIP-8037 state-gas reservoir, which hides state gas from the estimate. (default: 550M)
  - env: _MAX_GAS_ESTIMATION_GAS_
- `--max_reservoir_gas`: The most EIP-8037 state gas a user operation may carry in reservoir mode, where it is bundled alone with `tx.gas = 2^24 + state gas` (Glamsterdam chains only). Estimation falls back to reservoir mode when an op does not fit under the 2^24 cap, and admission rejects a reservoir-mode op whose PVG surplus is larger than this. The bundle's `tx.gas` (2^24 plus the op's PVG surplus, at most this value) must fit in a block, so set this below the chain's block gas limit less 2^24, with headroom; it is not checked against the chain. The default suits Sepolia (~199M blocks) but not Ethereum mainnet: with 60M blocks, use about 40M. Its simulations need a node `rpc.gascap` of at least 2^24 + this value + 100,000 (2^24 + 300,000 if this value is below 200,000): a node takes the gas of all calls in an `eth_simulateV1` request from one `rpc.gascap`, and the `ReservoirProbe` that runs first in each request may use up to 100,000. On a chain with Glamsterdam, a nonzero value requires `max_bundle_execution_gas` of at most 2^24 (the chain's `transaction_gas_limit` of 16777216); 0 turns reservoir mode off. (default: 60M)
  - env: _MAX_RESERVOIR_GAS_
- `--reservoir_simulation_timeout_ms`: The time limit for reservoir mode's simulations of an op: in estimation's fallback, which finds its state gas, reservoir and call gas limit, and when admitting a bundler-sponsored op, which finds its reservoir. (default: 10000)
  - env: _RESERVOIR_SIMULATION_TIMEOUT_MS_
- `--max_concurrent_reservoir_estimations`: The most reservoir-mode estimation fallbacks that may run at once; further ones return the normal estimation error. (default: 4)
  - env: _MAX_CONCURRENT_RESERVOIR_ESTIMATIONS_
- `--max_concurrent_sponsored_reservoir_searches`: The most reservoir searches for bundler-sponsored ops that the pool may run at once at admission, per entry point (Glamsterdam chains only). A sponsored op that fails without a reservoir while this many are running is rejected with a retryable error; one that runs without a reservoir needs no search. (default: 4)
  - env: _MAX_CONCURRENT_SPONSORED_RESERVOIR_SEARCHES_
- `--max_gas_estimation_rounds`: The maximum amount of remote RPC calls to make during gas estimation while attempting to converge to the error percentage. (default: 3)
  - env: _MAX_GAS_ESTIMATION_ROUNDS_
- `--aws_region`: AWS region. (default: `us-east-1`).
  - env: _AWS_REGION_
  - (_Only required if using other AWS features_)
- `--unsafe`: Flag for unsafe bundling mode. When set Rundler will skip checking simulation rules (and any `debug_traceCall`). (default: `false`).
  - env: _UNSAFE_
- `--mempool_config_path`: Path to the mempool configuration file. (example: `mempool-config.json`, `s3://my-bucket/mempool-config.json`). (default: `None`)
  - This path can either be a local file path or an S3 url. If using an S3 url, Make sure your machine has access to this file.
  - env: _MEMPOOL_CONFIG_PATH_
  - See [here](./architecture/pool.md#alternative-mempools-in-preview) for details.
- `--builders_config_path`: Path to the entry point builders configuration file (example: `builders.json`, `s3://my-bucket/builders.json`). (default: `None`)
  - This path can either be a local file path or an S3 url. If using an S3 url, Make sure your machine has access to this file.
  - env: _BUILDERS_CONFIG_PATH_
  - NOTE: most deployments can ignore this and use the settings below.
  - See [here](./architecture/builder.md#custom) for details.
- `--enabled_entry_points`: Enabled entry point versions. (default: `v0.7`)
  - env: _ENABLED_ENTRY_POINTS_
  - Options: `v0.6, v0.7, v0.8, v0.9`
- `--num_signers`: Number of signers (and workers) to use for bundle building. Each worker handles all configured entrypoints via the shared signer architecture. Only used with `--signer.layout legacy`; with `mapping`, `--signer.counts` sets the workers per entry point. (default: `1`)
  - env: _NUM_SIGNERS_
  - NOTE: Workers share signers and dynamically select entrypoints based on mempool state. See [builder architecture](./architecture/builder.md#signer-sharing-architecture) for details.
- `--da_gas_tracking_enabled`: Enable the DA gas tracking feature of the mempool (default: `false`)
  - env: _DA_GAS_TRACKING_ENABLED_
- `--max_expected_storage_slots`: Optionally set the maximum number of expected storage slots to submit with a conditional transaction. (default: `None`)
  - env: _MAX_EXPECTED_STORAGE_SLOTS_
- `--enabled_aggregators`: List of enabled aggregators.
  - env: _ENABLED_AGGREGATORS_
  - Types: see [aggregator.rs](../bin/rundler/src/cli/aggregator.rs)
- `--aggregator_options`: List of aggregator specific options
  - env: _ENABLED_AGGREGATORS_
  - List of KEY=VALUE delimited by ',': i.e. `ENABLED_AGGREGATORS="KEY1=VALUE1,KEY2=VALUE2"`
  - Options: see [aggregator.rs](../bin/rundler/src/cli/aggregator.rs)
- `--provider_client_timeout_seconds`: Timeout in seconds of external provider RPC requests (default: `10`)
  - env: _PROVIDER_CLIENT_TIMEOUT_SECONDS_
- `--provider_rate_limit_retry_enabled`: Enable retries on rate limit errors - with default backoff settings (default: `false`)
  - env: _PROVIDER_RATE_LIMIT_RETRY_ENABLED_
- `--provider_consistency_retry_enabled`: Enable retries on block consistency errors - with default backoff settings (default: `false`)
  - env: _PROVIDER_CONSISTENCY_RETRY_ENABLED_
- `--eip7702_authority_pending_check_enabled`: Enable checking for EIP-7702 authority pending transaction errors (default: `false`)
  - env: _EIP7702_AUTHORITY_PENDING_CHECK_ENABLED_
  - NOTE: This uses the `NODE_RPC` and thus is only viable on networks with P2P mempools. L2s with centralized sequencers will not work.

## Metrics Options

Options for the metrics server:

- `--metrics.port`: Port to listen on for metrics requests. default: `8080`.
  - env: _METRICS_PORT_
- `--metrics.host`: Host to listen on for metrics requests. default: `0.0.0.0`.
  - env: _METRICS_HOST_
- `--metrics.tags`: Tags for metrics in the format `key1=value1,key2=value2,...`.
  - env: _METRICS_TAGS_
- `--metrics.sample_interval_millis`: Sample interval to use for sampling metrics. default: `1000`.
  - env: _METRICS_SAMPLE_INTERVAL_MILLIS_

## Logging Options

Options for logging:

- `RUST_LOG` environment variable is used for controlling log level see: [env_logger](https://docs.rs/env_logger/0.10.1/env_logger/#enabling-logging).
  Only `level` is supported.
- `--log.file`: Log file. If not provided, logs will be written to stdout.
  - env: _LOG_FILE_
- `--log.json`: If set, logs will be written in JSON format.
  - env: _LOG_JSON_
- `--log.otlp_grpc_endpoint`: If set, tracing spans will be forwarded to the provided gRPC OTLP endpoint.
- env: _LOG_OTLP_GRPC_ENDPOINT_

## RPC Options

List of command line options for configuring the RPC API.

- `--rpc.port`: Port to listen on for JSON-RPC requests (default: `3000`)
  - env: _RPC_PORT_
- `--rpc.host`: Host to listen on for JSON-RPC requests (default: `0.0.0.0`)
  - env: _RPC_HOST_
- `--rpc.api`: Which APIs to expose over the RPC interface (default: `eth,rundler`)
  - env: _RPC_API_
- `--rpc.timeout_seconds`: Timeout for RPC requests (default: `20`)
  - env: _RPC_TIMEOUT_SECONDS_
- `--rpc.max_connections`: Maximum number of concurrent connections (default: `100`)
  - env: _RPC_MAX_CONNECTIONS_
- `--rpc.corsdomain`: Enable the cors functionality on the server (default: None and therefore corsdomain is disabled).
  - env: _RPC_CORSDOMAIN_
- `--rpc.pool_url`: Pool URL for RPC (default: `http://localhost:50051`)
  - env: _RPC_POOL_URL_
  - _Only required when running in distributed mode_
- `--rpc.builder_url`: Builder URL for RPC (default: `http://localhost:50052`)
  - env: _RPC_BUILDER_URL_
  - _Only required when running in distributed mode_
- `--rpc.permissions_enabled`: True if user operation permissions are enabled on the RPC API (default: `false`)
  - env: _RPC_PERMISSIONS_ENABLED_
  - **NOTE: Do not enable this on a public API - for internal, trusted connections only.**
- `--rpc.priority_fee_suggested_buffer_percent`: Priority fee buffer percent for gas price suggestions. The suggested priority fee will be this percent above the current required priority fee. (default: `30`)
  - env: _RPC_PRIORITY_FEE_SUGGESTED_BUFFER_PERCENT_
- `--rpc.base_fee_suggested_buffer_percent`: Base fee buffer percent for gas price suggestions. The suggested max fee will use a base fee multiplied by (100 + this value) / 100. (default: `50`)
  - env: _RPC_BASE_FEE_SUGGESTED_BUFFER_PERCENT_

## Pool Options

List of command line options for configuring the Pool.

- `--pool.port`: Port to listen on for gRPC requests (default: `50051`)
  - env: _POOL_PORT_
  - _Only required when running in distributed mode_
- `--pool.host`: Host to listen on for gRPC requests (default: `127.0.0.1`)
  - env: _POOL_HOST_
  - _Only required when running in distributed mode_
- `--pool.max_size_in_bytes`: Maximum size in bytes for the pool (default: `500000000`, `0.5 GB`)
  - env: _POOL_MAX_SIZE_IN_BYTES_
- `--pool.same_sender_mempool_count`: Maximum number of user operations for an unstaked sender (default: `4`)
  - env: _POOL_SAME_SENDER_MEMPOOL_COUNT_
- `--pool.max_reservoir_ops`: Maximum number of reservoir-mode user operations (bundled alone above the 2^24 transaction gas cap, Glamsterdam chains only) in the mempool. Each one takes a whole bundle and reserves 2^24 of a block's execution gas. (default: `8`)
  - env: _POOL_MAX_RESERVOIR_OPS_
- `--pool.max_reservoir_ops_per_sender`: Maximum number of reservoir-mode user operations a sender can have in the mempool. (default: `1`)
  - env: _POOL_MAX_RESERVOIR_OPS_PER_SENDER_
- `--pool.min_replacement_fee_increase_percentage`: Minimum replacement fee increase percentage (default: `10`)
  - env: _POOL_MIN_REPLACEMENT_FEE_INCREASE_PERCENTAGE_
- `--pool.blocklist_path`: Path to a blocklist file (e.g `blocklist.json`, `s3://my-bucket/blocklist.json`)
  - env: _POOL_BLOCKLIST_PATH_
  - This path can either be a local file path or an S3 url. If using an S3 url, Make sure your machine has access to this file.
  - See [here](./architecture/pool.md#allowlistblocklist) for details.
- `--pool.allowlist_path`: Path to an allowlist file (e.g `allowlist.json`, `s3://my-bucket/allowlist.json`)
  - env: _POOL_ALLOWLIST_PATH_
  - This path can either be a local file path or an S3 url. If using an S3 url, Make sure your machine has access to this file.
  - See [here](./architecture/pool.md#allowlistblocklist) for details.
- `--pool.chain_poll_interval_millis`: Interval at which the pool polls an Eth node for new blocks (default: `100`)
  - env: _POOL_CHAIN_POLL_INTERVAL_MILLIS_
- `--pool.chain_sync_max_retries`: The amount of times to retry syncing the chain before giving up and waiting for the next block (default: `5`)
  - env: _POOL_CHAIN_SYNC_MAX_RETRIES_
- `--pool.paymaster_tracking_enabled`: Boolean field that sets whether the pool server starts with paymaster tracking enabled (default: `true`)
  - env: _POOL_PAYMASTER_TRACKING_ENABLED_
- `--pool.paymaster_cache_length`: Length of the paymaster cache (default: `10_000`)
  - env: _POOL_PAYMASTER_CACHE_LENGTH_
- `--pool.reputation_tracking_enabled`: Boolean field that sets whether the pool server starts with reputation tracking enabled (default: `true`)
  - env: _POOL_REPUTATION_TRACKING_ENABLED_
- `--pool.drop_min_num_blocks`: The minimum number of blocks that a UO must stay in the mempool before it can be requested to be dropped by the user (default: `10`)
  - env: _POOL_DROP_MIN_NUM_BLOCKS_
- `--pool.max_time_in_pool_secs`: The maximum amount of time a UO is allowed to be in the mempool, in seconds. (default: `None`)
  - env: _POOL_MAX_TIME_IN_POOL_SECS_
- `--pool.suspect_tracking_enabled`: Master switch for poison user operation handling — suspect tracking, isolation, and removal (default: `false`)
  - env: _POOL_SUSPECT_TRACKING_ENABLED_
  - When disabled, bundle outcomes change no UO state and the `pool.*suspect*` options below have no effect.
- `--pool.rpc_failures_before_suspect`: Number of non-terminal RPC submission failures before a UO becomes a suspect and is only submitted alone (default: `3`)
  - env: _POOL_RPC_FAILURES_BEFORE_SUSPECT_
  - See [poison user operations](./designs/poison-user-operations.md) for details. With a single builder signer, the scheduler cannot guarantee progress for both suspect and normal work when both remain continuously eligible.
- `--pool.max_suspect_rpc_failures`: Number of non-terminal RPC submission failures a suspect is allowed before it is removed from the pool. `0` disables removal. (default: `8`)
  - env: _POOL_MAX_SUSPECT_RPC_FAILURES_
  - The suspect backoff schedule spaces these failures; a provider incident outlasting the cumulative backoff can remove healthy UOs. Raise this threshold to tolerate longer incidents.
- `--pool.suspect_rpc_backoff_initial_secs`: Initial delay in seconds between suspect isolation attempts, doubling with each failure (default: `1`)
  - env: _POOL_SUSPECT_RPC_BACKOFF_INITIAL_SECS_
- `--pool.suspect_rpc_backoff_max_secs`: Maximum delay in seconds between suspect isolation attempts (default: `600`)
  - env: _POOL_SUSPECT_RPC_BACKOFF_MAX_SECS_
- `--pool.drop_store_ttl_secs`: How long dropped user operation records, returned as `dropReason` by `rundler_getUserOperationStatus`, are kept in memory, in seconds, from 1 to 31536000. Records are lost on restart. (default: `172800`)
  - env: _POOL_DROP_STORE_TTL_SECS_

## Builder Options

List of command line options for configuring the Builder.

- `--builder.port`: Port to listen on for gRPC requests (default: `50051`)
  - env: _BUILDER_PORT_
  - _Only required when running in distributed mode_
- `--builder.host`: Host to listen on for gRPC requests (default: `127.0.0.1`)
  - env: _BUILDER_HOST_
  - _Only required when running in distributed mode_
- `--builder.max_bundle_size`: Maximum number of ops to include in one bundle (default: `128`)
  - env: _BUILDER_MAX_BUNDLE_SIZE_
- `--builder.max_blocks_to_wait_for_mine`: After submitting a bundle transaction, the maximum number of blocks to wait for that transaction to mine before trying to resend with higher gas fees (default: `2`)
  - env: _BUILDER_MAX_BLOCKS_TO_WAIT_FOR_MINE_
- `--builder.replacement_fee_percent_increase`: Percentage amount to increase gas fees when retrying a transaction after it failed to mine (default: `10`)
  - env: _BUILDER_REPLACEMENT_FEE_PERCENT_INCREASE_
- `--builder.max_cancellation_fee_increases`: Maximum number of cancellation fee increases to attempt (default: `15`)
  - env: _BUILDER_MAX_CANCELLATION_FEE_INCREASES_
- `--builder.max_replacement_underpriced_blocks`: The maximum number of blocks to wait in a replacement underpriced state before issuing a cancellation transaction (default: `20`)
  - env: _BUILDER_MAX_REPLACEMENT_UNDERPRICED_BLOCKS_
- `--builder.sender`: Choice of what sender type to use for transaction submission. (default: `raw`, options: `raw`, `flashbots`, `bloxroute`, `polygonprivate`)
  - env: _BUILDER_SENDER_
- `--builder.submit_url`: Only used if builder.sender == "raw" or "polygonprivate." If present, the URL of the ETH provider that will be used to send transactions. Defaults to the value of `node_http`. Not used by the fallback sender, which always submits to `node_http`.
  - env: _BUILDER_SUBMIT_URL_
- `--builder.use_conditional_rpc`: Only used if builder.sender == "raw." Use `eth_sendRawTransactionConditional` when submitting. (default: `false`)
  - env: _BUILDER_USE_CONDITIONAL_RPC_
- `--builder.flashbots_relay_builders`: Only used if builder.sender == "flashbots." Additional builders to send bundles to through the Flashbots relay RPC (comma-separated). List of builders that the Flashbots RPC supports can be found [here](https://docs.flashbots.net/flashbots-auction/advanced/rpc-endpoint#eth_sendprivatetransaction). (default: `flashbots`)
  - env: _BUILDER_FLASHBOTS_RELAY_BUILDERS_
- `--builder.flashbots_relay_auth_key`: Only used/required if builder.sender == "flashbots." Authorization key to use with the flashbots relay. See [here](https://docs.flashbots.net/flashbots-auction/advanced/rpc-endpoint#authentication) for more info. (default: None)
  - env: _BUILDER_FLASHBOTS_RELAY_AUTH_KEY_
- `--builder.bloxroute_auth_header`: Only used/required if builder.sender == "bloxroute." If using the bloxroute transaction sender on Polygon, this is the auth header to supply with the requests. (default: None)
  - env: _BUILDER_BLOXROUTE_AUTH_HEADER_
- `--builder.sender_recovery_interval_secs`: Enable automatic failover to a raw sender when a non-raw `builder.sender` is unavailable, set to the number of seconds to remain on the fallback before re-attempting the primary. The fallback always submits to `node_http`, never to `builder.submit_url`. Has no effect when builder.sender == "raw." (default: None, no fallback configured)
  - env: _BUILDER_SENDER_RECOVERY_INTERVAL_SECS_
- `--builder.sender_failure_threshold`: Number of consecutive unavailable responses from the primary sender before activating the fallback. Only applies when `builder.sender_recovery_interval_secs` is set. (default: `3`)
  - env: _BUILDER_SENDER_FAILURE_THRESHOLD_
- `--builder.pool_url`: If running in distributed mode, the URL of the pool server to use. (default: `http://localhost:50051`)
  - env: _BUILDER_POOL_URL_
  - _Only required when running in distributed mode_
- `--builder.assigner_max_ops_per_request`: Maximum number of operations requested from the mempool per entrypoint query. (default: `1024`)
  - env: _BUILDER_ASSIGNER_MAX_OPS_PER_REQUEST_
- `--builder.assigner_starvation_ratio`: Starvation ratio for the assigner. This value acts as a multiplier on signer count (`num_signers * starvation_ratio`) before force-selecting a starved entrypoint. For example, with 4 signers and the default ratio of 0.50, an entrypoint is force-selected after 2 idle cycles. (default: `0.50`)
  - env: _BUILDER_ASSIGNER_STARVATION_RATIO_
- `--builder.rate_limit_backoff_initial_millis`: Initial delay a builder waits before its next submission after the submission endpoint rate limited it. Doubles (with jitter) on each consecutive rate-limited attempt. Any attempt that is not rate limited resets it. (default: `100`)
  - env: _BUILDER_RATE_LIMIT_BACKOFF_INITIAL_MILLIS_
- `--builder.rate_limit_backoff_max_millis`: Maximum delay a builder waits between submissions while the submission endpoint is rate limiting it. (default: `2000`)
  - env: _BUILDER_RATE_LIMIT_BACKOFF_MAX_MILLIS_

## Signer Options

- `--signer.private_keys`: Private keys to use for signing transactions, separated by `,`
  - env: _SIGNER_PRIVATE_KEYS_
- `--signer.mnemonic`: Mnemonic to use for signing transactions
  - env: _SIGNER_MNEMONIC_
- `--signer.aws_kms_key_ids`: AWS KMS key IDs to use for signing transactions, separated by `,`.
  - env: _SIGNER_AWS_KMS_KEY_IDS_
  - To enable signer locking see `SIGNER_ENABLE_KMS_LOCKING`.
- `--signer.aws_kms_grouped_keys`: AWS KMS key ids grouped to keys in `aws_kms_key_ids` Separated by `,`. Groups are made based on the number of signers required. There must be enough signers to make a full group for every entry in `aws_kms_key_ids`.
  - env: _SIGNER_AWS_KMS_GROUPED_KEYS_
- `--signer.enable_kms_locking`: True if keys should be locked before use. Only applies to keys in `aws_kms_key_ids`.
  - env: _SIGNER_ENABLE_KMS_LOCKING_
- `--signer.redis_uri`: Redis URI to use for KMS leasing (default: `""`)
  - env: _SIGNER_REDIS_URI_ -_Only required when SIGNER_ENABLE_KMS_LOCKING is set_
- `--signer.redis_lock_ttl_millis`: Redis lock TTL in milliseconds (default: `60000`)
  - env: _SIGNER_REDIS_LOCK_TTL_MILLIS_
  - _Only required when SIGNER_ENABLE_KMS_LOCKING is set_
- `--signer.enable_kms_funding`: Whether to enable kms funding from `aws_kms_key_ids` to the key ids in `aws_kms_key_groups`. (default: `false`)
  - env: _SIGNER_ENABLE_KMS_FUNDING_
- `--signer.fund_below`: If KMS funding is enabled, this is the signer balance value below which to trigger a funding event
  - env: _SIGNER_FUND_BELOW_
- `--signer.fund_to`: If KMS funding is enabled, this is the signer balance to fund to during a funding event
  - env: _SIGNER_FUND_TO_
- `--signer.funding_txn_poll_interval_ms`: During funding, this is the poll interval for transaction status (default: `1000`)
  - env: _SIGNER_FUNDING_TXN_POLL_INTERVAL_MS_
- `--signer.funding_txn_poll_max_retries`: During funding, this is the maximum amount of time to poll for transaction status before abandoning (default: `20`)
  - env: _SIGNER_FUNDING_TXN_POLL_MAX_RETRIES_
- `--signer.funding_txn_priority_fee_multiplier`: During funding, this is the multiplier to apply to the network priority fee (default: `2.0`)
  - env: _SIGNER_FUNDING_TXN_PRIORITY_FEE_MULTIPLIER_
- `--signer.funding_txn_base_fee_multiplier`: During funding, this is the multiplier to apply to the network base fee (default: `2.0`)
  - env: _SIGNER_FUNDING_TXN_BASE_FEE_MULTIPLIER_
- `--signer.layout`: How signer keys are assigned to bundle workers: `legacy` or `mapping`. See [Signer mapping](#signer-mapping). (default: `legacy`)
  - env: _SIGNER_LAYOUT_
- `--signer.mapping_path`: Path to the signer mapping file, local or `s3://`. Required with `--signer.layout mapping`.
  - env: _SIGNER_MAPPING_PATH_
- `--signer.counts`: Signers (and workers) per entry point, e.g. `v0.6=6,v0.7=20,v0.8=4,v0.9=2`. Every enabled entry point needs a count of at least 1, and no count may be set for a disabled one. Required with `--signer.layout mapping`.
  - env: _SIGNER_COUNTS_

### Signing schemes

Rundler supports multiple ways to sign bundle transactions. In configuration precedence order:

1. KMS locked master key with funded sub-keys: `--signer.enable_kms_funding`
2. Private keys: `--signer.private_keys`
3. Mnemonic: `--signer.mnemonic`
4. KMS locked keys: `--signer.aws_kms_key_ids`

#### KMS Locking

If `--signer.enable_kms_locking` is set, keys that are listed in `--signer.aws_kms_key_ids` are always locked before usage so that they can be safely shared across multiple Rundler instances without nonce issues.

Locking uses Redis and thus a Redis URL must be provided to Rundler for key leasing to make sure keys are not accessed at the same time from concurrent processes.

#### KMS Funding

If `--signer.enable_kms_funding` is set this scheme will be enabled. It will look for subkeys in the following precedence order:

1. `aws_kms_grouped_keys`: Must have enough signers to make a full group for each `aws_kms_key_ids`. Group size is based on number of signers requested.
   - If locking is enabled, once a funding KMS key is locked, the corresponding group is used for all subkeys.
   - Else, the first group is always used
2. `private_keys`: Private keys for the subkeys. The same list applies regardless of which KMS key is locked.
3. `mnemonic`: Supports a `mnemonic` from which multiple subkeys can be derived. The same `mnemonic` applies regardless of which KMS key is locked

#### Signer mapping

With `--signer.layout mapping`, every signer key is pinned to one entry point by a mapping file, so a key only ever sends bundles to that entry point. It requires `--signer.enable_kms_funding`, exactly three funding keys in `--signer.aws_kms_key_ids`, `--signer.mapping_path` and `--signer.counts`. `--num_signers` and `--signer.aws_kms_grouped_keys` are ignored.

The mapping file is a JSON array with one entry per signer key:

```json
[
  { "address": "0x7E5F…", "kmsKeyId": "…", "entryPoint": "v0.7", "fundingGroup": "a" }
]
```

- `entryPoint` is one of `v0.6`, `v0.7`, `v0.8`, `v0.9`.
- `fundingGroup` is `a`, `b` or `c`: the 1st, 2nd or 3rd funding key in `--signer.aws_kms_key_ids`.
- Addresses and KMS key ids must be unique, and for each entry point the three groups must have the same number of keys.
- Rundler locks one funding key, and for each entry point registers the first `N` keys of that entry point and group in file order, where `N` comes from `--signer.counts`. It refuses to start if a key's KMS address differs from the address in the file.
- Only append new entries to the file. Reordering or changing existing entries moves keys between entry points or groups.
- `admin list-signers`, `admin defund-signers` and `admin fund-signers` support the mapping layout, see below.

When funding is enabled, Rundler will run a background process that will fund keys whose balance has fallen below `fund_below` with a transaction from the funding key that increases their balance to `fund_to`.

#### Listing mapped signers

`rundler admin list-signers` with `--signer.layout mapping` reads the same signer settings as a node (`--signer.mapping_path`, `--signer.counts`, the three funding keys in `--signer.aws_kms_key_ids`, `--enabled_entry_points` and, optionally, `--signer.fund_below` and `--signer.fund_to`). It checks the mapping against them like a node does at startup, then prints:

- **Funding keys:** for each group, the funding key's address (from its KMS public key), its balance and its fill: what a node holding that group would send at startup to top up its selected keys, by the funding rule above. Gas is not included. A key whose balance is below its fill is marked `SHORT`.
- **Summary:** for each entry point and group, the number of keys, how many are selected (the first `N` from `--signer.counts`), how many were never used (nonce 0), how many selected keys are below `fund_below`, the total balance and the fill.
- **Signers** (with `--keys` or any filter): one row per key with its position, whether it is selected, address, KMS key id, nonce, balance and top-up.

Filters: `--entry-point v0.6,v0.7`, `--group a,b` and `--selected-only`. `--count` is not used; `--signer.counts` sets the counts. Fill and top-up amounts are left out unless both `fund_below` and `fund_to` are set.

The command is read-only: it signs nothing, takes no lock and doesn't need Redis. It reads signer addresses from the mapping file and calls KMS only for the funding keys' public keys. It does not show which group a running node holds.

With `--log.json` (`LOG_JSON=true`) the output is one JSON object per line. Every object has a `record` field (`config`, `fundingKey`, `summary` or `signer`), so `jq 'select(.record)'` separates it from JSON log lines. Amounts are strings in ether, with a `…Wei` twin in wei.

```sh
$ ./rundler admin list-signers --signer.layout mapping --signer.mapping_path s3://bucket/signers.json \
    --signer.counts v0.6=2,v0.7=4 --signer.aws_kms_key_ids <a>,<b>,<c> --enabled_entry_points v0.6,v0.7 \
    --signer.fund_below 0.05 --signer.fund_to 0.1 --group b --selected-only
```

#### Defunding mapped signers

`rundler admin defund-signers` with `--signer.layout mapping` moves the balance above `--signer.fund_to` out of the keys you select, leaving at least `fund_to` in each key after the transfer's fee. With `--drain` it empties keys no node registers instead. It reads the same mapping settings as `list-signers` and checks them the same way.

- **Selection:** `--keys` (addresses or KMS key ids, comma separated), `--entry-point`, `--group` and `--unused` (keys at a position at or above `--signer.counts` for their entry point, which no node registers). A key is defunded if it matches every selector given. At least one selector is required, and a `--keys` entry that isn't in the mapping fails the run. `--count` is not used.
- **Amount:** by default `balance - fund_to - fee`, so each key keeps at least `fund_to` after paying for the transfer. With `--drain`, `balance - fee`. The fee is the most the transfer can cost: the gas limit (50,000, or the chain's intrinsic gas plus 10,000 where that is higher) at the max fee per gas, plus on Arbitrum the DA gas and on OP-stack chains twice the estimated L1 data fee. The plan shows one fee estimate. Each transaction re-reads the key's balance at send time and recomputes the amount, so a key a node spent from since the plan moves less; if nothing is left to move, that key counts as failed. What the fee estimate doesn't use stays in the key. `--drain` refuses a selection with keys a node registers, since the node would send with them and its funder would refill them, and it doesn't need `fund_to`.
- **Destination:** `--to <address>`, or by default each key's own group funding key (the 1st, 2nd or 3rd key in `--signer.aws_kms_key_ids`), whose address is read from its KMS public key.
- **Dry run by default:** it prints the plan (per key: whether it is selected, i.e. a node holding its group registers it, balance, amount and destination; a total per destination). `--broadcast` sends one transfer per key with something to defund, each signed by that key's KMS key, then prints the new balances, read at the block each transfer was mined in ("latest" if it failed or the node doesn't have that block). A transfer that is mined but reverted counts as failed, and any failure makes the command exit non-zero. Before signing, each KMS key must resolve to its own address in the mapping, or nothing is sent.
- It takes no lock and doesn't need Redis. A selected key of the group a running node holds may be sending bundles at the same time. Just before signing, a key with a pending transaction (pending nonce above the latest nonce) is skipped and counts as failed. A node can still send right after that check; the defunding transaction then collides with the node's nonce and one of the two is rejected or replaced. Only the excess above `fund_to` moves, so the node's funder doesn't react.
- Signing needs `kms:Sign` on the selected keys. The dry run only needs `kms:GetPublicKey` for the funding keys.
- With `--log.json` the output is one JSON object per line, tagged with `record` (`defundConfig`, `defundPlan`, `defundTotal`, `defundTx`, `balanceAfter`). `defundConfig` has `drain` and either `fundTo` or `feeReserve`; a sent `defundTx` has the `amount` sent; `balanceAfter` has the `block` it was read at.

To recover the balances of keys after lowering `--signer.counts`: deploy the lower counts, wait until no old node is running and their transactions are mined, then run with `--unused --drain` and the entry points concerned. `--unused` follows the counts given to the command, so run it with the counts the nodes now use.

With the legacy layout, `--to` is required and the selection flags are rejected.

```sh
$ ./rundler admin defund-signers --signer.layout mapping --signer.mapping_path s3://bucket/signers.json \
    --signer.counts v0.6=2,v0.7=4 --signer.aws_kms_key_ids <a>,<b>,<c> --enabled_entry_points v0.6,v0.7 \
    --signer.fund_to 0.1 --entry-point v0.6 --group b

# Empty the v0.7 keys above the count of 4
$ ./rundler admin defund-signers --signer.layout mapping ... --entry-point v0.7 --unused --drain
```

#### Funding mapped signers

`rundler admin fund-signers` with `--signer.layout mapping` tops up the keys a node holding the given funding groups registers, each group from its own funding key. Use it to fill a group before a rollout lands on it, so the new node doesn't have to fill every key within its startup wait. It reads the same mapping settings as `list-signers` and checks them the same way.

- **Selection:** `--group` is required (e.g. `b` or `b,c`). Only keys at a position below `--signer.counts` for their entry point are funded, the keys a node on that group registers. `--entry-point` narrows the selection. `--count` is not used.
- **Amount:** the funder's rule. A key below `--signer.fund_below` (and `fund_to`) is topped up to `--signer.fund_to`; other keys are left as they are.
- **Funding key:** group a, b or c is funded from the 1st, 2nd or 3rd key in `--signer.aws_kms_key_ids`. The plan shows its balance, the total to fund and any shortfall. `--broadcast` refuses a group whose funding key has less than the total (gas not included) and sends nothing for it.
- **Dry run by default.** `--broadcast` funds each group with the same funder a node runs (one Multicall3 transaction per batch) and waits up to 5 minutes until every key is at or above `fund_below` on chain, then prints the new balances read at "latest". Before funding, each KMS key must resolve to its own address in the mapping, or nothing is sent. The funding transaction hash is in the funder's log line (`rundler_signer::funding` at `info`). If funding a group fails (a balance read error, or keys still below `fund_below` after 5 minutes), the command stops there and exits non-zero, which also stops that group's funder. The groups after it are not funded; each is listed as skipped with the transfers it would have sent. A transaction the failed group's funder already sent may still land, so check its balances with `list-signers`. A group refused for a funding key shortfall doesn't stop the run.
- It takes no lock and doesn't need Redis. A node holding the group funds the same keys itself; if both send from the funding key at the same time, one transaction is rejected on the nonce, and running the command again fixes it.
- Signing needs `kms:Sign` on the funding keys. The dry run only needs `kms:GetPublicKey`.
- With `--log.json` the output is one JSON object per line, tagged with `record` (`fundConfig`, `fundingKey`, `fundPlan`, `fundResult`, `fundSkipped`, `balanceAfter`). A skipped group's `fundResult` has `status: "skipped"` and is followed by one `fundSkipped` record per transfer not sent.

With the legacy layout, `--group` and `--entry-point` are rejected and the command is unchanged.

```sh
$ ./rundler admin fund-signers --signer.layout mapping --signer.mapping_path s3://bucket/signers.json \
    --signer.counts v0.6=2,v0.7=4 --signer.aws_kms_key_ids <a>,<b>,<c> --enabled_entry_points v0.6,v0.7 \
    --signer.fund_below 0.05 --signer.fund_to 0.1 --group b
```

## Example Usage

Here are some example commands to use the CLI:

```sh
# Run the Node subcommand with custom options
$ ./rundler node --network dev --node_http http://localhost:8545 --signer.private_keys 0x0000000000000000000000000000000000000000000000000000000000000001

# Run the RPC subcommand with custom options and enable JSON logging. The builder (localhost:50052) and pool (localhost:50051) will need to be running before this starts.
$ ./rundler rpc --network dev --node_http http://localhost:8545 --log.json

# Run the Pool subcommand with custom options and specify a mempool config file
$ ./target/debug/rundler pool --network dev --max_simulate_handle_ops_gas 15000000 --mempool_config_path mempool.json --node_http http://localhost:8545
```
