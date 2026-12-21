# RPC Task

The `RPC` task is the main interface into the Rundler. It consists of 4 namespaces:

- [**eth**](#eth_-namespace)
- [**debug**](#debug_-namespace)
- [**rundler**](#rundler_-namespace)
- [**admin**](#admin_-namespace)

Each of which can be enabled/disabled via configuration.

It also supports a health check endpoint.

## Supported Methods

### `eth_` Namespace

Methods defined by the [ERC-7769 spec](https://eips.ethereum.org/EIPS/eip-7769#rpc-methods-eth-namespace).

| Method                         | Supported |
| ------------------------------ | :-------: |
| `eth_chainId`                  |    ✅     |
| `eth_supportedEntryPoints`     |    ✅     |
| `eth_estimateUserOperationGas` |    ✅     |
| `eth_sendUserOperation`        |    ✅     |
| `eth_getUserOperationByHash`   |    ✅     |
| `eth_getUserOperationReceipt`  |    ✅     |

#### Block Option Parameter

`eth_getUserOperationByHash` and `eth_getUserOperationReceipt` locate user operations by searching for the `UserOperationEvent` log via `eth_getLogs`. By default the search covers the last `--user_operation_event_block_distance` blocks (all blocks if unset). Both methods accept a non-standard optional 2nd positional parameter to scope this search. This is useful when the caller already knows where the operation was mined, or needs to search outside the default window.

The parameter is one of:

- A block range object: `{ fromBlock, toBlock }`, where each field is an optional string containing either a hex-encoded block number (`0x`-quantity, e.g. `"0x64"` — decimal JSON numbers are rejected) or a block tag (`"latest"`, `"earliest"`, `"pending"`, `"safe"`, `"finalized"`; case-insensitive). Unknown fields in the object are rejected. When the node enforces a maximum event block range (`--user_operation_event_block_distance`, or a per-request `X-Rundler-Max-Block-Range` override), a one-sided range is accepted and expanded to a maximum-width window anchored at the supplied bound: `{ fromBlock }` searches `[fromBlock, fromBlock + max]` (the upper bound is capped at the chain head), and `{ toBlock }` searches `[toBlock - max, toBlock]`. A range with both bounds wider than the maximum, with `fromBlock` greater than `toBlock`, or with a one-sided `fromBlock` past the chain head, is rejected with an invalid params error (`-32602`).
- A block hash (as a string): only the given block is searched.

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "eth_getUserOperationByHash",
  "params": [
    "0x...", // user operation hash
    { "fromBlock": "0x64", "toBlock": "0xc8" } // optional, block range or block hash
  ]
}
```

`eth_getUserOperationReceipt` additionally accepts a block tag for this parameter: `"LATEST"` (default) or `"PENDING"`, also accepted in lowercase (but not mixed case). On networks that support preconfirmations, `"PENDING"` allows the receipt of a preconfirmed user operation to be returned before it lands onchain.

An empty range object `{}` is treated exactly as if the parameter was omitted. If only one bound is supplied and no maximum block range is enforced, the missing bound is left to the node's `eth_getLogs` default (typically `latest`).

NOTE: when a block option is supplied, the `--user_operation_event_block_distance_fallback` retry behavior is disabled and the supplied option is used as-is.

#### Per-request permissions (HTTP headers)

When Rundler runs behind a trusted gateway, per-request policy can be supplied via discrete HTTP headers instead of (or in addition to) the legacy positional `permissions` parameter on `eth_sendUserOperation`. The headers are parsed by a transport-level middleware and delivered to the RPC handlers, so they apply across the relevant methods without changing any method's JSON-RPC parameters.

Headers are **only honored when permissions are enabled** (`--rpc.permissions_enabled`) — the same trust assumption as the positional parameter. When permissions are disabled the headers are ignored entirely.

| Header                                 | Type               | Field                            |
| -------------------------------------- | ------------------ | -------------------------------- |
| `X-Rundler-Max-Block-Range`            | int                | — (header only, see below)       |
| `X-Rundler-Drop-Reason`                | `true`/`false`     | — (header only, see below)       |
| `X-Rundler-Trusted`                    | `true`/`false`     | `trusted`                        |
| `X-Rundler-Max-Ops-In-Pool-For-Sender` | int                | `maxAllowedInPoolForSender`      |
| `X-Rundler-Underpriced-Accept-Pct`     | int (0–100)        | `underpricedAcceptPct`           |
| `X-Rundler-Underpriced-Bundle-Pct`     | int (0–100)        | `underpricedBundlePct`           |
| `X-Rundler-Eip7702-Disabled`           | `true`/`false`     | `eip7702Disabled`                |
| `X-Rundler-Sponsorship-Max-Cost`       | U256, `0x`-hex     | `bundlerSponsorship.maxCost`     |
| `X-Rundler-Sponsorship-Valid-Until`    | int (unix seconds) | `bundlerSponsorship.validUntil`  |

Parsing rules:

- Every header is optional; an absent header leaves its field at the default.
- A malformed value fails the request closed with `400 Bad Request` — a bad policy header must never silently fall through to defaults.
- Supplying the same header more than once is ambiguous and is rejected with `400`.
- The sponsorship pair (`X-Rundler-Sponsorship-Max-Cost` and `X-Rundler-Sponsorship-Valid-Until`) is coupled: supply both or neither. Supplying exactly one is rejected with `400`.

`X-Rundler-Max-Block-Range` overrides `--user_operation_event_block_distance` for the event lookup on `eth_getUserOperationByHash`, `eth_getUserOperationReceipt`, and `rundler_getUserOperationStatus`, and also caps the `--user_operation_event_block_distance_fallback` retry window. It is lookup configuration, not a user operation permission: it has no counterpart in the positional `permissions` parameter and never affects `eth_sendUserOperation`.

`X-Rundler-Drop-Reason: true` opts the request in to the beta `dropReason` field on [`rundler_getUserOperationStatus`](#rundler_getuseroperationstatus). It is not a user operation permission.

On `eth_sendUserOperation`, when both the permission headers and the positional `permissions` parameter are present, **the headers take precedence** (`X-Rundler-Max-Block-Range` and `X-Rundler-Drop-Reason` do not count as permission headers for this purpose). The positional parameter remains supported for backwards compatibility and is deprecated in favor of the headers.

### `debug_` Namespace

Method defined by the [ERC-7769 spec](https://eips.ethereum.org/EIPS/eip-7769#rpc-methods-debug-namespace). Used only for debugging/testing and should be disabled on production APIs.

| Method                                                                        | Supported | Non-Standard |
| ----------------------------------------------------------------------------- | :-------: | :----------: |
| `debug_bundler_clearState`                                                    |    ✅     |
| `debug_bundler_dumpMempool`                                                   |    ✅     |
| `debug_bundler_sendBundleNow`                                                 |    ✅     |
| `debug_bundler_setBundlingMode`                                               |    ✅     |
| `debug_bundler_setReputation`                                                 |    ✅     |
| `debug_bundler_dumpReputation`                                                |    ✅     |
| `debug_bundler_addUserOps`                                                    |    🚧     |              |
| [`debug_bundler_getStakeStatus`](#debug_bundler_getstakestatus)               |    ✅     |      ✅      |
| [`debug_bundler_clearMempool`](#debug_bundler_clearMempool)                   |    ✅     |      ✅      |
| [`debug_bundler_dumpPaymasterBalances`](#debug_bundler_dumpPaymasterBalances) |    ✅     |      ✅      |

Non standard API definitions:

#### `debug_bundler_getStakeStatus`

This method is used by the ERC-4337 `bundler-spec-tests` but is not (yet) part of the standard.

This method gets the stake status of a certain address with a particular entry point contract.

##### Parameters

- Address to get stake status for
- Entry point address

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "debug_bundler_getStakeStatus",
  "params": ["0x...", "0x..."] // address, entry point address
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": [
    {
      isStaked: bool,
      stakeInfo: {
        addr: address,
        stake: uint128,
        unstakeDelaySec: uint32
      }
    }
  ]
}
```

#### `debug_bundler_clearMempool`

This method is used by the ERC-4337 `bundler-spec-tests` but is not (yet) part of the standard.

This method triggers a the mempool to drop all pending user operations, but keeps the rest of its state. In contrast to `debug_bundler_clearState` which drops all state.

##### Parameters

- Entry point address

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "debug_bundler_clearMempool",
  "params": ["0x...."] // entry point address
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "ok"
}
```

#### `debug_bundler_dumpPaymasterBalances`

Dump the paymaster balances from the paymaster tracker in the mempool for a given entry point.

##### Parameters

- Entry point address

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "debug_bundler_dumpPaymasterBalances",
  "params": ["0x...."] // entry point address
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": [
    {
      address: address           // paymaster address
      pendingBalance: uint256    // paymaster balance including pending UOs in pool
      confirmedBalance: uint256  // paymaster confirmed balance onchain
    },
    { ... }, ...
  ]
}
```

### `rundler_` Namespace

Rundler specific methods that are not specified by the ERC-4337 spec. This namespace may be opened publicly.

| Method                                                                                          | Supported |
| ----------------------------------------------------------------------------------------------- | :-------: |
| [`rundler_maxPriorityFeePerGas`](#rundler_maxpriorityfeepergas)                                 |    ✅     |
| [`rundler_getUserOperationGasPrice`](#rundler_getuseroperationgasprice)                         |    ✅     |
| [`rundler_dropLocalUserOperation`](#rundler_droplocaluseroperation)                             |    ✅     |
| [`rundler_getMinedUserOperation`](#rundler_getmineduseroperation)                               |    ✅     |
| [`rundler_getUserOperationStatus`](#rundler_getuseroperationstatus)                             |    ✅     |
| [`rundler_getPendingUserOperationBySenderNonce`](#rundler_getpendinguseroperationbysendernonce) |    ✅     |
| [`rundler_sendSponsoredDelegation`](#rundler_sendsponsoreddelegation)                           |    ✅     |
| [`rundler_delegationStatus`](#rundler_delegationstatus)                                         |    ✅     |

#### `rundler_maxPriorityFeePerGas`

This method returns the minimum `maxPriorityFeePerGas` that the bundler will accept at the current block height. This is based on the fees of the network as well as the priority fee mode configuration of the bundle builder.

Users of this method should typically increase their priority fee values by a buffer value in order to handle price fluctuations.

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "rundler_maxPriorityFeePerGas",
  "params": []
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": ["0x..."] // uint256
}
```

#### `rundler_getUserOperationGasPrice`

This method returns gas price recommendations to help users set appropriate fees in their user operations. It includes both the current required fees and suggested fees with buffers for faster inclusion.

The response contains:

- `currentPriorityFee`: The current minimum priority fee required by the bundler (same as `rundler_maxPriorityFeePerGas`).
- `baseFee`: The current pending base fee for the next block (without bundler overhead).
- `blockNumber`: The block number this estimate is based on.
- `suggested`: Suggested fees with configurable buffers:
  - `maxPriorityFeePerGas`: Priority fee with buffer above current (configurable via `rpc.priority_fee_suggested_buffer_percent`, default 30%).
  - `maxFeePerGas`: Bundler-inflated base fee with buffer plus suggested priority fee (base fee buffer configurable via `rpc.base_fee_suggested_buffer_percent`, default 50%).

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "rundler_getUserOperationGasPrice",
  "params": []
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "currentPriorityFee": "0x59682f00",
    "baseFee": "0x165a0bc00",
    "blockNumber": "0x12a3b4c",
    "suggested": {
      "maxPriorityFeePerGas": "0x746a5280",
      "maxFeePerGas": "0x1dcd65000"
    }
  }
}
```

#### `rundler_dropLocalUserOperation`

Drops a user operation from the local mempool for the given sender/nonce. The user must send a signed UO that passes validation and matches the requirements below.

**NOTE:** there is no guarantee that this method effectively cancels a user operation. If the user operation has been bundled prior to the drop attempt it may still be mined. If the user operation has been sent to the P2P network it may be mined by another bundler after being dropped locally.

**Requirements:**

- `sender` and `nonce` match the UO that is being dropped.
- `preVerificationGas`, `callGasLimit`, `maxFeePerGas` must all be 0.
  - This is to ensure this UO is not viable onchain.
- `callData` must be `0x`.
  - This is to ensure this UO is not viable onchain.
- If an `initCode` was used on the UO to be dropped, the request must also supply that same `initCode`, else `0x`,
  - This is required for signature verification.
- `verificationGasLimit` must be high enough to run the account verification step.
- `signature` must be valid on a UO with the above requirements.
- User operation must be in the pool for at least N blocks before it is dropped. N is configurable via a CLI setting.
  - This is to ensure that the bundler has had sufficient time to attempt to bundle the UO and get compensated for its initial simulation. This prevents DOS attacks.

**Notes:**

- `paymasterAndData` is not required to be `0x`, but there is little use for it here, its recommended to set to `0x`.
- `verificationGasLimit` doesn't require estimation, just set to a high number that is lower than the bundler's max verification gas, i.e. 1M.

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "rundler_dropLocalUserOperation",
  "params": [
    {
      ...   // UO with the requirements above
    },
    "0x..." // entry point address
  ]
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": ["0x..."] // hash of UO if dropped, or empty if a UO is not found for the sender/ID
}
```

#### `rundler_getMinedUserOperation`

Gets a mined user operation object and its receipt from the given user operation hash, transaction hash, and entry point address.

Used as an alternative to `eth_getUserOperationByHash` and `eth_getUserOperationReceipt` for use cases where the transaction hash containing the mined user operation is already known. This allows Rundler to skip an expensive/impossible `eth_getLogs` call to search for a user operation event. Instead, Rundler can retrieve the event directly from the transaction receipt.

Returns `null` if the user operation is not found.

NOTE: The returned user operation receipt is slightly different than the receipt returned in `eth_getUserOperationReceipt`. The `receipt` subfield of the user operation receipt contains the transaction receipt. Typically this transaction receipt should contain all logs emitted by the transaction. This RPC endpoint removes all logs from the outer transaction receipt to save resources returning typically unused information. Applications needing the outer logs can process the transaction receipt separately.

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "rundler_getMinedUserOperation",
  "params": [
    "0x...", // user operation hash
    "0x...", // transaction hash containing mined user operation
    "0x...", // entry point address
  ]
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    userOperation: {
      ... // User operation
    },
    receipt: {
      ... // User operation receipt
    }
  }
}
```

#### `rundler_getUserOperationStatus`

Gets the status of a user operation by hash. Intended for use cases where the user wants a single RPC call to retrieve the status of a user operation, as well as its receipt if that user operation is mined.

Accepts an optional 2nd positional parameter to scope the search for the mined user operation event: a block range object or block hash, as described in [Block Option Parameter](#block-option-parameter) (block tags are not supported here).

Possible statuses:

- "unknown": the user operation is not mined or pending in the mempool.
- "pending": the user operation is pending in the mempool and has not been mined or added to a pending bundle.
- "pendingBundle": the user operation is pending in the mempool and has been added to a pending bundle transaction.
- "mined": the user operation is mined onchain.
- "preconfirmed": the user operation has been preconfirmed but not yet finalized onchain.

Response fields:

- `status`: One of the status values above.
- `receipt`: The user operation receipt, populated when status is "mined" or "preconfirmed".
- `userOperation`: The user operation object, populated when the operation is found.
- `addedAtBlock`: The block number at which the operation was added to the pool.
- `validUntil`: Unix timestamp (seconds) until which the operation is valid.
- `validAfter`: Unix timestamp (seconds) after which the operation becomes valid.
- `pendingBundle`: Information about the pending bundle if status is "pendingBundle".
- `dropReason`: Beta. Only when the request carries the `X-Rundler-Drop-Reason: true` header (see [per-request permissions](#per-request-permissions-http-headers)), only on an "unknown" status, and only when this bundler has a record of dropping the operation. The field is omitted, not `null`, when there is no record, so a response without it is the same as before this field existed.

The `pendingBundle` object contains:

- `txHash`: The transaction hash of the pending bundle.
- `sentAtBlock`: The block number at which the bundle was sent.
- `bundlerAddress`: The address of the bundler that sent the bundle.

`dropReason` is in beta and off by default. It is returned only for a request that carries the header `X-Rundler-Drop-Reason: true`. Like the other `X-Rundler-*` headers, the header is only honored when permissions are enabled (`--rpc.permissions_enabled`); otherwise it is ignored and no `dropReason` is returned. Without the header, or with `false`, the response is the same as before this field existed and the bundler does not look for a drop record. A value other than `true` or `false` is rejected with `400 Bad Request`. Drops are recorded whether or not anyone asks, so a later request with the header can return the reason for an earlier drop.

The `dropReason` object contains:

- `code`: Why the operation was dropped. One of the codes below.
- `message`: Human-readable detail. The text is not stable; match on `code`.
- `replacedBy`: The hash of the operation that took this one's place. Only set for `replaced`.
- `expiredAt`: Unix timestamp (seconds) of the deadline that passed. Only set for `expiredOnChain` and `expiredOffChain`.
- `droppedAt`: Unix timestamp (seconds) when the drop was recorded.
- `droppedAtBlock`: The latest confirmed head the drop recorder had observed when the drop was recorded. The recorder follows chain updates separately from the mempool, so this can be a block ahead of or behind the block the mempool was processing. Omitted if unknown.

| `code`            | Meaning | Enforced by | What a client can do |
| ----------------- | ------- | ----------- | -------------------- |
| `expiredOnChain`  | The operation's own valid time range has ended, judged by block timestamp. `expiredAt` is the `validUntil` its account or paymaster returned when the bundler validated it; the entry point rejects the operation after that time unless validation now returns a later deadline, which an account or paymaster that reads its deadline from storage can do. | Chain | Sign a new operation with a new deadline, for the same sender and nonce. |
| `expiredOffChain` | A deadline that only this bundler enforces has passed. The operation itself may still be valid. Today the only such deadline is a bundler sponsorship; `message` names the cause and `expiredAt` is the deadline. | This bundler | Resubmit the same operation (same sender and nonce), with a new sponsorship if it needs one. |
| `replaced`        | Another operation with the same sender and nonce took its place. Either one with that nonce was mined, so this one can no longer be, or a higher-fee operation replaced it in this bundler's mempool. `replacedBy` is that operation's hash. | Chain (mined), or this bundler (higher fee) | Follow the operation in `replacedBy`. |

New codes may be added. Clients must tolerate a code they do not know, and treat it as "dropped, reason not understood".

Only these removals are recorded. Every other removal has no `dropReason` and reads as plain "unknown": an operation the bundle builder rejected or removed, one dropped with `rundler_dropLocalUserOperation`, one that stayed in the mempool longer than the configured maximum, one removed because an entity it uses was throttled or banned, and one evicted because the mempool was full.

The two reasons that only this bundler enforces (`expiredOffChain`, and `replaced` by a higher-fee operation) are best effort. They say that this bundler stopped trying to include the operation, and why, as of the moment of the response. If a bundle with the operation in it was already broadcast, it can still be mined afterwards, and the status then becomes "mined". Only one operation per sender and nonce can be mined, so do not treat one of these drops as final until that nonce is used on chain.

A drop is **not terminal**. It means this bundler removed the operation from its mempool and will not bundle it again unless it is resubmitted. A dropped operation can still be mined if:

1. a bundle containing it was already broadcast and is mined later, for example on a slow or stuck sequencer,
2. a reorg orphans the block that held such a bundle and the transaction is mined again, or
3. the same operation was also sent to another bundler.

The mined lookup always runs first: if a dropped operation is later mined, the status is "mined" and there is no `dropReason`. The record is also deleted when this bundler sees the operation mined, so a mined operation that falls outside the block range the mined lookup searches is reported as plain "unknown".

A `dropReason` is returned only when this request's mined lookup searched every block from the drop to the head. If the operation had been mined after the drop, that lookup would have found it and the status would be "mined". In practice:

- With a limited block range, a reason stops being returned once the drop is older than the searched range. The range is limited by the `fromBlock` you pass, by the bundler's maximum block range (`--user_operation_event_block_distance`, or the `X-Rundler-Max-Block-Range` header, which also caps the fallback distance), and, when the bundler is configured with a fallback block distance (`--user_operation_event_block_distance_fallback`), by that distance for requests without a block range.
- The searched range has to start at least 16 blocks before `droppedAtBlock`, because `droppedAtBlock` can be a little later than the block the operation was really removed at. The 16 is a judgement, not a derived bound.
- A range that does not extend to the head, or a block hash, returns no reason. A range with only one bound is first widened to the maximum block range and then checked like any other; without a maximum block range it returns no reason.
- A reason can be briefly missing right after the drop, and whenever a new block lands while the request is being served. Ask again.
- A record without a `droppedAtBlock` returns no reason.

Drop records are best effort, and when in doubt the bundler returns no reason rather than one that may be wrong. The maximum retention period is `--pool.drop_store_ttl_secs` (48 hours by default). Records are stored in memory, or in Redis when `--pool.drop_store_redis_uri` is set (a cluster with `--pool.drop_store_redis_cluster`). Each Redis key space must be used by one bundler's pool per chain only. Besides the removals that are never recorded, a `dropReason` is missing, and the response is plain "unknown", when:

- the record expired, or, with the in-memory store, the bundler restarted or the store reached its limit of 100,000 records and evicted the oldest,
- the store was slow or unavailable, or a delete in the store has not succeeded yet (the record is withheld until it does). A Redis outage long enough to fill the write queue, or to leave more than 10,000 deletes pending, makes the bundler stop returning every reason recorded before that moment, until it restarts,
- this request did not search every block from the drop to the head (see above),
- the operation was mined, or was added to the mempool again, or
- the bundler lost track of a mempool or chain event under load. It then stops returning every record made before that moment, and after a lost chain event also those of the following minute, because it can no longer tell which of them are out of date.

A missing `dropReason` does not mean the operation was not dropped.

Known limits of a returned `dropReason`:

- It describes the moment of the drop. If the operation named in `replacedBy` was mined and a reorg later orphans that block, the record is deleted, unless the bundler has made more than 20,000 such records since; it then stops returning every earlier record instead.
- An operation resubmitted while a status request is in flight can be reported once more with its old reason.
- Records are per bundler instance. Another instance does not know that an operation dropped here is pending there.
- With Redis, records survive a restart but the bundler's memory of pending deletes does not. If the bundler stops before a delete reaches Redis (for example Redis was unavailable, or the process was killed with the delete still queued), an operation that was added to the mempool again before the restart can be reported after it with its old reason, once it is no longer in the mempool and not found mined.
- With Redis, records that the bundler had stopped returning because it lost track of an event are returned again after a restart.

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "rundler_getUserOperationStatus",
  "params": [
    "0x...", // user operation hash
    { "fromBlock": "0x64", "toBlock": "0xc8" } // optional, block range or block hash
  ]
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    status: "unknown" | "pending" | "pendingBundle" | "mined" | "preconfirmed",
    receipt: null | {
      ... // User operation receipt if "mined" or "preconfirmed"
    },
    userOperation: null | {
      ... // User operation object
    },
    addedAtBlock: null | "0x...",   // uint64, block number when added to pool
    validUntil: null | "0x...",     // uint64, valid until timestamp (seconds)
    validAfter: null | "0x...",     // uint64, valid after timestamp (seconds)
    pendingBundle: null | {
      txHash: "0x...",              // bytes32, pending bundle tx hash
      sentAtBlock: "0x...",         // uint64, block number when bundle was sent
      bundlerAddress: "0x..."       // address, bundler that sent the bundle
    },
    dropReason: {                   // omitted unless status is "unknown" and a drop was recorded
      code: "replaced",             // see the table above
      message: "replaced by an operation with higher fees", // omitted if none
      replacedBy: "0x...",          // bytes32, omitted unless code is "replaced"
      expiredAt: "0x...",           // uint64, unix timestamp (seconds), only for the two expiry codes
      droppedAt: "0x675890a1",      // uint64, unix timestamp (seconds)
      droppedAtBlock: "0x1922c5a"   // uint64, omitted if unknown
    }
  }
}
```

#### `rundler_getPendingUserOperationBySenderNonce`

Gets a pending user operation for the given sender & nonce. If a user operation is not pending for that sender & nonce pair, it will return null.

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "rundler_getPendingUserOperationBySenderNonce",
  "params": [
    "0x...", // sender address
    "0x...", // nonce
  ]
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": null | UserOperation
}
```

#### `rundler_sendSponsoredDelegation`

Submits a signed EIP-7702 authorization tuple for sponsored delegation. The bundler pays the gas cost of the type-4 transaction and returns a delegation ID immediately. Use [`rundler_delegationStatus`](#rundler_delegationstatus) to poll for the transaction hash once it mines.

**Disabled by default.** Enable with `--rpc.sponsored_delegation_enabled` / `RPC_SPONSORED_DELEGATION_ENABLED=true`.

> **DOS risk:** each submission queues a delegation that must acquire one of the bundler's signers to send. An attacker with unauthenticated access can flood this endpoint and starve normal bundle sends of signers. It is strongly recommended to place this method behind an authentication layer or a separate access-controlled endpoint before enabling it.

The authorization must:

- Have a `chainId` matching the bundler's chain.
- Carry a valid ECDSA signature recoverable to the EOA being delegated.
- Have a `nonce` that is currently usable for the EOA: not lower than the EOA's latest transaction count and not higher than its pending transaction count. Otherwise the request is rejected with an invalid params error.

Submitting the same authorization again while it is queued, in flight, or recently mined returns the same delegation ID without sending it a second time. The nonce rule does not apply to such a retry, since the original submission normally uses up that nonce. If the original transaction was reorged out and never re-mined, the retry sends the delegation again.

##### Parameters

1. Signed EIP-7702 authorization object
2. *(optional)* `valid_until` — Unix timestamp in seconds. If the delegation has not been submitted to the chain by this time it is silently dropped. Omit or set to `null` for no expiry.

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "rundler_sendSponsoredDelegation",
  "params": [
    {
      chainId: "0x...",   // uint256, must match the bundler's chain
      address: "0x...",   // address, the delegate contract address
      nonce: "0x...",     // uint64, must be the EOA's current nonce (between its latest and pending transaction count)
      yParity: "0x0",     // uint8, signature parity (0 or 1)
      r: "0x...",         // bytes32, signature r value
      s: "0x..."          // bytes32, signature s value
    },
    1234567890            // optional uint64, valid_until Unix timestamp (omit or null = no expiry)
  ]
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "0x..." // bytes32, delegation ID — use with rundler_delegationStatus
}
```

**Expiry behaviour:** if `valid_until` is set and the delegation is still queued when that timestamp passes, it is dropped before submission and its status will return `"unknown"` from `rundler_delegationStatus`.

#### `rundler_delegationStatus`

Returns the current status of a previously submitted sponsored delegation.

Possible statuses:

- `"pending"`: the delegation transaction has been submitted and is waiting to be mined.
- `"mined"`: the delegation transaction has been mined; `txHash` is populated.
- `"unknown"`: the delegation ID is not recognized — either it was never submitted, or the record was pruned after mining.

##### Parameters

- Delegation ID (the `bytes32` returned by `rundler_sendSponsoredDelegation`)

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "rundler_delegationStatus",
  "params": ["0x..."] // bytes32 delegation ID
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    status: "pending" | "mined" | "unknown",
    txHash: "0x..." | null  // bytes32, populated when status is "mined"
  }
}
```

### `admin_` Namespace

Administration methods specific to Rundler. This namespace should not be open to the public.

| Method                                    |
| ----------------------------------------- |
| [`admin_clearState`](#admin_clearState)   |
| [`admin_setTracking`](#admin_settracking) |

#### `admin_clearState`

Clears the state of various Rundler components associated with an entry point address.

##### Parameters

- Entry point address
- Admin clear state object

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "admin_clearState",
  "params": [
    "0x....", // entry point address
    {
      clearMempool: bool,   // optional, clears the UOs from the pool
      clearPaymaster: bool, // optional, clears the paymaster balances
      clearReputation: bool // optional, clears the reputation manager
    }
  ]
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "ok"
}
```

#### `admin_setTracking`

Turns various mempool features on/off.

##### Parameters

- Entry point address
- Admin set tracking object

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "admin_clearState",
  "params": [
    "0x....", // entry point address
    {
      paymasterTracking: bool,  // required, enables paymaster balance tracking/enforcement
      reputationTracking: bool, // required, enables reputation tracking/enforcement
    }
  ]
}

# Response
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": "ok"
}
```

### Health Check

The health check endpoint can be used by infrastructure to ensure that Rundler is up and running.

Currently, it simply queries each the `Pool` and the `Builder` servers to check if they are responding to requests. If yes, Rundler is healthy, else unhealthy.

| Route     | Supported |
| --------- | :-------: |
| `/health` |    ✅     |

| Status    | Code | Message                          |
| --------- | :--: | -------------------------------- |
| Healthy   | 200  | `ok`                             |
| Unhealthy | 500  | JSON-RPC formatted error message |

## User Operation Permissions

Rundler supports a non-standard 3rd positional parameter on `eth_sendUserOperation` to enabled special permissions on a per-user operation basis. If `rpc.permissions_enabled` is set, these permissions will be sent to the mempool. If disabled, the permissions will be ignored.

NOTE: this positional parameter is deprecated in favor of the [per-request permission headers](#per-request-permissions-http-headers), which carry the same fields. When both are supplied, the headers take precedence.

These permissions are meant to be used only by trusted connections. For example, an internal proxy that has a trusted relationship with a sender can tag that user operation as `trusted` and skip complex untrusted simulation.

When enabled, the `eth_sendUserOperation` request schema becomes:

```
# Request
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "eth_sendUserOperation",
  "params": [
    {
      ... // user operation fields
    },
    "0x....", // entry point address
    {
      trusted: bool,                      // optional, true if the UO should be trusted and simulation should be skipped.
      maxAllowedInPoolForSender: uint64,  // optional, the maximum number of UOs allowed in the mempool for this sender
      underpricedAcceptPct: uint64,       // optional, the percentage underpriced a UO may be while still allowed to enter the mempool
      underpricedBundlePct: uint64,       // optional, the percentage underpriced a UO may be while still bundled
      bundlerSponsorship: {               // optional, set if bundler sponsoring
        maxCost: uint256,                 // required if bundler sponsorship, sets the max cost for the sponsorship
        validUntil: uint64                // required if bundler sponsorship, sets the expiry time for the sponsorship in seconds
      }
      eip7702Disabled: bool,              // optional, if true senders using EIP-7702 are disabled
    }
  ]
}
```

### Available Permissions

#### `trusted`

The `trusted` parameter on the UO permissions object causes the mempool to "trust" that the user operation will not cause a DOS attack on the bundler. With this trust, the bundler can skip applying the ERC-7562 simulation rules on the user operation, skipping the costly debug trace call.

#### `maxAllowedInPoolForSender`

The `maxAllowedInPoolForSender` parameter on the UO permissions object sets the maximum number of UOs this particular sender is allowed to have in the mempool. If unset, this will default to `pool.same_sender_mempool_count` from the CLI parameters.

#### `Underpriced`

The `underpricedAcceptPct` and `underpricedBundlePct` permissions parameters can relax the bundler's fee checks.

`underpricedAcceptPct` relaxes the fee check during precheck upon `eth_sendUserOperation`. It allows a UO to be X% of the current estimated fees and still accepted to the mempool. NOTE: setting this too low without also relaxing pricing on bundling can lead to stuck UOs and long time to mine.

`underpricedBundlePct` relaxes the fee check during bundling. It allows a UO to be X% of the bundle fees and still added to a bundle. NOTE: this causes the bundler to lose funds. Only set this if the bundler is willing to "sponsor" a portion of the UOs fee in exchange for higher liveliness.

NOTE: This fee relaxation only applies to `preVerificationGas` if `chain.da_pre_verification_gas` is true (i.e. PVG is dynamic). Else the UO must pay 100% of the static value.

#### `bundlerSponsorship`

The `bundlerSponsorship` permission tells the bundler to sponsor a user operation. That is, pay for the entirety of the gas fees onchain. It contains two fields. `maxCost` sets the maximum total cost for the user operation that the bundler should sponsor. `validUntil` sets a time expiry on the sponsorship.

The bundler will skip all fee checks and instead just check `maxCost` and `validUntil`. If the UO passes those checks, it will bundle the UO and sponsor all of the gas. The bundler will lose funds on this operation and an out of process mechanism must be used to refund the bundler's balance.

To be eligible for `bundlerSponsorship` a user operation must have certain fields set to zero or empty. Those include:

- `maxFeePerGas` = 0
- `maxPriorityFeePerGas` = 0
- `preVerificationGas` = 0
- `paymaster` = empty
- `paymasterData` = empty
- `paymasterAndData` (v0.6) = empty

#### `eip7702Disabled`

Optional boolean to disable senders using EIP-7702. Useful if only certain senders should have access to EIP-7702 bundling due to security concerns.

## Gas Estimation

To serve `eth_estimateUserOperationGas` Rundler attempts to estimate gas as accurately as possible, while always erroring to over-estimation.

### `preVerificationGas` Estimation

`preVerificationGas` (PVG) is meant to capture any gas that cannot be metred by the entry point during execution. Rundler splits PVG into two separate calculations, static and dynamic.

To run these calculations Rundler currently assumes a bundle size of 1.

#### Static

The static portion of PVG accounts for:

1. Calldata costs associated with the UO.
2. The UOs portion of shared entry point gas usage.

This calculation is static as the result should never change for a given UO.

#### Dynamic

The dynamic portion of PVG is meant to capture any portion that may change based on network conditions. Currently, its only use is to capture the data availability calldata costs on L2 networks that post their data to a separate network.

For example, on Arbitrum One transactions are charged extra gas at the very beginning of transaction processing to pay for L1 Ethereum calldata costs. This value can be estimated by calling a precompiled contract on any Arbitrum One node. This value will change based on the current L1 gas fees as well as the current L2 gas fees. Rundler will estimate this value for a bundle of size 1 and set it to the dynamic portion of pvg.

NOTE: Since the dynamic portion of PVG can change, users on networks that contain dynamic PVG should add a buffer to their PVG estimates in order to ensure that their UOs will be mined when price fluctuates.

### `verificationGasLimit` Estimation

To estimate `verificationGasLimit` Rundler uses binary search to find the minimum gas value where verification succeeds. The procedure follows:

1. Run an initial attempt at max limit using the gas measurement helper contract. If verification fails here it will never succeed and the UO is rejected.
2. Set the initial guess to the gas used in the initial attempt \* 2 to account for the 63/64ths rule.
3. Run the binary search algorithm until the minimum successful gas value and the maximum failure gas value are within 10%.

This approach allows for minimal `eth_call` requests while providing an accurate gas limit.

#### Gas Fees and Token Transfers

During ERC-4337 verification a transfer of an asset to pay for gas always occurs. For example:

- When there is no paymaster and the sender's deposit is less than the maximum gas cost, the sender must transfer ETH to the entrypoint.
- When an ERC-20 paymaster is used, there is typically an ERC-20 token transfer from the sender to the paymaster and then the paymaster transfers ETH to the entry point.

We split this into two cases for estimation: no paymaster, and paymaster.

##### No Paymaster Case

When no paymaster is used, verification gas is always estimated using **zero fees**. The cost of a native transfer is added to the result of the binary search to account for the transfer of funds from the account to the entry point.

**Note:** This may overestimate the verification gas by the cost of a native transfer in the case where the account has enough deposited on the entry point to cover the full prefund cost. This will not impact the onchain cost of the operation.

##### Paymaster Case

Paymasters may perform more complicated logic on the fee fields, including triggering ERC-20 transfers, that must be accounted for during estimation. Unlike the no paymaster case, this gas cost cannot be known beforehand as it varies by paymaster implementation.

To correctly estimate the verification gas, a non-zero gas fee must be used. This fee must be:

- Large enough that it triggers a transfer of tokens.
  - I.e. USDC only uses 6 decimals, if the gas fee in USDC is < 1e-6 the transfer won't trigger. Its reasonable to assume that users will have a few USD cents worth of their fee token to avoid this case.
- Small enough that a fee-payer with a small amount of the fee token can pay for the maximum gas.

During estimation the gas cost is kept constant by varying the `maxFeePerGas` based on the current binary search guess. Therefore, as long as the fee-payer can pay for the gas cost initially, Rundler should be able to successfully estimate gas.

This value can be controlled by the `VERIFICATION_ESTIMATION_GAS_FEE` configuration variable. A default value of 10K gwei is provided.

Paymasters should ensure that they have at least this value available in order for estimation to succeed. If the paymaster is causing token transfers from the account (ERC-20 paymaster case), they'll need to handle when the account doesn't have enough tokens. Three possible ways to do this:

- The paymaster can absorb the balance error, and write their contract in such a way that it will estimate the correct amount of gas even when the transfer fails. If the transfer fails the paymaster can return the signature invalid code.
- Use state overrides to ensure that the account has the full gas fee. See below.
- Use hardcoded values for paymaster gas. The paymaster provider can decide beforehand a maximum gas limit. The client can estimate gas without a paymaster, and then account for this hardcoded paymaster gas limit.
  - In entry point v0.6 the client should set `verificationGasLimit` to the maximum of the account verification gas limit estimation and the paymaster hardcoded value.
  - In entry point v0.7 the client can directly set the `paymasterVerificationGasLimit` and use the estimation only for the `verificationGasLimit`.

### `callGasLimit` Estimation

`callGasLimit` estimation is similar to `verificationGasLimit` estimation in that it also uses a binary search. The majority of the binary search, however, is performed in Solidity to limit network calls. Call gas is always estimated with zero gas fees.

This scheme requires the use of a spoofed entry point contract via `eth_call` state overrides. The original entry point contract is moved and a proxy is loaded in its place. This allows us to write additional logic to support gas estimation into the entry point contract.

More information on gas estimation can be found [here](https://www.alchemy.com/blog/erc-4337-gas-estimation).

### State Overrides

The `eth_estimateUserOperationGas` accepts an optional state override set as the 3rd positional RPC parameter. It accepts the same format as Geth's `eth_call` [state overrides](https://geth.ethereum.org/docs/interacting-with-geth/rpc/ns-eth#eth-call).

This parameter can be used to modify the state of the chain before preforming gas estimation.

A typical use case for this could be to spoof some funds into a user's account while using an ERC-20 paymaster. Callers can override the balance (ETH, ERC20, or any arbitrary payment method) such that the fee-payer can pay the `verification_estimation_gas_fee`.

## Fee Estimation

Fee estimation is done by applying the configured [priority fee mode](./builder.md#required-fees) to the estimated network fees.
