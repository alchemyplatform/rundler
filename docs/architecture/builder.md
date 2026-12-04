# Builder Task

The builder task is responsible for creating bundle transactions, signing them, submitting them, and tracking their status. 

## Bundle Sender

The bundle sender module is the main state machine that runs the bundle building logic. Each worker runs its own bundle sender instance. The sender follows these steps:

1. Wait for a new block event from the `Pool`.
2. Request work assignment from the [Assigner](#assigner), which selects an entrypoint and assigns eligible operations.
3. Request a new bundle from the [bundle proposer](#bundle-proposer) for the assigned entrypoint.
4. Create and [sign](#transaction-signers) the bundle transaction.
5. Submit the transaction through a [transaction sender](#transaction-senders).
6. [Track](#transaction-tracking) the status of the bundle transaction, re-submitting if needed, until either the transaction is mined, or it is abandoned.
7. Notify the Assigner of bundle completion (success or failure) to release sender assignments. Then return to 1.

## Bundle Proposer

The bundle proposer module's main responsibility is to construct a valid bundle transaction.

The proposer receives candidate user operations (already assigned by the [Assigner](#assigner) and fetched from the pool by the worker), filters them for profitability, re-simulates them and rejects invalid UOs, then optionally calculates any aggregated signatures.

### Required Fees

The worker estimates the required fees for the bundle transaction before invoking the proposer. The minimum required fees for a user operation are calculated based on a configuration option and are one of:

- **Priority Fee Increase Percent**: Require the UO priority fee to be N% higher than the bundle priority fee.
  - Configured via `--priority_fee_mode_kind=priority_fee_increase_percent --priority_fee_mode_value=N`

- **Base Fee Percent**: Require the UO priority fee to be N% of the base fee.
  - Configured via `--priority_fee_mode_kind=base_fee_percent --priority_fee_mode_value=N`

These can be tweaked to modify the bundler's profitability.

For bundler-sponsored operations, each operation's `max_cost` is checked separately
before simulation. The budget is the gas limit of a bundle transaction containing only
that operation: execution and pre-verification costs (including estimated DA) or the
EIP-7623 calldata floor, whichever is larger, plus the bundle transaction's 5% gas
headroom. A [reservoir-mode](./glamsterdam_pvg.md#reservoir-mode) operation's reservoir
`R`, which its PVG pays for, is added after the headroom, since its bundle carries `R`
without the overhead multiplier. It is priced at the bundle's `max_fee_per_gas`, including replacement fee
increases. Underpriced-operation permissions do not discount the sponsorship cost. An
over-budget operation is skipped and remains in the pool; another operation's unused
budget cannot cover it. This check also applies on chains without DA charges.

The check reuses the proposal's DA estimate and adds no RPC calls. It is not a guarantee
against DA price changes after that estimate, nor a cap on off-chain customer billing.

### Gas Limit

The proposer limits the amount of UO gas that it will attempt to put into a single bundle to ensure that transactions are below the gas cap of a block. This limit is calculated by summing the maximum gas usage of each UO in the bundle. If a UO puts the bundle over this limit, it (and all following UOs) will be skipped (but not removed from the pool).

The maximum gas usage of each UO is a function of its `preVerificationGas`, `verificationGasLimit`, and `callGasLimit`.

On chains that charge a minimum fraction of the transaction gas limit (e.g. Avalanche charges at least half), an oversized gas limit costs the bundler gas. When the chain spec enables `v06_bundle_gas_limit_from_simulation`, v0.6 UOs with a paymaster are sized to what EntryPoint v0.6 can require, instead of the static `5 * verificationGasLimit + callGasLimit + 5000` upper bound:

- `verificationGasLimit` for validation (account, factory and paymaster share it).
- `inner = callGasLimit + verificationGasLimit + ceil((callGasLimit + verificationGasLimit) / 63) + 5000`: the `gasleft()` check before `innerHandleOp` (AA95), plus the 63/64 margin so the account call and the post-op inside `innerHandleOp` get their full limits.
- `ceil(inner / 63)` for the 63/64 gas forwarded to the external `innerHandleOp` call.
- A fixed `5000` for entry point overhead not covered by the static pre-verification gas. It is measured with the Avalanche chain spec (`transaction_intrinsic_gas` of 24000, `per_user_op_v0_6_gas` of 21000).
- Copying the call data into `innerHandleOp` memory (~`9w + w²/512` for `w` words) is covered by the static pre-verification gas through `per_user_op_word_gas`, which needs to be at least 17.
- Only when simulation shows the paymaster returns a context: `verificationGasLimit + ceil(verificationGasLimit / 63) + 5000` for the post-op retry in `postOpReverted` mode.

The pre-simulation gas limit filter uses the same sizing without the post-op retry. Precheck and estimation check that a UO fits in a bundle with the same sizing including the post-op retry, the largest the builder can use, so any UO they accept can be bundled. v0.6 UOs without a paymaster keep the static limit.

A UO in [reservoir mode](./glamsterdam_pvg.md#reservoir-mode) (Glamsterdam) is always bundled alone, with a gas limit of exactly `2^24 + R`, its state-gas reservoir. Before it is sent, the bundle is simulated with `eth_simulateV1` at that gas limit, in validation mode, which gives it the transaction's reservoir. A probe in the same request checks that the node does; if not, the bundle attempt fails and is retried, without rejecting the op. The simulation pays the bundle's fees at the next block's base fee, as the transaction will, so the op sees the gas price and base fee it will see onchain. A fee cap below that base fee (`eth_simulateV1` error `-38012`) is handled as in [underpriced bundle validation](#underpriced-bundle-validation), and a sender that cannot pay for the bundle's gas at its fee cap (`-38014`) as an insufficient-funds submission.

### 2nd Simulation and Rejection

Once a candidate bundle is constructed, each UO is re-simulated and validation rules are re-checked. UOs that fail are removed from the bundle and removed from the pool.

After 2nd simulation the entire bundle is validated via an `eth_call`, and ops that fail validation are again removed from the bundle. This process is repeated until the entire bundle passes validation.

## Transaction Signers

The bundle builder supports a signer interface used for transaction signing. There are currently 3 implementations:

- **Private Key**: Rundler is configured with a private key via a CLI variable directly.

- **Mnemonic**: Rundler derives signing keys from a BIP-39 mnemonic phrase configured via `--signer.mnemonic`.

- [**KMS**](#kms-with-key-leasing): AWS KMS is used for signing.

### KMS with Key Leasing

When using AWS KMS for signing Rundler requires the use of Redis to perform key leasing.

To ensure that no two signers in a bundler system attempt to use the same key, causing nonce collisions, this key leasing system is used to lease a key in a CLI configured list to a single signer at a time.

## Transaction Senders
The builder supports multiple sender implementations to support bundle transaction submission to different types of APIs.

- **Raw**: Send the bundle as an `eth_sendRawTransaction` via a standard ETH JSON-RPC. If conditional RPC is enabled it will send the bundle as an `eth_sendRawTransactionConditional` to an interface that supports the [conditional transaction RPC](https://notes.ethereum.org/@yoav/SkaX2lS9j).

- **Flashbots**: Submit bundles via the [Flashbots Protect](https://docs.flashbots.net/) RPC endpoint, only supported on Ethereum Mainnet.

- **Bloxroute**: Submit bundles via Bloxroute's Polygon Private Transaction endpoint. Only supported on polygon.

## Signer Sharing Architecture

Rundler supports running multiple bundle sender workers with a shared pool of signers. This architecture enables efficient resource utilization across multiple entry points and configurations.

### Workers and Signers

Each worker (bundle sender) is paired 1:1 with a signer. However, each worker handles ALL configured entry points rather than being dedicated to a single one. The Assigner dynamically selects which entrypoint a worker builds for on each cycle based on mempool state. This means:

- Every worker can service any configured entry point or filter configuration
- Work is distributed across workers based on which entrypoints have the most pending operations
- Starvation prevention ensures all entrypoints get serviced even under uneven load

The number of workers is controlled via `--num_signers`.

### Assigner

The Assigner component is responsible for coordinating work distribution among workers:

1. **Entrypoint Selection**: Uses a priority-based strategy with starvation prevention
   - Primary: Select the entrypoint with the most eligible operations (throughput-optimized)
   - Starvation prevention: If any entrypoint hasn't been selected in `num_signers * starvation_ratio` cycles, force-select the most starved one. Here `starvation_ratio` acts as a multiplier on signer count. For example, with 4 signers and the default ratio of 0.50, an entrypoint is force-selected after 2 idle cycles.

2. **Operation Assignment**: Ensures no two workers attempt to bundle operations from the same sender simultaneously
   - Tracks sender-to-worker assignments
   - Filters out operations assigned to other workers
   - Releases assignments when bundles complete

3. **Virtual Entrypoints**: Supports multiple configurations per entry point address via `filter_id`, creating "virtual entrypoints" that workers can build for independently

4. **Single-op bundles**: Suspect operations (isolation) and [reservoir-mode](./glamsterdam_pvg.md#reservoir-mode) operations are assigned alone, from their own bounded sets of workers, and stay alone in fee-bump replacements

### Per-EntryPoint signer pools

With `--signer.layout mapping` (see [CLI docs](../cli.md#signer-mapping)), workers and signers are split by entry point instead of being shared:

- The signer manager registers each key with the entry point it is mapped to. Workers lease with `lease_signer_for(entry_point)`, which never returns another entry point's key.
- Each enabled entry point gets `--signer.counts[ep]` workers, which form one worker group in the shared Assigner. A worker only receives its group's (address, filter_id) configurations, and selection, isolation capacity and starvation prevention are tracked per group, scaled to the group's worker count.
- Sender locks stay shared across all groups, as in the legacy layout: a sender with ops on two entry points is bundled by at most one builder at a time.
- After the Assigner hands out work and before a bundle is built, the worker checks that the work is for its own entry point and that its leased signer belongs to it (`SignerLease::ensure_entry_point`). A mismatch is refused, logged and counted in `signer_entry_point_mismatch`.
- The delegation sender, which never calls an entry point, borrows a free key from the entry point pool with the most free keys.

Pool usage is exported as `signer_pool_size`, `signer_pool_leased` and `signer_pool_exhausted`, labelled by entry point. `builder_signer_layout` shows which layout a builder runs.

### Proposers

Proposers are stored in a shared `HashMap<(Address, Option<String>), Box<dyn BundleProposerT>>` keyed by `(entrypoint address, filter_id)`. Each proposer handles bundle construction and revert processing for its entrypoint configuration. Fee estimation is performed by the worker before invoking the proposer. Workers look up the appropriate proposer after the Assigner selects an entrypoint.

## Sender State Machine

The bundle sender is implemented as an finite state machine to continuously submit bundle transactions onchain. The state machine runs as long as the builder process is running.

### States

**`Building`**

In the building state the sender is waiting for a trigger. Once triggered, the sender will query the mempool for available user operations. Those user operations are then filtered by the current fees, total gas limit, and simulation results. If before/after the filtering there are no candidate user operations, the sender will wait for another trigger. If there are candidate user operations, a bundle transaction is submitted. If a cancellation is required, the sender will transfer to the cancelling state.

**`Pending`**

In the pending state the builder is waiting for a bundle transaction to be mined. It will wait in this state for up to `max_blocks_to_wait_for_mine` blocks. If mined, dropped, or timed out (abandoned) the sender will transition back to the building state with the appropriate metadata captured.

**`Cancelling`**

In the cancelling state the builder creates a cancellation operation. The shape of this operation depends on the type of transaction sender being used. If a "hard" cancellation operation is submitted the sender will submit a cancellation transaction and transition to the cancel pending state. If a "soft" cancellation operation is submitted it will transition back to the building state immediately. 

**`CancelPending`**

In the cancel pending state the builder is waiting for a cancellation transaction to be mined. It will wait in this state for up to `max_blocks_to_wait_for_mine` blocks. If mined, the sender will transition back to the building state. If dropped or timed out (abandoned), the sender will transition back to the cancelling state. If the sender has already performed `max_cancellation_fee_increases`, and the transaction has been abandoned, it will transition back to the building state and reset internal state.

### Triggers

While in the building state the sender is waiting for a trigger. There are 2 types of triggers:

* Time (building mode: auto): Trigger bundle building once `bundle_max_send_interval_millis` (chain spec) has elapsed since the sender started waiting. New blocks don't trigger bundle building on their own: the sender records the latest block and builds against it on the next tick. The time trigger doesn't fire before the sender has seen its first block, because the block's timestamp selects the gas schedule.
* Manual call (building mode: manual): Trigger bundle building on a call to `debug_bundler_sendBundleNow`.

### Underpriced bundle validation

Before submitting, the proposer validates the candidate bundle with an `eth_call` to
`handleOps`. Nodes check the call's fee caps against a base fee before executing it, and
some chains validate against a base fee that does not correspond to the block being
executed against — HyperEVM, for example, runs separate base fee markets for its small
and big blocks and validates `eth_call` against the big block base fee, while
`eth_feeHistory` and the block header report the small block base fee.

A correctly priced bundle can therefore be rejected with `-32003: max fee per gas less
than block base fee`. Because that rejection happens before execution it says nothing
about the operations in the bundle and nothing was submitted, so the sender rejects no
operations, leaves the submission endpoint's rate-limit backoff alone, and waits for the
next trigger to rebuild. Fees are re-read from the chain on that rebuild, which is what
recovers from a genuine base fee move; there is no submitted transaction to replace, so
the replacement fee bump does not apply. Treating the rejection as a bundle failure
instead would reset the transaction tracker and count a failed bundle on every attempt.

Chains where the check cannot be satisfied can set the `bundle_simulation_omit_gas_fees`
chain spec option, which sends the validation call without fee caps and skips the node's
fee validation. It also has a reservoir-mode bundle's `eth_simulateV1` run at a gas price
of 0. This only affects these simulations; the submitted bundle transaction always carries
its real fee caps.

### Cancellations

Cancellations occur in a specific scenario: there are user operations available that pay more than the estimated gas price, but when the sender submits the bundle transaction it receives a "replacement underpriced" error. If after increasing the fee the user operations are priced out, we are in an "underpriced" meta-state.

The first time the sender encounters this state it will capture the block number and attempt to create another bundle, resetting the fees. During subsequent encounters the builder will compare that block number to latest, if the difference is more than `max_replacement_underpriced_blocks`, the builder will move to a cancellation state.

The goal of the cancellation state is to remove the pending transaction from the mempool that is blocking the bundle submission, and to do so while spending the least amount of gas. There are two types of cancellations: "hard" and "soft." A "hard" cancellation requires a transaction to be sent onchain. This is typically an empty transaction to minimize costs. A "soft" cancellation does not require a transaction and is simply an RPC interaction.

### Diagram

```mermaid
---
title: Bundle Sender State Machine (Simplified)
---
stateDiagram-v2
  Building: Building
  Pending
  Cancelling
  CancelPending

  [*] --> Building
  Building --> Building : No operations
  Building --> Pending : Bundle submitted
  Pending --> Building : Bundle mined/dropped/abandoned
  Building --> Cancelling : Cancel triggered
  Cancelling --> CancelPending: Hard cancellation submitted
  Cancelling --> Building : Soft cancellation completed
  CancelPending --> Cancelling: Cancellation dropped/abandoned
  CancelPending --> Building: Cancellation mined/aborted
```

## Builders Configuration

Rundler supports running multiple builder workers per node. To configure the number of workers, set `--num_signers` to the desired count. Ensure that you have provisioned enough private or KMS keys for the configured number of workers.

Each worker is paired 1:1 with a leased signer. The Assigner coordinates which entrypoint each worker builds for on each cycle, ensuring no two workers attempt to bundle operations from the same sender simultaneously.

### Custom

Most deployments of Rundler should be able to use the simple `--num_signers` configuration. For advanced use cases requiring per-entrypoint builder configurations, Rundler supports a custom configuration file.

See [`EntryPointBuilderConfigs`](../../bin/rundler/src/cli/builder.rs) for the exact schema. Set the path via `--builders_config_path`. When this file is provided, the normal CLI-based options are ignored.

#### Configuration Schema

```json
{
    "entryPoints": [
        {
            "address": "0x0000000071727De22E5E9d8BAf0edAc6f37da032",
            "builders": [
                {
                    "filterId": "my-mempool-filter",
                    "proxy": "0xA7BD3A9Eb1238842DDB86458aF7dd2a9e166747A",
                    "proxyType": "passthrough"
                }
            ]
        }
    ]
}
```

#### Fields

- **address** (required): The entry point contract address. This is used to match the configuration to the correct entry point.
- **builders**: Array of builder configurations for this entry point
  - **filterId** (optional): Associates this builder with a specific [mempool filter](./pool.md#filtering)
  - **proxy** (optional): Submission proxy contract address
  - **proxyType** (optional): Type of proxy implementation (see [Proxies](#proxies))

#### Affinity

Builders may specify a `filterId` in their custom configuration in order to only receive user operations that match a [mempool filter](./pool.md#filtering). Each mempool filter that is defined must have a matching builder - else the user operations matching that filter will not be mined.

#### Proxies

Set a separate contract address, via the `proxy` config, that the builder should submit bundles through. The contract at this address MUST have the same ABI as `IEntryPoint` for all methods used: `handleOps` and `handleAggregatedOps` if using non-aggregated/aggregated ops respectively.

If the proxy contract has custom errors that need to be handled during bundle simulation, a `SubmissionProxy` implementation must be supported. To associate the `proxy` with its implementation, use the configuration `proxyType`.

Supported types:
* `passthrough` (default): no logic
* `pbh`: support for the PBH entrypoint proxy. Implements special handling for its revert reasons.
