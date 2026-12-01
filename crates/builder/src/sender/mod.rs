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

mod bloxroute;
mod fallback;
mod flashbots;
mod health;
mod polygon_private;
mod raw;

#[cfg(test)]
use alloy_json_rpc::{ErrorPayload, RpcError};
use alloy_primitives::{Address, B256};
use anyhow::Context;
pub(crate) use bloxroute::PolygonBloxrouteTransactionSender;
use enum_dispatch::enum_dispatch;
pub(crate) use fallback::FallbackTransactionSender;
pub(crate) use flashbots::FlashbotsTransactionSender;
pub(crate) use health::ProviderEventSignal;
#[cfg(test)]
use mockall::automock;
pub(crate) use raw::RawTransactionSender;
use rundler_provider::{
    AlloyNetworkConfig, EvmProvider, ProviderError, TransactionRequest,
    transaction::{self, TransactionSubmissionError},
};
use rundler_signer::SignerLease;
use rundler_types::{ExpectedStorage, GasFees, chain::ChainSpec};
use secrecy::SecretString;

use crate::sender::polygon_private::PolygonPrivateSender;

#[derive(Debug)]
pub(crate) struct CancelTxInfo {
    pub(crate) tx_hash: B256,
    // True if the transaction was soft-cancelled. Soft-cancellation is when the RPC endpoint
    // accepts the cancel without an onchain transaction.
    pub(crate) soft_cancelled: bool,
}

/// Errors from transaction senders
#[derive(Debug, thiserror::Error)]
pub(crate) enum TxSenderError {
    /// Transaction was underpriced and dropped
    #[error("transaction underpriced")]
    Underpriced,
    /// Replacement transaction was underpriced
    #[error("replacement transaction underpriced")]
    ReplacementUnderpriced,
    /// Nonce too low
    #[error("nonce too low")]
    NonceTooLow,
    /// Conditional value not met
    #[error("storage slot value condition not met")]
    ConditionNotMet,
    /// Transaction was rejected
    ///
    /// This is a catch-all for when a transaction is rejected for any reason
    /// that can be solved with a retry.
    #[error("transaction rejected")]
    Rejected,
    /// Soft cancellation failed
    #[error("soft cancel failed")]
    SoftCancelFailed,
    /// Insufficient funds for transaction
    #[error("insufficient funds for transaction")]
    InsufficientFunds,
    /// Transaction gas limit is below its intrinsic gas cost
    #[error("intrinsic gas too low")]
    IntrinsicGasTooLow,
    /// The provider rejected the transaction with an error response known to be
    /// terminal for this chain: retrying the identical transaction cannot succeed.
    ///
    /// Produced by [`TxSenderError::promote_terminal_error`] for `-32000: internal
    /// error` on chains with `ChainSpec::internal_rpc_error_is_terminal`,
    /// unconditionally for `-32000` messages starting with `Transaction rejected
    /// by chain policy` (unambiguous wording for the same rejection, unlike the
    /// generic "internal error"), and unconditionally for any message containing
    /// `transaction type not supported` (the node cannot decode the transaction
    /// envelope at all), and for `-32100: transaction rejected` on chains with
    /// `ChainSpec::tx_validation_rejection_is_terminal`.
    #[error("terminal RPC error {code}: {message}")]
    TerminalRpcError {
        /// RPC error code.
        code: i64,
        /// RPC error message.
        message: String,
    },
    /// The submission endpoint is rate limiting us.
    ///
    /// The transaction was never judged, so this says nothing about the bundle.
    /// Handled by backing the builder off the endpoint.
    #[error("submission endpoint rate limited: {0}")]
    RateLimited(anyhow::Error),
    /// Sender is unavailable due to an outage or transport error.
    ///
    /// When a fallback sender is configured this triggers failover.
    #[error("sender unavailable: {0}")]
    SenderUnavailable(anyhow::Error),
    /// The provider returned an RPC error response that Rundler does not recognize.
    ///
    /// The node judged the transaction but the meaning is unknown, so acceptance is
    /// ambiguous. When a fallback sender is configured this triggers failover.
    #[error("unrecognized RPC error {code}: {message}")]
    UnrecognizedRpc {
        /// RPC error code.
        code: i64,
        /// RPC error message.
        message: String,
    },
    /// All other errors
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Classification of a submission failure for poison user operation handling.
///
/// See `docs/designs/poison-user-operations.md`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RpcOutcomeClass {
    /// Final rejection; retrying the identical transaction cannot succeed.
    Terminal,
    /// Transport failure, timeout, outage, or ambiguous rejection; acceptance unknown.
    NonTerminal,
    /// Known operational error with dedicated handling; evidence of neither user
    /// operation poison nor provider health.
    Neutral,
}

impl TxSenderError {
    /// Classifies this error for poison user operation handling.
    pub(crate) fn classify(&self) -> RpcOutcomeClass {
        match self {
            // Gas is estimated per-bundle from the included ops, so a low
            // intrinsic gas limit is provably a function of what's in the
            // bundle right now. Reclassifying this as Neutral wouldn't make
            // it disappear: the same ops would be re-selected next round and
            // reproduce the identical failure, livelocking the entrypoint.
            // Terminal removal/suspicion of the offending op(s) is what
            // breaks that loop - the exact case poison-op handling exists
            // for - even though the failure surfaces on the bundle as a
            // whole rather than a single attributable op.
            TxSenderError::IntrinsicGasTooLow | TxSenderError::TerminalRpcError { .. } => {
                RpcOutcomeClass::Terminal
            }
            TxSenderError::SenderUnavailable(_) | TxSenderError::UnrecognizedRpc { .. } => {
                RpcOutcomeClass::NonTerminal
            }
            // A rate limit is evidence about our request volume, not about the
            // bundle: the endpoint never judged the transaction.
            TxSenderError::RateLimited(_)
            | TxSenderError::Underpriced
            | TxSenderError::ReplacementUnderpriced
            | TxSenderError::NonceTooLow
            | TxSenderError::ConditionNotMet
            | TxSenderError::Rejected
            | TxSenderError::SoftCancelFailed
            | TxSenderError::InsufficientFunds
            | TxSenderError::Other(_) => RpcOutcomeClass::Neutral,
        }
    }

    /// Promotes an ambiguous `UnrecognizedRpc` response to `TerminalRpcError`
    /// when its message is a known terminal, per-transaction rejection rather
    /// than a transient or provider-health condition.
    ///
    /// The recognized messages and their conditions are in
    /// [`is_terminal_rejection`].
    pub(crate) fn promote_terminal_error(self, chain_spec: &ChainSpec) -> Self {
        match self {
            TxSenderError::UnrecognizedRpc { code, message }
                if is_terminal_rejection(&message, code, chain_spec) =>
            {
                TxSenderError::TerminalRpcError { code, message }
            }
            other => other,
        }
    }
}

/// Whether an RPC error response is a known terminal rejection: the
/// transaction was refused and retrying it unchanged cannot succeed.
///
/// DEVELOPER NOTE: each rule states its own matching strategy and why it is
/// safe. Prefer adding a rule here over widening an existing one.
fn is_terminal_rejection(message: &str, code: i64, chain_spec: &ChainSpec) -> bool {
    let trimmed = message.trim();

    // The node cannot decode the transaction envelope, so it never evaluated
    // the transaction and never will until it is upgraded. Substring-matched
    // because op-geth wraps it ("failed to unmarshal tx: ..."); un-gated by
    // code because the phrase names its own condition, unlike the generic
    // messages below. Matching distinctive messages alone is the convention in
    // `classify_submission_error`.
    if trimmed
        .to_ascii_lowercase()
        .contains("transaction type not supported")
    {
        return true;
    }

    // proxyd's tx validation middleware refusing the transaction. The screening
    // service judges each transaction, so an identical resend is refused
    // again (observed on Ink for days at a time). proxyd also
    // returns this when the validation service is down and it fails closed, so
    // it is terminal only where the chain spec says so.
    if code == -32100 {
        return chain_spec.tx_validation_rejection_is_terminal
            && trimmed.eq_ignore_ascii_case("transaction rejected");
    }

    // The remaining rules are specific to this code.
    if code != -32000 {
        return false;
    }

    // The policy rejection from Arbitrum Nitro chains with sequencer
    // transaction filtering. No chain legitimately emits this phrase for a
    // transient condition. Prefix-matched because the node may append the
    // reason ("Transaction rejected by chain policy: blocked address").
    const CHAIN_POLICY_REJECTION: &str = "Transaction rejected by chain policy";
    if trimmed
        .as_bytes()
        .get(..CHAIN_POLICY_REJECTION.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(CHAIN_POLICY_REJECTION.as_bytes()))
    {
        return true;
    }

    // Avalanche's mempool requires a gas limit of at least tx size * block gas
    // limit / 1,572,864 and rejects the transaction before it is pooled
    // ("insufficient gas limit for tx size: tx size N bytes must specify gas
    // limit at least M when the block gas limit is L"). The minimum follows the
    // block gas limit, which only drifts slowly, so an identical resend is
    // rejected again. Substring-matched because the message ends with the
    // transaction's own numbers.
    if trimmed
        .to_ascii_lowercase()
        .contains("insufficient gas limit for tx size")
    {
        return true;
    }

    // Some providers reuse this generic wording for transient outages, so it is
    // terminal only where the chain spec says so.
    chain_spec.internal_rpc_error_is_terminal && trimmed.eq_ignore_ascii_case("internal error")
}

pub(crate) type Result<T> = std::result::Result<T, TxSenderError>;

#[async_trait::async_trait]
#[enum_dispatch(TransactionSenderEnum<_P,_S>)]
#[cfg_attr(test, automock)]
pub(crate) trait TransactionSender: Send + Sync {
    async fn send_transaction(
        &self,
        tx: TransactionRequest,
        expected_storage: &ExpectedStorage,
        signer: &SignerLease,
    ) -> Result<B256>;

    async fn cancel_transaction(
        &self,
        tx_hash: B256,
        nonce: u64,
        gas_fees: GasFees,
        signer: &SignerLease,
    ) -> Result<CancelTxInfo>;
}

#[enum_dispatch(TransactionSender)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum TransactionSenderEnum<P: EvmProvider> {
    Raw(RawTransactionSender<P>),
    Flashbots(FlashbotsTransactionSender),
    PolygonBloxroute(PolygonBloxrouteTransactionSender<P>),
    PolygonPrivate(PolygonPrivateSender<P>),
    Fallback(FallbackTransactionSender),
}

/// Transaction sender types
#[derive(Debug, Clone, strum::EnumString)]
#[strum(serialize_all = "lowercase")]
pub enum TransactionSenderKind {
    /// Raw transaction sender
    Raw,
    /// Flashbots transaction sender
    Flashbots,
    /// Bloxroute transaction sender
    Bloxroute,
    /// Polygon private transaction sender
    PolygonPrivate,
}

/// Transaction sender types
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum TransactionSenderArgs {
    /// Raw transaction sender
    Raw(RawSenderArgs),
    /// Flashbots transaction sender
    Flashbots(FlashbotsSenderArgs),
    /// Bloxroute transaction sender
    Bloxroute(BloxrouteSenderArgs),
    /// Polygon private transaction sender
    PolygonPrivate(PolygonPrivateArgs),
    /// Sender with automatic failover to a fallback sender
    Fallback(FallbackSenderArgs),
}

/// Raw sender arguments
#[derive(Debug, Clone)]
pub struct RawSenderArgs {
    /// Submit URL
    pub submit_url: String,
    /// If the sender should use the conditional endpoint
    pub use_conditional_rpc: bool,
    /// Chain spec, used to classify terminal RPC errors
    /// (see `TxSenderError::promote_terminal_error`)
    pub chain_spec: ChainSpec,
}

/// Bloxroute sender arguments
#[derive(Debug, Clone)]
pub struct BloxrouteSenderArgs {
    /// The auth header to use
    pub header: SecretString,
}

/// Polygon private sender arguments
#[derive(Debug, Clone)]
pub struct PolygonPrivateArgs {
    /// Submit URL
    pub submit_url: String,
}

/// Flashbots sender arguments
#[derive(Debug, Clone)]
pub struct FlashbotsSenderArgs {
    /// Builder list
    pub builders: Vec<String>,
    /// Flashbots relay URL
    pub relay_url: String,
    /// Auth Key
    pub auth_key: SecretString,
}

/// Fallback sender arguments
#[derive(Debug, Clone)]
pub struct FallbackSenderArgs {
    /// Primary sender
    pub primary: Box<TransactionSenderArgs>,
    /// Fallback sender used when the primary is unavailable
    pub fallback: Box<TransactionSenderArgs>,
    /// How long to wait on the fallback before re-attempting the primary
    pub recovery_interval: std::time::Duration,
    /// Consecutive SenderUnavailable responses required before activating the fallback
    pub failure_threshold: u32,
}

impl TransactionSenderArgs {
    pub(crate) fn into_sender(
        self,
        config: &AlloyNetworkConfig,
    ) -> std::result::Result<TransactionSenderEnum<impl EvmProvider + use<>>, SenderConstructorErrors>
    {
        let provider = rundler_provider::new_alloy_evm_provider(config)?;
        let sender = match self {
            Self::Raw(args) => {
                let config = AlloyNetworkConfig {
                    rpc_url: args
                        .submit_url
                        .parse()
                        .context("invalid builder submit URL")?,
                    ..config.clone()
                };
                let submitter = rundler_provider::new_alloy_evm_provider(&config)?;

                TransactionSenderEnum::Raw(RawTransactionSender::new(
                    submitter,
                    args.use_conditional_rpc,
                    args.chain_spec,
                ))
            }
            Self::Flashbots(args) => TransactionSenderEnum::Flashbots(
                FlashbotsTransactionSender::new(args.auth_key, args.builders, args.relay_url)?,
            ),
            Self::Bloxroute(args) => TransactionSenderEnum::PolygonBloxroute(
                PolygonBloxrouteTransactionSender::new(provider, &args.header)?,
            ),
            Self::PolygonPrivate(args) => {
                let config = AlloyNetworkConfig {
                    rpc_url: args
                        .submit_url
                        .parse()
                        .context("invalid builder submit URL")?,
                    ..config.clone()
                };
                let submitter = rundler_provider::new_alloy_evm_provider(&config)?;

                TransactionSenderEnum::PolygonPrivate(PolygonPrivateSender::new(submitter))
            }
            Self::Fallback(args) => {
                let primary = args.primary.into_sender(config)?;
                let fallback = args.fallback.into_sender(config)?;
                TransactionSenderEnum::Fallback(FallbackTransactionSender::new(
                    Box::new(primary),
                    Box::new(fallback),
                    args.recovery_interval,
                    args.failure_threshold,
                ))
            }
        };
        Ok(sender)
    }
}

/// Custom errors for the sender constructor
#[derive(Debug, thiserror::Error)]
pub(crate) enum SenderConstructorErrors {
    /// Sender Error
    #[error(transparent)]
    Sender(#[from] TxSenderError),
    /// Fallback
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Builds the `ProviderError` for a JSON-RPC error response, for tests.
#[cfg(test)]
pub(crate) fn rpc_error_response(code: i64, message: &str) -> ProviderError {
    ProviderError::RPC(RpcError::ErrorResp(ErrorPayload {
        code,
        message: message.to_string().into(),
        data: None,
    }))
}

fn create_hard_cancel_tx(to: Address, nonce: u64, gas_fees: GasFees) -> TransactionRequest {
    TransactionRequest::default()
        .to(to)
        .nonce(nonce)
        .gas_limit(30_000)
        .max_fee_per_gas(gas_fees.max_fee_per_gas)
        .max_priority_fee_per_gas(gas_fees.max_priority_fee_per_gas)
}

impl From<ProviderError> for TxSenderError {
    fn from(value: ProviderError) -> Self {
        if value.is_rate_limited() {
            return TxSenderError::RateLimited(anyhow::anyhow!("{value}"));
        }
        match &value {
            ProviderError::RPC(e) => {
                if let Some(e) = e.as_error_resp() {
                    // Client impls use different error codes, just match on the message
                    if let Some(known) = parse_known_call_execution_failed(&e.message, e.code) {
                        return known;
                    }
                    tracing::warn!(
                        rpc_error_code = e.code,
                        rpc_error_message = %e.message,
                        "Unrecognized RPC error response from provider"
                    );
                    TxSenderError::UnrecognizedRpc {
                        code: e.code,
                        message: e.message.to_string(),
                    }
                } else {
                    tracing::warn!(
                        error = ?value,
                        "Non-error RPC response from provider, treating as sender unavailable"
                    );
                    TxSenderError::SenderUnavailable(anyhow::anyhow!("{value:?}"))
                }
            }
            _ => TxSenderError::Other(value.into()),
        }
    }
}

fn parse_known_call_execution_failed(message: &str, code: i64) -> Option<TxSenderError> {
    transaction::classify_submission_error(message, code).map(TxSenderError::from)
}

impl From<TransactionSubmissionError> for TxSenderError {
    fn from(error: TransactionSubmissionError) -> Self {
        match error {
            TransactionSubmissionError::Underpriced => Self::Underpriced,
            TransactionSubmissionError::ReplacementUnderpriced => Self::ReplacementUnderpriced,
            TransactionSubmissionError::NonceTooLow => Self::NonceTooLow,
            TransactionSubmissionError::ConditionNotMet => Self::ConditionNotMet,
            TransactionSubmissionError::Rejected => Self::Rejected,
            TransactionSubmissionError::InsufficientFunds => Self::InsufficientFunds,
            TransactionSubmissionError::IntrinsicGasTooLow => Self::IntrinsicGasTooLow,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_json_rpc::Id;
    use alloy_transport::TransportErrorKind;
    use rundler_provider::ProviderError;
    use rundler_types::chain::ChainSpec;

    use super::{RpcOutcomeClass, TxSenderError};

    #[test]
    fn classifies_rpc_outcomes() {
        let cases = [
            (TxSenderError::IntrinsicGasTooLow, RpcOutcomeClass::Terminal),
            (
                TxSenderError::TerminalRpcError {
                    code: -32000,
                    message: "internal error".to_string(),
                },
                RpcOutcomeClass::Terminal,
            ),
            (
                TxSenderError::SenderUnavailable(anyhow::anyhow!("connection refused")),
                RpcOutcomeClass::NonTerminal,
            ),
            (
                TxSenderError::UnrecognizedRpc {
                    code: -32000,
                    message: "internal error".to_string(),
                },
                RpcOutcomeClass::NonTerminal,
            ),
            (TxSenderError::Underpriced, RpcOutcomeClass::Neutral),
            (TxSenderError::NonceTooLow, RpcOutcomeClass::Neutral),
            (
                TxSenderError::Other(anyhow::anyhow!("signing failed")),
                RpcOutcomeClass::Neutral,
            ),
            // A rate limit must not reach poison user operation handling: it is
            // evidence about our request volume, not about the bundle.
            (
                TxSenderError::RateLimited(anyhow::anyhow!("HTTP error 429")),
                RpcOutcomeClass::Neutral,
            ),
        ];

        for (error, expected) in cases {
            assert_eq!(error.classify(), expected, "error: {error}");
        }
    }

    #[test]
    fn maps_unrecognized_rpc_response_to_unrecognized_rpc() {
        let error = TxSenderError::from(super::rpc_error_response(-32000, "internal error"));

        assert!(matches!(
            error,
            TxSenderError::UnrecognizedRpc { code: -32000, ref message } if message == "internal error"
        ));
    }

    #[test]
    fn maps_transport_failure_to_sender_unavailable() {
        let error = TxSenderError::from(ProviderError::RPC(TransportErrorKind::custom_str(
            "connection refused",
        )));

        assert!(matches!(error, TxSenderError::SenderUnavailable(_)));
    }

    #[test]
    fn maps_rate_limits_to_rate_limited() {
        // HTTP 429, the shape a public sequencer endpoint returns.
        let http_429 = TxSenderError::from(ProviderError::RPC(TransportErrorKind::http_error(
            429,
            "Too Many Requests".to_string(),
        )));
        assert!(matches!(http_429, TxSenderError::RateLimited(_)));

        // A JSON-RPC error response, which would otherwise be classified as an
        // ambiguous `UnrecognizedRpc` judgement of the transaction.
        let rpc_429 = TxSenderError::from(super::rpc_error_response(429, "rate limit exceeded"));
        assert!(matches!(rpc_429, TxSenderError::RateLimited(_)));

        let wrapped_rpc_429 = TxSenderError::from(super::rpc_error_response(
            -32000,
            "upstream returned HTTP 429: Too Many Requests",
        ));
        assert!(matches!(wrapped_rpc_429, TxSenderError::RateLimited(_)));

        let rpc_limit_exceeded =
            TxSenderError::from(super::rpc_error_response(-32005, "limit exceeded"));
        assert!(matches!(rpc_limit_exceeded, TxSenderError::RateLimited(_)));

        // A transport that lost the status code and left it in the text.
        let stringified = TxSenderError::from(ProviderError::RPC(TransportErrorKind::custom_str(
            "server returned 429 Too Many Requests",
        )));
        assert!(matches!(stringified, TxSenderError::RateLimited(_)));
    }

    #[test]
    fn does_not_treat_service_unavailable_as_rate_limited() {
        // 503 is provider-health evidence, and alloy groups it with rate limits
        // as "retryable", so it must be excluded explicitly.
        let error = TxSenderError::from(ProviderError::RPC(TransportErrorKind::http_error(
            503,
            "Service Unavailable".to_string(),
        )));

        assert!(matches!(error, TxSenderError::SenderUnavailable(_)));
        assert_eq!(error.classify(), RpcOutcomeClass::NonTerminal);
    }

    #[test]
    fn does_not_treat_missing_batch_response_as_rate_limited() {
        // The other reason `is_rate_limited` delegates to
        // `TransportErrorKind::is_retry_err` per variant instead of for the whole
        // enum: alloy retries this too, but it is not a rate limit.
        let error = TxSenderError::from(ProviderError::RPC(
            TransportErrorKind::missing_batch_response(Id::Number(1)),
        ));

        assert!(matches!(error, TxSenderError::SenderUnavailable(_)));
        assert_eq!(error.classify(), RpcOutcomeClass::NonTerminal);
    }

    #[test]
    fn promotes_internal_error_to_terminal() {
        let error = TxSenderError::UnrecognizedRpc {
            code: -32000,
            message: " Internal Error ".to_string(),
        }
        .promote_terminal_error(&ChainSpec {
            internal_rpc_error_is_terminal: true,
            ..Default::default()
        });

        assert!(matches!(
            error,
            TxSenderError::TerminalRpcError { code: -32000, .. }
        ));
    }

    #[test]
    fn does_not_promote_internal_error_when_flag_unset() {
        let error = TxSenderError::UnrecognizedRpc {
            code: -32000,
            message: "internal error".to_string(),
        }
        .promote_terminal_error(&ChainSpec::default());

        assert!(matches!(error, TxSenderError::UnrecognizedRpc { .. }));
    }

    #[test]
    fn does_not_promote_other_errors() {
        let cases = [
            TxSenderError::UnrecognizedRpc {
                code: -32603,
                message: "internal error".to_string(),
            },
            TxSenderError::UnrecognizedRpc {
                code: -32000,
                message: "internal error: tx pool full".to_string(),
            },
            TxSenderError::SenderUnavailable(anyhow::anyhow!("internal error")),
        ];
        // Flagged as terminal-eligible so these cases fail on their own
        // shape (wrong code, extra suffix, wrong variant), not the flag.
        let chain_spec = ChainSpec {
            internal_rpc_error_is_terminal: true,
            ..Default::default()
        };

        for error in cases {
            assert!(!matches!(
                error.promote_terminal_error(&chain_spec),
                TxSenderError::TerminalRpcError { .. }
            ));
        }
    }

    #[test]
    fn promotes_chain_policy_rejection_to_terminal() {
        // Prefix-matched: Nitro may append the reason after the phrase.
        let cases = [
            "Transaction rejected by chain policy",
            "Transaction rejected by chain policy: blocked address",
            "TRANSACTION REJECTED BY CHAIN POLICY: blocked address",
            " transaction rejected by chain policy ",
            "\n Transaction rejected by chain policy: blocked address \t",
        ];

        for message in cases {
            let error = TxSenderError::UnrecognizedRpc {
                code: -32000,
                message: message.to_string(),
            }
            .promote_terminal_error(&ChainSpec::default());

            assert!(
                matches!(error, TxSenderError::TerminalRpcError { code: -32000, .. }),
                "message: {message}"
            );
            assert_eq!(error.classify(), RpcOutcomeClass::Terminal);
        }
    }

    #[test]
    fn promotes_unsupported_transaction_type_to_terminal() {
        // Matched as a substring under any code: clients wrap and number this
        // rejection differently. op-geth's wording is the first case.
        let cases = [
            (
                -32000,
                "failed to unmarshal tx: transaction type not supported",
            ),
            (-32000, "transaction type not supported"),
            (-32603, "Transaction Type Not Supported"),
            (
                -32000,
                " failed to unmarshal tx: transaction type not supported ",
            ),
        ];

        for (code, message) in cases {
            let error = TxSenderError::UnrecognizedRpc {
                code,
                message: message.to_string(),
            }
            .promote_terminal_error(&ChainSpec::default());

            assert!(
                matches!(error, TxSenderError::TerminalRpcError { .. }),
                "message: {message}"
            );
        }
    }

    #[test]
    fn promotes_avalanche_gas_per_byte_rejection_to_terminal() {
        let cases = [
            "insufficient gas limit for tx size: tx size 33713 bytes must specify gas limit at least 685893 when the block gas limit is 32000000",
            " Insufficient Gas Limit For Tx Size: tx size 1233 bytes must specify gas limit at least 62714 when the block gas limit is 80000000 ",
        ];

        for message in cases {
            let error = TxSenderError::UnrecognizedRpc {
                code: -32000,
                message: message.to_string(),
            }
            .promote_terminal_error(&ChainSpec::default());

            assert!(
                matches!(error, TxSenderError::TerminalRpcError { code: -32000, .. }),
                "message: {message}"
            );
            assert_eq!(error.classify(), RpcOutcomeClass::Terminal);
        }
    }

    #[test]
    fn does_not_promote_gas_per_byte_lookalikes() {
        let cases = [
            // The rule is specific to -32000
            (
                -32603,
                "insufficient gas limit for tx size: tx size 33713 bytes must specify gas limit at least 685893 when the block gas limit is 32000000",
            ),
            (-32000, "insufficient gas limit"),
            (-32000, "insufficient funds for gas * price + value"),
        ];

        for (code, message) in cases {
            let error = TxSenderError::UnrecognizedRpc {
                code,
                message: message.to_string(),
            }
            .promote_terminal_error(&ChainSpec::default());

            assert!(
                matches!(error, TxSenderError::UnrecognizedRpc { .. }),
                "message: {message}"
            );
            assert_eq!(error.classify(), RpcOutcomeClass::NonTerminal);
        }
    }

    #[test]
    fn does_not_promote_unrelated_unsupported_messages() {
        let cases = [
            (-32000, "transaction type not supporte"),
            (-32000, "access list not supported"),
            (-32000, "eth_sendRawTransaction not supported"),
        ];

        for (code, message) in cases {
            let error = TxSenderError::UnrecognizedRpc {
                code,
                message: message.to_string(),
            }
            .promote_terminal_error(&ChainSpec::default());

            assert!(
                matches!(error, TxSenderError::UnrecognizedRpc { .. }),
                "message: {message}"
            );
        }
    }

    #[test]
    fn does_not_promote_other_errors_as_chain_policy_rejection() {
        let cases = [
            TxSenderError::UnrecognizedRpc {
                code: -32603,
                message: "Transaction rejected by chain policy".to_string(),
            },
            TxSenderError::UnrecognizedRpc {
                code: -32603,
                message: "Transaction rejected by chain policy: blocked address".to_string(),
            },
            TxSenderError::UnrecognizedRpc {
                code: -32000,
                message: "internal error".to_string(),
            },
            TxSenderError::UnrecognizedRpc {
                code: -32000,
                message: "Transaction rejected by chain".to_string(),
            },
            TxSenderError::UnrecognizedRpc {
                code: -32000,
                message: "upstream error: Transaction rejected by chain policy".to_string(),
            },
            // A multi-byte character straddling the prefix length.
            TxSenderError::UnrecognizedRpc {
                code: -32000,
                message: "Transaction rejected by chain polic\u{e9}: blocked address".to_string(),
            },
            TxSenderError::SenderUnavailable(anyhow::anyhow!(
                "Transaction rejected by chain policy"
            )),
        ];
        let chain_spec = ChainSpec::default();

        for error in cases {
            assert!(!matches!(
                error.promote_terminal_error(&chain_spec),
                TxSenderError::TerminalRpcError { .. }
            ));
        }
    }

    #[test]
    fn promotes_tx_validation_rejection_to_terminal_when_flagged() {
        let chain_spec = ChainSpec {
            tx_validation_rejection_is_terminal: true,
            ..Default::default()
        };

        for message in ["transaction rejected", " Transaction Rejected "] {
            let error = TxSenderError::UnrecognizedRpc {
                code: -32100,
                message: message.to_string(),
            }
            .promote_terminal_error(&chain_spec);

            assert!(
                matches!(error, TxSenderError::TerminalRpcError { code: -32100, .. }),
                "message: {message}"
            );
        }
    }

    #[test]
    fn does_not_promote_tx_validation_rejection_when_flag_unset() {
        let error = TxSenderError::UnrecognizedRpc {
            code: -32100,
            message: "transaction rejected".to_string(),
        }
        .promote_terminal_error(&ChainSpec::default());

        assert!(matches!(error, TxSenderError::UnrecognizedRpc { .. }));
    }

    #[test]
    fn does_not_promote_other_errors_as_tx_validation_rejection() {
        let cases = [
            TxSenderError::UnrecognizedRpc {
                code: -32000,
                message: "transaction rejected".to_string(),
            },
            TxSenderError::UnrecognizedRpc {
                code: -32100,
                message: "transaction rejected: nonce gap".to_string(),
            },
            TxSenderError::UnrecognizedRpc {
                code: -32100,
                message: "internal error".to_string(),
            },
            TxSenderError::SenderUnavailable(anyhow::anyhow!("transaction rejected")),
        ];
        // Flagged so these cases fail on their own shape (wrong code, extra
        // suffix, wrong message, wrong variant), not the flag.
        let chain_spec = ChainSpec {
            tx_validation_rejection_is_terminal: true,
            internal_rpc_error_is_terminal: true,
            ..Default::default()
        };

        for error in cases {
            assert!(!matches!(
                error.promote_terminal_error(&chain_spec),
                TxSenderError::TerminalRpcError { .. }
            ));
        }
    }

    #[test]
    fn parses_cronos_invalid_sequence_as_nonce_too_low() {
        let error = super::parse_known_call_execution_failed(
            "invalid nonce; got 1232, expected 1233: invalid sequence: invalid sequence",
            -32000,
        );

        assert!(matches!(error, Some(TxSenderError::NonceTooLow)));
    }

    #[test]
    fn parses_cronos_invalid_sequence_case_insensitively() {
        let error = super::parse_known_call_execution_failed(
            "Invalid nonce; got 26, expected 27: invalid sequence: invalid sequence",
            -32000,
        );

        assert!(matches!(error, Some(TxSenderError::NonceTooLow)));
    }

    #[test]
    fn ignores_invalid_sequence_without_invalid_nonce() {
        let error =
            super::parse_known_call_execution_failed("invalid sequence: invalid sequence", -32000);

        assert!(error.is_none());
    }
}
