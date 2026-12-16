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

use std::task::{Context, Poll};

use alloy_json_rpc::{RequestPacket, ResponsePacket, RpcError};
use alloy_transport::{TransportError, TransportErrorKind, TransportFut};
use alloy_transport_http::{
    Http,
    reqwest::{self, Client, Response},
};
use tower::Service;
use url::Url;

use crate::traits;

/// The most bytes of a `debug_traceTransaction` response that the transport reads.
///
/// A trace can be much larger than its transaction, and parsing one takes several times
/// its size in memory. Traces of bundle transactions are far smaller than this.
pub(crate) const MAX_TRACE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

const DEBUG_TRACE_TRANSACTION: &str = "debug_traceTransaction";

/// alloy's reqwest transport, except that it stops reading a `debug_traceTransaction`
/// response once the response passes a size limit, and it removes the URL from request
/// errors. Other requests go to alloy's transport unchanged.
#[derive(Clone, Debug)]
pub(crate) struct CappedHttp {
    http: Http<Client>,
    url: Url,
    max_trace_response_bytes: usize,
}

impl CappedHttp {
    pub(crate) fn new(url: Url, max_trace_response_bytes: usize) -> Self {
        Self {
            http: Http::new(url.clone()),
            url,
            max_trace_response_bytes,
        }
    }

    /// Whether the URL points at a local node, as alloy's transport guesses it.
    pub(crate) fn guess_local(&self) -> bool {
        self.http.guess_local()
    }

    async fn send_capped(self, request: RequestPacket) -> Result<ResponsePacket, TransportError> {
        let response = self
            .http
            .client()
            .post(self.url)
            .json(&request)
            .headers(request.headers())
            .send()
            .await
            .map_err(TransportErrorKind::custom)?;
        let status = response.status();
        let body = read_body(response, self.max_trace_response_bytes).await?;
        // alloy's errors would keep the whole body, so keep only its start.
        if !status.is_success() {
            return Err(TransportErrorKind::http_error(
                status.as_u16(),
                traits::error_text(&body),
            ));
        }
        serde_json::from_slice(&body)
            .map_err(|err| TransportError::deser_err(err, traits::error_text(&body)))
    }
}

impl Service<RequestPacket> for CappedHttp {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx)
    }

    fn call(&mut self, request: RequestPacket) -> Self::Future {
        let response = if request
            .method_names()
            .any(|method| method == DEBUG_TRACE_TRANSACTION)
        {
            Box::pin(self.clone().send_capped(request))
        } else {
            self.http.call(request)
        };
        Box::pin(async move { response.await.map_err(remove_url) })
    }
}

/// Removes the URL from a reqwest error. Node URLs often carry an API key, and reqwest
/// prints the URL in both the `Display` and `Debug` output of its errors, which callers
/// log. The error keeps its type, so retry policies can still inspect it.
fn remove_url(error: TransportError) -> TransportError {
    match error {
        RpcError::Transport(TransportErrorKind::Custom(error)) => {
            match error.downcast::<reqwest::Error>() {
                Ok(error) => TransportErrorKind::custom(error.without_url()),
                Err(error) => RpcError::Transport(TransportErrorKind::Custom(error)),
            }
        }
        error => error,
    }
}

/// Reads the body of `response`, failing once it is longer than `max_bytes`.
async fn read_body(mut response: Response, max_bytes: usize) -> Result<Vec<u8>, TransportError> {
    let too_large = || {
        TransportErrorKind::custom_str(&format!(
            "{DEBUG_TRACE_TRANSACTION} response is larger than {max_bytes} bytes"
        ))
    };
    let content_length = response.content_length().unwrap_or(0);
    if content_length > max_bytes as u64 {
        return Err(too_large());
    }
    let mut body = Vec::with_capacity(content_length as usize);
    while let Some(chunk) = response.chunk().await.map_err(TransportErrorKind::custom)? {
        if chunk.len() > max_bytes - body.len() {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Cursor, Read},
        thread::{self, JoinHandle},
        time::Duration,
    };

    use alloy_json_rpc::RpcError;
    use alloy_primitives::B256;
    use alloy_provider::{Provider, ProviderBuilder, ext::DebugApi, network::AnyNetwork};
    use alloy_rpc_client::ClientBuilder;
    use alloy_rpc_types_trace::geth::{GethDebugTracingOptions, GethTrace};
    use alloy_transport::HttpError;
    use serde_json::Value;
    use tiny_http::{Header, Response, Server, StatusCode};

    use super::*;
    use crate::{
        AlloyNetworkConfig, EvmProvider, ProviderError, new_alloy_evm_provider, new_alloy_provider,
    };

    type Body = (Box<dyn Read + Send>, usize);

    /// Answers one request with `status` and the body that `respond` makes from the
    /// request's id. Without a content length, the body is chunked.
    fn serve(
        status: u16,
        content_length: bool,
        respond: impl FnOnce(&Value) -> Body + Send + 'static,
    ) -> (Url, JoinHandle<()>) {
        let server = Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr()).parse().unwrap();
        let worker = thread::spawn(move || {
            let mut request = server
                .recv_timeout(Duration::from_secs(10))
                .unwrap()
                .unwrap();
            let body: Value = serde_json::from_reader(request.as_reader()).unwrap();
            let (data, len) = respond(&body["id"]);
            let header = Header::from_bytes("Content-Type", "application/json").unwrap();
            // The client hangs up on a response it won't read, so ignore write errors.
            let _ = request.respond(Response::new(
                StatusCode(status),
                vec![header],
                data,
                content_length.then_some(len),
                None,
            ));
        });
        (url, worker)
    }

    /// A response to request `id` with a call frame whose input has `input_digits` hex
    /// digits.
    fn call_frame(id: &Value, input_digits: usize) -> Body {
        let head = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"type":"CALL","from":"0x0000000000000000000000000000000000000000","gas":"0x0","gasUsed":"0x0","input":"0x"#
        );
        let tail = r#""}}"#;
        let len = head.len() + input_digits + tail.len();
        let data = Cursor::new(head)
            .chain(io::repeat(b'0').take(input_digits as u64))
            .chain(Cursor::new(tail));
        (Box::new(data), len)
    }

    fn text(text: String) -> Body {
        let len = text.len();
        (Box::new(Cursor::new(text)), len)
    }

    /// A response to request `id` with a call frame, padded to exactly `len` bytes. JSON
    /// allows whitespace after a value.
    fn response_of_len(id: &Value, len: usize) -> Body {
        let response = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"type":"CALL","from":"0x0000000000000000000000000000000000000000","gas":"0x0","gasUsed":"0x0","input":"0x"}}}}"#
        );
        text(format!("{response:len$}"))
    }

    fn capped_provider(url: Url, max_trace_response_bytes: usize) -> impl Provider<AnyNetwork> {
        let transport = CappedHttp::new(url, max_trace_response_bytes);
        let client = ClientBuilder::default().transport(transport, true);
        ProviderBuilder::new()
            .network::<AnyNetwork>()
            .connect_client(client)
    }

    #[tokio::test]
    async fn caps_trace_responses() {
        for content_length in [true, false] {
            let (url, worker) = serve(200, content_length, |id| call_frame(id, 4096));
            let provider = capped_provider(url, 1024);

            let err = provider
                .debug_trace_transaction(B256::ZERO, GethDebugTracingOptions::default())
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("larger than 1024 bytes"),
                "unexpected error: {err}"
            );
            worker.join().unwrap();
        }
    }

    #[tokio::test]
    async fn reads_trace_responses_under_the_cap() {
        for content_length in [true, false] {
            let (url, worker) = serve(200, content_length, |id| call_frame(id, 4096));
            let provider = capped_provider(url, 1024 * 1024);

            let trace = provider
                .debug_trace_transaction(B256::ZERO, GethDebugTracingOptions::default())
                .await
                .unwrap();
            let GethTrace::CallTracer(frame) = trace else {
                panic!("expected a call frame, got {trace:?}");
            };
            assert_eq!(frame.input.len(), 2048);
            worker.join().unwrap();
        }
    }

    #[tokio::test]
    async fn reads_trace_responses_of_exactly_the_cap() {
        for content_length in [true, false] {
            for (max_bytes, fits) in [(1024, true), (1023, false)] {
                let (url, worker) = serve(200, content_length, |id| response_of_len(id, 1024));
                let provider = capped_provider(url, max_bytes);

                let result = provider
                    .debug_trace_transaction(B256::ZERO, GethDebugTracingOptions::default())
                    .await;
                assert_eq!(
                    result.is_ok(),
                    fits,
                    "1024-byte response, {max_bytes}-byte cap, content length {content_length}: {result:?}"
                );
                worker.join().unwrap();
            }
        }
    }

    #[tokio::test]
    async fn keeps_the_start_of_failed_trace_responses() {
        // A body that isn't JSON, then an HTTP error.
        for status in [200, 502] {
            let (url, worker) = serve(status, true, |_| text("x".repeat(4096)));
            let provider = capped_provider(url, 1024 * 1024);

            let err = provider
                .debug_trace_transaction(B256::ZERO, GethDebugTracingOptions::default())
                .await
                .unwrap_err();
            let text =
                match &err {
                    RpcError::DeserError { text, .. } if status == 200 => text,
                    RpcError::Transport(TransportErrorKind::HttpError(HttpError {
                        body, ..
                    })) if status == 502 => body,
                    _ => panic!("unexpected error: {err}"),
                };
            assert_eq!(*text, traits::error_text(&[b'x'; 4096]));
            worker.join().unwrap();
        }
    }

    #[tokio::test]
    async fn does_not_cap_other_methods() {
        let (url, worker) = serve(200, false, |id| call_frame(id, 4096));
        let provider = capped_provider(url, 1024);

        let result: Value = provider
            .raw_request("eth_getLogs".into(), ())
            .await
            .unwrap();
        assert_eq!(result["input"].as_str().unwrap().len(), 2 + 4096);
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn new_alloy_evm_provider_caps_trace_responses() {
        let (url, worker) = serve(200, false, |id| call_frame(id, MAX_TRACE_RESPONSE_BYTES));
        let config = AlloyNetworkConfig {
            rpc_url: url,
            ..Default::default()
        };
        let provider = new_alloy_evm_provider(&config).unwrap();

        let err = EvmProvider::debug_trace_transaction_call(
            &provider,
            B256::ZERO,
            GethDebugTracingOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("larger than {MAX_TRACE_RESPONSE_BYTES} bytes")),
            "unexpected error: {err}"
        );
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn new_alloy_evm_provider_keeps_the_start_of_failed_trace_responses() {
        let (url, worker) = serve(502, true, |_| text("x".repeat(4096)));
        let config = AlloyNetworkConfig {
            rpc_url: url,
            ..Default::default()
        };
        let provider = new_alloy_evm_provider(&config).unwrap();

        let err = EvmProvider::debug_trace_transaction_call(
            &provider,
            B256::ZERO,
            GethDebugTracingOptions::default(),
        )
        .await
        .unwrap_err();
        // The transport and the provider error both shorten the response, and the second
        // must leave the first one's text as it is.
        let ProviderError::RPC(RpcError::Transport(TransportErrorKind::HttpError(HttpError {
            body,
            ..
        }))) = &err
        else {
            panic!("unexpected error: {err}");
        };
        assert_eq!(*body, traits::error_text(&[b'x'; 4096]));
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn new_alloy_evm_provider_keeps_the_start_of_traces_it_cant_parse() {
        // Calls nested past the JSON parser's recursion limit, after a large input.
        let (url, worker) = serve(200, true, |id| {
            let calls = format!("{}{}", r#"{"calls":["#.repeat(100), "]}".repeat(100));
            let input = "0".repeat(1024 * 1024);
            text(format!(
                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"type":"CALL","input":"0x{input}","calls":[{calls}]}}}}"#
            ))
        });
        let config = AlloyNetworkConfig {
            rpc_url: url,
            ..Default::default()
        };
        let provider = new_alloy_evm_provider(&config).unwrap();

        let err = EvmProvider::debug_trace_transaction_call(
            &provider,
            B256::ZERO,
            GethDebugTracingOptions::default(),
        )
        .await
        .unwrap_err();
        let ProviderError::RPC(RpcError::DeserError {
            err: json_err,
            text,
        }) = &err
        else {
            panic!("unexpected error: {err}");
        };
        assert!(
            json_err.to_string().contains("recursion limit"),
            "unexpected error: {json_err}"
        );
        // Provider errors keep at most 1024 bytes of a response, note included.
        assert!(text.len() <= 1024, "kept {} bytes of the trace", text.len());
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn new_alloy_provider_keeps_the_url_out_of_request_errors() {
        // A port that nothing listens on, so every request fails to connect.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = AlloyNetworkConfig {
            rpc_url: format!("http://127.0.0.1:{port}/v2/test-api-key")
                .parse()
                .unwrap(),
            rate_limit_retry_enabled: false,
            ..Default::default()
        };
        let provider = new_alloy_provider(&config).unwrap();

        // Most requests go to alloy's transport; traces go through `send_capped`.
        let block_number_err = provider.get_block_number().await.unwrap_err();
        let trace_err = provider
            .debug_trace_transaction(B256::ZERO, GethDebugTracingOptions::default())
            .await
            .unwrap_err();
        for err in [block_number_err, trace_err] {
            let RpcError::Transport(TransportErrorKind::Custom(custom)) = &err else {
                panic!("unexpected error: {err}");
            };
            assert!(custom.is::<reqwest::Error>(), "unexpected error: {err}");
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(
                    !text.contains("test-api-key"),
                    "error shows the URL: {text}"
                );
            }
        }
    }
}
