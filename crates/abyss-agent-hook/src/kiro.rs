//! Model routes shared by Kiro harness detection and wire parsing.

use abyss_mitm::FlowContext;
use http::{HeaderMap, Method, Uri};

use crate::http_metadata::{flow_server_name, header, request_host};

/// The AWS JSON service posts every operation to the same path.
pub fn is_generation(flow: &FlowContext, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
    method == Method::POST
        && uri.path() == "/"
        && matches!(
            header(headers, "x-amz-target"),
            Some(
                "AmazonCodeWhispererStreamingService.GenerateAssistantResponse"
                    | "KiroRuntimeService.GenerateAssistantResponse"
            )
        )
        && model_host(flow, uri, headers, true)
}

/// Signed-in V3 clients can use Responses on the Kiro runtime. Other
/// providers and the older Q hosts also offer unrelated JSON operations.
pub fn is_responses(flow: &FlowContext, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
    method == Method::POST
        && uri.path() == "/v1/responses"
        && header(headers, "x-amzn-kiro-origin") == Some("KIRO_CLI")
        && model_host(flow, uri, headers, false)
}

fn model_host(flow: &FlowContext, uri: &Uri, headers: &HeaderMap, allow_q: bool) -> bool {
    let host = request_host(headers, uri).or_else(|| flow_server_name(flow));
    match host.as_deref() {
        Some("runtime.us-east-1.kiro.dev" | "runtime.eu-central-1.kiro.dev") => true,
        Some("q.us-east-1.amazonaws.com" | "q.eu-central-1.amazonaws.com") => allow_q,
        _ => false,
    }
}
