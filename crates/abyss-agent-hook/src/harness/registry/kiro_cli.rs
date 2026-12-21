//! Kiro CLI uses the AWS SDK's legacy Amazon Q application identifier.
//! The decoded origin confirms the client for both wire formats.

mod adapter;
#[cfg(test)]
mod tests;

pub use adapter::KiroCliAdapter;

use crate::{
    harness::{BuiltInHarness, HarnessDetection},
    http_metadata::{flow_server_name, request_host},
    protocol::aws,
};
use abyss_mitm::FlowContext;
use http::{HeaderMap, Method, Uri};

use super::{HarnessDetector, HarnessRequest, header};

/// Only these routes need the decoded origin before selecting a response plugin.
pub(super) enum CliRoute {
    Generation,
    Responses,
}

impl CliRoute {
    pub(super) fn detect(
        flow: &FlowContext,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Option<Self> {
        if aws::generate_assistant_response::matches_request(flow, method, uri, headers) {
            return Some(Self::Generation);
        }
        (method == Method::POST
            && uri.path() == "/v1/responses"
            && header(headers, "x-amzn-kiro-origin") == Some("KIRO_CLI")
            && request_host(headers, uri)
                .or_else(|| flow_server_name(flow))
                .is_some_and(|host| aws::is_runtime_host(&host)))
        .then_some(Self::Responses)
    }
}

pub(super) struct KiroCliDetector;

impl HarnessDetector for KiroCliDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let payload = request.payload?;
        let route = CliRoute::detect(request.flow, request.method, request.uri, request.headers)?;
        let origin = match route {
            CliRoute::Generation => {
                payload.pointer("/conversationState/currentMessage/userInputMessage/origin")
            }
            CliRoute::Responses => payload.get("origin"),
        };
        if origin?.as_str()? != "KIRO_CLI" {
            return None;
        }
        let agents = ["user-agent", "x-amz-user-agent"]
            .into_iter()
            .filter_map(|key| header(request.headers, key))
            .flat_map(str::split_ascii_whitespace);
        if !agents.clone().any(|token| token == "app/AmazonQ-For-CLI") {
            return None;
        }
        let version = agents
            .filter_map(|token| {
                token
                    .strip_prefix("md/appVersion-")
                    .or_else(|| token.strip_prefix("KiroCLI/"))
            })
            .find(|value| !value.is_empty())
            .map(str::to_owned);
        Some(HarnessDetection {
            harness_id: BuiltInHarness::KiroCli.into(),
            version,
        })
    }
}
