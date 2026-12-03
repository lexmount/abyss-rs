//! Separate desktop and browser Harness identities for first-party `ChatGPT` conversations.

use crate::chatgpt::conversation_host;
use abyss_mitm::SourceProcess;

use crate::harness::{BuiltInHarness, HarnessDetection};
use crate::http_metadata::header;

use super::{HarnessDetector, HarnessRequest};

pub(super) struct ChatGptDetector;

impl HarnessDetector for ChatGptDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let source = request.flow.source_process.as_ref()?;
        (is_desktop_app(source) && is_conversation_request(request)).then(|| HarnessDetection {
            harness_id: BuiltInHarness::ChatGpt.into(),
            version: None,
        })
    }
}

pub(super) struct ChatGptWebDetector;

impl HarnessDetector for ChatGptWebDetector {
    fn detect(&self, request: &HarnessRequest<'_>) -> Option<HarnessDetection> {
        let target = request.flow.ingress.proxy_target()?;
        let host = conversation_host(request.flow, request.method, request.uri, request.headers)?;
        let origin = header(request.headers, "origin")?.strip_prefix("https://")?;
        (target.port() == 443
            && target.host().as_dns_name() == Some(host.as_str())
            && origin == host
            && header(request.headers, "sec-fetch-site") == Some("same-origin")
            && !request
                .flow
                .source_process
                .as_ref()
                .is_some_and(is_desktop_app))
        .then(|| HarnessDetection {
            harness_id: BuiltInHarness::ChatGptWeb.into(),
            version: None,
        })
    }
}

pub(super) fn is_conversation_request(request: &HarnessRequest<'_>) -> bool {
    conversation_host(request.flow, request.method, request.uri, request.headers).is_some()
}

fn is_desktop_app(source: &SourceProcess) -> bool {
    matches!(
        source.application_id.as_deref(),
        Some(
            "com.openai.chat"
                | "com.openai.chat.helper"
                | "com.openai.codex"
                | "com.openai.codex.helper"
        )
    ) || source
        .name
        .as_deref()
        .into_iter()
        .chain(source.executable_path.as_deref())
        .any(|value| {
            let name = value.rsplit(['/', '\\']).next().unwrap_or(value);
            [
                "ChatGPT",
                "ChatGPT Helper",
                "ChatGPT.exe",
                "ChatGPT Helper.exe",
            ]
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
        })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use abyss_mitm::{
        ExplicitProxyProtocol, FlowContext, FlowIngress, OriginalDestination, SourceProcess,
        TargetAuthority, TransparentProtocol,
    };
    use http::Request;

    use crate::{config::HarnessUsageConfig, harness::HarnessRegistry};

    fn explicit_flow() -> FlowContext {
        let mut flow = FlowContext::from_optional_addrs(
            None,
            None,
            OriginalDestination::from(SocketAddr::from(([127, 0, 0, 1], 443))),
            TransparentProtocol::PlainHttp,
            None,
        );
        flow.ingress = FlowIngress::ExplicitProxy {
            protocol: ExplicitProxyProtocol::HttpConnect,
            target: TargetAuthority::parse("chatgpt.com:443").unwrap(),
            upstream_proxy: None,
            proxy_endpoint: None,
        };
        flow
    }

    fn request(method: &str, path: &str, host: &str, origin: &str, site: &str) -> Request<()> {
        Request::builder()
            .method(method)
            .uri(path)
            .header("host", host)
            .header("origin", origin)
            .header("sec-fetch-site", site)
            .body(())
            .unwrap()
    }

    fn policy(desktop: bool, web: bool) -> HarnessUsageConfig {
        serde_json::from_value(serde_json::json!({
            "harnesses": {"chatgpt": {"enabled": desktop}, "chatgpt-web": {"enabled": web}}
        }))
        .unwrap()
    }

    #[test]
    fn desktop_and_web_emit_under_their_own_identity_and_switch() {
        let mut flow = explicit_flow();
        let req = request(
            "POST",
            "/backend-api/f/conversation",
            "chatgpt.com",
            "https://chatgpt.com",
            "same-origin",
        );
        for desktop_source in [false, true] {
            if desktop_source {
                flow.source_process =
                    Some(SourceProcess::new(None, Some("ChatGPT".to_owned()), None));
            }
            for (desktop, web) in [(true, true), (false, true), (true, false), (false, false)] {
                let detected =
                    HarnessRegistry::recognize_request(&flow, &req, &policy(desktop, web), true);
                let expected = if desktop_source {
                    desktop.then_some("chatgpt")
                } else {
                    web.then_some("chatgpt-web")
                };
                assert_eq!(detected.as_ref().map(|d| d.harness_id.as_str()), expected);
            }
        }
        assert!(
            HarnessRegistry::recognize_request(
                &explicit_flow(),
                &req,
                &HarnessUsageConfig::default(),
                true
            )
            .is_none()
        );
    }

    #[test]
    fn preexisting_custom_web_harness_preserves_its_matchers_and_default_enablement() {
        let config: HarnessUsageConfig = serde_json::from_value(serde_json::json!({
            "harnesses": {"chatgpt-web": {"matchers": [{"process_names": ["legacy-client"]}]}}
        }))
        .unwrap();
        assert!(config.enabled_for_harness("chatgpt-web"));
        let req = request(
            "POST",
            "/backend-api/f/conversation",
            "chatgpt.com",
            "https://chatgpt.com",
            "same-origin",
        );
        let mut flow = explicit_flow();
        for audit in [true, false] {
            assert!(HarnessRegistry::recognize_request(&flow, &req, &config, audit).is_none());
        }
        flow.source_process = Some(SourceProcess::new(
            None,
            Some("legacy-client".to_owned()),
            None,
        ));
        let req = Request::post("/v1/responses").body(()).unwrap();
        let detected = HarnessRegistry::recognize_request(&flow, &req, &config, true).unwrap();
        assert_eq!(detected.harness_id.as_str(), "chatgpt-web");
    }

    #[test]
    fn web_harness_requires_first_party_conversation_and_browser_origin() {
        let flow = explicit_flow();
        let enabled = policy(false, true);
        let path = "/backend-api/conversation";
        let host = "chatgpt.com";
        let origin = "https://chatgpt.com";
        for req in [
            request("GET", path, host, origin, "same-origin"),
            request("POST", "/backend-api/me", host, origin, "same-origin"),
            request("POST", path, "other.example", origin, "same-origin"),
            request("POST", path, host, "https://other.example", "same-origin"),
            request("POST", path, host, origin, "cross-site"),
            request("POST", path, host, "", ""),
        ] {
            assert!(HarnessRegistry::recognize_request(&flow, &req, &enabled, true).is_none());
        }
        let req = request(
            "POST",
            path,
            "chat.openai.com",
            "https://chat.openai.com",
            "same-origin",
        );
        assert!(HarnessRegistry::recognize_request(&flow, &req, &enabled, true).is_none());
    }
}
