//! HTTP transport metadata; no Harness or protocol identity inference.

use abyss_mitm::{FlowContext, TransparentProtocol};
use http::{HeaderMap, header::HOST};

pub fn request_host(headers: &HeaderMap, uri: &http::Uri) -> Option<String> {
    uri.host()
        .map(str::to_owned)
        .or_else(|| header(headers, HOST.as_str()).map(str::to_owned))
        .map(|host| normalize_host(&host))
}

fn normalize_host(host: &str) -> String {
    host.split(':')
        .next()
        .unwrap_or(host)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn flow_server_name(flow: &FlowContext) -> Option<String> {
    match &flow.protocol {
        TransparentProtocol::TlsHttp { server_name } => Some(normalize_host(server_name)),
        _ => None,
    }
}

pub fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Reads a single product/version pair at the start of a User-Agent.
/// Embedded SDK tokens and multi-segment product names do not qualify.
pub fn leading_product_version<'a>(user_agent: &'a str, product: &str) -> Option<&'a str> {
    let (name, version) = user_agent
        .split_ascii_whitespace()
        .next()?
        .split_once('/')?;
    (name == product && !version.is_empty() && !version.contains('/')).then_some(version)
}

/// Reads the version and client from a leading product/channel/version/client
/// token as sent by both Kilo and `OpenCode`.
pub fn channel_product<'a>(user_agent: &'a str, product: &str) -> Option<(&'a str, &'a str)> {
    let mut parts = user_agent.split_whitespace().next()?.split('/');
    if parts.next()? != product {
        return None;
    }
    match (parts.next()?, parts.next()?, parts.next()?, parts.next()) {
        (channel, version, client, None) if ![channel, version, client].contains(&"") => {
            Some((version, client))
        }
        _ => None,
    }
}
