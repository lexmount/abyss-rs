//! Kilo Code CLI marker shared by harness detection and session correlation.

use http::HeaderMap;

use crate::http_metadata::{channel_product, header, leading_product_version};

// Kilo can run the Agent Client Protocol through its CLI.
fn is_cli_client(client: &str) -> bool {
    matches!(client, "cli" | "acp")
}

/// Returns the CLI version when the request headers identify Kilo Code CLI.
///
/// Its gateway receives the calling client by name on every request, including
/// one-shot calls whose User-Agent is only the SDK's. Other providers see just a
/// product that varies: `Kilo-Code/<version>` by default,
/// `kilo/<channel>/<version>/<client>` on Anthropic and `OpenCode` providers, and
/// `kilocode/<version>` with xAI and Azure sign-in. The OpenAI provider and
/// Snowflake sign-in keep the `opencode/<version>` product of the project Kilo is
/// forked from, where only the title separates the two clients.
pub fn cli_version(headers: &HeaderMap) -> Option<&str> {
    // Editor extensions run the same engine and put their own name here.
    if let Some(client) = header(headers, "x-kilocode-editorname") {
        return client.strip_prefix("Kilo CLI ");
    }
    // OpenCode providers also receive the engine's host.
    if header(headers, "x-opencode-client").is_some_and(|host| !is_cli_client(host)) {
        return None;
    }
    let agent = header(headers, "user-agent")?;
    ["Kilo-Code", "kilocode", "kilo"]
        .into_iter()
        .find_map(|product| leading_product_version(agent, product))
        .or_else(|| {
            let (version, client) = channel_product(agent, "kilo")?;
            is_cli_client(client).then_some(version)
        })
        .or_else(|| {
            (header(headers, "x-title") == Some("Kilo Code"))
                .then(|| leading_product_version(agent, "opencode"))
                .flatten()
        })
}

/// The session the CLI declares. Its gateway forwards only the task header for
/// signed-out users; other providers receive the generic session header.
pub fn session_id(headers: &HeaderMap) -> Option<&str> {
    cli_version(headers)?;
    header(headers, "x-kilocode-taskid").or_else(|| header(headers, "x-session-id"))
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderName, HeaderValue};

    fn headers(values: &[(&'static str, &'static str)]) -> HeaderMap {
        values
            .iter()
            .map(|(name, value)| {
                (
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                )
            })
            .collect()
    }

    #[test]
    fn version_comes_from_the_leading_kilo_product() {
        for (agent, expected) in [
            (
                "Kilo-Code/7.10.0 ai-sdk/provider-utils/4.0.23 runtime/bun/1.4.4",
                Some("7.10.0"),
            ),
            (
                "kilo/latest/7.10.0/cli ai-sdk/anthropic/3.0.82",
                Some("7.10.0"),
            ),
            (
                "kilo/7.10.0 gitlab-ai-provider/6.0.0 (linux 6.12; x64)",
                Some("7.10.0"),
            ),
            ("kilocode/7.10.0", Some("7.10.0")),
            // GitHub Copilot sign-in appends the upstream product to the SDK's
            // value, which names Kilo first on chat calls only.
            (
                "Kilo-Code/7.10.0 ai-sdk/provider-utils/4.0.33 runtime/bun/1.4.4, opencode/7.10.0",
                Some("7.10.0"),
            ),
            (
                "ai/6.0.235 ai-sdk/provider-utils/4.0.33 runtime/bun/1.4.4, opencode/7.10.0",
                None,
            ),
            ("Kilo-Code/", None),
            ("Kilo-Code/7.10.0/cli", None),
            ("Kilo-Code", None),
            ("kilo", None),
            ("kilo/", None),
            ("kilo/latest/7.10.0", None),
            ("kilo//7.10.0/cli", None),
            ("kilo/latest//cli", None),
            ("kilo/latest/7.10.0/", None),
            ("kilo/latest/7.10.0/cli/other", None),
            ("ai-sdk/5.0 Kilo-Code/7.10.0", None),
            ("other-kilo/7.10.0", None),
            ("opencode/7.10.0", None),
        ] {
            assert_eq!(
                super::cli_version(&headers(&[("user-agent", agent)])),
                expected,
                "{agent}"
            );
        }
    }

    #[test]
    fn the_product_client_limits_attribution_even_without_a_host_header() {
        for (agent, cli) in [
            ("kilo/latest/7.10.0/cli", true),
            ("kilo/latest/7.10.0/acp", true),
            ("kilo/latest/7.10.0/desktop", false),
            ("kilo/latest/7.10.0/vscode", false),
            ("kilo/latest/7.10.0/jetbrains", false),
        ] {
            let headers = headers(&[("user-agent", agent), ("x-session-id", "ses_direct")]);
            assert_eq!(
                super::cli_version(&headers),
                cli.then_some("7.10.0"),
                "{agent}"
            );
            assert_eq!(
                super::session_id(&headers),
                cli.then_some("ses_direct"),
                "{agent}"
            );
        }
    }

    #[test]
    fn the_title_separates_kilo_from_opencode() {
        for (title, expected) in [("Kilo Code", Some("7.10.0")), ("opencode", None)] {
            assert_eq!(
                super::cli_version(&headers(&[
                    ("user-agent", "opencode/7.10.0 (linux 6.12; x64)"),
                    ("x-title", title),
                ])),
                expected,
                "{title}"
            );
        }
        // The title alone is available to every client of a shared gateway.
        assert!(super::cli_version(&headers(&[("x-title", "Kilo Code")])).is_none());
    }

    #[test]
    fn the_gateway_client_name_decides_without_a_kilo_product() {
        for (editor, expected) in [
            ("Kilo CLI 7.10.0", Some("7.10.0")),
            ("Visual Studio Code 1.114.0", None),
        ] {
            for agent in ["ai/6.0.235 runtime/bun/1.4.4", "Kilo-Code/7.10.0"] {
                let headers = headers(&[
                    ("user-agent", agent),
                    ("x-kilocode-editorname", editor),
                    ("x-kilocode-taskid", "ses_1"),
                ]);
                assert_eq!(super::cli_version(&headers), expected, "{editor} {agent}");
                assert_eq!(
                    super::session_id(&headers),
                    expected.map(|_| "ses_1"),
                    "{editor} {agent}"
                );
            }
        }
    }

    #[test]
    fn opencode_providers_name_the_editor_hosting_the_engine() {
        for (host, expected) in [
            ("cli", Some("7.10.0")),
            ("acp", Some("7.10.0")),
            ("vscode", None),
            ("jetbrains", None),
        ] {
            assert_eq!(
                super::cli_version(&headers(&[
                    ("user-agent", "kilo/latest/7.10.0/cli"),
                    ("x-opencode-client", host),
                ])),
                expected,
                "{host}"
            );
        }
    }
}
