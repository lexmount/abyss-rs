//! Select the CLI's local configuration files and persist edits atomically.

use crate::{error::CliError, filesystem};
use abyss_broker_config::{
    runtime::{self, RuntimePolicyFile},
    startup::{self, BrokerConfig, InvalidConfig},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

/// Reads the startup file or the CLI's packaged defaults.
pub fn load_startup(path: &Path) -> Result<BrokerConfig, CliError> {
    let mut config: BrokerConfig = load_toml_or_packaged(path, startup::CLI_DEFAULTS)?;
    config.apply_cli_defaults();
    config.validate()?;
    Ok(config)
}

/// Atomically writes a validated startup configuration.
pub fn write_startup(config: &BrokerConfig, path: &Path) -> Result<(), CliError> {
    config.validate()?;
    write_state_toml(config, path)
}

pub fn ca_path(config: &BrokerConfig, config_path: &Path) -> PathBuf {
    let directory = config_path.parent().unwrap_or_else(|| Path::new("."));
    config.ca_directory(directory, directory)
}

/// Reads the runtime policy or the CLI's packaged defaults.
pub fn load_runtime_policy(path: &Path) -> Result<RuntimePolicyFile, CliError> {
    let mut policy: RuntimePolicyFile = load_toml_or_packaged(path, runtime::CLI_DEFAULTS)?;
    policy.apply_cli_defaults();
    policy
        .validate()
        .map_err(|error| CliError::InvalidConfiguration(error.to_string()))?;
    Ok(policy)
}

impl From<InvalidConfig> for CliError {
    fn from(error: InvalidConfig) -> Self {
        Self::InvalidConfiguration(error.to_string())
    }
}

fn load_toml_or_packaged<T>(path: &Path, packaged: &str) -> Result<T, CliError>
where
    T: for<'de> Deserialize<'de>,
{
    match fs::read_to_string(path) {
        Ok(contents) => toml::from_str(&contents).map_err(CliError::TomlDecode),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            toml::from_str(packaged).map_err(CliError::TomlDecode)
        }
        Err(source) => Err(CliError::filesystem("read configuration", path, source)),
    }
}

pub fn write_state_toml<T>(value: &T, path: &Path) -> Result<(), CliError>
where
    T: Serialize,
{
    let contents = toml::to_string_pretty(value).map_err(CliError::TomlEncode)?;
    write_state_bytes(contents.as_bytes(), path)
}

/// Writes a CLI-owned configuration file atomically with owner-only permissions.
pub fn write_state_bytes(contents: &[u8], path: &Path) -> Result<(), CliError> {
    let parent = path.parent().ok_or_else(|| {
        CliError::InvalidConfiguration("configuration path must have a parent directory".to_owned())
    })?;
    fs::create_dir_all(parent)
        .map_err(|source| CliError::filesystem("create configuration directory", parent, source))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("configuration");
    let temporary = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        filesystem::configure_file_creation(&mut options, 0o600);
        let mut file = options.open(&temporary).map_err(|source| {
            CliError::filesystem("create temporary configuration", &temporary, source)
        })?;
        file.write_all(contents).map_err(|source| {
            CliError::filesystem("write temporary configuration", &temporary, source)
        })?;
        if !contents.ends_with(b"\n") {
            file.write_all(b"\n").map_err(|source| {
                CliError::filesystem("terminate temporary configuration", &temporary, source)
            })?;
        }
        file.sync_all().map_err(|source| {
            CliError::filesystem("sync temporary configuration", &temporary, source)
        })?;
        filesystem::replace(&temporary, path)
            .map_err(|source| CliError::filesystem("replace configuration", path, source))
    })();
    if result.is_err() {
        drop(fs::remove_file(&temporary));
    }
    result
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    use super::{ca_path, load_startup, write_startup};
    use abyss_agent_hook::BuiltInHarness;
    use abyss_broker_config::{
        ingress::ProxyIngressMode,
        runtime::{
            CLI_DEFAULTS as PACKAGED_RUNTIME_POLICY, RuntimePolicyFile as LocalRuntimePolicy,
        },
        startup::{BrokerConfig as LocalConfig, CLI_DEFAULTS as PACKAGED_BROKER_CONFIG},
    };
    use abyss_mitm::TlsDecryptionAction;

    fn test_directory() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock should be after the Unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("abyss-cli-config-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn proxy_port_update_preserves_upstream_configuration() {
        let directory = test_directory();
        let path = directory.join("broker-config.toml");
        let mut config = toml::from_str::<LocalConfig>(PACKAGED_BROKER_CONFIG).unwrap();
        let upstream = abyss_mitm::outbound::UpstreamProxyConfig {
            protocol: abyss_mitm::outbound::UpstreamProxyProtocol::HttpConnect,
            ca_file: Some(directory.join("proxy-ca.pem")),
            credentials_file: Some(directory.join("proxy-credentials.json")),
            wireguard_file: None,
            endpoint: "https://proxy.example:3128".to_owned(),
            connect_timeout_ms: 1234,
            handshake_timeout_ms: 5678,
        };
        config.upstream = Some(upstream.clone());
        write_startup(&config, &path).expect("write upstream config");
        let mut loaded = load_startup(&path).expect("load upstream config");
        assert!(
            loaded.set_explicit_proxy_port(18080).unwrap(),
            "update port"
        );
        write_startup(&loaded, &path).expect("rewrite config");
        let reloaded = load_startup(&path).expect("reload config");
        assert_eq!(
            reloaded.upstream,
            Some(upstream),
            "preserve every upstream setting"
        );
        fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn writes_static_config_with_platform_file_policy() {
        let directory = test_directory();
        let path = directory.join("broker-config.toml");
        let config = toml::from_str::<LocalConfig>(PACKAGED_BROKER_CONFIG).unwrap();

        write_startup(&config, &path).expect("configuration should write");
        load_startup(&path).expect("configuration should load");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&path)
                .expect("configuration metadata should read")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(fs::remove_dir_all(directory));
    }

    #[test]
    fn rejects_unknown_static_sections() {
        let error = toml::from_str::<LocalConfig>(
            "schema_version = 2\n[devtools]\n[ca]\npath = \"ca\"\n[[proxy]]\nmode = \"explicit\"\n[audti]\n",
        )
        .expect_err("unknown startup fields must fail closed");

        assert!(error.to_string().contains("audti"));
    }

    #[test]
    fn rejects_the_retired_ingress_section() {
        let error =
            toml::from_str::<LocalConfig>("schema_version = 2\n[ingress]\nmode = \"explicit\"\n")
                .expect_err("the retired ingress section must not remain a config alias");

        assert!(error.to_string().contains("ingress"));
    }

    #[test]
    fn rejects_fields_outside_the_current_static_schema() {
        for (field, contents) in [
            ("mitm", "schema_version = 2\n[mitm]\n"),
            ("hooks", "schema_version = 2\n[hooks]\n"),
            (
                "proxy",
                "schema_version = 2\n[proxy.explicit]\nlisten_addr = \"127.0.0.1:30123\"\n",
            ),
        ] {
            let error = toml::from_str::<LocalConfig>(contents)
                .expect_err("fields outside the current startup schema must not be accepted");
            assert!(
                error.to_string().contains(field),
                "unexpected error for {field}: {error}"
            );
        }
    }

    #[test]
    fn preserves_runtime_network_override() {
        for section in [
            "[network]",
            "[network.upstream]\nprotocol='socks5'\nendpoint='socks5://127.0.0.1:1080'",
        ] {
            let policy: LocalRuntimePolicy =
                toml::from_str(&format!("schema_version=1\n{section}")).unwrap();
            let saved = toml::to_string(&policy).unwrap();
            let loaded: LocalRuntimePolicy = toml::from_str(&saved).unwrap();
            assert!(loaded.network.is_some());
            assert_eq!(loaded.network, policy.network);
        }
    }

    #[test]
    fn rejects_unknown_runtime_policy_sections() {
        let error = toml::from_str::<LocalRuntimePolicy>("schema_version = 1\n[hook]\n")
            .expect_err("unknown runtime policy fields must fail closed");

        assert!(error.to_string().contains("hook"));
    }

    #[test]
    fn ca_path_matches_broker_relative_and_absolute_resolution() {
        let directory = test_directory();
        let config_path = directory.join("broker-config.toml");
        let mut config = toml::from_str::<LocalConfig>(PACKAGED_BROKER_CONFIG).unwrap();

        assert_eq!(ca_path(&config, &config_path), directory.join("ca"));

        let absolute = directory.join("managed-ca");
        config.ca.path = Some(absolute.clone());
        assert_eq!(ca_path(&config, &config_path), absolute);
    }

    #[test]
    fn empty_ca_path_is_rejected_before_ca_provisioning() {
        let directory = test_directory();
        let config_path = directory.join("broker-config.toml");
        fs::create_dir_all(&directory).unwrap();
        fs::write(&config_path, "schema_version = 2\n[ca]\npath = ''\n").unwrap();
        let error = load_startup(&config_path).expect_err("empty CA path should be rejected");
        assert!(error.to_string().contains("ca.path must not be empty"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn empty_ca_object_uses_packaged_default_path() {
        let mut config = toml::from_str::<LocalConfig>("schema_version = 2\n[ca]\n")
            .expect("an omitted ca.path should use the packaged default");
        config.apply_cli_defaults();

        assert_eq!(config.ca.path, Some(PathBuf::from("ca")));
    }

    #[test]
    fn open_defaults_are_valid_for_the_explicit_cli() {
        let config = toml::from_str::<LocalConfig>(PACKAGED_BROKER_CONFIG)
            .expect("open CLI broker default should parse");
        let policy = toml::from_str::<LocalRuntimePolicy>(PACKAGED_RUNTIME_POLICY)
            .expect("open CLI runtime policy default should parse");

        config
            .require_explicit_ingress()
            .expect("the open CLI default must use explicit proxy mode");
        assert!(matches!(
            config.proxy.entries[0].mode,
            ProxyIngressMode::Explicit
        ));
        assert_eq!(config.proxy.entries[0].listen_addr, None);
        assert_eq!(
            config.devtools.unwrap().log_location,
            Some(PathBuf::from("logs"))
        );
        assert_eq!(config.ca.path, Some(PathBuf::from("ca")));

        policy
            .mitm
            .unwrap()
            .tls_decryption
            .validate()
            .expect("the production CLI TLS policy must be valid");
        assert!(policy.hooks.harness_usage.enabled);
        assert!(
            policy
                .hooks
                .harness_usage
                .config
                .enabled_for_harness(BuiltInHarness::Codex.id())
        );
        assert!(
            policy
                .hooks
                .harness_usage
                .config
                .enabled_for_harness(BuiltInHarness::ClaudeCode.id())
        );
        for harness in [
            BuiltInHarness::DeepSeekHarness,
            BuiltInHarness::Droid,
            BuiltInHarness::Freebuff,
            BuiltInHarness::Goose,
            BuiltInHarness::GrokBuild,
            BuiltInHarness::KilocodeCli,
            BuiltInHarness::KimiCode,
            BuiltInHarness::KiroCli,
            BuiltInHarness::Hermes,
            BuiltInHarness::Cursor,
            BuiltInHarness::ClineCli,
            BuiltInHarness::OpenCode,
            BuiltInHarness::Crush,
            BuiltInHarness::CopilotCli,
            BuiltInHarness::AntigravityCli,
            BuiltInHarness::AntigravityDesktop,
            BuiltInHarness::ContinueCli,
            BuiltInHarness::MimoCode,
            BuiltInHarness::MuseCode,
            BuiltInHarness::Pi,
            BuiltInHarness::QwenCode,
            BuiltInHarness::ZcodeCli,
        ] {
            let entry = &policy.hooks.harness_usage.config.harnesses[harness.id()];
            assert_eq!(entry.enabled, Some(true));
            assert!(entry.matchers.is_empty());
        }
    }

    #[test]
    fn compatible_provider_interception_is_scoped_to_official_api_hosts_in_both_defaults() {
        let packaged = toml::from_str::<LocalRuntimePolicy>(PACKAGED_RUNTIME_POLICY)
            .expect("packaged policy should parse");
        let mut omitted: LocalRuntimePolicy = toml::from_str("schema_version = 1").unwrap();
        omitted.apply_cli_defaults();
        for policy in [
            packaged.mitm.unwrap().tls_decryption,
            omitted.mitm.unwrap().tls_decryption,
        ] {
            for host in [
                "runtime.us-east-1.kiro.dev",
                "runtime.eu-central-1.kiro.dev",
                "ai-gateway.kilo.ai",
                "q.us-east-1.amazonaws.com",
                "q.eu-central-1.amazonaws.com",
                "open.bigmodel.cn",
                "api.z.ai",
                "api.moonshot.cn",
                "api.moonshot.ai",
                "api.minimax.cn",
                "api.minimax.io",
                "api.minimaxi.com",
                "dashscope.aliyuncs.com",
                "dashscope-intl.aliyuncs.com",
                "dashscope-us.aliyuncs.com",
                "coding.dashscope.aliyuncs.com",
                "coding-intl.dashscope.aliyuncs.com",
                "cn-hongkong.dashscope.aliyuncs.com",
                "workspace.cn-beijing.maas.aliyuncs.com",
                "workspace.ap-southeast-1.maas.aliyuncs.com",
                "workspace.us-east-1.maas.aliyuncs.com",
                "workspace.eu-central-1.maas.aliyuncs.com",
                "workspace.ap-northeast-1.maas.aliyuncs.com",
                "workspace.cn-hongkong.maas.aliyuncs.com",
                "api.qwen.ai",
                "maas.qianwenaiapi.com",
                "token-plan.maas.qianwenaiapi.com",
                "maas.qwencloudapi.com",
                "token-plan.maas.qwencloudapi.com",
            ] {
                assert_eq!(
                    policy.decide(Some(host)).action(),
                    TlsDecryptionAction::Intercept,
                    "{host}"
                );
            }
            for host in [
                "runtime.us-east-1.kiro.dev.example",
                "management.us-east-1.kiro.dev",
                "app.kilo.ai",
                "api.kilo.ai",
                "ai-gateway.kilo.ai.example",
                "telemetry.eu-central-1.kiro.dev",
                "s3.us-east-1.amazonaws.com",
                "bigmodel.cn",
                "z.ai",
                "api.z.ai.example",
                "moonshot.cn",
                "moonshot.ai",
                "api.moonshot.cn.example",
                "api.moonshot.ai.example",
                "minimax.cn",
                "minimax.io",
                "minimaxi.com",
                "platform.minimax.cn",
                "api.minimax.cn.example",
                "api.minimax.io.example",
                "api.minimaxi.com.example",
                "aliyuncs.com",
                "oss-cn-beijing.aliyuncs.com",
                "maas.aliyuncs.com",
                "workspace.other-region.maas.aliyuncs.com",
                "dashscope.aliyuncs.com.example",
                "other.dashscope.aliyuncs.com",
                "workspace.cn-beijing.maas.aliyuncs.com.example",
                // Qwen sign-in and chat are not model API hosts.
                "qwen.ai",
                "auth.qwen.ai",
                "chat.qwen.ai",
                "docs.qwencloud.com",
                "api.qwen.ai.example",
                // The API host also serves login and token refresh.
                "api.cline.bot",
                "cline.bot",
                "app.cline.bot",
                "api.cline.bot.example",
                // Muse's API also serves non-model requests. Both hosts require privacy by default.
                "api.meta.ai",
                "auth.meta.com",
                "dev.meta.ai",
                "meta.ai",
                "api.meta.ai.example",
                "example.com",
            ] {
                assert_eq!(
                    policy.decide(Some(host)).action(),
                    TlsDecryptionAction::Passthrough,
                    "{host}"
                );
            }
        }
    }

    #[test]
    fn explicit_listener_omits_the_dynamic_default_and_accepts_custom_port() {
        let mut config = toml::from_str::<LocalConfig>(PACKAGED_BROKER_CONFIG).unwrap();

        assert_eq!(config.proxy.entries[0].listen_addr, None);
        assert!(config.set_explicit_proxy_port(30123).unwrap());
        assert_eq!(
            config.proxy.entries[0].listen_addr,
            Some(
                "127.0.0.1:30123"
                    .parse()
                    .expect("custom address should parse")
            )
        );
        assert!(!config.set_explicit_proxy_port(30123).unwrap());
    }

    #[test]
    fn port_change_preserves_other_ingresses_and_updates_only_the_explicit_address() {
        let text = r#"
schema_version = 2
[[proxy]]
mode = "macos_network_extension"
socket_path = "flow.sock"
[[proxy]]
mode = "macos_tun"
[[proxy]]
mode = "explicit"
listen_addr = "[::1]:1234"
"#;
        let mut config: LocalConfig = toml::from_str(text).unwrap();
        config.require_explicit_ingress().unwrap();
        assert!(config.set_explicit_proxy_port(5678).unwrap());
        assert!(!config.set_explicit_proxy_port(5678).unwrap());
        let saved = toml::Value::try_from(config).unwrap();
        let mut expected: toml::Value = toml::from_str(text).unwrap();
        expected["proxy"][2]["listen_addr"] = "[::1]:5678".into();
        assert_eq!(saved["proxy"], expected["proxy"]);
    }

    #[test]
    fn ambiguous_explicit_port_is_rejected_before_editing() {
        let mut config = toml::from_str::<LocalConfig>(PACKAGED_BROKER_CONFIG).unwrap();
        config.proxy.entries.push(config.proxy.entries[0].clone());
        assert!(config.set_explicit_proxy_port(5678).is_err());
        assert!(
            config
                .proxy
                .entries
                .iter()
                .all(|entry| entry.listen_addr.is_none())
        );
    }

    #[test]
    fn changing_proxy_port_preserves_configured_bind_address() {
        for listener in [
            "0.0.0.0:8080",
            "192.168.1.10:8080",
            "[::]:8080",
            "[fe80::1%3]:8080",
        ] {
            let mut config = toml::from_str::<LocalConfig>(PACKAGED_BROKER_CONFIG).unwrap();
            let mut expected = listener.parse::<std::net::SocketAddr>().expect("listener");
            config.proxy.entries[0].listen_addr = Some(expected);
            expected.set_port(30123);
            assert!(config.set_explicit_proxy_port(30123).unwrap());
            assert_eq!(config.proxy.entries[0].listen_addr, Some(expected));
            assert!(!config.set_explicit_proxy_port(30123).unwrap());
        }
    }
}
