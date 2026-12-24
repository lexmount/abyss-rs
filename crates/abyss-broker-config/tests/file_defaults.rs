//! Check the distinct defaults for a standalone broker and the CLI editing the same file.

use abyss_agent_hook::BuiltInHarness;
use abyss_broker_config::{runtime::RuntimePolicyFile, startup::BrokerConfig};
use abyss_mitm::TlsDecryptionAction;
use std::path::Path;

#[test]
fn omitted_settings_use_the_correct_home_without_rewriting_relative_paths() {
    let home = Path::new("broker-home");
    let directory = Path::new("config-dir");
    let text = "schema_version = 2\n[[proxy]]\nmode = 'macos_network_extension'\nsocket_path = 'flow.sock'";
    let mut file: BrokerConfig = toml::from_str(text).unwrap();
    let startup = file.clone().into_settings(directory, home).unwrap();
    assert_eq!(startup.ca_directory, home.join("ca"));
    assert!(startup.devtools.log_location.is_none());
    assert_eq!(
        startup.proxy.entries[0].socket_path.as_deref(),
        Some(directory.join("flow.sock").as_path())
    );

    file.apply_cli_defaults();
    file.validate().unwrap();
    assert_eq!(
        file.ca_directory(directory, directory),
        directory.join("ca")
    );
    assert_eq!(
        file.devtools.unwrap().log_location.as_deref(),
        Some(Path::new("logs"))
    );
    assert_eq!(
        file.proxy.entries[0].socket_path.as_deref(),
        Some(Path::new("flow.sock"))
    );
}

#[test]
fn only_an_omitted_mitm_section_receives_cli_policy_defaults() {
    let mut bare: RuntimePolicyFile = toml::from_str("schema_version = 1").unwrap();
    assert!(bare.mitm.is_none());
    bare.apply_cli_defaults();
    assert!(!bare.mitm.unwrap().tls_decryption.rules.is_empty());

    let mut empty: RuntimePolicyFile = toml::from_str("schema_version = 1\n[mitm]").unwrap();
    empty.apply_cli_defaults();
    assert!(empty.mitm.unwrap().tls_decryption.rules.is_empty());
}

#[test]
fn grok_build_defaults_select_inference_hosts_and_leave_login_alone() {
    let seeded: RuntimePolicyFile =
        toml::from_str(abyss_broker_config::runtime::CLI_DEFAULTS).unwrap();
    let mut omitted: RuntimePolicyFile = toml::from_str("schema_version = 1").unwrap();
    omitted.apply_cli_defaults();
    for policy in [seeded, omitted] {
        policy.validate().unwrap();
        assert!(
            policy
                .hooks
                .harness_usage
                .config
                .enabled_for_harness("grok-build")
        );
        let rules = policy.mitm.unwrap().tls_decryption.rules;
        let rule = rules
            .iter()
            .find(|rule| rule.id == "decrypt-grok-build")
            .unwrap();
        assert!(rule.enabled);
        assert_eq!(rule.action, TlsDecryptionAction::Intercept);
        assert_eq!(
            rule.destination_hosts,
            ["cli-chat-proxy.grok.com", "api.x.ai"]
        );
    }
}

#[test]
fn cli_harnesses_have_stable_ids_and_use_builtin_detectors_by_default() {
    let seeded: RuntimePolicyFile =
        toml::from_str(abyss_broker_config::runtime::CLI_DEFAULTS).unwrap();
    seeded.validate().unwrap();
    let config = &seeded.hooks.harness_usage.config;
    // Hosts persist these keys independently of the Rust variant names.
    for (harness, id) in [
        (BuiltInHarness::Crush, "crush"),
        (BuiltInHarness::GrokBuild, "grok-build"),
        (BuiltInHarness::KiroCli, "kiro-cli"),
        (BuiltInHarness::KimiCode, "kimi-code"),
        (BuiltInHarness::ClineCli, "cline-cli"),
        (BuiltInHarness::ContinueCli, "continue-cli"),
        (BuiltInHarness::Freebuff, "freebuff"),
        (BuiltInHarness::CopilotCli, "copilot-cli"),
        (BuiltInHarness::Goose, "goose"),
        (BuiltInHarness::Droid, "droid"),
        (BuiltInHarness::KilocodeCli, "kilocode-cli"),
        (BuiltInHarness::MimoCode, "mimo-code"),
        (BuiltInHarness::MuseCode, "muse-code"),
        (BuiltInHarness::Pi, "pi"),
        (BuiltInHarness::QwenCode, "qwen-code"),
        (BuiltInHarness::ZcodeCli, "zcode-cli"),
    ] {
        assert_eq!(harness.id(), id);
        assert!(config.enabled_for_harness(id), "{id}");
        assert!(config.harnesses[id].matchers.is_empty(), "{id}");
    }
}

#[test]
fn copilot_cli_defaults_select_copilot_api_hosts_and_leave_github_sign_in_alone() {
    let seeded: RuntimePolicyFile =
        toml::from_str(abyss_broker_config::runtime::CLI_DEFAULTS).unwrap();
    let mut omitted: RuntimePolicyFile = toml::from_str("schema_version = 1").unwrap();
    omitted.apply_cli_defaults();
    for policy in [seeded, omitted] {
        policy.validate().unwrap();
        assert!(
            policy
                .hooks
                .harness_usage
                .config
                .enabled_for_harness("copilot-cli")
        );
        let mut tls = policy.mitm.unwrap().tls_decryption;
        let hosts = [
            "api.githubcopilot.com",
            "api.individual.githubcopilot.com",
            "api.business.githubcopilot.com",
            "api.enterprise.githubcopilot.com",
        ];
        for host in hosts {
            assert_eq!(
                tls.decide(Some(host)).action(),
                TlsDecryptionAction::Intercept,
                "{host}"
            );
        }
        for host in [
            "github.com",
            "api.github.com",
            "api.githubcopilot.com.example",
        ] {
            assert_eq!(
                tls.decide(Some(host)).action(),
                TlsDecryptionAction::Passthrough,
                "{host}"
            );
        }
        let rule = tls
            .rules
            .iter_mut()
            .find(|rule| rule.id == "decrypt-github-copilot")
            .unwrap();
        assert_eq!(rule.destination_hosts, hosts);
        rule.enabled = false;
        for host in hosts {
            assert_eq!(
                tls.decide(Some(host)).action(),
                TlsDecryptionAction::Passthrough,
                "{host}"
            );
        }
    }
}

#[test]
fn droid_defaults_enable_observation_without_new_decryption_hosts() {
    let seeded: RuntimePolicyFile =
        toml::from_str(abyss_broker_config::runtime::CLI_DEFAULTS).unwrap();
    let mut omitted: RuntimePolicyFile = toml::from_str("schema_version = 1").unwrap();
    omitted.apply_cli_defaults();
    for policy in [seeded, omitted] {
        policy.validate().unwrap();
        assert!(
            policy
                .hooks
                .harness_usage
                .config
                .enabled_for_harness("droid")
        );
        // BYOK calls use the provider's own host, covered by existing rules.
        let rules = policy.mitm.unwrap().tls_decryption.rules;
        assert!(rules.iter().all(|rule| !rule.id.contains("droid")));
    }
}
