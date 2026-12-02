//! Check the distinct defaults for a standalone broker and the CLI editing the same file.

use abyss_broker_config::{runtime::RuntimePolicyFile, startup::BrokerConfig};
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
