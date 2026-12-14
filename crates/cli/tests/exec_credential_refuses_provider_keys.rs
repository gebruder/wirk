//! `wirken agents grant-exec-credential` refuses a credential the vault
//! binds to a model provider, and grants one bound only to a host.

#![cfg(not(windows))]

mod common;

use common::wirken;
use wirken_vault::{
    Binding, CredentialKind, CredentialStore, Destination, ProviderGrant, VaultSecret,
};

const PASSPHRASE: &str = "exec-credential-test-passphrase";

fn store(data: &std::path::Path, name: &str, destination: Destination) {
    let keychain = wirken_vault::probe_keychain(data, || PASSPHRASE.to_string());
    let store = CredentialStore::open(&data.join("vault.db"), keychain.as_ref()).unwrap();
    let mut binding = Binding::default();
    binding.grant(destination);
    store
        .store_bound(
            name,
            "test",
            &VaultSecret::new("not-a-real-key".into()),
            None,
            None,
            &binding,
            CredentialKind::Secret,
        )
        .unwrap();
}

fn grant(data: &std::path::Path, credential: &str, route: &std::path::Path) -> (bool, String) {
    let out = wirken(data)
        .env("WIRKEN_VAULT_PASSPHRASE", PASSPHRASE)
        .args([
            "agents",
            "grant-exec-credential",
            "a",
            credential,
            "--route",
        ])
        .arg(route)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn route(dir: &std::path::Path, host: &str, env: &str) -> std::path::PathBuf {
    let path = dir.join(format!("{env}.json"));
    std::fs::write(
        &path,
        serde_json::json!({
            "credential_env": env, "host": host, "header": "Authorization",
            "scheme": "Bearer", "base_url_env": format!("{env}_URL"),
            "paths": [{"from": "/", "to": "/"}]
        })
        .to_string(),
    )
    .unwrap();
    path
}

#[test]
fn a_provider_credential_is_never_granted_to_exec() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path();
    let agents =
        wirken_gateway::agent_config::AgentConfigStore::open(&data.join("agent_config.db"))
            .unwrap();
    agents
        .register(&wirken_gateway::agent_config::AgentConfig {
            id: "a".into(),
            name: "a".into(),
            provider: "ollama".into(),
            model: "m".into(),
            base_url: "http://127.0.0.1:9".into(),
            api_key_credential: String::new(),
            channels: Vec::new(),
            allowed_subagents: Default::default(),
            tools_enabled: None,
            preset: None,
            channel_egress: Default::default(),
            auth: Default::default(),
        })
        .unwrap();
    store(
        data,
        "anthropic-api-key",
        Destination::Provider(ProviderGrant {
            provider: "anthropic".into(),
            origin: "https://api.anthropic.com".into(),
        }),
    );
    store(
        data,
        "github-token",
        Destination::Host("api.github.com".into()),
    );

    let (ok, stderr) = grant(
        data,
        "anthropic-api-key",
        &route(data, "api.anthropic.com", "MODEL_KEY"),
    );
    assert!(!ok, "a provider credential was granted to exec");
    assert!(
        stderr.contains(
            "credential 'anthropic-api-key' is bound to provider 'anthropic'; a provider \
             credential is not granted to exec"
        ),
        "{stderr}"
    );
    assert_eq!(agents.exec_credentials("a").unwrap(), None);

    let (ok, stderr) = grant(
        data,
        "github-token",
        &route(data, "api.github.com", "GH_TOKEN"),
    );
    assert!(ok, "{stderr}");
    let stored = agents.exec_credentials("a").unwrap().unwrap();
    assert!(stored.contains("github-token"), "{stored}");
    assert!(!stored.contains("anthropic-api-key"), "{stored}");
}
