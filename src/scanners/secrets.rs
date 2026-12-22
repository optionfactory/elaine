use crate::scanners::pathcollector::Pattern;
use crate::scanners::{RepoStats, ScanContext, Scanner};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The kinds of file with a secret inside that are looked for. Few on purpose: passwords in configuration files, say,
/// cannot be told from placeholders, and a list full of false alarms is not read.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum SecretKind {
    /// A private key that no passphrase protects.
    PrivateKey,
    /// A Terraform state with a password, a key or a token readable in it.
    TerraformState,
}

/// A file with a secret inside: where it is, never what it holds.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct SecretFile {
    pub kind: SecretKind,
    pub file: PathBuf,
}

/// The first [`SCAN_FORMAT`](super::SCAN_FORMAT) that looks for secrets: an earlier scan without any says nothing.
pub const SECRETS_SINCE: u32 = 6;

/// Larger files are left out: a repository holds archives and data sets, and all of it is read.
const MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Where a key is expected to be a throwaway one, for tests and local development.
const KEYS_EXPECTED_IN: [&str; 11] = [
    "src", "test", "tests", "testdata", "fixtures", "molecule", "local", "dev", "example", "examples", "docs",
];

pub struct SecretsScanner;
impl Scanner for SecretsScanner {
    fn patterns(&self) -> Vec<(&'static str, Pattern)> {
        vec![("all_files", Pattern::FileNamePattern(Box::new(|_| true)))]
    }

    fn scan(&self, ctx: &ScanContext, stats: &mut RepoStats) -> anyhow::Result<()> {
        if stats.is_out_of_scope() {
            return Ok(());
        }
        ctx.set_message(format!("[{}] Looking for committed secrets...", ctx.repo.name));
        let private_key = Regex::new(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----(?:\s|\\r|\\n)*([A-Za-z0-9+/]{32})").expect("valid regex");
        for path in ctx.matches.get("all_files").into_iter().flatten() {
            // a symbolic link could point outside the unpacked archive
            let Ok(meta) = ctx.root.join(path).symlink_metadata() else { continue };
            if !meta.file_type().is_file() || meta.len() > MAX_BYTES {
                continue;
            }
            let Ok(content) = std::fs::read(ctx.root.join(path)) else { continue };
            if let Some(kind) = secret_in(path, &String::from_utf8_lossy(&content), &private_key) {
                stats.committed_secrets.push(SecretFile { kind, file: path.clone() });
            }
        }
        stats.committed_secrets.sort_by(|a, b| a.file.cmp(&b.file));
        Ok(())
    }
}

fn secret_in(path: &Path, content: &str, private_key: &Regex) -> Option<SecretKind> {
    let is_state = path.file_name().is_some_and(|name| name.to_string_lossy().contains(".tfstate"));
    if is_state && serde_json::from_str::<Value>(content).is_ok_and(|state| holds_secret(&state)) {
        return Some(SecretKind::TerraformState);
    }
    let is_throwaway = path
        .parent()
        .is_some_and(|dir| dir.components().any(|c| KEYS_EXPECTED_IN.iter().any(|expected| c.as_os_str() == *expected)));
    let has_key = || private_key.captures_iter(content).any(|key| !is_openssh_encrypted(&key[1]));
    (!is_throwaway && has_key()).then_some(SecretKind::PrivateKey)
}

/// The other formats say it in the header, which then is not followed by the key; OpenSSH names the cipher at the
/// start of the key itself, `none` when there is no passphrase.
fn is_openssh_encrypted(start: &str) -> bool {
    const BEFORE_CIPHER: &[u8] = b"openssh-key-v1\0\0\0\0";
    let decoded = STANDARD.decode(start).unwrap_or_default();
    decoded.strip_prefix(BEFORE_CIPHER).is_some_and(|cipher| !cipher.starts_with(b"\x04none"))
}

/// An attribute, at any depth, that is named like a secret and has a value, or a sensitive output with one. An
/// encrypted state has none: OpenTofu's holds no attributes, one of sops has every value replaced (`ENC[...]`).
fn holds_secret(state: &Value) -> bool {
    const NAMES: [&str; 6] = ["password", "secret", "secret_key", "secret_string", "token", "private_key"];
    let is_readable = |value: &Value| value.as_str().is_some_and(|text| !text.is_empty() && !text.starts_with("ENC["));
    match state {
        Value::Object(fields) => {
            let is_sensitive_output = fields.get("sensitive") == Some(&Value::Bool(true)) && fields.get("value").is_some_and(is_readable);
            is_sensitive_output
                || fields.iter().any(|(name, value)| {
                    let name = name.trim_end_matches("_pem").trim_end_matches("_openssh");
                    let is_secret = NAMES
                        .iter()
                        .any(|secret| name.strip_suffix(secret).is_some_and(|rest| rest.is_empty() || rest.ends_with('_')));
                    (is_secret && is_readable(value)) || holds_secret(value)
                })
        }
        Value::Array(items) => items.iter().any(holds_secret),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Told apart by the header and the first characters: none of these is a key.
    fn found(path: &str, content: &str) -> Option<SecretKind> {
        let private_key = Regex::new(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----(?:\s|\\r|\\n)*([A-Za-z0-9+/]{32})").unwrap();
        secret_in(Path::new(path), content, &private_key)
    }

    #[test]
    fn a_private_key_counts_only_in_clear_and_where_none_is_expected() {
        let body = "A".repeat(64);
        let clear = format!("-----BEGIN PRIVATE KEY-----\n{body}\n");
        assert_eq!(found("ansible/files/server.key", &clear), Some(SecretKind::PrivateKey));
        assert_eq!(
            found("dump.sql", &format!(r"('key', '-----BEGIN RSA PRIVATE KEY-----\n{body}')")),
            Some(SecretKind::PrivateKey)
        );
        assert_eq!(found("app/src/main/resources/dev.pem", &clear), None);
        assert_eq!(found("local/server.key", &clear), None);
        assert_eq!(found("server.key", &clear.replace("PRIVATE", "ENCRYPTED PRIVATE")), None);
        assert_eq!(
            found(
                "server.key",
                &format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n{body}\n")
            ),
            None
        );
        assert_eq!(found("README.md", "it starts with -----BEGIN PRIVATE KEY----- and then the key"), None);
    }

    #[test]
    fn an_openssh_key_counts_only_without_a_passphrase() {
        let key = |cipher: &str| {
            let start = [b"openssh-key-v1\0\0\0\0", &[cipher.len() as u8][..], cipher.as_bytes(), &[0; 30]].concat();
            format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n", STANDARD.encode(start))
        };
        assert_eq!(found("deploy", &key("none")), Some(SecretKind::PrivateKey));
        assert_eq!(found("deploy", &key("aes256-ctr")), None);
    }

    #[test]
    fn a_terraform_state_counts_only_with_a_readable_secret() {
        let state = |attributes: Value| json!({ "version": 4, "resources": [{ "instances": [{ "attributes": attributes }] }] }).to_string();
        let found = |content: &str| found("terraform/dev/production.tfstate", content);
        assert_eq!(found(&state(json!({ "master_password": "x" }))), Some(SecretKind::TerraformState));
        assert_eq!(found(&state(json!({ "private_key_pem": "x" }))), Some(SecretKind::TerraformState));
        assert_eq!(
            found(&state(json!({ "bucket": "state", "password": null, "manage_master_user_password": true }))),
            None
        );
        assert_eq!(found(&state(json!({ "master_password": "ENC[AES256_GCM,data:x]" }))), None);
        assert_eq!(found(r#"{ "encrypted_data": "x", "encryption_version": "v0" }"#), None);
        assert_eq!(
            found(r#"{ "outputs": { "database": { "value": "x", "sensitive": true } } }"#),
            Some(SecretKind::TerraformState)
        );
    }
}
