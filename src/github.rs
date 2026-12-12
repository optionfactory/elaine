use crate::config::GithubAppConfig;
use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use serde::{Deserialize, Serialize};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GithubRepository {
    #[serde(default)]
    pub id: u64,
    pub name: String,
    pub html_url: String,
    pub default_branch: String,
    pub created_at: String,
    pub updated_at: String,
    pub pushed_at: String,
    pub archived: bool,
    pub fork: bool,
    pub disabled: bool,
    pub private: bool,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Clone)]
pub struct GithubClient {
    client: reqwest::Client,
    organization: String,
    token: String,
}

impl GithubClient {
    /// With `github_app` it signs in as the app; otherwise with `github_token`, the environment or `gh`.
    pub async fn connect(github_token: Option<String>, github_app: Option<&GithubAppConfig>, organization: String) -> Result<Self> {
        let client = reqwest::Client::new();
        let token = match (github_app, github_token) {
            (Some(_), Some(_)) => anyhow::bail!("'elaine.conf.json' has both 'github_token' and 'github_app': keep one"),
            (Some(app), None) => installation_token(&client, app, &organization)
                .await
                .context("Could not sign in as the GitHub App")?,
            (None, github_token) => {
                Self::get_token(github_token).context("Could not retrieve GitHub token from env (GITHUB_TOKEN/GH_TOKEN) or `gh auth token`")?
            }
        };
        Ok(Self { client, organization, token })
    }

    fn get_token(auth_token: Option<String>) -> Option<String> {
        if auth_token.is_some() {
            return auth_token;
        }
        if let Ok(t) = std::env::var("GITHUB_TOKEN").or_else(|_| std::env::var("GH_TOKEN"))
            && !t.trim().is_empty()
        {
            return Some(t.trim().to_string());
        }
        if let Ok(out) = Command::new("gh").args(["auth", "token"]).output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
        None
    }

    pub async fn fetch_org_repos_page(&self, page: usize) -> Result<Vec<GithubRepository>> {
        let url = format!("https://api.github.com/orgs/{}/repos?per_page=100&page={}&type=all", self.organization, page);
        let resp = self
            .client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
            .header(ACCEPT, "application/vnd.github+json")
            .header(USER_AGENT, "elaine")
            .send()
            .await?
            .error_for_status()?;
        Ok(resp.json().await?)
    }

    pub async fn download_tarball(&self, repo: &str, branch: &str) -> Result<reqwest::Response> {
        let url = format!("https://api.github.com/repos/{}/{}/tarball/{}", self.organization, repo, branch);
        let resp = self
            .client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
            .header(ACCEPT, "application/vnd.github+json")
            .header(USER_AGENT, "elaine")
            .send()
            .await?
            .error_for_status()?;

        Ok(resp)
    }
}

/// The token of the app's installation on the organization, which GitHub lets live for one hour: enough for a sync,
/// the only command that calls GitHub.
async fn installation_token(client: &reqwest::Client, app: &GithubAppConfig, organization: &str) -> Result<String> {
    let key_file = app.private_key_file.display();
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &fs::metadata(&app.private_key_file)
            .with_context(|| format!("Failed to read '{key_file}'"))?
            .permissions(),
    );
    if mode & 0o007 != 0 {
        anyhow::bail!(
            "'{key_file}' can be read by every user of this machine (mode {:o}): chmod o-rwx it",
            mode & 0o777
        );
    }
    let pem = fs::read_to_string(&app.private_key_file).with_context(|| format!("Failed to read '{key_file}'"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let jwt = app_jwt(app.app_id, &pem, now).with_context(|| format!("'{key_file}' is not the private key of a GitHub App"))?;
    let as_app = |request: reqwest::RequestBuilder| {
        request
            .header(AUTHORIZATION, format!("Bearer {jwt}"))
            .header(ACCEPT, "application/vnd.github+json")
            .header(USER_AGENT, "elaine")
    };

    #[derive(Deserialize)]
    struct Installation {
        id: u64,
    }
    let installation: Installation = as_app(client.get(format!("https://api.github.com/orgs/{organization}/installation")))
        .send()
        .await?
        .error_for_status()
        .with_context(|| format!("The app {} is not installed on '{organization}', or the key is not its own", app.app_id))?
        .json()
        .await?;

    #[derive(Deserialize)]
    struct AccessToken {
        token: String,
    }
    let access: AccessToken = as_app(client.post(format!("https://api.github.com/app/installations/{}/access_tokens", installation.id)))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(access.token)
}

/// What a GitHub App presents as itself: its id, signed with its key (RS256). GitHub accepts at most ten minutes of
/// life; issued a minute in the past for a clock that runs ahead.
fn app_jwt(app_id: u64, key_pem: &str, now: u64) -> Result<String> {
    let der = STANDARD
        .decode(key_pem.lines().filter(|line| !line.starts_with("-----")).collect::<String>())
        .context("not a PEM file")?;
    // GitHub hands out PKCS#1 keys (`BEGIN RSA PRIVATE KEY`); one converted with openssl is PKCS#8
    let key = if key_pem.contains("BEGIN RSA PRIVATE KEY") {
        aws_lc_rs::rsa::KeyPair::from_der(&der)
    } else {
        aws_lc_rs::rsa::KeyPair::from_pkcs8(&der)
    }
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let claims = serde_json::json!({ "iat": now - 60, "exp": now + 540, "iss": app_id.to_string() });
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut signature = vec![0; key.public_modulus_len()];
    key.sign(
        &aws_lc_rs::signature::RSA_PKCS1_SHA256,
        &aws_lc_rs::rand::SystemRandom::new(),
        signed.as_bytes(),
        &mut signature,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key made for this test, of no app.
    const KEY: &str = include_str!("github_app_test_key.pem");

    #[test]
    fn the_app_jwt_names_the_app_and_is_signed_with_its_key() {
        let jwt = app_jwt(42, KEY, 1_000_000).unwrap();
        let (signed, signature) = jwt.rsplit_once('.').unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(signed.split_once('.').unwrap().1).unwrap()).unwrap();
        assert_eq!(claims, serde_json::json!({ "iat": 999_940, "exp": 1_000_540, "iss": "42" }));

        let der = STANDARD
            .decode(KEY.lines().filter(|line| !line.starts_with("-----")).collect::<String>())
            .unwrap();
        let public = aws_lc_rs::rsa::KeyPair::from_der(&der).unwrap();
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
            aws_lc_rs::signature::KeyPair::public_key(&public).as_ref(),
        )
        .verify(signed.as_bytes(), &URL_SAFE_NO_PAD.decode(signature).unwrap())
        .unwrap();
    }

    #[test]
    fn a_file_that_is_not_a_key_is_refused() {
        assert!(app_jwt(42, "-----BEGIN RSA PRIVATE KEY-----\nbm90IGEga2V5\n-----END RSA PRIVATE KEY-----\n", 1_000_000).is_err());
    }
}
