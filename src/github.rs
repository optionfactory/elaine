use crate::config::GithubAppConfig;
use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long `send` waits before each new try.
const RETRY_WAITS: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(5)];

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
    /// Not in the list of repositories: `sync` adds it. Missing in the metadata of earlier releases, and for an empty
    /// repository.
    #[serde(default)]
    pub last_commit: Option<LastCommit>,
}

/// The last commit of the default branch. It tells whether the content changed, which `pushed_at` does not: a pushed
/// tag, as every deploy leaves, moves that too.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LastCommit {
    pub oid: String,
    #[serde(alias = "committedDate")]
    pub committed_at: String,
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
        let request = self
            .client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
            .header(ACCEPT, "application/vnd.github+json")
            .header(USER_AGENT, "elaine");
        Ok(send(request, &RETRY_WAITS).await?.json().await?)
    }

    /// The `data` of the answer. Every query has the organization as its variable `$organization`.
    pub async fn graphql(&self, query: &str, mut variables: serde_json::Value) -> Result<serde_json::Value> {
        variables["organization"] = self.organization.as_str().into();
        let request = self
            .client
            .post("https://api.github.com/graphql")
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
            .header(USER_AGENT, "elaine")
            .json(&serde_json::json!({ "query": query, "variables": variables }));
        data_of(send(request, &RETRY_WAITS).await?.json().await?)
    }

    /// By repository name.
    pub async fn fetch_last_commits(&self) -> Result<BTreeMap<String, LastCommit>> {
        const QUERY: &str = "query($organization: String!, $cursor: String) {
            organization(login: $organization) {
                repositories(first: 100, after: $cursor) {
                    pageInfo { hasNextPage endCursor }
                    nodes { name defaultBranchRef { target { ... on Commit { oid committedDate } } } }
                }
            }
        }";
        let mut commits = BTreeMap::new();
        let mut cursor = None;
        loop {
            let page = last_commits_page(self.graphql(QUERY, serde_json::json!({ "cursor": cursor })).await?)?;
            commits.extend(page.commits);
            if page.next_cursor.is_none() {
                return Ok(commits);
            }
            cursor = page.next_cursor;
        }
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

struct LastCommitsPage {
    commits: BTreeMap<String, LastCommit>,
    next_cursor: Option<String>,
}

/// GitHub now and then answers a request it would accept with a 5xx: that one is sent again, after each of `waits`.
async fn send(request: reqwest::RequestBuilder, waits: &[Duration]) -> Result<reqwest::Response> {
    for wait in waits {
        let response = request.try_clone().context("The request cannot be sent twice")?.send().await?;
        if !response.status().is_server_error() {
            return Ok(response.error_for_status()?);
        }
        tokio::time::sleep(*wait).await;
    }
    Ok(request.send().await?.error_for_status()?)
}

/// GitHub answers a query it refuses with 200 and `errors`.
fn data_of(mut answer: serde_json::Value) -> Result<serde_json::Value> {
    if let Some(errors) = answer.get("errors") {
        anyhow::bail!("GitHub refused the query: {errors}");
    }
    Ok(answer["data"].take())
}

fn last_commits_page(mut data: serde_json::Value) -> Result<LastCommitsPage> {
    let repositories = &mut data["organization"]["repositories"];
    let next_cursor = match repositories["pageInfo"]["hasNextPage"].as_bool() {
        Some(true) => Some(
            repositories["pageInfo"]["endCursor"]
                .as_str()
                .context("a page of last commits without its cursor")?
                .to_string(),
        ),
        Some(false) => None,
        None => anyhow::bail!("GitHub answered the query of the last commits without repositories"),
    };

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Repository {
        name: String,
        default_branch_ref: Option<Branch>,
    }
    #[derive(Deserialize)]
    struct Branch {
        target: LastCommit,
    }
    let nodes: Vec<Repository> = serde_json::from_value(repositories["nodes"].take())?;
    let commits = nodes.into_iter().filter_map(|r| Some((r.name, r.default_branch_ref?.target))).collect();
    Ok(LastCommitsPage { commits, next_cursor })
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

    #[test]
    fn a_page_of_last_commits_leaves_out_the_empty_repositories() {
        let page = last_commits_page(serde_json::json!({ "organization": { "repositories": {
            "pageInfo": { "hasNextPage": true, "endCursor": "abc" },
            "nodes": [
                { "name": "acme", "defaultBranchRef": { "target": { "oid": "505212", "committedDate": "2024-01-02T00:00:00Z" } } },
                { "name": "empty", "defaultBranchRef": null },
            ],
        }}}))
        .unwrap();
        assert_eq!(page.next_cursor.as_deref(), Some("abc"));
        let commit = LastCommit {
            oid: "505212".into(),
            committed_at: "2024-01-02T00:00:00Z".into(),
        };
        assert_eq!(page.commits, BTreeMap::from([("acme".to_string(), commit)]));
    }

    #[tokio::test]
    async fn only_a_server_error_is_tried_again() {
        use axum::http::StatusCode;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static REQUESTS: AtomicUsize = AtomicUsize::new(0);
        let app = axum::Router::new()
            .route(
                "/fails-once",
                axum::routing::post(|| async {
                    match REQUESTS.fetch_add(1, Ordering::SeqCst) {
                        0 => StatusCode::BAD_GATEWAY,
                        _ => StatusCode::OK,
                    }
                }),
            )
            .route(
                "/refused",
                axum::routing::post(|| async {
                    REQUESTS.fetch_add(1, Ordering::SeqCst);
                    StatusCode::UNAUTHORIZED
                }),
            )
            .route("/down", axum::routing::post(|| async { StatusCode::BAD_GATEWAY }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let post = |path: &str| send(reqwest::Client::new().post(format!("http://{address}{path}")), &[Duration::ZERO; 2]);

        assert!(post("/fails-once").await.is_ok());
        assert_eq!(REQUESTS.swap(0, Ordering::SeqCst), 2);
        assert!(post("/refused").await.is_err());
        assert_eq!(REQUESTS.load(Ordering::SeqCst), 1);
        assert!(post("/down").await.is_err());
    }

    #[test]
    fn a_refused_query_is_an_error_even_when_it_comes_with_data() {
        let refused = serde_json::json!({ "data": { "organization": null }, "errors": [{ "message": "Resource not accessible" }] });
        assert!(data_of(refused).is_err());
    }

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
