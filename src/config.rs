use serde::Deserialize;

/// The Google OAuth client the dashboard signs in with, like the `[login]` of optionfactory-posture.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct LoginConfig {
    pub client_id: String,
    pub client_secret: String,
    /// `https://<host>`, where Google sends the browser back after the login.
    pub public_url: String,
    /// Google Workspace domain: Google offers only its accounts (`hd`), and only its ID tokens are accepted. Required:
    /// without it any Google account would sign in.
    pub domain: String,
}

/// Where `elaine push` sends the scan results.
#[derive(Deserialize, Clone)]
pub struct RemoteConfig {
    /// Base URL of the `elaine serve` instance, e.g. `https://elaine.example.com`.
    pub url: String,
    /// Must match the server's `push_token`.
    pub token: String,
}

/// Where `serve` mails the vulnerabilities a push brings that the previous one did not have.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AlertsConfig {
    /// A relay that takes mail without credentials. STARTTLS is required, except on a loopback address.
    pub smtp_host: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    pub from: lettre::message::Mailbox,
    pub to: lettre::message::Mailbox,
}

fn default_smtp_port() -> u16 {
    587
}

/// A GitHub App installed on the organization, which `sync` signs in as in place of a personal token.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct GithubAppConfig {
    pub app_id: u64,
    /// The PEM GitHub generates for the app; refused when every user of the machine can read it.
    pub private_key_file: std::path::PathBuf,
}

/// The login `scan` uses on a container registry: on Docker Hub, an access token that only reads.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RegistryLogin {
    pub username: String,
    pub token: String,
}

/// Unknown fields are refused, so that a misspelled or renamed `login` cannot serve the dashboard without it.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub github_token: Option<String>,
    pub github_app: Option<GithubAppConfig>,
    pub organization: String,
    pub address: Option<String>,
    pub port: Option<u16>,
    #[serde(default = "default_data_dir")]
    pub data_dir: std::path::PathBuf,
    /// Without it, the dashboard is served to anyone who reaches it.
    pub login: Option<LoginConfig>,
    /// Token `serve` requires to accept pushed scan results; pushing is refused when absent.
    pub push_token: Option<String>,
    /// When set, `scan` pushes its results to this server, and `push` becomes available.
    pub remote: Option<RemoteConfig>,
    /// Without it, no mail.
    pub alerts: Option<AlertsConfig>,
    /// By registry as the image names write it, `docker.io` for Docker Hub. A registry without a login is asked
    /// anonymously: enough for its public images, within the rate limit it gives to an address.
    #[serde(default)]
    pub registries: std::collections::BTreeMap<String, RegistryLogin>,
    /// A repository of the organization whose root file `elaine-<name>.yaml` is the manifest of the repository `<name>`
    /// when that repository has no `elaine.yaml` of its own. No other repository is read for these files. Without it,
    /// `elaine-<organization>-manifests`, when there is such a repository.
    pub manifests_repository: Option<String>,
}

impl Config {
    /// `manifests_repository`, or `elaine-<organization>-manifests`.
    pub fn manifests_repository_name(&self) -> String {
        self.manifests_repository
            .clone()
            .unwrap_or_else(|| format!("elaine-{}-manifests", self.organization))
    }
}

fn default_data_dir() -> std::path::PathBuf {
    "data".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_defaults_to_data() {
        let config: Config = serde_json::from_str(r#"{ "organization": "acme" }"#).unwrap();
        assert_eq!(config.data_dir, std::path::PathBuf::from("data"));
    }

    #[test]
    fn the_manifests_repository_is_named_after_the_organization_unless_configured() {
        let default: Config = serde_json::from_str(r#"{ "organization": "acme" }"#).unwrap();
        let configured: Config = serde_json::from_str(r#"{ "organization": "acme", "manifests_repository": "manifests" }"#).unwrap();
        assert_eq!(default.manifests_repository_name(), "elaine-acme-manifests");
        assert_eq!(configured.manifests_repository_name(), "manifests");
    }
}
