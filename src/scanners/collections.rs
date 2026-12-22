use crate::scanners::{CheckStatus, OutdatedDependency, RepoStats, ScannerKind};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// An Ansible collection a requirements file pins to a version.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PinnedCollection {
    /// The requirements file, relative to the repository.
    pub file: PathBuf,
    pub source: CollectionSource,
    pub version: String,
}

/// Where the versions of a collection are published.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum CollectionSource {
    /// `namespace.name` on Ansible Galaxy.
    Galaxy(String),
    /// Host and path of a git repository served over https, whose tags are the versions: `github.com/acme/collections`.
    Git(String),
}

impl CollectionSource {
    fn name(&self) -> &str {
        match self {
            CollectionSource::Galaxy(name) | CollectionSource::Git(name) => name,
        }
    }
}

/// The collections a requirements file (a mapping with a `collections` list, whatever its name) pins to a version.
/// Left out: a range, a branch or no version at all, which have no single version to compare, and the collections of
/// another Galaxy server, of an archive or a directory, or of git over another protocol than https. The collections of
/// one git repository share its tags: they are listed once.
pub fn pinned_collections(file: &Path, document: &Value) -> Vec<PinnedCollection> {
    let mut pinned = Vec::new();
    for entry in document.get("collections").and_then(Value::as_array).into_iter().flatten() {
        let text = |key: &str| entry.get(key).and_then(Value::as_str);
        let version = match entry.get("version") {
            Some(Value::String(version)) => version.trim_start_matches('=').trim().to_string(),
            Some(Value::Number(version)) => version.to_string(),
            _ => continue,
        };
        let source = match (text("type"), text("name"), text("source")) {
            (Some("git"), name, source) => [source, name].into_iter().flatten().find_map(git_repository).map(CollectionSource::Git),
            (None, Some(name), None) if name.starts_with("git+") => git_repository(name).map(CollectionSource::Git),
            (None | Some("galaxy"), Some(name), source) if is_galaxy_name(name) && source.is_none_or(|s| s.contains("://galaxy.ansible.com")) => {
                Some(CollectionSource::Galaxy(name.to_string()))
            }
            _ => None,
        };
        if let Some(source) = source
            && numbers(&version).is_some()
        {
            let collection = PinnedCollection {
                file: file.to_path_buf(),
                source,
                version,
            };
            if !pinned.contains(&collection) {
                pinned.push(collection);
            }
        }
    }
    pinned
}

/// Host and path only: credentials written in the URL must not reach the results.
fn git_repository(written: &str) -> Option<String> {
    let url = Url::parse(written.trim_start_matches("git+")).ok().filter(|url| url.scheme() == "https")?;
    let port = url.port().map(|port| format!(":{port}")).unwrap_or_default();
    let path = url.path().trim_end_matches('/').trim_end_matches(".git");
    Some(format!("{}{port}{path}", url.host_str()?))
}

fn is_galaxy_name(name: &str) -> bool {
    let is_identifier = |part: &str| !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    name.split_once('.')
        .is_some_and(|(namespace, collection)| is_identifier(namespace) && is_identifier(collection))
}

/// The numbers of a released version (`5.3.1`, `v5.3`), without trailing zeros so that `5.3` and `5.3.0` are the same:
/// `None` for a branch, a commit, a range or a pre-release.
fn numbers(version: &str) -> Option<Vec<u64>> {
    let mut numbers = version
        .strip_prefix('v')
        .unwrap_or(version)
        .split('.')
        .map(|number| number.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    while numbers.last() == Some(&0) {
        numbers.pop();
    }
    Some(numbers)
}

fn newest<'a>(versions: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    versions.filter(|version| numbers(version).is_some()).max_by_key(|version| numbers(version))
}

/// The newest version of each source, or why it is not known.
pub async fn latest_versions(http: &reqwest::Client, sources: BTreeSet<CollectionSource>) -> BTreeMap<CollectionSource, Result<String, String>> {
    let mut latest = BTreeMap::new();
    for source in sources {
        let version = match &source {
            CollectionSource::Galaxy(name) => latest_on_galaxy(http, name).await,
            CollectionSource::Git(repository) => latest_tag(repository).await,
        };
        let version = version.map_err(|e| format!("No latest version of the collection {}: {e:#}", source.name()));
        latest.insert(source, version);
    }
    latest
}

async fn latest_on_galaxy(http: &reqwest::Client, name: &str) -> anyhow::Result<String> {
    #[derive(Deserialize)]
    struct Collection {
        highest_version: HighestVersion,
    }
    #[derive(Deserialize)]
    struct HighestVersion {
        version: String,
    }
    let url = format!(
        "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/{}/",
        name.replace('.', "/")
    );
    let collection: Collection = http.get(url).send().await?.error_for_status()?.json().await?;
    Ok(collection.highest_version.version)
}

async fn latest_tag(repository: &str) -> anyhow::Result<String> {
    let listing = tokio::process::Command::new("git")
        .args(["ls-remote", "--tags", "--refs", "--"])
        .arg(format!("https://{repository}"))
        // a private repository fails instead of waiting for a password
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(30), listing).await??;
    if !out.status.success() {
        anyhow::bail!("git ls-remote: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let refs = String::from_utf8_lossy(&out.stdout);
    let tags = refs.lines().filter_map(|line| line.split_once("refs/tags/")).map(|(_, tag)| tag);
    newest(tags).map(str::to_string).ok_or_else(|| anyhow::anyhow!("no tag is a version"))
}

/// Replaces the outdated collections of the repository with the ones behind `latest`, and returns why some could not
/// be compared.
pub fn compare(repo: &mut RepoStats, latest: &BTreeMap<CollectionSource, Result<String, String>>) -> BTreeSet<String> {
    let mut outdated = Vec::new();
    let mut failures = BTreeSet::new();
    for collection in &repo.ansible_collections {
        match latest.get(&collection.source) {
            Some(Ok(latest)) if numbers(&collection.version) < numbers(latest) => outdated.push(OutdatedDependency {
                project: collection.file.display().to_string(),
                kind: "collection".to_string(),
                artifact: collection.source.name().to_string(),
                current: collection.version.clone(),
                latest: latest.clone(),
                ..Default::default()
            }),
            Some(Err(reason)) => {
                failures.insert(reason.clone());
            }
            Some(Ok(_)) | None => {}
        }
    }
    if let Some(known) = &mut repo.outdated_dependencies {
        known.retain(|dep| dep.scanner != Some(ScannerKind::Ansible));
    }
    repo.add_outdated_dependencies(ScannerKind::Ansible, outdated);
    let status = if failures.is_empty() { CheckStatus::Ok } else { CheckStatus::Failed };
    repo.record_check(ScannerKind::Ansible, "outdated", status);
    failures
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::GithubRepository;

    fn pinned(yaml: &str) -> Vec<(CollectionSource, String)> {
        let document = serde_saphyr::from_str::<Value>(yaml).expect("valid yaml fixture");
        pinned_collections(Path::new("requirements.yml"), &document)
            .into_iter()
            .map(|collection| (collection.source, collection.version))
            .collect()
    }

    #[test]
    fn a_git_repository_is_listed_once_without_its_credentials() {
        let found = pinned(
            r#"
collections:
  - name: https://user:secret@git.example.com/acme/collections.git#acme/docker
    type: git
    version: 2.0.1
  - name: https://git.example.com/acme/collections.git#acme/system
    type: git
    version: 2.0.1
  - name: acme.other
    source: https://git.example.com/acme/other
    type: git
    version: v1.2.0
"#,
        );
        assert_eq!(
            found,
            [
                (CollectionSource::Git("git.example.com/acme/collections".into()), "2.0.1".into()),
                (CollectionSource::Git("git.example.com/acme/other".into()), "v1.2.0".into()),
            ]
        );
    }

    #[test]
    fn only_what_is_pinned_to_a_released_version_can_be_compared() {
        let found = pinned(
            r#"
collections:
  - ansible.netcommon
  - name: ansible.posix
    version: 2.2.2
  - name: community.docker
  - name: community.general
    version: ">=10.0.0"
  - name: community.crypto
    source: https://galaxy.example.com
    version: 3.0.0
  - name: https://git.example.com/acme/collections.git
    type: git
    version: master
  - name: git@git.example.com:acme/collections.git
    type: git
    version: 1.0.0
"#,
        );
        assert_eq!(found, [(CollectionSource::Galaxy("ansible.posix".into()), "2.2.2".into())]);
    }

    #[test]
    fn versions_are_compared_by_number_and_pre_releases_left_out() {
        assert_eq!(newest(["4.0.9", "4.0.10", "5.0.0-rc1", "latest"].into_iter()), Some("4.0.10"));
        assert_eq!(numbers("v5.3"), numbers("5.3.0"));
    }

    #[test]
    fn the_outdated_collections_are_replaced_and_an_unknown_one_fails_the_check() {
        let known = CollectionSource::Git("git.example.com/acme/collections".into());
        let unreachable = CollectionSource::Galaxy("acme.gone".into());
        let collection = |file: &str, source: &CollectionSource, version: &str| PinnedCollection {
            file: file.into(),
            source: source.clone(),
            version: version.into(),
        };
        let mut repo = RepoStats::new_from_github(&GithubRepository::default());
        repo.ansible_collections = vec![
            collection("old/requirements.yml", &known, "5.0.0"),
            collection("new/requirements.yml", &known, "5.3.1"),
        ];
        let mut latest = BTreeMap::from([(known, Ok("5.3.1".to_string())), (unreachable.clone(), Err("timeout".to_string()))]);
        repo.add_outdated_dependencies(
            ScannerKind::Npm,
            vec![OutdatedDependency {
                artifact: "lodash".into(),
                ..Default::default()
            }],
        );

        assert!(compare(&mut repo, &latest).is_empty());
        assert!(compare(&mut repo, &latest).is_empty());

        let outdated: Vec<_> = repo
            .outdated_dependencies
            .iter()
            .flatten()
            .map(|dep| (dep.project.as_str(), dep.artifact.as_str(), dep.latest.as_str()))
            .collect();
        assert_eq!(
            outdated,
            [("", "lodash", ""), ("old/requirements.yml", "git.example.com/acme/collections", "5.3.1")]
        );
        assert_eq!(repo.health[&ScannerKind::Ansible]["outdated"], CheckStatus::Ok);

        latest.retain(|_, version| version.is_err());
        repo.ansible_collections = vec![collection("requirements.yml", &unreachable, "1.0.0")];
        assert_eq!(compare(&mut repo, &latest), BTreeSet::from(["timeout".to_string()]));
        assert_eq!(repo.health[&ScannerKind::Ansible]["outdated"], CheckStatus::Failed);
    }
}
