use crate::config::RegistryLogin;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

/// What the scan of a container image found, once per image whatever the number of repositories that run it.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum ImageScan {
    /// The vulnerabilities of the packages in the SBOM of the image that already have a fix.
    Scanned { vulnerabilities: Vec<ImageVulnerability> },
    /// The registry has no SBOM for the image; it is not pulled to make one.
    NoSbom,
    /// The registry answers that it has no such tag: running the image needs another one.
    NoTag,
    /// The registry, docker or grype failed.
    Failed { reason: String },
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ImageVulnerability {
    pub package: String,
    pub version: String,
    pub fixed_in: String,
    pub severity: Severity,
    pub vuln_id: String,
}

/// Grype's severities, from the least to the most severe.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Unknown,
    Negligible,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    fn from_grype(severity: &str) -> Self {
        match severity {
            "Critical" => Severity::Critical,
            "High" => Severity::High,
            "Medium" => Severity::Medium,
            "Low" => Severity::Low,
            "Negligible" => Severity::Negligible,
            _ => Severity::Unknown,
        }
    }
}

/// What the dashboard shows of an image: `status` is `vulnerable`, `clean`, `no-sbom`, `no-tag`, `failed`, or `unscanned` for an
/// image the last scan or push did not cover.
#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct ImageSummary {
    pub image: String,
    pub status: &'static str,
    pub fixable: usize,
    /// Fixable and high or critical.
    pub serious: usize,
    pub highest: Option<Severity>,
    pub reason: Option<String>,
}

impl ImageSummary {
    pub fn of(image: &str, scan: Option<&ImageScan>) -> Self {
        let mut summary = ImageSummary {
            image: image.to_string(),
            status: "unscanned",
            fixable: 0,
            serious: 0,
            highest: None,
            reason: None,
        };
        match scan {
            None => {}
            Some(ImageScan::NoSbom) => summary.status = "no-sbom",
            Some(ImageScan::NoTag) => summary.status = "no-tag",
            Some(ImageScan::Failed { reason }) => {
                summary.status = "failed";
                summary.reason = Some(reason.clone());
            }
            Some(ImageScan::Scanned { vulnerabilities }) => {
                summary.status = if vulnerabilities.is_empty() { "clean" } else { "vulnerable" };
                summary.fixable = vulnerabilities.len();
                summary.serious = vulnerabilities.iter().filter(|v| v.severity >= Severity::High).count();
                summary.highest = vulnerabilities.iter().map(|v| v.severity).max();
            }
        }
        summary
    }
}

/// The name of an image without its tag or digest: `optionfactory/debian13-nginx130:257` and `:258` are the same image
/// at two versions.
pub fn without_tag(image: &str) -> &str {
    let image = image.split_once('@').map_or(image, |(name, _)| name);
    match image.rsplit_once(':') {
        Some((name, tag)) if !tag.contains('/') => name,
        _ => image,
    }
}

const WORKERS: usize = 4;

fn update_grype_db() -> Result<(), String> {
    match Command::new("grype").args(["db", "update"]).output() {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => Err(format!("grype db update: {}", String::from_utf8_lossy(&out.stderr).trim())),
        Err(e) => Err(format!("grype: {e}")),
    }
}

/// `grype db status` checks the database against its checksum and says `Status: valid` when it holds.
fn grype_db_valid() -> bool {
    Command::new("grype")
        .args(["db", "status"])
        .output()
        .is_ok_and(|out| status_says_valid(&String::from_utf8_lossy(&out.stdout)))
}

fn status_says_valid(status: &str) -> bool {
    status
        .lines()
        .filter_map(|line| line.strip_prefix("Status:"))
        .any(|value| value.trim() == "valid")
}

pub const DOCKER_HUB: &str = "registry-1.docker.io";

/// The logins as a docker configuration directory, for `docker buildx` to inspect with them: `None` without logins,
/// and docker then reads the configuration of the user as usual. The directory goes away when dropped.
pub fn docker_config(logins: &BTreeMap<String, RegistryLogin>) -> std::io::Result<Option<tempfile::TempDir>> {
    if logins.is_empty() {
        return Ok(None);
    }
    let auths: BTreeMap<&str, serde_json::Value> = logins
        .iter()
        .map(|(registry, login)| {
            // the name docker itself keeps Docker Hub under
            let registry = if registry == "docker.io" {
                "https://index.docker.io/v1/"
            } else {
                registry.as_str()
            };
            (
                registry,
                serde_json::json!({ "auth": STANDARD.encode(format!("{}:{}", login.username, login.token)) }),
            )
        })
        .collect();
    let dir = tempfile::tempdir()?;
    let mut file = std::fs::OpenOptions::new();
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600).write(true).create_new(true);
    serde_json::to_writer(file.open(dir.path().join("config.json"))?, &serde_json::json!({ "auths": auths }))?;
    Ok(Some(dir))
}

/// Registry, repository and tag (or digest) of an image as docker reads its name: no registry means Docker Hub, and a
/// single name there is an official image under `library/`.
pub fn reference(image: &str) -> (String, String, String) {
    let (name, reference) = match image.split_once('@') {
        Some((name, digest)) => (name, digest.to_string()),
        None => {
            // a colon after the last slash starts the tag; one before it is the port of the registry
            let last = image.rfind('/').map_or(0, |slash| slash + 1);
            match image[last..].rfind(':') {
                Some(colon) => (&image[..last + colon], image[last + colon + 1..].to_string()),
                None => (image, "latest".to_string()),
            }
        }
    };
    let (registry, repository) = match name.split_once('/') {
        Some((first, rest)) if first.contains('.') || first.contains(':') || first == "localhost" => (first, rest.to_string()),
        Some(_) => ("docker.io", name.to_string()),
        None => ("docker.io", format!("library/{name}")),
    };
    let registry = match registry {
        "docker.io" | "index.docker.io" => DOCKER_HUB,
        other => other,
    };
    (registry.to_string(), repository, reference)
}

/// What each image's tag points to now, by a HEAD request on its manifest, which Docker Hub does not count against
/// its rate limit, with a token when the registry asks for one: of the login of that registry, anonymous without one.
/// An image pinned by digest needs no request; one whose registry refuses (a private one without a login, or none
/// reachable) is left out, and is inspected as before. `None` for a tag the registry says it does not have.
pub async fn current_digests(http: &reqwest::Client, images: &BTreeSet<String>, logins: &BTreeMap<String, RegistryLogin>) -> BTreeMap<String, Option<String>> {
    let mut digests = BTreeMap::new();
    for image in images {
        if let Some(digest) = current_digest(http, image, logins).await {
            digests.insert(image.clone(), digest);
        }
    }
    digests
}

async fn current_digest(http: &reqwest::Client, image: &str, logins: &BTreeMap<String, RegistryLogin>) -> Option<Option<String>> {
    let (registry, repository, reference) = reference(image);
    if reference.starts_with("sha256:") {
        return Some(Some(reference));
    }
    let url = format!("https://{registry}/v2/{repository}/manifests/{reference}");
    let accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, \
                  application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
    let response = registry_response(http, &registry, logins, || http.head(&url).header(reqwest::header::ACCEPT, accept))
        .await
        .ok()?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Some(None);
    }
    if !response.status().is_success() {
        return None;
    }
    let digest = response.headers().get("docker-content-digest")?.to_str().ok()?;
    Some(Some(digest.to_string()))
}

/// The answer to `request`, sent again with a token when the registry asks for one: of the login of that registry,
/// anonymous without one.
pub async fn registry_response(
    http: &reqwest::Client,
    registry: &str,
    logins: &BTreeMap<String, RegistryLogin>,
    request: impl Fn() -> reqwest::RequestBuilder,
) -> reqwest::Result<reqwest::Response> {
    let login = logins.get(if registry == DOCKER_HUB { "docker.io" } else { registry });
    let response = request().send().await?;
    if response.status() != reqwest::StatusCode::UNAUTHORIZED {
        return Ok(response);
    }
    let challenge = response
        .headers()
        .get(reqwest::header::WWW_AUTHENTICATE)
        .and_then(|header| header.to_str().ok());
    let Some(challenge) = challenge else { return Ok(response) };
    match registry_token(http, challenge, login).await {
        Some(token) => request().bearer_auth(token).send().await,
        None => Ok(response),
    }
}

/// The token a `Bearer realm="...",service="...",scope="..."` challenge asks for. Without a login it is anonymous:
/// enough for the public images, and Docker Hub does not count token requests either.
async fn registry_token(http: &reqwest::Client, challenge: &str, login: Option<&RegistryLogin>) -> Option<String> {
    let parameters: BTreeMap<&str, &str> = challenge
        .strip_prefix("Bearer ")?
        .split(',')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (key.trim(), value.trim().trim_matches('"')))
        .collect();
    let query: Vec<(&str, &str)> = ["service", "scope"]
        .into_iter()
        .filter_map(|key| parameters.get(key).map(|value| (key, *value)))
        .collect();
    #[derive(Deserialize)]
    struct Token {
        token: Option<String>,
        access_token: Option<String>,
    }
    let url = reqwest::Url::parse_with_params(parameters.get("realm")?, &query).ok()?;
    let request = match login {
        Some(login) => http.get(url).basic_auth(&login.username, Some(&login.token)),
        None => http.get(url),
    };
    let token: Token = request.send().await.ok()?.json().await.ok()?;
    token.token.or(token.access_token)
}

/// The SBOM of an image as last inspected, with the digest it belonged to: `spdx` is `None` when the registry had none.
#[derive(Serialize, Deserialize)]
struct CachedSbom {
    digest: Option<String>,
    spdx: Option<serde_json::Value>,
}

fn cached_sbom_path(cache_dir: &Path, image: &str) -> std::path::PathBuf {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, image.as_bytes());
    let name: String = digest.as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
    cache_dir.join(format!("{name}.json"))
}

/// Scans each image once: its SBOM from the registry, as `docker buildx imagetools inspect` gives it without pulling
/// the image (the `linux/amd64` one of a multi-platform image), then grype on that SBOM, keeping the vulnerabilities
/// that have a fix: the ones a newer image can remove. The SBOM is kept in `cache_dir` with the digest it belongs to,
/// and inspected again only when the image's digest in `digests` has changed: the registries, Docker Hub first, rate
/// limit the inspections, not the HEAD requests that give the digests. Grype runs every time, since new advisories hit
/// images that did not change.
pub fn scan_images(
    images: &BTreeSet<String>,
    digests: &BTreeMap<String, Option<String>>,
    docker_config: Option<&Path>,
    cache_dir: &Path,
    work_dir: &Path,
) -> BTreeMap<String, ImageScan> {
    if images.is_empty() {
        return BTreeMap::new();
    }
    // once here, so that the parallel runs below do not each try to update the same database
    let failure = match update_grype_db() {
        // a download cut short leaves a database whose checksum fails, and that `db update` thinks current
        Ok(()) if !grype_db_valid() => Command::new("grype")
            .args(["db", "delete"])
            .output()
            .map_err(|e| format!("grype: {e}"))
            .and_then(|_| update_grype_db())
            .err()
            .or_else(|| (!grype_db_valid()).then(|| "grype: the vulnerability database is still invalid after a new download".to_string())),
        Ok(()) => None,
        Err(reason) => Some(reason),
    };
    if let Some(reason) = failure {
        return images
            .iter()
            .map(|image| (image.clone(), ImageScan::Failed { reason: reason.clone() }))
            .collect();
    }
    let queue = Mutex::new(images.iter());
    let scans = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for _ in 0..WORKERS {
            scope.spawn(|| {
                while let Some(image) = queue.lock().unwrap_or_else(|e| e.into_inner()).next() {
                    let scan = match digests.get(image) {
                        Some(None) => ImageScan::NoTag,
                        digest => scan_image(image, digest.and_then(Option::as_deref), docker_config, cache_dir, work_dir)
                            .unwrap_or_else(|reason| ImageScan::Failed { reason }),
                    };
                    scans.lock().unwrap_or_else(|e| e.into_inner()).insert(image.clone(), scan);
                }
            });
        }
    });
    scans.into_inner().unwrap_or_else(|e| e.into_inner())
}

fn scan_image(image: &str, digest: Option<&str>, docker_config: Option<&Path>, cache_dir: &Path, work_dir: &Path) -> Result<ImageScan, String> {
    let cache_path = cached_sbom_path(cache_dir, image);
    let cached: Option<CachedSbom> = std::fs::read(&cache_path).ok().and_then(|json| serde_json::from_slice(&json).ok());
    let spdx = match cached {
        Some(cached) if digest.is_some() && cached.digest.as_deref() == digest => cached.spdx,
        cached => match inspect_sbom(image, docker_config) {
            Ok(spdx) => {
                let entry = CachedSbom {
                    digest: digest.map(str::to_string),
                    spdx,
                };
                let mut file = tempfile::Builder::new().tempfile_in(cache_dir).map_err(|e| e.to_string())?;
                serde_json::to_writer(&mut file, &entry).map_err(|e| e.to_string())?;
                file.persist(&cache_path).map_err(|e| e.to_string())?;
                entry.spdx
            }
            // rate limited: the last SBOM still tells which advisories hit the image, better than no scan at all
            Err(reason) if reason.contains("429") || reason.to_lowercase().contains("toomanyrequests") => match cached {
                Some(cached) => cached.spdx,
                None => return Err(reason),
            },
            Err(reason) => return Err(reason),
        },
    };
    let Some(spdx) = spdx else {
        return Ok(ImageScan::NoSbom);
    };
    let mut file = tempfile::Builder::new()
        .prefix("sbom")
        .suffix(".spdx.json")
        .tempfile_in(work_dir)
        .map_err(|e| e.to_string())?;
    serde_json::to_writer(&mut file, &spdx).map_err(|e| e.to_string())?;
    let matched = Command::new("grype")
        .arg(format!("sbom:{}", file.path().display()))
        .args(["--only-fixed", "-o", "json"])
        .env("GRYPE_DB_AUTO_UPDATE", "false")
        .env("GRYPE_CHECK_FOR_APP_UPDATE", "false")
        .output()
        .map_err(|e| format!("grype: {e}"))?;
    if !matched.status.success() {
        return Err(format!("grype: {}", String::from_utf8_lossy(&matched.stderr).trim()));
    }
    let report: GrypeReport = serde_json::from_slice(&matched.stdout).map_err(|e| format!("grype output: {e}"))?;
    Ok(ImageScan::Scanned {
        vulnerabilities: fixable(report),
    })
}

/// The SPDX SBOM the registry publishes for the image, `None` when it publishes none.
fn inspect_sbom(image: &str, docker_config: Option<&Path>) -> Result<Option<serde_json::Value>, String> {
    let mut docker = Command::new("docker");
    if let Some(docker_config) = docker_config {
        docker.env("DOCKER_CONFIG", docker_config);
    }
    let inspected = docker
        .args(["buildx", "imagetools", "inspect", image, "--format", "{{ json .SBOM }}"])
        .output()
        .map_err(|e| format!("docker: {e}"))?;
    if !inspected.status.success() {
        return Err(String::from_utf8_lossy(&inspected.stderr).trim().to_string());
    }
    let mut sboms: serde_json::Value = serde_json::from_slice(&inspected.stdout).map_err(|e| format!("SBOM of {image}: {e}"))?;
    let spdx = match sboms.get_mut("SPDX") {
        Some(spdx) => Some(spdx.take()),
        None => sboms
            .get_mut("linux/amd64")
            .and_then(|platform| platform.get_mut("SPDX"))
            .map(serde_json::Value::take),
    };
    Ok(spdx)
}

#[derive(Deserialize)]
struct GrypeReport {
    matches: Vec<GrypeMatch>,
}

#[derive(Deserialize)]
struct GrypeMatch {
    vulnerability: GrypeVulnerability,
    artifact: GrypeArtifact,
}

#[derive(Deserialize)]
struct GrypeVulnerability {
    id: String,
    severity: String,
    fix: GrypeFix,
}

#[derive(Deserialize)]
struct GrypeFix {
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct GrypeArtifact {
    name: String,
    version: String,
}

/// One entry per package, version and advisory (grype can match the same one more than once), the most severe first.
fn fixable(report: GrypeReport) -> Vec<ImageVulnerability> {
    let mut seen = BTreeSet::new();
    let mut vulnerabilities: Vec<ImageVulnerability> = report
        .matches
        .into_iter()
        .filter(|m| !m.vulnerability.fix.versions.is_empty())
        .filter(|m| seen.insert((m.artifact.name.clone(), m.artifact.version.clone(), m.vulnerability.id.clone())))
        .map(|m| ImageVulnerability {
            package: m.artifact.name,
            version: m.artifact.version,
            fixed_in: m.vulnerability.fix.versions.join(", "),
            severity: Severity::from_grype(&m.vulnerability.severity),
            vuln_id: m.vulnerability.id,
        })
        .collect();
    vulnerabilities.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.package.cmp(&b.package)));
    vulnerabilities
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_logins_become_a_docker_configuration_only_its_user_reads() {
        assert!(docker_config(&BTreeMap::new()).unwrap().is_none());

        let login = |username: &str| RegistryLogin {
            username: username.into(),
            token: "s3cret".into(),
        };
        let logins = BTreeMap::from([("docker.io".to_string(), login("acme")), ("ghcr.io".to_string(), login("bot"))]);
        let dir = docker_config(&logins).unwrap().unwrap();
        let file = dir.path().join("config.json");
        let config: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(config["auths"]["https://index.docker.io/v1/"]["auth"], STANDARD.encode("acme:s3cret"));
        assert_eq!(config["auths"]["ghcr.io"]["auth"], STANDARD.encode("bot:s3cret"));
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&file).unwrap().permissions()) & 0o777,
            0o600
        );
    }

    #[test]
    fn only_a_valid_status_counts() {
        let status = |value: &str| format!("Path:      /x/vulnerability.db\nSchema:    v6.1.10\nStatus:    {value}\n");
        assert!(status_says_valid(&status("valid")));
        assert!(!status_says_valid(&status("invalid")));
        assert!(!status_says_valid(""));
    }

    #[test]
    fn image_names_read_as_docker_reads_them() {
        let read = |image: &str| {
            let (registry, repository, reference) = reference(image);
            format!("{registry} {repository} {reference}")
        };
        assert_eq!(read("nginx"), "registry-1.docker.io library/nginx latest");
        assert_eq!(read("bitnami/redis:7.2"), "registry-1.docker.io bitnami/redis 7.2");
        assert_eq!(read("ghcr.io/owner/app:1.0"), "ghcr.io owner/app 1.0");
        assert_eq!(read("localhost:5000/app"), "localhost:5000 app latest");
        assert_eq!(read("mongo@sha256:abc"), "registry-1.docker.io library/mongo sha256:abc");
    }

    #[test]
    fn the_tag_and_the_digest_are_not_part_of_the_image() {
        let names = [
            "optionfactory/debian13-nginx130:257",
            "localhost:5000/tool",
            "postgres@sha256:abc",
            "axllent/mailpit",
        ]
        .map(without_tag);
        assert_eq!(names, ["optionfactory/debian13-nginx130", "localhost:5000/tool", "postgres", "axllent/mailpit"]);
    }

    #[test]
    fn grype_matches_become_one_fixable_entry_each_most_severe_first() {
        let report: GrypeReport = serde_json::from_value(serde_json::json!({ "matches": [
            { "vulnerability": { "id": "CVE-1", "severity": "Medium", "fix": { "versions": ["1.1"] } }, "artifact": { "name": "zlib1g", "version": "1.0" } },
            { "vulnerability": { "id": "CVE-2", "severity": "High", "fix": { "versions": ["3.1"] } }, "artifact": { "name": "openssl", "version": "3.0" } },
            { "vulnerability": { "id": "CVE-2", "severity": "High", "fix": { "versions": ["3.1"] } }, "artifact": { "name": "openssl", "version": "3.0" } },
            { "vulnerability": { "id": "CVE-3", "severity": "Critical", "fix": { "versions": [] } }, "artifact": { "name": "glibc", "version": "2.41" } }
        ]}))
        .unwrap();
        let found: Vec<_> = fixable(report).into_iter().map(|v| (v.vuln_id, v.severity)).collect();
        assert_eq!(found, [("CVE-2".to_string(), Severity::High), ("CVE-1".to_string(), Severity::Medium)]);
    }
}
