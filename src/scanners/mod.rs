mod ansible;
pub mod collections;
mod docker;
mod elaine;
mod go;
mod legopfa;
mod maven;
mod npm;
mod osv;
pub mod pathcollector;
mod pinch;
pub mod recheck;
mod rust;
pub mod secrets;

use crate::deploys::Deploy;
use crate::github::{GithubRepository, LastCommit};
use crate::image_versions;
use crate::sandbox::TarballSandbox;
use crate::scanners::ansible::AnsibleScanner;
use crate::scanners::docker::DockerScanner;
pub use crate::scanners::elaine::CentralManifests;
use crate::scanners::elaine::ElaineScanner;
use crate::scanners::go::GoScanner;
use crate::scanners::legopfa::LegopfaScanner;
use crate::scanners::maven::MavenScanner;
use crate::scanners::npm::NpmScanner;
use crate::scanners::pathcollector::{PathCollector, Pattern};
use crate::scanners::pinch::PinchScanner;
use crate::scanners::rust::RustScanner;
use crate::scanners::secrets::{SecretFile, SecretsScanner};
use crate::schema::LifecycleType;
use indicatif::ProgressBar;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Vulnerability {
    pub project: String,
    pub artifact: String,
    pub version: String,
    pub vuln_id: String,
    pub trail: Vec<String>,
    /// Missing in the results of earlier releases and in the JSON anarchitect writes for Maven.
    #[serde(default)]
    pub scanner: Option<ScannerKind>,
    /// Only in what builds or tests the repository (a test or dev dependency, a build script's, a proc macro's), never
    /// in what it ships. False in the results of releases before 1.9, which did not tell.
    #[serde(default)]
    pub build_only: bool,
}

/// A dependency a scanner checked against OSV. Kept on the scanning machine only, so that a repository that did not
/// change can be checked again for new advisories without running its build tool.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct Dependency {
    /// OSV's name of the ecosystem: `Maven`, `npm`, `Go`, `crates.io`.
    pub ecosystem: String,
    pub project: String,
    pub artifact: String,
    pub version: String,
    #[serde(default)]
    pub trail: Vec<String>,
    #[serde(default)]
    pub build_only: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct OutdatedDependency {
    pub project: String,
    pub kind: String,
    pub artifact: String,
    pub current: String,
    /// Of the same major version for a container image: `current` itself when only `major` is newer.
    pub latest: String,
    /// The newest version with the same first two numbers, when the version has three. Told for the container images only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
    /// The newest version of a newer major version, of the image or of something else in its tag. Told for the container images only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub major: Option<String>,
    /// Images of the same publisher that differ only by higher numbers in the name (`debian13-postgres16` for
    /// `debian12-postgres16`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub successors: Vec<String>,
    /// Missing in the results of earlier releases, in the JSON anarchitect writes for Maven, and for the container
    /// images, compared after the scanners.
    #[serde(default)]
    pub scanner: Option<ScannerKind>,
}

impl OutdatedDependency {
    pub fn is_image(&self) -> bool {
        [image_versions::RUN, image_versions::BASE].contains(&self.kind.as_str())
    }

    pub fn is_collection(&self) -> bool {
        self.scanner == Some(ScannerKind::Ansible)
    }
}

/// An image a Dockerfile builds on. Not one the repository runs: its vulnerabilities are not looked for.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct BaseImage {
    /// The Dockerfile, relative to the repository.
    pub file: PathBuf,
    pub image: String,
}

/// Raised when the scanners change what they find: a repository scanned with an older format is scanned again even
/// when it did not change. 2: shipped or build only, Go modules compiled only. 3: forks with a manifest are scanned. 4: the pinned
/// Ansible collections. 5: the images of the compose files and the bases of the Dockerfiles. 6:
/// the committed secrets. 7: no crate that `cargo outdated` calls removed.
pub const SCAN_FORMAT: u32 = 7;

#[derive(Debug, Serialize, Deserialize)]
pub struct RepoStats {
    /// Missing, so 0, in the scans of releases before 1.9.
    #[serde(default)]
    pub scan_format: u32,
    pub name: String,
    pub html_url: String,
    pub created_at: String,
    pub updated_at: String,
    pub pushed_at: String,
    /// Missing in the scans of releases before 2.2, and for an empty repository.
    #[serde(default)]
    pub last_commit: Option<LastCommit>,
    pub archived: bool,
    pub fork: bool,
    pub disabled: bool,
    pub private: bool,
    pub description: Option<String>,
    //
    pub manifest: Option<crate::schema::ElaineManifest>,
    /// The manifest comes from the central manifests repository, not from an `elaine.yaml` of the repository. Missing,
    /// so false, in the scans of earlier releases.
    #[serde(default)]
    pub manifest_central: bool,
    //
    pub health: BTreeMap<ScannerKind, BTreeMap<String, CheckStatus>>,
    pub containers: Option<Vec<String>>,
    pub ansible_confs: Vec<PathBuf>,
    /// Missing, so empty, in the scans of earlier releases.
    #[serde(default)]
    pub ansible_collections: Vec<collections::PinnedCollection>,
    pub docker_files: Vec<PathBuf>,
    /// Missing, so empty, in the scans of earlier releases.
    #[serde(default)]
    pub base_images: Vec<BaseImage>,
    pub legopfa_confs: Vec<PathBuf>,
    //
    pub vulnerabilities: Option<Vec<Vulnerability>>,
    pub outdated_dependencies: Option<Vec<OutdatedDependency>>,
    /// The files with a secret inside. Missing, so empty, in the scans of earlier releases.
    #[serde(default)]
    pub committed_secrets: Vec<SecretFile>,
    /// The latest deploys, from the tags `sync` read. Missing, so empty, in the scans of earlier releases.
    #[serde(default)]
    pub deploys: Vec<Deploy>,
    /// What each scanner checked against OSV, when the check succeeded; saved apart, never pushed.
    #[serde(skip)]
    pub checked_dependencies: BTreeMap<ScannerKind, Vec<Dependency>>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum ScannerKind {
    Rust,
    Npm,
    Go,
    Maven,
    Pinch,
    Elaine,
    Ansible,
    Docker,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CheckStatus {
    Ok,
    Failed,
}

impl RepoStats {
    /// Initializes a baseline RepoStats object from GitHub metadata
    pub fn new_from_github(repo: &GithubRepository) -> Self {
        Self {
            scan_format: SCAN_FORMAT,
            name: repo.name.clone(),
            html_url: repo.html_url.clone(),
            created_at: repo.created_at.clone(),
            updated_at: repo.updated_at.clone(),
            pushed_at: repo.pushed_at.clone(),
            last_commit: repo.last_commit.clone(),
            archived: repo.archived,
            fork: repo.fork,
            disabled: repo.disabled,
            private: repo.private,
            description: repo.description.clone(),
            manifest: None,
            manifest_central: false,
            health: BTreeMap::new(),
            containers: None,
            ansible_confs: Vec::new(),
            ansible_collections: Vec::new(),
            docker_files: Vec::new(),
            base_images: Vec::new(),
            legopfa_confs: Vec::new(),
            vulnerabilities: None,
            outdated_dependencies: None,
            committed_secrets: Vec::new(),
            deploys: Vec::new(),
            checked_dependencies: BTreeMap::new(),
        }
    }

    /// When someone last worked on the default branch; the last push for a scan that does not say it.
    pub fn last_commit_at(&self) -> &str {
        self.last_commit.as_ref().map_or(&self.pushed_at, |c| &c.committed_at)
    }

    /// Whether the alert mails cover the repository: not archived, and not declared a prototype or at its end of life.
    /// A repository without a declared lifecycle is covered.
    pub fn is_alerted(&self) -> bool {
        let lifecycle = self.manifest.as_ref().and_then(|m| m.lifecycle);
        !self.archived && !matches!(lifecycle, Some(LifecycleType::Prototype | LifecycleType::EndOfLife))
    }

    /// A live fork without a manifest: nothing says the organization ships it.
    pub fn is_unclassified_fork(&self) -> bool {
        self.fork && !self.archived && self.manifest.is_none()
    }

    /// Whether the dependency and image scanners leave the repository out: archived, disabled, or a fork without a
    /// manifest. The manifest is known only once the elaine scanner ran.
    pub fn is_out_of_scope(&self) -> bool {
        self.archived || self.disabled || self.is_unclassified_fork()
    }

    pub fn record_check(&mut self, kind: ScannerKind, check: &str, status: CheckStatus) {
        self.health.entry(kind).or_default().insert(check.to_string(), status);
    }

    /// The known vulnerabilities of what the repository ships, and of what only builds or tests it; `None` when no
    /// scanner checked it.
    pub fn vulnerability_counts(&self) -> Option<(usize, usize)> {
        self.vulnerabilities.as_ref().map(|vulns| {
            let build_only = vulns.iter().filter(|v| v.build_only).count();
            (vulns.len() - build_only, build_only)
        })
    }

    pub fn checked_for_vulnerabilities(&mut self) {
        if self.vulnerabilities.is_none() {
            self.vulnerabilities = Some(Vec::new());
        }
    }

    pub fn add_checked_dependencies(&mut self, scanner: ScannerKind, deps: impl IntoIterator<Item = Dependency>) {
        self.checked_dependencies.entry(scanner).or_default().extend(deps);
    }

    pub fn add_vulnerabilities(&mut self, scanner: ScannerKind, vulns: Vec<Vulnerability>) {
        self.checked_for_vulnerabilities();
        if let Some(ref mut v) = self.vulnerabilities {
            v.extend(vulns.into_iter().map(|vuln| Vulnerability {
                scanner: Some(scanner),
                ..vuln
            }));
        }
    }

    pub fn checked_for_outdated_dependencies(&mut self) {
        if self.outdated_dependencies.is_none() {
            self.outdated_dependencies = Some(Vec::new());
        }
    }

    pub fn add_outdated_dependencies(&mut self, scanner: ScannerKind, deps: Vec<OutdatedDependency>) {
        self.checked_for_outdated_dependencies();
        if let Some(ref mut d) = self.outdated_dependencies {
            d.extend(deps.into_iter().map(|dep| OutdatedDependency { scanner: Some(scanner), ..dep }));
        }
    }

    pub fn checked_for_containers(&mut self) {
        if self.containers.is_none() {
            self.containers = Some(Vec::new());
        }
    }

    pub fn add_container(&mut self, container: String) {
        self.checked_for_containers();
        if let Some(ref mut deps) = self.containers {
            deps.push(container);
        }
    }

    pub fn add_containers(&mut self, mut containers: Vec<String>) {
        self.checked_for_containers();
        if let Some(ref mut d) = self.containers {
            d.append(&mut containers);
        }
    }
}

pub struct ScanContext<'a> {
    pub repo: &'a GithubRepository,
    pub root: &'a Path,
    pub matches: &'a HashMap<String, Vec<PathBuf>>,
    pub pb: Option<&'a ProgressBar>,
    pub client: &'a reqwest::Client,
    pub logs_dir: Option<&'a Path>,
    pub central_manifests: &'a CentralManifests,
    opened_logs: RefCell<HashSet<String>>,
}

impl<'a> ScanContext<'a> {
    pub fn set_message(&self, msg: String) {
        if let Some(p) = self.pb {
            p.set_message(msg);
        }
    }
    pub fn report_error(&self, msg: String) {
        if let Some(p) = self.pb {
            crate::progress::say(p, msg);
        }
    }

    /// Opens the scanner's log file, truncating it on first use in this scan
    /// and appending afterwards. Registers the scanner so later writes append.
    fn open_log(&self, scanner: &str) -> anyhow::Result<Option<std::fs::File>> {
        match self.logs_dir {
            Some(dir) => {
                std::fs::create_dir_all(dir)?;
                let path = dir.join(format!("{}.log", scanner));
                let first_for_scanner = self.opened_logs.borrow_mut().insert(scanner.to_string());
                let mut opts = std::fs::OpenOptions::new();
                opts.create(true)
                    .append(!first_for_scanner)
                    .write(first_for_scanner)
                    .truncate(first_for_scanner);
                Ok(Some(opts.open(&path)?))
            }
            None => Ok(None),
        }
    }

    /// Reports a scanner failure: appends a `! <msg>` note to the scanner's
    /// log file and prints `[<repo>] 🔥 <msg>` to the progress console.
    pub fn report_failure(&self, scanner: &str, msg: impl AsRef<str>) {
        let msg = msg.as_ref();
        if let Ok(Some(mut f)) = self.open_log(scanner) {
            let _ = writeln!(f, "! {}", msg);
        }
        self.report_error(format!("[{}] 🔥 {}", self.repo.name, msg));
    }

    /// Runs a command, streaming its stdout/stderr to `<logs_dir>/<scanner>.log`
    /// while it executes, and returning the captured output for parsing.
    /// Errors only on spawn/IO failure; a non-zero exit is reported via
    /// `CommandOutput::success`.
    pub fn run_logged(&self, scanner: &str, program: &str, args: &[&str], current_dir: &Path) -> anyhow::Result<CommandOutput> {
        let (mut log_file, log_enabled) = match self.open_log(scanner) {
            Ok(f) => (f, true),
            Err(_) => (None, false),
        };

        if log_enabled && let Some(f) = log_file.as_mut() {
            let _ = writeln!(f, "> {} {}", program, args.join(" "));
        }

        let mut child = match Command::new(program)
            .args(args)
            .current_dir(current_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                if let Some(f) = log_file.as_mut() {
                    let _ = writeln!(f, "[spawn error] {}: {}", program, e);
                }
                return Err(e.into());
            }
        };

        let stdout_pipe = child.stdout.take().expect("stdout piped");
        let stderr_pipe = child.stderr.take().expect("stderr piped");

        fn tee(mut pipe: impl Read, mut sink: Option<std::fs::File>) -> Vec<u8> {
            let mut captured = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some(f) = sink.as_mut() {
                            let _ = f.write_all(&chunk[..n]);
                        }
                        captured.extend_from_slice(&chunk[..n]);
                    }
                }
            }
            captured
        }

        let stderr_file = log_file.as_ref().and_then(|f| f.try_clone().ok());
        let stdout_file = log_file.as_ref().and_then(|f| f.try_clone().ok());
        let stderr_handle = std::thread::spawn(move || tee(stderr_pipe, stderr_file));
        let stdout_handle = std::thread::spawn(move || tee(stdout_pipe, stdout_file));

        let status = child.wait()?;
        let stdout = stdout_handle.join().unwrap_or_default();
        let stderr = stderr_handle.join().unwrap_or_default();

        if let Some(f) = log_file.as_mut() {
            let _ = writeln!(f, "[exit: {}]", status);
        }

        Ok(CommandOutput {
            success: status.success(),
            stdout,
            stderr,
        })
    }
}

/// Captured result of a command spawned via `ScanContext::run_logged`.
pub struct CommandOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The Trait implemented by all specific ecosystem/tool scanners
pub trait Scanner {
    /// Returns the patterns this scanner wants to collect during the filesystem pass
    fn patterns(&self) -> Vec<(&'static str, Pattern)>;
    /// Executes the scanner logic using the provided context, updating RepoStats
    fn scan(&self, ctx: &ScanContext, stats: &mut RepoStats) -> anyhow::Result<()>;
}

pub fn scan_repository(
    repo: &GithubRepository,
    tarball_path: &Path,
    central_manifests: &CentralManifests,
    pb: Option<ProgressBar>,
    logs_dir: Option<&Path>,
) -> anyhow::Result<RepoStats> {
    if let Some(ref p) = pb {
        p.set_message(format!("[{}] Unpacking archive...", repo.name));
    }
    let sandbox = TarballSandbox::unpack(tarball_path)?;
    let root = sandbox.path();

    if let Some(ref p) = pb {
        p.set_message(format!("[{}] Scanning filesystem...", repo.name));
    }

    // the elaine scanner first: whether the others skip a fork depends on the manifest it finds
    let scanners: Vec<Box<dyn Scanner>> = vec![
        Box::new(ElaineScanner),
        Box::new(PinchScanner),
        Box::new(DockerScanner),
        Box::new(MavenScanner),
        Box::new(RustScanner),
        Box::new(GoScanner),
        Box::new(NpmScanner),
        Box::new(AnsibleScanner),
        Box::new(LegopfaScanner),
        Box::new(SecretsScanner),
    ];

    let mut collector = PathCollector::new();
    for scanner in &scanners {
        for (key, pattern) in scanner.patterns() {
            collector = collector.register(key, pattern);
        }
    }

    let matches = collector.scan(root);
    let client = reqwest::Client::new();
    let mut stats = RepoStats::new_from_github(repo);
    let ctx = ScanContext {
        repo,
        root,
        matches: &matches,
        pb: pb.as_ref(),
        client: &client,
        logs_dir,
        central_manifests,
        opened_logs: RefCell::new(HashSet::new()),
    };
    for scanner in &scanners {
        scanner.scan(&ctx, &mut stats)?;
    }

    if let Some(ref p) = pb {
        p.set_message(format!("[{}] Finalizing...", repo.name));
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::GithubRepository;
    use tempfile::TempDir;

    #[test]
    fn a_vulnerability_carries_the_scanner_that_reported_it() {
        let anarchitect: Vec<Vulnerability> =
            serde_json::from_str(r#"[{"project": "core", "artifact": "jackson-databind", "version": "2.9.0", "vuln_id": "GHSA-1", "trail": []}]"#).unwrap();
        let mut stats = RepoStats::new_from_github(&GithubRepository::default());
        stats.add_vulnerabilities(ScannerKind::Maven, anarchitect);
        let scanners: Vec<_> = stats.vulnerabilities.unwrap().into_iter().map(|vuln| vuln.scanner).collect();
        assert_eq!(scanners, [Some(ScannerKind::Maven)]);
    }

    #[test]
    fn an_outdated_dependency_carries_the_scanner_that_reported_it() {
        let anarchitect: Vec<OutdatedDependency> =
            serde_json::from_str(r#"[{"project": "core", "kind": "dependency", "artifact": "jackson-databind", "current": "2.9.0", "latest": "2.21.0"}]"#)
                .unwrap();
        let mut stats = RepoStats::new_from_github(&GithubRepository::default());
        stats.add_outdated_dependencies(ScannerKind::Maven, anarchitect);
        let scanners: Vec<_> = stats.outdated_dependencies.unwrap().into_iter().map(|dep| dep.scanner).collect();
        assert_eq!(scanners, [Some(ScannerKind::Maven)]);
    }

    #[test]
    fn a_fork_is_scanned_only_with_a_manifest() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("patched-main")).unwrap();
        std::fs::write(dir.path().join("patched-main/Dockerfile"), "FROM debian:13\n").unwrap();
        let tarball = dir.path().join("patched.tar.gz");
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            std::fs::File::create(&tarball).unwrap(),
            flate2::Compression::fast(),
        ));
        archive.append_dir_all("patched-main", dir.path().join("patched-main")).unwrap();
        archive.into_inner().unwrap().finish().unwrap();
        let fork = GithubRepository {
            name: "patched".into(),
            fork: true,
            ..Default::default()
        };
        let central = CentralManifests {
            repository: Some("manifests".into()),
            manifests: BTreeMap::from([(
                "patched".to_string(),
                Some(serde_json::from_str(r#"{"schema_version":1,"name":"patched"}"#).unwrap()),
            )]),
            orphans: Vec::new(),
        };

        let unclassified = scan_repository(&fork, &tarball, &CentralManifests::default(), None, None).unwrap();
        let classified = scan_repository(&fork, &tarball, &central, None, None).unwrap();

        assert!(unclassified.docker_files.is_empty());
        assert_eq!(classified.docker_files, [PathBuf::from("Dockerfile")]);
    }

    #[test]
    fn run_logged_truncates_then_appends_with_command_headers() {
        let dir = TempDir::new().unwrap();
        let repo = GithubRepository::default();
        let matches = HashMap::new();
        let client = reqwest::Client::new();
        let ctx = ScanContext {
            repo: &repo,
            root: dir.path(),
            matches: &matches,
            pb: None,
            client: &client,
            logs_dir: Some(dir.path()),
            central_manifests: &CentralManifests::default(),
            opened_logs: RefCell::new(HashSet::new()),
        };

        let first = ctx.run_logged("echo-test", "sh", &["-c", "echo one"], dir.path()).unwrap();
        assert!(first.success);
        assert_eq!(String::from_utf8_lossy(&first.stdout).trim(), "one");

        let second = ctx.run_logged("echo-test", "sh", &["-c", "echo two"], dir.path()).unwrap();
        assert!(second.success);

        let log = std::fs::read_to_string(dir.path().join("echo-test.log")).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines[0], "> sh -c echo one", "first run must start with a > header and truncate prior content");
        assert!(log.contains("one"));
        assert!(log.contains("> sh -c echo two"), "second run must append with its own > header");
        assert!(log.contains("two"));
        assert!(log.contains("[exit:"));
        // Content from run one must survive the append of run two.
        let one_pos = log.find("one").unwrap();
        let two_pos = log.find("two").unwrap();
        assert!(one_pos < two_pos);
    }

    #[test]
    fn run_logged_streams_stderr_too() {
        let dir = TempDir::new().unwrap();
        let repo = GithubRepository::default();
        let matches = HashMap::new();
        let client = reqwest::Client::new();
        let ctx = ScanContext {
            repo: &repo,
            root: dir.path(),
            matches: &matches,
            pb: None,
            client: &client,
            logs_dir: Some(dir.path()),
            central_manifests: &CentralManifests::default(),
            opened_logs: RefCell::new(HashSet::new()),
        };
        let out = ctx.run_logged("err-test", "sh", &["-c", "echo oops 1>&2"], dir.path()).unwrap();
        assert!(out.success);
        assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "oops");
        let log = std::fs::read_to_string(dir.path().join("err-test.log")).unwrap();
        assert!(log.contains("oops"), "stderr must be teed into the log file");
    }
}
