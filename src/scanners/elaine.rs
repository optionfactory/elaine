use crate::sandbox::TarballSandbox;
use crate::scanners::pathcollector::Pattern;
use crate::scanners::{CheckStatus, RepoStats, ScanContext, Scanner, ScannerKind};
use crate::schema::ElaineManifest;
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

/// The manifests the central manifests repository declares in its root files `elaine-<name>.yaml`, read once per scan.
/// No other repository is read for them.
#[derive(Default)]
pub struct CentralManifests {
    /// The repository holding them; `None` when there is none.
    pub repository: Option<String>,
    /// By repository name; `None` for a file that does not parse.
    pub manifests: BTreeMap<String, Option<ElaineManifest>>,
    /// The files naming no repository of the organization, sorted.
    pub orphans: Vec<String>,
}

impl CentralManifests {
    /// Only the files directly at the root count, named `elaine-<name>.yaml` (not `.yml`), `<name>` being exactly the
    /// name of the repository; links are not followed.
    pub fn load(repository: &str, tarball: &Path, repository_names: &HashSet<&str>) -> anyhow::Result<Self> {
        let sandbox = TarballSandbox::unpack(tarball)?;
        let mut manifests = BTreeMap::new();
        for entry in std::fs::read_dir(sandbox.path())? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name) = file_name
                .to_str()
                .and_then(|file_name| file_name.strip_prefix("elaine-")?.strip_suffix(".yaml"))
            else {
                continue;
            };
            if !entry.file_type()?.is_file() {
                continue;
            }
            let manifest = File::open(entry.path())
                .ok()
                .and_then(|f| serde_saphyr::from_reader::<_, ElaineManifest>(BufReader::new(f)).ok());
            manifests.insert(name.to_string(), manifest);
        }
        let orphans = manifests
            .keys()
            .filter(|name| !repository_names.contains(name.as_str()))
            .map(|name| format!("elaine-{name}.yaml"))
            .collect();
        Ok(Self {
            repository: Some(repository.to_string()),
            manifests,
            orphans,
        })
    }

    /// Whether a stored scan still shows what the central manifests declare now for its repository. It does not when a
    /// repository with its own manifest gets a central file too, nor, for the manifests repository itself, while a file
    /// names no repository: both are failed checks that only a new scan records.
    pub fn agree_with(&self, scan: &RepoStats) -> bool {
        if self.repository.as_deref() == Some(scan.name.as_str()) && !self.orphans.is_empty() {
            return false;
        }
        let central = self.manifests.get(&scan.name);
        match &scan.manifest {
            Some(stored) if scan.manifest_central => central.is_some_and(|now| now.as_ref() == Some(stored)),
            Some(_) | None => central.is_none(),
        }
    }
}

pub struct ElaineScanner;
impl Scanner for ElaineScanner {
    fn patterns(&self) -> Vec<(&'static str, Pattern)> {
        vec![("elaine_manifest", Pattern::ExactPath(PathBuf::from("elaine.yaml")))]
    }
    fn scan(&self, ctx: &ScanContext, stats: &mut RepoStats) -> anyhow::Result<()> {
        ctx.set_message(format!("[{}] Running elaine checks...", ctx.repo.name));
        let central_manifests = ctx.central_manifests;
        let central_repository = central_manifests.repository.as_deref().unwrap_or_default();
        if central_manifests.repository.as_deref() == Some(ctx.repo.name.as_str()) {
            if central_manifests.orphans.is_empty() {
                stats.record_check(ScannerKind::Elaine, "orphan-manifests", CheckStatus::Ok);
            } else {
                ctx.report_failure(
                    "elaine",
                    format!("Manifests of no repository of the organization: {}", central_manifests.orphans.join(", ")),
                );
                stats.record_check(ScannerKind::Elaine, "orphan-manifests", CheckStatus::Failed);
            }
        }
        let central_file = format!("elaine-{}.yaml", ctx.repo.name);
        let central = central_manifests.manifests.get(&ctx.repo.name);
        let Some(rel_path) = ctx.matches.get("elaine_manifest").and_then(|paths| paths.first()) else {
            match central {
                Some(Some(manifest)) => {
                    stats.manifest = Some(manifest.clone());
                    stats.manifest_central = true;
                    stats.record_check(ScannerKind::Elaine, "manifest", CheckStatus::Ok);
                }
                Some(None) => {
                    ctx.report_failure("elaine", format!("Failed to parse {central_file} of {central_repository}"));
                    stats.record_check(ScannerKind::Elaine, "manifest", CheckStatus::Failed);
                }
                None => {}
            }
            return Ok(());
        };
        let manifest = File::open(ctx.root.join(rel_path))
            .ok()
            .and_then(|f| serde_saphyr::from_reader::<_, ElaineManifest>(BufReader::new(f)).ok());
        match manifest {
            Some(manifest) => {
                stats.manifest = Some(manifest);
                stats.record_check(ScannerKind::Elaine, "manifest", CheckStatus::Ok);
            }
            None => {
                stats.manifest = None;
                ctx.report_failure("elaine", "Failed to parse elaine.yaml");
                stats.record_check(ScannerKind::Elaine, "manifest", CheckStatus::Failed);
            }
        }
        if central.is_some() {
            ctx.report_failure(
                "elaine",
                format!("{central_file} of {central_repository} is ignored: the repository has its own elaine.yaml"),
            );
            stats.record_check(ScannerKind::Elaine, "central-manifest", CheckStatus::Failed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::GithubRepository;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use tempfile::TempDir;

    fn scan(repo: &str, root: &Path, central_manifests: &CentralManifests) -> RepoStats {
        let repo = GithubRepository {
            name: repo.into(),
            ..Default::default()
        };
        let own = root.join("elaine.yaml");
        let matches = match own.exists() {
            true => HashMap::from([("elaine_manifest".to_string(), vec![PathBuf::from("elaine.yaml")])]),
            false => HashMap::new(),
        };
        let client = reqwest::Client::new();
        let ctx = ScanContext {
            repo: &repo,
            root,
            matches: &matches,
            pb: None,
            client: &client,
            logs_dir: None,
            central_manifests,
            opened_logs: RefCell::new(HashSet::new()),
        };
        let mut stats = RepoStats::new_from_github(&repo);
        ElaineScanner.scan(&ctx, &mut stats).unwrap();
        stats
    }

    #[test]
    fn a_repository_without_its_own_manifest_takes_the_central_one() {
        let manifests = TempDir::new().unwrap();
        std::fs::create_dir_all(manifests.path().join("manifests-main")).unwrap();
        std::fs::write(
            manifests.path().join("manifests-main/elaine-acme.yaml"),
            "schema_version: 1\nname: acme\nlifecycle: active\n",
        )
        .unwrap();
        std::fs::write(manifests.path().join("manifests-main/elaine.yaml"), "schema_version: 1\nname: manifests\n").unwrap();
        let tarball = manifests.path().join("manifests.tar.gz");
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(File::create(&tarball).unwrap(), flate2::Compression::fast()));
        archive.append_dir_all("manifests-main", manifests.path().join("manifests-main")).unwrap();
        archive.into_inner().unwrap().finish().unwrap();
        let central = CentralManifests::load("manifests", &tarball, &HashSet::from(["manifests", "acme"])).unwrap();
        assert_eq!(central.manifests.keys().collect::<Vec<_>>(), ["acme"]);

        let stats = scan("acme", TempDir::new().unwrap().path(), &central);

        assert_eq!(stats.manifest.map(|m| m.lifecycle), Some(Some(crate::schema::LifecycleType::Active)));
        assert!(stats.manifest_central);
        assert_eq!(stats.health[&ScannerKind::Elaine]["manifest"], CheckStatus::Ok);
    }

    #[test]
    fn the_own_manifest_wins_and_the_central_one_is_a_failed_check() {
        let root = TempDir::new().unwrap();
        std::fs::write(root.path().join("elaine.yaml"), "schema_version: 1\nname: own\n").unwrap();
        let central = CentralManifests {
            repository: Some("manifests".into()),
            manifests: BTreeMap::from([(
                "acme".to_string(),
                Some(serde_json::from_str(r#"{"schema_version":1,"name":"central"}"#).unwrap()),
            )]),
            orphans: Vec::new(),
        };

        let stats = scan("acme", root.path(), &central);

        assert_eq!(stats.manifest.map(|m| m.name), Some("own".to_string()));
        assert!(!stats.manifest_central);
        assert_eq!(stats.health[&ScannerKind::Elaine]["central-manifest"], CheckStatus::Failed);
    }
}
