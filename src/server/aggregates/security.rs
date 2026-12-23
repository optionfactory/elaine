use super::{RepoRef, manifest_meta, tier_weight};
use crate::image_versions;
use crate::images::{ImageScan, ImageSummary, ImageVulnerability};
use crate::scanners::secrets::SecretFile;
use crate::scanners::{CheckStatus, OutdatedDependency, RepoStats, ScannerKind};
use crate::schema::{ElaineManifest, ExposureType, LifecycleType, ProjectType, ServiceTier};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Security {
    /// One row per (repository, scanner) pair with failed checks.
    pub failures: Vec<FailureRow>,
    /// Live repositories with a file that has a secret inside, the most critical tier first.
    pub secrets: Vec<SecretsRow>,
    /// Live repositories with known vulnerabilities, sorted by those in what they ship.
    pub vulns: Vec<VulnsRow>,
    /// The images with a newer version that live repositories run or build on, sorted by affected repositories.
    pub outdated_images: Vec<OutdatedImageRow>,
    /// The same for the pinned Ansible collections.
    pub outdated_collections: Vec<OutdatedCollectionRow>,
    /// Live repositories with outdated libraries (neither images nor collections), sorted by count.
    pub outdated: Vec<OutdatedRow>,
    /// Outdated libraries aggregated across the organization, sorted by affected repositories.
    pub artifacts: Vec<ArtifactRow>,
    /// The container images live repositories run, the most serious first; apart from `vulns`, which are the
    /// dependencies' own.
    pub images: Vec<ImageRow>,
    pub risk: Risk,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageRow {
    #[serde(flatten)]
    pub summary: ImageSummary,
    /// The live repositories that run it.
    pub repos: Vec<RepoRef>,
    pub vulnerabilities: Vec<ImageVulnerability>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FailureRow {
    pub name: String,
    pub html_url: String,
    pub tier: Option<ServiceTier>,
    pub manifest: bool,
    pub unclassified_fork: bool,
    pub scanner: ScannerKind,
    pub checks: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretsRow {
    pub name: String,
    pub html_url: String,
    pub tier: Option<ServiceTier>,
    pub files: Vec<SecretFile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VulnsRow {
    pub name: String,
    pub html_url: String,
    /// In what the repository ships.
    pub vulns: usize,
    /// Only in what builds or tests it.
    pub build_only: usize,
    pub manifest: bool,
    #[serde(rename = "type")]
    pub project_type: Option<ProjectType>,
    pub tier: Option<ServiceTier>,
    pub lifecycle: Option<LifecycleType>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutdatedImageRow {
    pub image: String,
    pub current: String,
    pub patch: Option<String>,
    /// The newest of the same major version, when `patch` is not that one already.
    pub minor: Option<String>,
    pub major: Option<String>,
    pub successors: Vec<String>,
    /// Only the base of Dockerfiles: no repository runs it as it is.
    pub base_only: bool,
    pub repos: Vec<RepoRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutdatedCollectionRow {
    pub collection: String,
    pub current: String,
    pub latest: String,
    pub repos: Vec<RepoRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutdatedRow {
    pub name: String,
    pub html_url: String,
    pub outdated: usize,
    pub manifest: bool,
    #[serde(rename = "type")]
    pub project_type: Option<ProjectType>,
    pub tier: Option<ServiceTier>,
    pub lifecycle: Option<LifecycleType>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactRow {
    pub artifact: String,
    /// Which stack it is a library of.
    pub scanner: Option<ScannerKind>,
    pub repos: usize,
    pub latest: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Risk {
    pub exposures: Vec<&'static str>,
    pub rows: Vec<RiskMatrixRow>,
    /// Every live repository but the unclassified forks, sorted by score (full list; top-N slicing is presentation),
    /// so that each matrix cell can list its own.
    pub worst: Vec<WorstRow>,
    /// Live forks without a manifest: never scanned, so left out of the matrix and the ranking.
    pub unclassified_forks: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RiskMatrixRow {
    pub tier: ServiceTier,
    pub cells: Vec<RiskCell>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RiskCell {
    pub repos: usize,
    /// In what the repositories ship.
    pub vulns: usize,
    pub score: u32,
    pub level: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorstRow {
    pub name: String,
    pub html_url: String,
    /// Without a manifest, tier and exposure are the defaults: tier4, unknown.
    pub manifest: bool,
    pub tier: ServiceTier,
    pub exposure: &'static str,
    #[serde(rename = "type")]
    pub project_type: Option<ProjectType>,
    pub lifecycle: Option<LifecycleType>,
    /// In what the repository ships.
    pub vulns: usize,
    pub outdated: usize,
    /// Fixable high and critical vulnerabilities of the images it runs: shown, not part of the ranking.
    pub image_vulns: usize,
}

/// Network exposure classification, from most to least permissive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Exposure {
    Internet,
    RestrictedVpn,
    RestrictedIp,
    RestrictedGeoIp,
    RestrictedPam,
    Local,
    NoneExposed,
    Unknown,
}

impl Exposure {
    /// The widest ingress of the environments of a repository; without a manifest, unknown.
    pub(crate) fn of(p: &RepoStats) -> Self {
        p.manifest.as_ref().map(Exposure::from_manifest).unwrap_or(Exposure::Unknown)
    }

    /// Reachable from beyond the organization's own network, even through a restriction: with tier 1 or 2, what to
    /// look at first.
    pub(crate) fn reaches_outside(self) -> bool {
        matches!(
            self,
            Exposure::Internet | Exposure::RestrictedVpn | Exposure::RestrictedIp | Exposure::RestrictedGeoIp | Exposure::RestrictedPam
        )
    }

    /// Lower = more permissive; the most permissive ingress across environments wins.
    pub(crate) fn priority(self) -> u32 {
        match self {
            Exposure::Internet => 0,
            Exposure::RestrictedVpn => 1,
            Exposure::RestrictedIp | Exposure::RestrictedGeoIp => 2,
            Exposure::RestrictedPam => 3,
            Exposure::Local => 4,
            Exposure::NoneExposed => 5,
            Exposure::Unknown => 6,
        }
    }

    fn weight(self) -> u32 {
        match self {
            Exposure::Internet => 4,
            Exposure::RestrictedVpn | Exposure::RestrictedIp | Exposure::RestrictedGeoIp => 3,
            Exposure::RestrictedPam => 2,
            Exposure::Local => 1,
            Exposure::NoneExposed => 0,
            Exposure::Unknown => 2,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Exposure::Internet => "internet",
            Exposure::RestrictedVpn => "restricted-vpn",
            Exposure::RestrictedIp => "restricted-ip",
            Exposure::RestrictedGeoIp => "restricted-geo-ip",
            Exposure::RestrictedPam => "restricted-pam",
            Exposure::Local => "local",
            Exposure::NoneExposed => "none",
            Exposure::Unknown => "unknown",
        }
    }

    fn from_ingress(ingress: ExposureType) -> Self {
        match ingress {
            ExposureType::Internet => Exposure::Internet,
            ExposureType::RestrictedVpn => Exposure::RestrictedVpn,
            ExposureType::RestrictedIp => Exposure::RestrictedIp,
            ExposureType::RestrictedGeoIp => Exposure::RestrictedGeoIp,
            ExposureType::RestrictedPam => Exposure::RestrictedPam,
            ExposureType::Local => Exposure::Local,
            ExposureType::None => Exposure::NoneExposed,
        }
    }

    fn from_manifest(m: &ElaineManifest) -> Self {
        let Some(envs) = &m.environments else { return Exposure::Unknown };
        if envs.is_empty() {
            return Exposure::Unknown;
        }
        envs.iter()
            .filter_map(|e| e.ingress.map(Exposure::from_ingress))
            .min_by_key(|e| e.priority())
            .unwrap_or(Exposure::Unknown)
    }
}

const EXPOSURES: [Exposure; 8] = [
    Exposure::Internet,
    Exposure::RestrictedVpn,
    Exposure::RestrictedIp,
    Exposure::RestrictedGeoIp,
    Exposure::RestrictedPam,
    Exposure::Local,
    Exposure::NoneExposed,
    Exposure::Unknown,
];

fn risk_level(score: u32) -> &'static str {
    match score {
        s if s >= 12 => "critical",
        s if s >= 6 => "high",
        s if s >= 2 => "medium",
        _ => "low",
    }
}

impl Security {
    pub(super) fn calculate(live: &[&RepoStats], images: &BTreeMap<String, ImageScan>) -> Self {
        // Failures: repositories with failed checks, busiest first, flattened per scanner.
        let mut failing: Vec<(usize, &RepoStats)> = live
            .iter()
            .filter_map(|p| {
                let count = p
                    .health
                    .values()
                    .map(|checks| checks.values().filter(|s| **s == CheckStatus::Failed).count())
                    .sum::<usize>();
                (count > 0).then_some((count, *p))
            })
            .collect();
        failing.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
        let failures = failing
            .into_iter()
            .flat_map(|(_, p)| {
                let tier = p.manifest.as_ref().and_then(|m| m.tier);
                p.health
                    .iter()
                    .map(move |(kind, checks)| FailureRow {
                        name: p.name.clone(),
                        html_url: p.html_url.clone(),
                        tier,
                        manifest: p.manifest.is_some(),
                        unclassified_fork: p.is_unclassified_fork(),
                        scanner: *kind,
                        checks: checks
                            .iter()
                            .filter(|(_, s)| **s == CheckStatus::Failed)
                            .map(|(check, _)| check.clone())
                            .collect(),
                    })
                    .filter(|r| !r.checks.is_empty())
            })
            .collect();

        let mut vulns: Vec<VulnsRow> = live
            .iter()
            .filter_map(|p| {
                let (shipped, build_only) = p.vulnerability_counts().unwrap_or_default();
                let (project_type, tier, lifecycle) = manifest_meta(p);
                (shipped + build_only > 0).then(|| VulnsRow {
                    name: p.name.clone(),
                    html_url: p.html_url.clone(),
                    vulns: shipped,
                    build_only,
                    manifest: p.manifest.is_some(),
                    project_type,
                    tier,
                    lifecycle,
                })
            })
            .collect();
        vulns.sort_by_key(|r| std::cmp::Reverse((r.vulns, r.build_only)));

        let mut secrets: Vec<SecretsRow> = live
            .iter()
            .filter(|p| !p.committed_secrets.is_empty())
            .map(|p| SecretsRow {
                name: p.name.clone(),
                html_url: p.html_url.clone(),
                tier: p.manifest.as_ref().and_then(|m| m.tier),
                files: p.committed_secrets.clone(),
            })
            .collect();
        secrets.sort_by(|a, b| b.tier.map(tier_weight).cmp(&a.tier.map(tier_weight)).then_with(|| a.name.cmp(&b.name)));

        /// By name and version in use, who uses it.
        type Users<'a> = BTreeMap<(&'a str, &'a str), Vec<(&'a RepoStats, &'a OutdatedDependency)>>;
        fn users<'a>(live: &[&'a RepoStats], of_kind: fn(&OutdatedDependency) -> bool) -> Users<'a> {
            let mut users = Users::new();
            for p in live {
                for dep in p.outdated_dependencies.iter().flatten().filter(|dep| of_kind(dep)) {
                    users.entry((&dep.artifact, &dep.current)).or_default().push((p, dep));
                }
            }
            users
        }
        /// Once each: a repository can use the same version in several places.
        fn repositories(used: &[(&RepoStats, &OutdatedDependency)]) -> Vec<RepoRef> {
            let by_name: BTreeMap<&str, &RepoStats> = used.iter().map(|(p, _)| (p.name.as_str(), *p)).collect();
            by_name.into_values().map(RepoRef::of).collect()
        }
        let mut outdated_images: Vec<OutdatedImageRow> = users(live, OutdatedDependency::is_image)
            .into_iter()
            .map(|((image, current), used)| {
                let newer = used[0].1;
                OutdatedImageRow {
                    image: image.to_string(),
                    current: current.to_string(),
                    patch: newer.patch.clone(),
                    minor: (newer.latest != newer.current && newer.patch.as_ref() != Some(&newer.latest)).then(|| newer.latest.clone()),
                    major: newer.major.clone(),
                    successors: newer.successors.clone(),
                    base_only: used.iter().all(|(_, dep)| dep.kind == image_versions::BASE),
                    repos: repositories(&used),
                }
            })
            .collect();
        outdated_images.sort_by_key(|row| std::cmp::Reverse(row.repos.len()));
        let mut outdated_collections: Vec<OutdatedCollectionRow> = users(live, OutdatedDependency::is_collection)
            .into_iter()
            .map(|((collection, current), used)| OutdatedCollectionRow {
                collection: collection.to_string(),
                current: current.to_string(),
                latest: used[0].1.latest.clone(),
                repos: repositories(&used),
            })
            .collect();
        outdated_collections.sort_by_key(|row| std::cmp::Reverse(row.repos.len()));

        let is_library = |dep: &&OutdatedDependency| !dep.is_image() && !dep.is_collection();
        let mut outdated: Vec<OutdatedRow> = live
            .iter()
            .filter_map(|p| {
                let count = p.outdated_dependencies.iter().flatten().filter(is_library).count();
                let (project_type, tier, lifecycle) = manifest_meta(p);
                (count > 0).then(|| OutdatedRow {
                    name: p.name.clone(),
                    html_url: p.html_url.clone(),
                    outdated: count,
                    manifest: p.manifest.is_some(),
                    project_type,
                    tier,
                    lifecycle,
                })
            })
            .collect();
        outdated.sort_by_key(|r| std::cmp::Reverse(r.outdated));

        #[derive(Default)]
        struct Stale {
            repos: BTreeSet<String>,
            latest: BTreeSet<String>,
        }
        let mut stale: BTreeMap<(String, Option<ScannerKind>), Stale> = BTreeMap::new();
        for p in live {
            for dep in p.outdated_dependencies.iter().flatten().filter(is_library) {
                let library = stale.entry((dep.artifact.clone(), dep.scanner)).or_default();
                library.repos.insert(p.name.clone());
                library.latest.insert(dep.latest.clone());
            }
        }
        let mut artifacts: Vec<ArtifactRow> = stale
            .into_iter()
            .map(|((artifact, scanner), library)| ArtifactRow {
                artifact,
                scanner,
                repos: library.repos.len(),
                latest: library.latest.into_iter().collect::<Vec<_>>().join(", "),
            })
            .collect();
        artifacts.sort_by(|a, b| b.repos.cmp(&a.repos).then_with(|| a.artifact.cmp(&b.artifact)));

        let mut runners: BTreeMap<&str, Vec<RepoRef>> = BTreeMap::new();
        for p in live {
            for image in p.containers.iter().flatten() {
                runners.entry(image.as_str()).or_default().push(RepoRef::of(p));
            }
        }
        let mut image_rows: Vec<ImageRow> = runners
            .into_iter()
            .map(|(image, repos)| {
                let scan = images.get(image);
                let vulnerabilities = match scan {
                    Some(ImageScan::Scanned { vulnerabilities }) => vulnerabilities.clone(),
                    _ => Vec::new(),
                };
                ImageRow {
                    summary: ImageSummary::of(image, scan),
                    repos,
                    vulnerabilities,
                }
            })
            .collect();
        image_rows.sort_by(|a, b| {
            b.summary
                .serious
                .cmp(&a.summary.serious)
                .then_with(|| b.summary.fixable.cmp(&a.summary.fixable))
                .then_with(|| a.summary.image.cmp(&b.summary.image))
        });

        let risk = Risk::calculate(live, images);

        Self {
            failures,
            secrets,
            vulns,
            outdated_images,
            outdated_collections,
            outdated,
            artifacts,
            images: image_rows,
            risk,
        }
    }
}

impl Risk {
    fn calculate(live: &[&RepoStats], images: &BTreeMap<String, ImageScan>) -> Self {
        const TIERS: [ServiceTier; 4] = [ServiceTier::Tier1, ServiceTier::Tier2, ServiceTier::Tier3, ServiceTier::Tier4];

        let classified: Vec<(&RepoStats, ServiceTier, Exposure, usize, usize)> = live
            .iter()
            .filter(|p| !p.is_unclassified_fork())
            .map(|p| {
                let tier = p.manifest.as_ref().and_then(|m| m.tier).unwrap_or(ServiceTier::Tier4);
                let exposure = Exposure::of(p);
                let vulns = p.vulnerability_counts().map(|(shipped, _)| shipped).unwrap_or(0);
                let outdated = p.outdated_dependencies.as_ref().map(|v| v.len()).unwrap_or(0);
                (*p, tier, exposure, vulns, outdated)
            })
            .collect();

        let rows = TIERS
            .iter()
            .map(|&tier| RiskMatrixRow {
                tier,
                cells: EXPOSURES
                    .iter()
                    .map(|&exposure| {
                        let cell = classified.iter().filter(|(_, t, e, _, _)| *t == tier && *e == exposure);
                        let repos = cell.clone().count();
                        let vulns = cell.map(|(_, _, _, v, _)| v).sum();
                        let score = tier_weight(tier) * exposure.weight();
                        RiskCell {
                            repos,
                            vulns,
                            score,
                            level: risk_level(score),
                        }
                    })
                    .collect(),
            })
            .collect();

        let mut worst: Vec<(u32, WorstRow)> = classified
            .iter()
            .map(|(p, tier, exposure, vulns, outdated)| {
                let score = tier_weight(*tier) * exposure.weight();
                let (project_type, _, lifecycle) = manifest_meta(p);
                let row = WorstRow {
                    name: p.name.clone(),
                    html_url: p.html_url.clone(),
                    manifest: p.manifest.is_some(),
                    tier: *tier,
                    exposure: exposure.as_str(),
                    project_type,
                    lifecycle,
                    vulns: *vulns,
                    outdated: *outdated,
                    image_vulns: p
                        .containers
                        .iter()
                        .flatten()
                        .map(|image| ImageSummary::of(image, images.get(image)).serious)
                        .sum(),
                };
                (score, row)
            })
            .collect();
        worst.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.vulns.cmp(&a.1.vulns))
                .then_with(|| b.1.outdated.cmp(&a.1.outdated))
        });

        Self {
            exposures: EXPOSURES.iter().map(|e| e.as_str()).collect(),
            rows,
            worst: worst.into_iter().map(|(_, row)| row).collect(),
            unclassified_forks: live.len() - classified.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::aggregates::Aggregates;
    use crate::server::aggregates::testutil::{repo, with_manifest};

    fn dep(artifact: &str, current: &str, latest: &str) -> crate::scanners::OutdatedDependency {
        crate::scanners::OutdatedDependency {
            project: String::new(),
            kind: String::new(),
            artifact: artifact.into(),
            current: current.into(),
            latest: latest.into(),
            ..Default::default()
        }
    }

    #[test]
    fn exposure_picks_most_permissive_ingress() {
        let exposed = with_manifest(
            repo("a", false),
            r#"{ "schema_version": 1, "name": "a", "environments": [ { "name": "dev", "type": "development", "ingress": "local" }, { "name": "prod", "type": "production", "ingress": "internet" } ] }"#,
        );
        let agg = Aggregates::calculate(&[exposed], &Default::default());
        let worst = &agg.security.risk.worst;
        assert_eq!(worst[0].exposure, "internet");
    }

    #[test]
    fn risk_matrix_counts_cells_and_ranks_every_repository() {
        let t1_net = with_manifest(
            repo("critical", false),
            r#"{ "schema_version": 1, "name": "critical", "tier": "tier1", "environments": [ { "name": "prod", "type": "production", "ingress": "internet" } ] }"#,
        );
        let t4_local = with_manifest(
            repo("sandbox", false),
            r#"{ "schema_version": 1, "name": "sandbox", "tier": "tier4", "environments": [ { "name": "dev", "type": "development", "ingress": "local" } ] }"#,
        );
        let agg = Aggregates::calculate(&[t1_net, t4_local], &Default::default());
        let risk = &agg.security.risk;
        let t1 = risk.rows.iter().find(|r| r.tier == ServiceTier::Tier1).unwrap();
        let net = t1.cells.iter().find(|c| c.repos == 1).unwrap();
        assert_eq!((net.score, net.level), (16, "critical"));
        let worst: Vec<_> = risk.worst.iter().map(|w| (w.name.as_str(), w.tier, w.exposure)).collect();
        assert_eq!(worst, [("critical", ServiceTier::Tier1, "internet"), ("sandbox", ServiceTier::Tier4, "local")]);
    }

    #[test]
    fn images_are_listed_apart_and_shown_next_to_the_ranking_without_changing_it() {
        use crate::images::{ImageScan, ImageVulnerability, Severity};
        let manifest =
            r#"{ "schema_version": 1, "name": "x", "tier": "tier1", "environments": [ { "name": "prod", "type": "production", "ingress": "internet" } ] }"#;
        let mut stale = with_manifest(repo("stale", false), manifest);
        stale.containers = Some(vec!["acme/nginx:257".into()]);
        let mut fresh = with_manifest(repo("fresh", false), manifest);
        fresh.vulnerabilities = Some(vec![crate::scanners::Vulnerability::default()]);
        let vuln = |severity| ImageVulnerability {
            package: "openssl".into(),
            version: "3.0".into(),
            fixed_in: "3.1".into(),
            severity,
            vuln_id: "CVE-1".into(),
        };
        let images = BTreeMap::from([(
            "acme/nginx:257".to_string(),
            ImageScan::Scanned {
                vulnerabilities: vec![vuln(Severity::Critical), vuln(Severity::Low)],
            },
        )]);
        let agg = Aggregates::calculate(&[stale, fresh], &images);
        let row = &agg.security.images[0];
        let runners: Vec<_> = row.repos.iter().map(|r| r.name.as_str()).collect();
        assert_eq!((row.summary.fixable, row.summary.serious, runners), (2, 1, vec!["stale"]));
        let worst: Vec<_> = agg.security.risk.worst.iter().map(|w| (w.name.as_str(), w.vulns, w.image_vulns)).collect();
        assert_eq!(worst, [("fresh", 1, 0), ("stale", 0, 1)]);
        assert!(agg.security.vulns.iter().all(|r| r.name == "fresh"));
    }

    #[test]
    fn vulnerabilities_only_in_what_builds_or_tests_are_listed_but_do_not_rank() {
        let manifest = |name: &str, tier: &str| {
            format!(
                r#"{{ "schema_version": 1, "name": "{name}", "tier": "{tier}", "environments": [ {{ "name": "prod", "type": "production", "ingress": "internet" }} ] }}"#
            )
        };
        let vuln = |build_only| crate::scanners::Vulnerability {
            build_only,
            ..Default::default()
        };
        let mut tooling = with_manifest(repo("tooling", false), &manifest("tooling", "tier1"));
        tooling.vulnerabilities = Some(vec![vuln(true), vuln(true), vuln(true)]);
        let mut shop = with_manifest(repo("shop", false), &manifest("shop", "tier1"));
        shop.vulnerabilities = Some(vec![vuln(false), vuln(true)]);
        let agg = Aggregates::calculate(&[tooling, shop], &Default::default());
        let listed: Vec<_> = agg.security.vulns.iter().map(|r| (r.name.as_str(), r.vulns, r.build_only)).collect();
        assert_eq!(listed, [("shop", 1, 1), ("tooling", 0, 3)]);
        let ranked: Vec<_> = agg.security.risk.worst.iter().map(|w| (w.name.as_str(), w.vulns)).collect();
        assert_eq!(ranked, [("shop", 1), ("tooling", 0)]);
        let cell_vulns: usize = agg.security.risk.rows.iter().flat_map(|r| &r.cells).map(|c| c.vulns).sum();
        assert_eq!(cell_vulns, 1);
    }

    #[test]
    fn images_collections_and_libraries_are_listed_apart() {
        let image = |kind: &str| OutdatedDependency {
            kind: kind.into(),
            patch: Some("7.0.50".into()),
            major: Some("9.0.9".into()),
            ..dep("mongo", "7.0.5", "7.0.50")
        };
        let of = |scanner, dependency| OutdatedDependency {
            scanner: Some(scanner),
            ..dependency
        };
        let mut a = repo("a", false);
        a.outdated_dependencies = Some(vec![
            image(image_versions::RUN),
            image(image_versions::BASE),
            of(ScannerKind::Ansible, dep("community.docker", "5.3.0", "5.4.0")),
            of(ScannerKind::Npm, dep("uuid", "1.0", "2.0")),
        ]);
        let mut b = repo("b", false);
        b.outdated_dependencies = Some(vec![image(image_versions::RUN), of(ScannerKind::Rust, dep("uuid", "1.0", "1.1"))]);
        let security = Aggregates::calculate(&[a, b], &Default::default()).security;
        let [mongo] = &security.outdated_images[..] else { panic!("one image") };
        assert_eq!(
            (mongo.patch.as_deref(), mongo.minor.as_deref(), mongo.major.as_deref()),
            (Some("7.0.50"), None, Some("9.0.9"))
        );
        assert_eq!((mongo.repos.len(), mongo.base_only), (2, false));
        assert_eq!(security.outdated_collections[0].collection, "community.docker");
        let libraries: Vec<_> = security.artifacts.iter().map(|r| (r.artifact.as_str(), r.latest.as_str())).collect();
        assert_eq!(libraries.len(), 2);
        assert!(libraries.contains(&("uuid", "1.1")) && libraries.contains(&("uuid", "2.0")));
        assert_eq!(security.outdated.iter().map(|r| r.outdated).collect::<Vec<_>>(), [1, 1]);
    }

    #[test]
    fn artifacts_aggregate_repos_and_latest_versions() {
        let mut a = repo("a", false);
        a.outdated_dependencies = Some(vec![dep("lib:x", "1.0", "2.0"), dep("lib:y", "1.0", "2.0")]);
        let mut b = repo("b", false);
        b.outdated_dependencies = Some(vec![dep("lib:x", "1.0", "2.0"), dep("lib:x", "1.0", "3.0")]);
        let agg = Aggregates::calculate(&[a, b], &Default::default());
        let x = agg.security.artifacts.iter().find(|r| r.artifact == "lib:x").unwrap();
        assert_eq!(x.repos, 2);
        assert_eq!(x.latest, "2.0, 3.0");
    }
}
