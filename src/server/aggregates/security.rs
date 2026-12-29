use super::{RepoRef, manifest_meta, tier_weight};
use crate::deploys::Deploy;
use crate::images::{ImageScan, ImageSummary, ImageVulnerability};
use crate::scanners::secrets::SecretFile;
use crate::scanners::{CheckStatus, RepoStats, ScannerKind};
use crate::schema::{ElaineManifest, EnvironmentType, ExposureType, LifecycleType, ProjectType, ServiceTier};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Security {
    /// The live repositories in production on the internet that ship known vulnerabilities, run images with some, or
    /// were not checked; by tier, then by shipped vulnerabilities.
    pub production: Vec<ProductionRow>,
    /// The live repositories in production on the internet, vulnerable or not.
    pub in_production: usize,
    /// One row per (repository, scanner) pair with failed checks.
    pub failures: Vec<FailureRow>,
    /// Live repositories with a file that has a secret inside, the most critical tier first.
    pub secrets: Vec<SecretsRow>,
    /// Live repositories with known vulnerabilities, sorted by those in what they ship.
    pub vulns: Vec<VulnsRow>,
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
pub struct ProductionRow {
    #[serde(flatten)]
    pub repo: RepoRef,
    pub tier: Option<ServiceTier>,
    /// In what the default branch ships, which can differ from what is deployed; `None` when it was not checked.
    pub vulns: Option<usize>,
    /// Fixable high and critical vulnerabilities of the images it runs.
    pub image_vulns: usize,
    /// The latest to its production environments on the internet, the most recent first.
    pub deploys: Vec<Deploy>,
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

/// The fixable high and critical vulnerabilities of the images a repository runs.
fn serious_in_images(p: &RepoStats, images: &BTreeMap<String, ImageScan>) -> usize {
    let run = p.containers.iter().flatten();
    run.map(|image| ImageSummary::of(image, images.get(image)).serious).sum()
}

impl Security {
    pub(super) fn calculate(live: &[&RepoStats], images: &BTreeMap<String, ImageScan>) -> Self {
        let production: Vec<ProductionRow> = live
            .iter()
            .filter_map(|p| {
                let environments: Vec<&str> = p
                    .manifest
                    .iter()
                    .flat_map(|m| m.environments.iter().flatten())
                    .filter(|e| e.environment_type == EnvironmentType::Production && e.ingress == Some(ExposureType::Internet))
                    .map(|e| e.name.as_str())
                    .collect();
                let mut deploys: Vec<Deploy> = p.deploys.iter().filter(|d| environments.contains(&d.environment.as_str())).cloned().collect();
                deploys.sort_by(|a, b| b.deployed_at.cmp(&a.deployed_at));
                (!environments.is_empty()).then(|| ProductionRow {
                    repo: RepoRef::of(p),
                    tier: p.manifest.as_ref().and_then(|m| m.tier),
                    vulns: p.vulnerability_counts().map(|(shipped, _)| shipped),
                    image_vulns: serious_in_images(p, images),
                    deploys,
                })
            })
            .collect();
        let in_production = production.len();
        let mut production: Vec<ProductionRow> = production.into_iter().filter(|r| r.vulns != Some(0) || r.image_vulns > 0).collect();
        production.sort_by_key(|r| std::cmp::Reverse((r.tier.map(tier_weight), r.vulns, r.image_vulns)));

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
            production,
            in_production,
            failures,
            secrets,
            vulns,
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
                    image_vulns: serious_in_images(p, images),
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

    #[test]
    fn what_is_in_production_on_the_internet_is_listed_unless_it_was_checked_and_is_clean() {
        let in_production = |name: &str, tier: &str, ingress: &str| {
            let manifest = format!(
                r#"{{ "schema_version": 1, "name": "{name}", "tier": "{tier}", "environments": [ {{ "name": "prod", "type": "production", "ingress": "{ingress}" }}, {{ "name": "test", "type": "testing", "ingress": "internet" }} ] }}"#
            );
            RepoStats {
                vulnerabilities: Some(vec![crate::scanners::Vulnerability::default()]),
                ..with_manifest(repo(name, false), &manifest)
            }
        };
        let deploy = |environment: &str, deployed_at: &str| Deploy {
            scope: None,
            environment: environment.into(),
            deployed_at: deployed_at.into(),
            deployed_by: None,
            commit: "aa11".into(),
            hosts: vec![],
            partial: vec![],
            distance: None,
        };
        let mut shop = in_production("shop", "tier1", "internet");
        shop.deploys = vec![
            deploy("prod", "2026-12-01T10:00:00Z"),
            deploy("test", "2026-12-03T10:00:00Z"),
            deploy("prod", "2026-12-02T10:00:00Z"),
        ];
        let clean = RepoStats {
            vulnerabilities: Some(vec![]),
            ..in_production("clean", "tier1", "internet")
        };
        let unchecked = RepoStats {
            vulnerabilities: None,
            ..in_production("unchecked", "tier2", "internet")
        };
        let internal = in_production("internal", "tier1", "restricted-vpn");

        let security = Aggregates::calculate(&[unchecked, clean, internal, shop], &Default::default()).security;
        assert_eq!(security.in_production, 3);
        let listed: Vec<_> = security.production.iter().map(|r| (r.repo.name.as_str(), r.vulns)).collect();
        assert_eq!(listed, [("shop", Some(1)), ("unchecked", None)]);
        let deployed: Vec<_> = security.production[0].deploys.iter().map(|d| d.deployed_at.as_str()).collect();
        assert_eq!(deployed, ["2026-12-02T10:00:00Z", "2026-12-01T10:00:00Z"]);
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
}
