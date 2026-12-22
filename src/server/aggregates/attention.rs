use super::Aggregates;
use crate::alert::LastPush;
use crate::scanners::{CheckStatus, RepoStats, ScannerKind};
use crate::schema::ServiceTier;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// What needs a decision, for the attention page: one row per kind of decision, in the order of the page, each only when
/// something waits for it; and what the last push brought.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Attention {
    pub rows: Vec<AttentionRow>,
    /// `None` when there is nothing to compare with: no push yet, a server reading a local scan, the first push after a
    /// loss of data.
    pub since_last_push: Option<SinceLastPush>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AttentionRow {
    /// In what the repositories ship and in the images they run, since the last push; `critical` of the repositories
    /// are in tier 1 or 2.
    NewVulnerabilities {
        count: usize,
        repositories: usize,
        critical: usize,
    },
    /// Live repositories with a file that has a secret inside.
    CommittedSecrets {
        count: usize,
    },
    /// Live repositories with at least one failed check.
    ScannerFailures {
        count: usize,
    },
    EndOfLifeNotArchived {
        count: usize,
    },
    UnclassifiedForks {
        count: usize,
    },
    /// The repositories whose central manifest is ignored for their own `elaine.yaml`, and the manifests repository
    /// when one of its files names no repository (`orphans`).
    CentralManifests {
        count: usize,
        repositories: Vec<String>,
        orphans: bool,
    },
    /// Assessments still pending, one per framework and repository, and the framework with the most.
    PendingAssessments {
        count: usize,
        framework: String,
        pending: usize,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct SinceLastPush {
    pub received_at: String,
    /// As the mail counts them: once per repository, package and advisory, and once per image, package and advisory.
    pub count: usize,
    /// By advisory and package, the most repositories first.
    pub vulnerabilities: Vec<NewVulnerabilityRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NewVulnerabilityRow {
    pub advisory: String,
    pub package: String,
    pub version: String,
    /// For the vulnerability of a container image, with the version that fixes it.
    pub image: Option<String>,
    pub fixed_in: Option<String>,
    pub repositories: Vec<String>,
}

fn failed(p: &RepoStats, check: &str) -> bool {
    p.health.get(&ScannerKind::Elaine).and_then(|checks| checks.get(check)) == Some(&CheckStatus::Failed)
}

impl Attention {
    pub fn calculate(projects: &[RepoStats], aggregates: &Aggregates, last_push: Option<&LastPush>) -> Self {
        let live: Vec<&RepoStats> = projects.iter().filter(|p| !p.archived).collect();
        let mut rows = Vec::new();

        let since_last_push = last_push.map(|push| {
            let mut by_advisory: BTreeMap<(&str, &str, &str), BTreeSet<&str>> = BTreeMap::new();
            for v in &push.vulnerabilities {
                by_advisory
                    .entry((v.advisory.as_str(), v.artifact.as_str(), v.version.as_str()))
                    .or_default()
                    .insert(v.repository.as_str());
            }
            let in_dependencies = by_advisory.into_iter().map(|((advisory, package, version), repositories)| NewVulnerabilityRow {
                advisory: advisory.to_string(),
                package: package.to_string(),
                version: version.to_string(),
                image: None,
                fixed_in: None,
                repositories: repositories.into_iter().map(str::to_string).collect(),
            });
            let in_images = push.image_vulnerabilities.iter().map(|v| NewVulnerabilityRow {
                advisory: v.advisory.clone(),
                package: v.package.clone(),
                version: v.version.clone(),
                image: Some(v.image.clone()),
                fixed_in: Some(v.fixed_in.clone()),
                repositories: v.repositories.clone(),
            });
            let mut vulnerabilities: Vec<NewVulnerabilityRow> = in_dependencies.chain(in_images).collect();
            vulnerabilities.sort_by(|a, b| b.repositories.len().cmp(&a.repositories.len()).then_with(|| a.advisory.cmp(&b.advisory)));
            SinceLastPush {
                received_at: push.received_at.clone(),
                count: push.vulnerabilities.len() + push.image_vulnerabilities.len(),
                vulnerabilities,
            }
        });
        if let (Some(push), Some(since)) = (last_push, &since_last_push)
            && since.count > 0
        {
            let touched: BTreeSet<&str> = push
                .vulnerabilities
                .iter()
                .map(|v| v.repository.as_str())
                .chain(push.image_vulnerabilities.iter().flat_map(|v| v.repositories.iter().map(String::as_str)))
                .collect();
            let critical = live
                .iter()
                .filter(|p| touched.contains(p.name.as_str()))
                .filter(|p| matches!(p.manifest.as_ref().and_then(|m| m.tier), Some(ServiceTier::Tier1 | ServiceTier::Tier2)))
                .count();
            rows.push(AttentionRow::NewVulnerabilities {
                count: since.count,
                repositories: touched.len(),
                critical,
            });
        }

        if !aggregates.security.secrets.is_empty() {
            rows.push(AttentionRow::CommittedSecrets {
                count: aggregates.security.secrets.len(),
            });
        }

        let failing = live
            .iter()
            .filter(|p| p.health.values().flat_map(|checks| checks.values()).any(|s| *s == CheckStatus::Failed))
            .count();
        if failing > 0 {
            rows.push(AttentionRow::ScannerFailures { count: failing });
        }

        let end_of_life = aggregates.governance.end_of_life_unarchived.len();
        if end_of_life > 0 {
            rows.push(AttentionRow::EndOfLifeNotArchived { count: end_of_life });
        }

        if aggregates.governance.unclassified_forks > 0 {
            rows.push(AttentionRow::UnclassifiedForks {
                count: aggregates.governance.unclassified_forks,
            });
        }

        let repositories: Vec<String> = live
            .iter()
            .filter(|p| failed(p, "central-manifest") || failed(p, "orphan-manifests"))
            .map(|p| p.name.clone())
            .collect();
        if !repositories.is_empty() {
            rows.push(AttentionRow::CentralManifests {
                count: repositories.len(),
                orphans: live.iter().any(|p| failed(p, "orphan-manifests")),
                repositories,
            });
        }

        let pending: usize = aggregates.governance.coverage.iter().map(|row| row.pending).sum();
        // the first of the canonical order wins a tie
        let leader = aggregates.governance.coverage.iter().rev().max_by_key(|row| row.pending);
        if let Some(leader) = leader.filter(|_| pending > 0) {
            rows.push(AttentionRow::PendingAssessments {
                count: pending,
                framework: leader.framework.clone(),
                pending: leader.pending,
            });
        }

        Self { rows, since_last_push }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::{LastPushImageVulnerability, LastPushVulnerability};
    use crate::scanners::secrets::{SecretFile, SecretKind};
    use crate::server::aggregates::testutil::{repo, with_manifest};

    fn calculate(projects: &[RepoStats], last_push: Option<&LastPush>) -> Attention {
        Attention::calculate(projects, &Aggregates::calculate(projects, &Default::default()), last_push)
    }

    #[test]
    fn each_row_counts_what_waits_for_a_decision() {
        let pending = r#"{ "schema_version": 1, "name": "svc", "tier": "tier1", "compliance": { "dora": "pending-assessment", "cra": "default", "nis2": "out-of-scope", "ai_act": "out-of-scope", "gdpr": "pending-assessment", "data_residency": "eu", "ads": "internal" } }"#;
        let svc = with_manifest(repo("svc", false), pending);
        let mut failing = repo("failing", false);
        failing.record_check(ScannerKind::Npm, "vulns", CheckStatus::Failed);
        failing.committed_secrets = ["a.key", "b.key"]
            .map(|file| SecretFile {
                kind: SecretKind::PrivateKey,
                file: file.into(),
            })
            .into();
        let ended = with_manifest(repo("ended", false), r#"{ "schema_version": 1, "name": "ended", "lifecycle": "end-of-life" }"#);
        let fork = RepoStats {
            fork: true,
            ..repo("fork", false)
        };
        let mut twice = with_manifest(
            repo("twice", false),
            r#"{ "schema_version": 1, "name": "twice", "compliance": { "dora": "pending-assessment", "cra": "default", "nis2": "out-of-scope", "ai_act": "out-of-scope", "gdpr": "pending-assessment", "data_residency": "eu", "ads": "internal" } }"#,
        );
        twice.record_check(ScannerKind::Elaine, "central-manifest", CheckStatus::Failed);
        let mut manifests = repo("manifests", false);
        manifests.record_check(ScannerKind::Elaine, "orphan-manifests", CheckStatus::Failed);
        let projects = [svc, failing, ended, fork, twice, manifests];
        let push = LastPush {
            received_at: "2026-12-04T06:00:00Z".into(),
            vulnerabilities: vec![LastPushVulnerability {
                repository: "svc".into(),
                artifact: "log4j".into(),
                version: "2.14".into(),
                advisory: "GHSA-1".into(),
            }],
            image_vulnerabilities: vec![LastPushImageVulnerability {
                image: "redis:7".into(),
                package: "redis".into(),
                version: "7.0".into(),
                fixed_in: "7.1".into(),
                advisory: "CVE-2".into(),
                repositories: vec!["svc".into(), "ended".into()],
            }],
        };

        let attention = calculate(&projects, Some(&push));
        assert_eq!(
            attention.rows,
            [
                AttentionRow::NewVulnerabilities {
                    count: 2,
                    repositories: 2,
                    critical: 1
                },
                AttentionRow::CommittedSecrets { count: 1 },
                AttentionRow::ScannerFailures { count: 3 },
                AttentionRow::EndOfLifeNotArchived { count: 1 },
                AttentionRow::UnclassifiedForks { count: 1 },
                AttentionRow::CentralManifests {
                    count: 2,
                    repositories: vec!["twice".into(), "manifests".into()],
                    orphans: true
                },
                AttentionRow::PendingAssessments {
                    count: 4,
                    framework: "dora".into(),
                    pending: 2
                },
            ]
        );
        let listed: Vec<_> = attention.since_last_push.unwrap().vulnerabilities.into_iter().map(|v| v.advisory).collect();
        assert_eq!(listed, ["CVE-2", "GHSA-1"]);
    }

    #[test]
    fn nothing_waiting_shows_no_row_and_no_push_nothing_to_compare_with() {
        let quiet = with_manifest(repo("quiet", false), r#"{ "schema_version": 1, "name": "quiet", "lifecycle": "active" }"#);
        let push = LastPush {
            received_at: "2026-12-04T06:00:00Z".into(),
            vulnerabilities: vec![],
            image_vulnerabilities: vec![],
        };
        let projects = [quiet, repo("gone", true)];
        let after_a_quiet_push = calculate(&projects, Some(&push));
        assert!(after_a_quiet_push.rows.is_empty());
        assert_eq!(after_a_quiet_push.since_last_push.map(|since| since.count), Some(0));
        assert!(calculate(&projects, None).since_last_push.is_none());
    }
}
