use super::{RepoRef, StewardNames, manifest_meta, pct, tier_weight};
use crate::scanners::RepoStats;
use crate::schema::{
    AdsResponsibility, AiActClass, ComplianceManifest, CraClass, DataResidency, DoraCriticality, EnvironmentType, GdprRole, LifecycleType, Nis2Category,
    ProjectType, ServiceTier,
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Governance {
    /// One row per compliance framework, in canonical order.
    pub coverage: Vec<CoverageRow>,
    /// Live repositories declaring a compliance block.
    pub with_compliance: usize,
    /// Live repositories without a compliance block (manifest missing or partial), unclassified forks apart.
    pub missing: usize,
    /// Live forks without a manifest.
    pub unclassified_forks: usize,
    /// What the live repositories do not say, unclassified forks apart: one row per kind, in the order of the page.
    pub gaps: Vec<GapRow>,
    /// Stewardship recap, sorted by active project count then steward name.
    pub stewards_recap: Vec<StewardRecap>,
    /// One row per stewardship assignment, sorted by steward, tier, name.
    pub assignments: Vec<AssignmentRow>,
    /// Stewards written as an email, one row per repository and email, sorted by repository.
    pub steward_emails: Vec<StewardEmailRow>,
    /// Live repositories whose manifest declares them end-of-life, sorted by name: they should be archived on GitHub.
    pub end_of_life_unarchived: Vec<RepoRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoverageRow {
    pub framework: String,
    pub assessed: usize,
    pub pending: usize,
    pub coverage_pct: u32,
    /// The repositories behind `assessed` and `pending`, sorted by name.
    pub assessed_repos: Vec<RepoRef>,
    pub pending_repos: Vec<RepoRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GapRow {
    pub gap: &'static str,
    /// The repositories that should say it.
    pub expected: usize,
    /// Those that do not, sorted by name.
    pub repos: Vec<RepoRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StewardRecap {
    pub steward: String,
    pub projects: usize,
    pub critical: usize,
    pub active: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssignmentRow {
    pub steward: String,
    pub name: String,
    pub html_url: String,
    #[serde(rename = "type")]
    pub project_type: Option<ProjectType>,
    pub tier: Option<ServiceTier>,
    pub lifecycle: Option<LifecycleType>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StewardEmailRow {
    pub name: String,
    pub html_url: String,
    /// The steward as the manifest writes it.
    pub written: String,
    /// The steward it is counted as.
    pub steward: String,
}

type IsPending = fn(&ComplianceManifest) -> bool;

/// Compliance framework keys paired with their pending-value predicates.
/// The keys are the JSON field names of ComplianceManifest; each predicate is a
/// typed match, so a framework forgotten here is absent from the output rather
/// than silently counted as assessed.
pub(crate) const FRAMEWORKS: [(&str, IsPending); 7] = [
    ("dora", |c| matches!(c.dora, DoraCriticality::PendingAssessment)),
    ("cra", |c| matches!(c.cra, CraClass::PendingAssessment)),
    ("nis2", |c| matches!(c.nis2, Nis2Category::PendingAssessment)),
    ("ai_act", |c| matches!(c.ai_act, AiActClass::PendingAssessment)),
    ("gdpr", |c| matches!(c.gdpr, GdprRole::PendingAssessment)),
    ("data_residency", |c| matches!(c.data_residency, DataResidency::PendingAssessment)),
    ("ads", |c| {
        matches!(c.ads, AdsResponsibility::PendingAssessment | AdsResponsibility::PendingNomination)
    }),
];

impl Governance {
    pub(super) fn calculate(live: &[&RepoStats]) -> Self {
        let mut compliances: Vec<(&RepoStats, &ComplianceManifest)> =
            live.iter().filter_map(|p| Some((*p, p.manifest.as_ref()?.compliance.as_ref()?))).collect();
        compliances.sort_by(|a, b| a.0.name.cmp(&b.0.name));

        let coverage = FRAMEWORKS
            .iter()
            .map(|&(framework, is_pending)| {
                let mut assessed_repos = Vec::new();
                let mut pending_repos = Vec::new();
                for (p, c) in &compliances {
                    if is_pending(c) {
                        pending_repos.push(RepoRef::of(p));
                    } else {
                        assessed_repos.push(RepoRef::of(p));
                    }
                }
                CoverageRow {
                    framework: framework.to_string(),
                    assessed: assessed_repos.len(),
                    pending: pending_repos.len(),
                    coverage_pct: pct(assessed_repos.len(), compliances.len()),
                    assessed_repos,
                    pending_repos,
                }
            })
            .collect();

        fn is_service(p: &RepoStats) -> bool {
            p.manifest.as_ref().is_some_and(|m| m.project_type == Some(ProjectType::Service))
        }
        fn production(p: &RepoStats) -> impl Iterator<Item = &str> {
            let environments = p.manifest.iter().flat_map(|m| m.environments.iter().flatten());
            environments
                .filter(|e| e.environment_type == EnvironmentType::Production)
                .map(|e| e.name.as_str())
        }
        let names = StewardNames::of(live);
        let gap = |gap: &'static str, expected: &dyn Fn(&RepoStats) -> bool, missing: &dyn Fn(&RepoStats) -> bool| {
            let expected: Vec<&&RepoStats> = live.iter().filter(|p| !p.is_unclassified_fork() && expected(p)).collect();
            let mut repos: Vec<RepoRef> = expected.iter().filter(|p| missing(p)).map(|p| RepoRef::of(p)).collect();
            repos.sort_by(|a, b| a.name.cmp(&b.name));
            GapRow {
                gap,
                expected: expected.len(),
                repos,
            }
        };
        let gaps = vec![
            gap("manifest", &|_| true, &|p| p.manifest.is_none()),
            gap("environments", &is_service, &|p| {
                p.manifest.iter().flat_map(|m| m.environments.iter().flatten()).next().is_none()
            }),
            gap("production-deploy", &|p| production(p).next().is_some(), &|p| {
                !production(p).any(|name| p.deploys.iter().any(|d| d.environment == name))
            }),
            gap("steward", &|p| p.manifest.is_some(), &|p| names.of_repo(p).is_empty()),
            gap("second-steward", &|p| p.manifest.is_some(), &|p| names.of_repo(p).len() == 1),
        ];

        let mut by_steward: BTreeMap<String, StewardRecap> = BTreeMap::new();
        for p in live {
            let Some(m) = &p.manifest else { continue };
            for steward in names.of_repo(p) {
                let entry = by_steward.entry(steward.clone()).or_insert(StewardRecap {
                    steward,
                    projects: 0,
                    critical: 0,
                    active: 0,
                });
                entry.projects += 1;
                if matches!(m.tier, Some(ServiceTier::Tier1 | ServiceTier::Tier2)) {
                    entry.critical += 1;
                }
                if matches!(m.lifecycle, Some(LifecycleType::Active)) {
                    entry.active += 1;
                }
            }
        }
        let mut stewards_recap: Vec<StewardRecap> = by_steward.into_values().collect();
        stewards_recap.sort_by(|a, b| b.active.cmp(&a.active).then_with(|| a.steward.cmp(&b.steward)));

        let mut assignments: Vec<AssignmentRow> = live
            .iter()
            .flat_map(|p| {
                let (project_type, tier, lifecycle) = manifest_meta(p);
                names.of_repo(p).into_iter().map(move |steward| AssignmentRow {
                    steward,
                    name: p.name.clone(),
                    html_url: p.html_url.clone(),
                    project_type,
                    tier,
                    lifecycle,
                })
            })
            .collect();
        // tier_weight descending is tier order ascending; untiered (0) sorts last
        let tier_weight_or = |t: Option<ServiceTier>| t.map(tier_weight).unwrap_or(0);
        assignments.sort_by(|a, b| {
            a.steward
                .cmp(&b.steward)
                .then_with(|| tier_weight_or(b.tier).cmp(&tier_weight_or(a.tier)))
                .then_with(|| a.name.cmp(&b.name))
        });

        let mut steward_emails: Vec<StewardEmailRow> = live
            .iter()
            .flat_map(|p| {
                let written = p.manifest.iter().flat_map(|m| m.stewards.iter().flatten());
                written.filter(|w| w.contains('@')).map(|w| StewardEmailRow {
                    name: p.name.clone(),
                    html_url: p.html_url.clone(),
                    written: w.clone(),
                    steward: names.display(w),
                })
            })
            .collect();
        steward_emails.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.written.cmp(&b.written)));

        let mut end_of_life_unarchived: Vec<RepoRef> = live
            .iter()
            .filter(|p| matches!(p.manifest.as_ref().and_then(|m| m.lifecycle), Some(LifecycleType::EndOfLife)))
            .map(|p| RepoRef::of(p))
            .collect();
        end_of_life_unarchived.sort_by(|a, b| a.name.cmp(&b.name));

        let unclassified_forks = live.iter().filter(|p| p.is_unclassified_fork()).count();
        Self {
            coverage,
            with_compliance: compliances.len(),
            missing: live.len() - compliances.len() - unclassified_forks,
            unclassified_forks,
            gaps,
            stewards_recap,
            assignments,
            steward_emails,
            end_of_life_unarchived,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::server::aggregates::Aggregates;
    use crate::server::aggregates::testutil::{repo, with_manifest};

    #[test]
    fn coverage_counts_pending_vs_assessed_and_missing() {
        let assessed = with_manifest(
            repo("a", false),
            r#"{ "schema_version": 1, "name": "a", "compliance": { "dora": "non-critical", "cra": "default", "nis2": "out-of-scope", "ai_act": "out-of-scope", "gdpr": "controller", "data_residency": "eu", "ads": "internal" } }"#,
        );
        let pending = with_manifest(
            repo("b", false),
            r#"{ "schema_version": 1, "name": "b", "compliance": { "dora": "pending-assessment", "cra": "default", "nis2": "out-of-scope", "ai_act": "out-of-scope", "gdpr": "controller", "data_residency": "eu", "ads": "internal" } }"#,
        );
        let no_compliance = with_manifest(repo("c", false), r#"{ "schema_version": 1, "name": "c" }"#);
        let archived = repo("d", true);

        let agg = Aggregates::calculate(&[assessed, pending, no_compliance, archived], &Default::default());
        let g = &agg.governance;
        assert_eq!(g.with_compliance, 2);
        assert_eq!(g.missing, 1); // live without compliance block
        let dora = g.coverage.iter().find(|r| r.framework == "dora").unwrap();
        assert_eq!((dora.assessed, dora.pending, dora.coverage_pct), (1, 1, 50));
        let cra = g.coverage.iter().find(|r| r.framework == "cra").unwrap();
        assert_eq!((cra.assessed, cra.pending, cra.coverage_pct), (2, 0, 100));
    }

    #[test]
    fn ads_pending_nomination_counts_as_pending() {
        let r = with_manifest(
            repo("a", false),
            r#"{ "schema_version": 1, "name": "a", "compliance": { "dora": "non-critical", "cra": "default", "nis2": "out-of-scope", "ai_act": "out-of-scope", "gdpr": "controller", "data_residency": "eu", "ads": "pending-nomination" } }"#,
        );
        let agg = Aggregates::calculate(&[r], &Default::default());
        let ads = agg.governance.coverage.iter().find(|r| r.framework == "ads").unwrap();
        assert_eq!((ads.assessed, ads.pending), (0, 1));
    }

    #[test]
    fn stewards_recap_counts_projects_critical_and_active() {
        let a = with_manifest(
            repo("svc", false),
            r#"{ "schema_version": 1, "name": "svc", "tier": "tier1", "lifecycle": "active", "stewards": ["alice", "bob"] }"#,
        );
        let b = with_manifest(
            repo("lib", false),
            r#"{ "schema_version": 1, "name": "lib", "tier": "tier3", "lifecycle": "unmaintained", "stewards": ["alice"] }"#,
        );
        let agg = Aggregates::calculate(&[a, b], &Default::default());
        let recap = &agg.governance.stewards_recap;
        // sorted by active desc: alice first
        assert_eq!(recap[0].steward, "alice");
        assert_eq!((recap[0].projects, recap[0].critical, recap[0].active), (2, 1, 1));
        assert_eq!(recap[1].steward, "bob");
        assert_eq!((recap[1].projects, recap[1].critical, recap[1].active), (1, 1, 1));
    }

    #[test]
    fn stewards_written_as_email_or_in_another_case_merge_into_the_name() {
        let by_email = with_manifest(
            repo("svc", false),
            r#"{ "schema_version": 1, "name": "svc", "stewards": ["gabriele.gustin@optionfactory.net"] }"#,
        );
        let by_name = with_manifest(repo("lib", false), r#"{ "schema_version": 1, "name": "lib", "stewards": ["Gabriele Gustin"] }"#);
        let twice = with_manifest(
            repo("app", false),
            r#"{ "schema_version": 1, "name": "app", "stewards": ["GABRIELE GUSTIN", "Gabriele.Gustin@optionfactory.net"] }"#,
        );
        let agg = Aggregates::calculate(&[by_email, by_name, twice], &Default::default());
        let recap: Vec<_> = agg.governance.stewards_recap.iter().map(|s| (s.steward.as_str(), s.projects)).collect();
        assert_eq!(recap, [("Gabriele Gustin", 3)]);
        let emails: Vec<_> = agg.governance.steward_emails.iter().map(|e| (e.name.as_str(), e.steward.as_str())).collect();
        assert_eq!(emails, [("app", "Gabriele Gustin"), ("svc", "Gabriele Gustin")]);
        assert!(agg.governance.assignments.iter().all(|a| a.steward == "Gabriele Gustin"));
        assert_eq!(agg.governance.assignments.len(), 3);
    }

    #[test]
    fn what_a_repository_does_not_say_is_listed_among_those_that_should() {
        let deploy = |environment: &str| crate::deploys::Deploy {
            scope: None,
            environment: environment.into(),
            deployed_at: "2026-12-01T10:00:00Z".into(),
            deployed_by: None,
            commit: "aa11".into(),
            hosts: vec![],
            partial: vec![],
            distance: None,
        };
        let service = |name: &str, environments: &str, stewards: &str| {
            let manifest = format!(r#"{{ "schema_version": 1, "name": "x", "type": "service", "environments": [{environments}], "stewards": [{stewards}] }}"#);
            with_manifest(repo(name, false), &manifest)
        };
        let production = r#"{ "name": "prod", "type": "production" }"#;
        let mut told = service("told", production, r#""alice", "bob""#);
        told.deploys = vec![deploy("prod")];
        let mut under_another_name = service("under-another-name", production, r#""alice""#);
        under_another_name.deploys = vec![deploy("production")];
        let silent = service("silent", "", "");
        let library = with_manifest(
            repo("library", false),
            r#"{ "schema_version": 1, "name": "x", "type": "library", "stewards": ["alice", "ALICE"] }"#,
        );

        let agg = Aggregates::calculate(&[told, under_another_name, silent, library, repo("bare", false)], &Default::default());
        let gaps: Vec<_> = agg
            .governance
            .gaps
            .iter()
            .map(|g| (g.gap, g.expected, g.repos.iter().map(|r| r.name.as_str()).collect::<Vec<_>>()))
            .collect();
        assert_eq!(
            gaps,
            [
                ("manifest", 5, vec!["bare"]),
                ("environments", 3, vec!["silent"]),
                ("production-deploy", 2, vec!["under-another-name"]),
                ("steward", 4, vec!["silent"]),
                ("second-steward", 4, vec!["library", "under-another-name"]),
            ]
        );
    }

    #[test]
    fn end_of_life_repositories_not_archived_are_listed() {
        let end_of_life = with_manifest(repo("old", false), r#"{ "schema_version": 1, "name": "old", "lifecycle": "end-of-life" }"#);
        let archived = with_manifest(repo("gone", true), r#"{ "schema_version": 1, "name": "gone", "lifecycle": "end-of-life" }"#);
        let active = with_manifest(repo("svc", false), r#"{ "schema_version": 1, "name": "svc", "lifecycle": "active" }"#);
        let agg = Aggregates::calculate(&[end_of_life, archived, active], &Default::default());
        let names: Vec<_> = agg.governance.end_of_life_unarchived.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["old"]);
    }
}
