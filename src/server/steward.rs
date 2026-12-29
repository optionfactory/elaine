use super::AppState;
use super::aggregates::{DeployRow, FRAMEWORKS, ProductionRow, SinceLastPush, StewardNames, latest_deploys, manifest_meta, steward_name, tier_weight};
use crate::scanners::{CheckStatus, RepoStats};
use crate::schema::{ComplianceManifest, EnvironmentType, LifecycleType, ProjectType, ServiceTier};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use oidc_login::Session;
use serde::Serialize;
use std::collections::BTreeSet;
use std::sync::Arc;

/// Two steward entries name the same person when their names match ignoring case.
pub(crate) fn same_steward(a: &str, b: &str) -> bool {
    steward_name(a).to_lowercase() == steward_name(b).to_lowercase()
}

/// The steward who signed in, as the manifests of the live repositories name them: by the first and last name the
/// provider gives, when `login.keep_claims` keeps them, or by the email.
pub(crate) fn signed_in_steward(projects: &[RepoStats], session: &Session) -> Option<String> {
    let live: Vec<&RepoStats> = projects.iter().filter(|p| !p.archived).collect();
    let names = StewardNames::of(&live);
    let claim = |name: &str| session.claims.get(name).and_then(|value| value.as_str());
    let full_name = claim("given_name").zip(claim("family_name")).map(|(first, last)| format!("{first} {last}"));
    let known_as: Vec<String> = full_name.into_iter().chain([session.user.clone()]).collect();
    live.iter()
        .flat_map(|p| names.of_repo(p))
        .find(|steward| known_as.iter().any(|name| same_steward(name, steward)))
}

#[derive(Debug, Serialize)]
struct StewardPage<'a> {
    steward: String,
    /// How the manifests write this steward, archived repositories included.
    written_as: BTreeSet<&'a str>,
    /// Live repositories, highest tier first.
    repositories: Vec<StewardRepository<'a>>,
    /// The latest deploys of the live repositories, the most recent first.
    deploys: Vec<DeployRow>,
    /// The declared environments no recorded deploy reached, production first; not the local ones, which are the
    /// developer's own machine.
    without_deploys: Vec<EnvironmentWithoutDeploys<'a>>,
    /// The frameworks still pending on at least one of the live repositories.
    pending: Vec<PendingFramework<'a>>,
    /// Live repositories whose manifest has no compliance block.
    without_compliance: Vec<&'a str>,
}

#[derive(Debug, Serialize)]
struct StewardRepository<'a> {
    name: &'a str,
    html_url: &'a str,
    #[serde(rename = "type")]
    project_type: Option<ProjectType>,
    tier: Option<ServiceTier>,
    lifecycle: Option<LifecycleType>,
    /// In what the repository ships; `None` when no scanner checked it.
    vulnerabilities: Option<usize>,
    /// Only in what builds or tests it.
    build_only_vulnerabilities: Option<usize>,
    outdated: Option<usize>,
    last_commit_at: &'a str,
    /// The manifest names nobody else.
    only_steward: bool,
    /// That the last push brought, in what it ships and in the images it runs.
    new_vulnerabilities: usize,
    committed_secrets: usize,
    failed_checks: usize,
    /// `None` when it is not in production on the internet, or it was checked and nothing was found.
    production_risk: Option<ProductionRisk>,
}

#[derive(Debug, PartialEq, Serialize)]
struct ProductionRisk {
    /// In what the default branch ships; `None` when it was not checked.
    vulnerabilities: Option<usize>,
    /// Fixable high and critical vulnerabilities of the images it runs.
    image_vulnerabilities: usize,
}

#[derive(Debug, Serialize)]
struct EnvironmentWithoutDeploys<'a> {
    name: &'a str,
    html_url: &'a str,
    environment: &'a str,
    environment_type: EnvironmentType,
}

#[derive(Debug, Serialize)]
struct PendingFramework<'a> {
    framework: &'static str,
    repositories: Vec<&'a str>,
}

fn find_steward<'a>(
    projects: &'a [RepoStats],
    since_last_push: Option<&SinceLastPush>,
    production: &[ProductionRow],
    steward: &str,
) -> Option<StewardPage<'a>> {
    let named = |p: &&'a RepoStats| p.manifest.iter().flat_map(|m| m.stewards.iter().flatten()).any(|s| same_steward(s, steward));
    let all: Vec<&RepoStats> = projects.iter().filter(named).collect();
    if all.is_empty() {
        return None;
    }
    let written_as: BTreeSet<&str> = all
        .iter()
        .flat_map(|p| p.manifest.iter().flat_map(|m| m.stewards.iter().flatten()))
        .filter(|s| same_steward(s, steward))
        .map(String::as_str)
        .collect();
    let mut live: Vec<&RepoStats> = all.into_iter().filter(|p| !p.archived).collect();
    let tier_order = |p: &RepoStats| std::cmp::Reverse(p.manifest.as_ref().and_then(|m| m.tier).map(tier_weight).unwrap_or(0));
    live.sort_by(|a, b| tier_order(a).cmp(&tier_order(b)).then_with(|| a.name.cmp(&b.name)));

    let compliance = |p: &'a RepoStats| -> Option<&'a ComplianceManifest> { p.manifest.as_ref().and_then(|m| m.compliance.as_ref()) };
    let pending = FRAMEWORKS
        .iter()
        .map(|(framework, is_pending)| PendingFramework {
            framework,
            repositories: live.iter().filter(|p| compliance(p).is_some_and(is_pending)).map(|p| p.name.as_str()).collect(),
        })
        .filter(|f| !f.repositories.is_empty())
        .collect();
    let without_compliance = live.iter().filter(|p| compliance(p).is_none()).map(|p| p.name.as_str()).collect();

    let mut without_deploys: Vec<EnvironmentWithoutDeploys> = live
        .iter()
        .flat_map(|p| p.manifest.iter().flat_map(|m| m.environments.iter().flatten()).map(move |e| (p, e)))
        .filter(|(p, e)| e.environment_type != EnvironmentType::Local && p.deploys.iter().all(|d| d.environment != e.name))
        .map(|(p, e)| EnvironmentWithoutDeploys {
            name: &p.name,
            html_url: &p.html_url,
            environment: &e.name,
            environment_type: e.environment_type,
        })
        .collect();
    without_deploys.sort_by_key(|e| e.environment_type != EnvironmentType::Production);

    Some(StewardPage {
        steward: written_as
            .iter()
            .find(|w| !w.contains('@'))
            .map(|w| w.to_string())
            .unwrap_or_else(|| steward_name(steward)),
        written_as,
        repositories: live
            .iter()
            .map(|p| {
                let (project_type, tier, lifecycle) = manifest_meta(p);
                StewardRepository {
                    name: &p.name,
                    html_url: &p.html_url,
                    project_type,
                    tier,
                    lifecycle,
                    vulnerabilities: p.vulnerability_counts().map(|(shipped, _)| shipped),
                    build_only_vulnerabilities: p.vulnerability_counts().map(|(_, build_only)| build_only),
                    outdated: p.outdated_dependencies.as_ref().map(Vec::len),
                    last_commit_at: p.last_commit_at(),
                    only_steward: p.manifest.iter().flat_map(|m| m.stewards.iter().flatten()).all(|s| same_steward(s, steward)),
                    new_vulnerabilities: since_last_push
                        .iter()
                        .flat_map(|since| &since.vulnerabilities)
                        .filter(|v| v.repositories.contains(&p.name))
                        .count(),
                    committed_secrets: p.committed_secrets.len(),
                    failed_checks: p
                        .health
                        .values()
                        .flat_map(|checks| checks.values())
                        .filter(|s| **s == CheckStatus::Failed)
                        .count(),
                    production_risk: production.iter().find(|row| row.repo.name == p.name).map(|row| ProductionRisk {
                        vulnerabilities: row.vulns,
                        image_vulnerabilities: row.image_vulns,
                    }),
                }
            })
            .collect(),
        deploys: latest_deploys(&live),
        without_deploys,
        pending,
        without_compliance,
    })
}

pub async fn api_steward_handler(State(state): State<Arc<AppState>>, Path(steward): Path<String>) -> impl IntoResponse {
    let cache = state.cache.read().await;
    let production = &cache.aggregates.security.production;
    match find_steward(&cache.projects, cache.attention.since_last_push.as_ref(), production, &steward) {
        Some(page) => Json(page).into_response(),
        None => (StatusCode::NOT_FOUND, "No repository names this steward").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::aggregates::Aggregates;
    use crate::server::aggregates::testutil::{repo, with_manifest};

    #[test]
    fn an_email_names_the_same_steward_as_the_name_whatever_the_case() {
        assert!(same_steward("gabriele.gustin@optionfactory.net", "Gabriele Gustin"));
        assert!(same_steward("gabriele gustin", "GABRIELE.GUSTIN@example.com"));
        assert!(!same_steward("Gabriele Gustin", "Gabriele Gustini"));
    }

    #[test]
    fn who_signs_in_is_a_steward_by_first_and_last_name_or_by_email() {
        let named = |name: &str, steward: &str| {
            with_manifest(
                repo(name, false),
                &format!(r#"{{ "schema_version": 1, "name": "x", "stewards": ["Jane Doe", "{steward}"] }}"#),
            )
        };
        let projects = [named("svc", "gabriele gustin"), named("lib", "mario.rossi@example.com")];
        let session = |user: &str, claims: serde_json::Value| Session {
            user: user.into(),
            expires: 0,
            claims: claims.as_object().unwrap().clone(),
        };
        let by_name = session("gabriele@example.com", serde_json::json!({ "given_name": "Gabriele", "family_name": "Gustin" }));
        assert_eq!(signed_in_steward(&projects, &by_name).as_deref(), Some("gabriele gustin"));
        let by_email = session("mario.rossi@example.com", serde_json::json!({}));
        assert_eq!(signed_in_steward(&projects, &by_email).as_deref(), Some("Mario Rossi"));
        let nobody = session("gabriele@example.com", serde_json::json!({}));
        assert_eq!(signed_in_steward(&projects, &nobody), None);
    }

    #[test]
    fn a_repository_says_what_needs_its_steward() {
        let mut alone = with_manifest(
            repo("alone", false),
            r#"{ "schema_version": 1, "name": "x", "stewards": ["Jane Doe", "jane.doe@example.com"] }"#,
        );
        alone.record_check(crate::scanners::ScannerKind::Npm, "vulns", CheckStatus::Failed);
        let shared = with_manifest(
            repo("shared", false),
            r#"{ "schema_version": 1, "name": "x", "stewards": ["Jane Doe", "Mario Rossi"] }"#,
        );
        let since = SinceLastPush {
            received_at: "2026-12-04T06:00:00Z".into(),
            count: 1,
            vulnerabilities: vec![crate::server::aggregates::NewVulnerabilityRow {
                advisory: "GHSA-1".into(),
                package: "log4j".into(),
                version: "2.14".into(),
                image: None,
                fixed_in: None,
                repositories: vec!["shared".into()],
            }],
        };
        let projects = [alone, shared];
        let page = find_steward(&projects, Some(&since), &[], "Jane Doe").unwrap();
        let rows: Vec<_> = page
            .repositories
            .iter()
            .map(|r| (r.name, r.only_steward, r.new_vulnerabilities, r.failed_checks))
            .collect();
        assert_eq!(rows, [("alone", true, 0, 1), ("shared", false, 1, 0)]);
    }

    #[test]
    fn a_steward_sees_what_is_at_risk_in_production_and_the_environments_without_deploys() {
        let mut shop = with_manifest(
            repo("shop", false),
            r#"{ "schema_version": 1, "name": "x", "stewards": ["Jane Doe"], "environments": [ { "name": "local", "type": "local" }, { "name": "test", "type": "testing" }, { "name": "qa", "type": "testing" }, { "name": "prod", "type": "production", "ingress": "internet" } ] }"#,
        );
        shop.deploys = vec![crate::deploys::Deploy {
            scope: None,
            environment: "test".into(),
            deployed_at: "2026-12-01T10:00:00Z".into(),
            deployed_by: None,
            commit: "aa11".into(),
            hosts: vec![],
            partial: vec![],
            distance: None,
        }];
        let projects = [shop];
        let production = Aggregates::calculate(&projects, &Default::default()).security.production;
        let page = find_steward(&projects, None, &production, "Jane Doe").unwrap();
        let unchecked = ProductionRisk {
            vulnerabilities: None,
            image_vulnerabilities: 0,
        };
        assert_eq!(page.repositories[0].production_risk, Some(unchecked));
        let without_deploys: Vec<_> = page.without_deploys.iter().map(|e| e.environment).collect();
        assert_eq!(without_deploys, ["prod", "qa"]);
    }

    #[test]
    fn a_steward_has_the_live_repositories_of_every_spelling_and_their_pending_frameworks() {
        let written_as_name = with_manifest(
            repo("svc", false),
            r#"{ "schema_version": 1, "name": "svc", "tier": "tier3", "stewards": ["Gabriele Gustin"], "compliance": { "dora": "non-critical", "cra": "default", "nis2": "out-of-scope", "ai_act": "out-of-scope", "gdpr": "pending-assessment", "data_residency": "eu", "ads": "internal" } }"#,
        );
        let written_as_email = with_manifest(
            repo("api", false),
            r#"{ "schema_version": 1, "name": "api", "tier": "tier1", "stewards": ["gabriele.gustin@optionfactory.net"] }"#,
        );
        let archived = with_manifest(repo("old", true), r#"{ "schema_version": 1, "name": "old", "stewards": ["Gabriele Gustin"] }"#);
        let projects = [written_as_name, written_as_email, archived];

        let page = find_steward(&projects, None, &[], "gabriele.gustin@optionfactory.net").unwrap();
        assert_eq!(page.steward, "Gabriele Gustin");
        let names: Vec<_> = page.repositories.iter().map(|r| r.name).collect();
        assert_eq!(names, ["api", "svc"]);
        let pending: Vec<_> = page.pending.iter().map(|f| (f.framework, f.repositories.clone())).collect();
        assert_eq!(pending, [("gdpr", vec!["svc"])]);
        assert_eq!(page.without_compliance, ["api"]);
        assert!(find_steward(&projects, None, &[], "Someone Else").is_none());
    }
}
