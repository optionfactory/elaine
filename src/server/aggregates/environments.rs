use super::RepoRef;
use crate::deploys::Deploy;
use crate::scanners::RepoStats;
use crate::schema::{CertManagement, EnvironmentManifest, EnvironmentType, ExposureType};
use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Environments {
    /// The latest deploys, the most recent first.
    pub deploys: Vec<DeployRow>,
    /// One row per declared domain, sorted by domain.
    pub domains: Vec<DomainRow>,
}

/// A latest deploy, with what the manifest of its repository says of the environment.
#[derive(Debug, Clone, Serialize)]
pub struct DeployRow {
    #[serde(flatten)]
    pub repo: RepoRef,
    #[serde(flatten)]
    pub deploy: Deploy,
    pub environment_type: Option<EnvironmentType>,
    /// The repository has a manifest, which does not declare the environment.
    pub undeclared: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainRow {
    pub domain: String,
    pub repo: String,
    pub html_url: String,
    #[serde(rename = "type")]
    pub environment_type: Option<EnvironmentType>,
    pub ingress: Option<ExposureType>,
    pub certificates: Option<CertManagement>,
}

impl Environments {
    pub(super) fn calculate(live: &[&RepoStats]) -> Self {
        let mut domains: Vec<DomainRow> = live
            .iter()
            .flat_map(|p| {
                let envs: &[EnvironmentManifest] = p.manifest.as_ref().and_then(|m| m.environments.as_deref()).unwrap_or_default();
                envs.iter()
                    .filter(|e| e.domains.as_ref().is_some_and(|d| !d.is_empty()))
                    .flat_map(|e| {
                        e.domains.iter().flatten().map(move |domain| DomainRow {
                            domain: domain.clone(),
                            repo: p.name.clone(),
                            html_url: p.html_url.clone(),
                            environment_type: Some(e.environment_type),
                            ingress: e.ingress,
                            certificates: e.certificates,
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        domains.sort_by(|a, b| a.domain.cmp(&b.domain));

        Self {
            deploys: latest_deploys(live),
            domains,
        }
    }
}

/// The most recent first.
pub(crate) fn latest_deploys(live: &[&RepoStats]) -> Vec<DeployRow> {
    let mut rows: Vec<DeployRow> = live
        .iter()
        .flat_map(|p| p.deploys.iter().map(move |deploy| (p, deploy)))
        .map(|(p, deploy)| {
            let declared = p
                .manifest
                .iter()
                .flat_map(|m| m.environments.iter().flatten())
                .find(|e| e.name == deploy.environment);
            DeployRow {
                repo: RepoRef::of(p),
                deploy: deploy.clone(),
                environment_type: declared.map(|e| e.environment_type),
                undeclared: p.manifest.is_some() && declared.is_none(),
            }
        })
        .collect();
    rows.sort_by(|a, b| b.deploy.deployed_at.cmp(&a.deploy.deployed_at).then_with(|| a.repo.name.cmp(&b.repo.name)));
    rows
}

#[cfg(test)]
mod tests {
    use super::super::testutil::{repo, with_manifest};
    use super::*;

    #[test]
    fn the_most_recent_comes_first_and_an_environment_the_manifest_lacks_is_marked() {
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
        let mut declaring = with_manifest(
            repo("declaring", false),
            r#"{ "schema_version": 1, "name": "x", "environments": [ { "name": "prod", "type": "production" } ] }"#,
        );
        declaring.deploys = vec![deploy("prod", "2026-12-01T10:00:00Z"), deploy("production", "2026-12-03T10:00:00Z")];
        let mut without_manifest = repo("without-manifest", false);
        without_manifest.deploys = vec![deploy("prod", "2026-12-02T10:00:00Z")];

        let rows = latest_deploys(&[&declaring, &without_manifest]);
        let rows: Vec<_> = rows
            .iter()
            .map(|r| (r.repo.name.as_str(), r.deploy.environment.as_str(), r.environment_type, r.undeclared))
            .collect();
        assert_eq!(
            rows,
            [
                ("declaring", "production", None, true),
                ("without-manifest", "prod", None, false),
                ("declaring", "prod", Some(EnvironmentType::Production), false),
            ]
        );
    }
}
