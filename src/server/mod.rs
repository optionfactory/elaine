pub mod aggregates;
pub mod login;
pub mod routes;
mod steward;

use crate::config::Config;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DashboardStats {
    pub all: usize,
    pub live: usize,
    pub live_manifest: usize,
    /// Live repositories without a manifest, unclassified forks apart.
    pub live_nomanifest: usize,
    pub live_unclassified_forks: usize,
}

impl DashboardStats {
    pub fn calculate(projects: &[crate::scanners::RepoStats]) -> Self {
        let mut s = Self::default();
        for r in projects {
            s.all += 1;
            if r.archived {
                continue;
            }
            s.live += 1;
            if r.manifest.is_some() {
                s.live_manifest += 1;
            } else if r.is_unclassified_fork() {
                s.live_unclassified_forks += 1;
            } else {
                s.live_nomanifest += 1;
            }
        }
        s
    }
}

pub struct CacheData {
    pub projects: Vec<crate::scanners::RepoStats>,
    pub images: std::collections::BTreeMap<String, crate::images::ImageScan>,
    pub stats: DashboardStats,
    /// Precalculated analytics; recomputed together with stats whenever the scan data changes.
    pub aggregates: aggregates::Aggregates,
    /// What needs a decision, with what the last push brought; recomputed with the aggregates.
    pub attention: aggregates::Attention,
}

pub struct AppState {
    pub config: Config,
    pub http_client: reqwest::Client,
    /// Signs the session cookies; new at every start, which signs everyone out.
    pub session_key: aws_lc_rs::hmac::Key,
    pub cache: Arc<RwLock<CacheData>>,
    pub stats: Arc<crate::stats::StatsStore>,
}

#[derive(RustEmbed)]
#[folder = "src/frontend/"]
pub struct FrontendAssets;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::GithubRepository;
    use crate::scanners::RepoStats;

    fn repo(archived: bool, manifest: bool) -> RepoStats {
        let mut r = RepoStats::new_from_github(&GithubRepository {
            name: "x".into(),
            archived,
            ..Default::default()
        });
        if manifest {
            // ElaineManifest only requires `schema_version` and `name`; every other field is optional.
            r.manifest = Some(serde_json::from_str(r#"{"schema_version":1,"name":"x"}"#).unwrap());
        }
        r
    }

    #[test]
    fn empty_yields_zeros() {
        let s = DashboardStats::calculate(&[]);
        assert_eq!((s.all, s.live, s.live_manifest, s.live_nomanifest), (0, 0, 0, 0));
    }

    #[test]
    fn counts_live_manifest_vs_nomanifest() {
        let projects = vec![
            repo(false, true),
            repo(false, false),
            repo(false, false),
            repo(true, true), // archived: excluded from live counts
        ];
        let s = DashboardStats::calculate(&projects);
        assert_eq!(s.all, 4);
        assert_eq!(s.live, 3);
        assert_eq!(s.live_manifest, 1);
        assert_eq!(s.live_nomanifest, 2);
    }

    #[test]
    fn unclassified_forks_are_counted_apart_from_the_repositories_without_manifest() {
        let fork = |manifest: bool| RepoStats {
            fork: true,
            ..repo(false, manifest)
        };
        let s = DashboardStats::calculate(&[fork(false), fork(true), repo(false, false)]);
        assert_eq!((s.live, s.live_manifest, s.live_nomanifest, s.live_unclassified_forks), (3, 1, 1, 1));
    }

    #[test]
    fn archived_does_not_count_as_live_even_when_manifest() {
        let s = DashboardStats::calculate(&[repo(true, true), repo(false, true)]);
        assert_eq!(s.all, 2);
        assert_eq!(s.live, 1);
        assert_eq!(s.live_manifest, 1);
    }
}
