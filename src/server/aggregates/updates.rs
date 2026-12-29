use super::{RepoRef, manifest_meta};
use crate::image_versions;
use crate::scanners::{OutdatedDependency, RepoStats, ScannerKind};
use crate::schema::{LifecycleType, ProjectType, ServiceTier};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Updates {
    /// The images with a newer version that live repositories run or build on, sorted by affected repositories.
    pub images: Vec<OutdatedImageRow>,
    /// The same for the pinned Ansible collections.
    pub collections: Vec<OutdatedCollectionRow>,
    /// Live repositories with outdated libraries (neither images nor collections), sorted by count.
    pub repositories: Vec<OutdatedRepositoryRow>,
    /// Outdated libraries aggregated across the organization, sorted by affected repositories.
    pub libraries: Vec<OutdatedLibraryRow>,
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
pub struct OutdatedRepositoryRow {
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
pub struct OutdatedLibraryRow {
    pub artifact: String,
    /// Which stack it is a library of.
    pub scanner: Option<ScannerKind>,
    pub repos: usize,
    pub latest: String,
}

impl Updates {
    pub(super) fn calculate(live: &[&RepoStats]) -> Self {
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
        let mut images: Vec<OutdatedImageRow> = users(live, OutdatedDependency::is_image)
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
        images.sort_by_key(|row| std::cmp::Reverse(row.repos.len()));
        let mut collections: Vec<OutdatedCollectionRow> = users(live, OutdatedDependency::is_collection)
            .into_iter()
            .map(|((collection, current), used)| OutdatedCollectionRow {
                collection: collection.to_string(),
                current: current.to_string(),
                latest: used[0].1.latest.clone(),
                repos: repositories(&used),
            })
            .collect();
        collections.sort_by_key(|row| std::cmp::Reverse(row.repos.len()));

        let is_library = |dep: &&OutdatedDependency| !dep.is_image() && !dep.is_collection();
        let mut rows: Vec<OutdatedRepositoryRow> = live
            .iter()
            .filter_map(|p| {
                let count = p.outdated_dependencies.iter().flatten().filter(is_library).count();
                let (project_type, tier, lifecycle) = manifest_meta(p);
                (count > 0).then(|| OutdatedRepositoryRow {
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
        rows.sort_by_key(|r| std::cmp::Reverse(r.outdated));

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
        let mut libraries: Vec<OutdatedLibraryRow> = stale
            .into_iter()
            .map(|((artifact, scanner), library)| OutdatedLibraryRow {
                artifact,
                scanner,
                repos: library.repos.len(),
                latest: library.latest.into_iter().collect::<Vec<_>>().join(", "),
            })
            .collect();
        libraries.sort_by(|a, b| b.repos.cmp(&a.repos).then_with(|| a.artifact.cmp(&b.artifact)));

        Self {
            images,
            collections,
            repositories: rows,
            libraries,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::aggregates::Aggregates;
    use crate::server::aggregates::testutil::repo;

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
        let updates = Aggregates::calculate(&[a, b], &Default::default()).updates;
        let [mongo] = &updates.images[..] else { panic!("one image") };
        assert_eq!(
            (mongo.patch.as_deref(), mongo.minor.as_deref(), mongo.major.as_deref()),
            (Some("7.0.50"), None, Some("9.0.9"))
        );
        assert_eq!((mongo.repos.len(), mongo.base_only), (2, false));
        assert_eq!(updates.collections[0].collection, "community.docker");
        let libraries: Vec<_> = updates.libraries.iter().map(|r| (r.artifact.as_str(), r.latest.as_str())).collect();
        assert_eq!(libraries.len(), 2);
        assert!(libraries.contains(&("uuid", "1.1")) && libraries.contains(&("uuid", "2.0")));
        assert_eq!(updates.repositories.iter().map(|r| r.outdated).collect::<Vec<_>>(), [1, 1]);
    }

    #[test]
    fn libraries_aggregate_repositories_and_latest_versions() {
        let mut a = repo("a", false);
        a.outdated_dependencies = Some(vec![dep("lib:x", "1.0", "2.0"), dep("lib:y", "1.0", "2.0")]);
        let mut b = repo("b", false);
        b.outdated_dependencies = Some(vec![dep("lib:x", "1.0", "2.0"), dep("lib:x", "1.0", "3.0")]);
        let agg = Aggregates::calculate(&[a, b], &Default::default());
        let x = agg.updates.libraries.iter().find(|r| r.artifact == "lib:x").unwrap();
        assert_eq!(x.repos, 2);
        assert_eq!(x.latest, "2.0, 3.0");
    }
}
