use crate::config::RegistryLogin;
use crate::images::{reference, registry_response, without_tag};
use crate::scanners::{OutdatedDependency, RepoStats};
use futures::StreamExt;
use reqwest::Url;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// The `kind` of the outdated dependencies that are container images.
const KIND: &str = "image";
/// Far above what a registry pages today, and only there to end the reading of one that never stops.
const MAX_PAGES: usize = 100;

/// The tag an image is run at, also when a digest follows it: `None` when neither tells a version.
fn tag(image: &str) -> Option<String> {
    let image = image.split_once('@').map_or(image, |(name, _)| name);
    let (_, _, tag) = reference(image);
    version(&tag).map(|_| tag)
}

/// The numbers of a tag and its form, the text around them: only tags of the same form are versions of the same thing
/// (`8.12-alpine` is newer than `6.2-alpine`, `8.12` and `8.12-alpine3.23` are something else). `None` for a tag that
/// does not start with a number of its own: `latest`, a code name, a commit. A date is another form than a version.
fn version(tag: &str) -> Option<(String, Vec<u64>)> {
    const DATE_DIGITS: usize = 6;
    let unprefixed = tag.strip_prefix('v').unwrap_or(tag);
    let first = unprefixed.find(|c: char| !c.is_ascii_digit()).unwrap_or(unprefixed.len());
    if first == 0 || unprefixed[first..].starts_with(|c: char| c.is_ascii_alphabetic()) {
        return None;
    }
    let mut form = String::new();
    let mut numbers = Vec::new();
    let mut rest = tag;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        let (text, digits) = rest.split_at(start);
        let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
        form.push_str(text);
        form.push_str(if end >= DATE_DIGITS { "<date>" } else { "<number>" });
        numbers.push(digits[..end].parse().ok()?);
        rest = &digits[end..];
    }
    form.push_str(rest);
    Some((form, numbers))
}

#[derive(Debug, PartialEq)]
struct Newer {
    /// The newest tag of the same major version: `current` itself when only a new major version is there.
    latest: String,
    major: Option<String>,
}

/// The first number of a tag is its major version, unless every numbered tag of the image is a single number: those
/// count the builds, and each replaces the one before.
fn newer(current: &str, tags: &[String]) -> Option<Newer> {
    let (form, numbers) = version(current)?;
    let numbered: Vec<(&String, String, Vec<u64>)> = tags.iter().filter_map(|tag| version(tag).map(|(form, n)| (tag, form, n))).collect();
    let builds = numbered.iter().all(|(tag, ..)| tag.bytes().all(|b| b.is_ascii_digit()));
    let newest = |major: bool| {
        numbered
            .iter()
            .filter(|(_, f, n)| *f == form && *n > numbers && (!builds && n[0] != numbers[0]) == major)
            .max_by_key(|(_, _, n)| n)
            .map(|(tag, ..)| tag.to_string())
    };
    let (latest, major) = (newest(false), newest(true));
    (latest.is_some() || major.is_some()).then(|| Newer {
        latest: latest.unwrap_or_else(|| current.to_string()),
        major,
    })
}

/// The tags of each image run at a version, by the name of the image, or why its registry did not list them: an image
/// only built locally or a private one without a login, a rate limit.
pub async fn list_tags(
    http: &reqwest::Client,
    images: &BTreeSet<String>,
    logins: &BTreeMap<String, RegistryLogin>,
) -> BTreeMap<String, Result<Vec<String>, String>> {
    const AT_ONCE: usize = 4;
    let names: BTreeSet<&str> = images.iter().filter(|image| tag(image).is_some()).map(|image| without_tag(image)).collect();
    futures::stream::iter(names)
        .map(|name| async move { (name.to_string(), tags_of(http, name, logins).await.map_err(|e| format!("{e:#}"))) })
        .buffer_unordered(AT_ONCE)
        .collect()
        .await
}

async fn tags_of(http: &reqwest::Client, name: &str, logins: &BTreeMap<String, RegistryLogin>) -> anyhow::Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Page {
        /// `null` for a repository whose tags were all removed.
        tags: Option<Vec<String>>,
    }
    let (registry, repository, _) = reference(name);
    let mut url = Url::parse(&format!("https://{registry}/v2/{repository}/tags/list?n=1000"))?;
    let mut tags = Vec::new();
    for _ in 0..MAX_PAGES {
        let response = registry_response(http, &registry, logins, || http.get(url.clone())).await?.error_for_status()?;
        let next = match response.headers().get(reqwest::header::LINK) {
            Some(link) => next_page(&url, link.to_str()?)?,
            None => None,
        };
        tags.extend(response.json::<Page>().await?.tags.unwrap_or_default());
        match next {
            Some(next) => url = next,
            None => return Ok(tags),
        }
    }
    anyhow::bail!("more than {MAX_PAGES} pages of tags")
}

/// The page a `<...>; rel="next"` header leads to, on the same registry: the login is not for another host.
fn next_page(url: &Url, link: &str) -> anyhow::Result<Option<Url>> {
    let Some(target) = link
        .split(',')
        .filter(|entry| entry.contains("rel=\"next\""))
        .find_map(|entry| entry.trim().strip_prefix('<')?.split_once('>'))
    else {
        return Ok(None);
    };
    let next = url.join(target.0)?;
    if next.origin() != url.origin() {
        anyhow::bail!("the next page of tags is on another host");
    }
    Ok(Some(next))
}

/// Replaces the outdated images of the repository with the ones `tags` has a newer version of. An image whose tags
/// were not listed this time keeps what the last scan said of it.
pub fn compare(repo: &mut RepoStats, tags: &BTreeMap<String, Result<Vec<String>, String>>) {
    let run: BTreeSet<(String, String)> = repo
        .containers
        .iter()
        .flatten()
        .filter_map(|image| Some((without_tag(image).to_string(), tag(image)?)))
        .collect();
    let listed = |name: &String| tags.get(name).and_then(|tags| tags.as_ref().ok());
    if let Some(known) = &mut repo.outdated_dependencies {
        known.retain(|dep| dep.kind != KIND || (listed(&dep.artifact).is_none() && run.contains(&(dep.artifact.clone(), dep.current.clone()))));
    }
    for (name, current) in &run {
        let Some(tags) = listed(name) else { continue };
        let outdated = repo.outdated_dependencies.get_or_insert_default();
        if let Some(Newer { latest, major }) = newer(current, tags) {
            outdated.push(OutdatedDependency {
                project: repo.name.clone(),
                kind: KIND.to_string(),
                artifact: name.clone(),
                current: current.clone(),
                latest,
                major,
                scanner: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::GithubRepository;

    fn newer_than(current: &str, tags: &[&str]) -> Option<(String, Option<String>)> {
        let tags: Vec<String> = tags.iter().map(|tag| tag.to_string()).collect();
        newer(current, &tags).map(|newer| (newer.latest, newer.major))
    }

    #[test]
    fn the_newest_of_the_same_major_and_the_newer_major_are_both_told() {
        let postgres = ["17", "17.6", "17.9", "17.10", "18.4", "19.0", "19.1-alpine", "19rc1", "latest"];
        assert_eq!(newer_than("17.6", &postgres), Some(("17.10".into(), Some("19.0".into()))));
        assert_eq!(newer_than("17.10", &postgres), Some(("17.10".into(), Some("19.0".into()))));
        assert_eq!(newer_than("18.1", &postgres), Some(("18.4".into(), Some("19.0".into()))));
        assert_eq!(newer_than("19.0", &postgres), None);
        assert_eq!(newer_than("latest", &postgres), None);
    }

    #[test]
    fn single_numbers_are_builds_only_when_the_image_has_no_other_version() {
        assert_eq!(newer_than("257", &["257", "266", "latest"]), Some(("266".into(), None)));
        assert_eq!(newer_than("6", &["6", "6.2", "8", "8.12"]), Some(("6".into(), Some("8".into()))));
    }

    #[test]
    fn dates_and_commits_are_not_newer_versions() {
        assert_eq!(newer_than("3", &["3", "3.21", "20250108"]), None);
        assert_eq!(newer_than("1a2b3c4", &["1a2b3c4", "9a9b9c9"]), None);
    }

    #[test]
    fn the_next_page_of_tags_stays_on_the_registry() {
        let url = Url::parse("https://ghcr.io/v2/acme/app/tags/list?n=1000").unwrap();
        let next = next_page(&url, "</v2/acme/app/tags/list?last=1.0&n=1000>; rel=\"next\"").unwrap();
        assert_eq!(next.unwrap().as_str(), "https://ghcr.io/v2/acme/app/tags/list?last=1.0&n=1000");
        assert!(next_page(&url, "<https://example.com/v2/>; rel=\"next\"").is_err());
    }

    #[test]
    fn an_image_whose_tags_are_not_listed_keeps_what_was_known_while_it_is_run() {
        let mut repo = RepoStats::new_from_github(&GithubRepository::default());
        repo.add_containers(vec!["postgres:17.6@sha256:abc".into(), "ghcr.io/acme/app:1.0".into()]);
        let artifacts = |repo: &RepoStats| -> Vec<String> { repo.outdated_dependencies.iter().flatten().map(|dep| dep.artifact.clone()).collect() };
        let listed = |tags: &[&str]| Ok(tags.iter().map(|tag| tag.to_string()).collect());
        let refused = || Err("429".to_string());

        compare(
            &mut repo,
            &BTreeMap::from([("postgres".into(), refused()), ("ghcr.io/acme/app".into(), refused())]),
        );
        assert!(repo.outdated_dependencies.is_none());

        let both = BTreeMap::from([
            ("postgres".into(), listed(&["17.6", "17.9"])),
            ("ghcr.io/acme/app".into(), listed(&["1.0", "1.1"])),
        ]);
        compare(&mut repo, &both);
        assert_eq!(artifacts(&repo), ["ghcr.io/acme/app", "postgres"]);

        repo.containers = Some(vec!["postgres:17.6".into()]);
        compare(&mut repo, &BTreeMap::from([("postgres".into(), refused())]));
        assert_eq!(artifacts(&repo), ["postgres"]);
    }
}
