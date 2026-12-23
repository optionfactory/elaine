use crate::config::RegistryLogin;
use crate::images::{DOCKER_HUB, reference, registry_response, without_tag};
use crate::scanners::{OutdatedDependency, RepoStats};
use futures::StreamExt;
use reqwest::Url;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// The `kind` of the outdated dependencies that are container images: run by the repository, or a Dockerfile's base.
pub const RUN: &str = "image";
pub const BASE: &str = "base image";
/// Some registries give a hundred tags a page whatever they are asked, and hold tens of thousands: an image that goes
/// over this is not compared, rather than slowing every scan down.
const MAX_PAGES: usize = 20;

/// Every image the repository runs or builds on, with its kind and where it is written: the repository itself for the
/// ones it runs.
pub fn images_of(repo: &RepoStats) -> impl Iterator<Item = (&'static str, String, &str)> {
    let run = repo.containers.iter().flatten().map(|image| (RUN, repo.name.clone(), image.as_str()));
    let bases = repo.base_images.iter().map(|base| (BASE, base.file.display().to_string(), base.image.as_str()));
    run.chain(bases)
}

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
    let unprefixed = tag.strip_prefix('v').unwrap_or(tag);
    let first = unprefixed.find(|c: char| !c.is_ascii_digit()).unwrap_or(unprefixed.len());
    if first == 0 || unprefixed[first..].starts_with(|c: char| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(form_and_numbers(tag))
}

/// The numbers in a text, and the text around them.
fn form_and_numbers(text: &str) -> (String, Vec<u64>) {
    const DATE_DIGITS: usize = 6;
    let mut form = String::new();
    let mut numbers = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        let (text, digits) = rest.split_at(start);
        let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
        form.push_str(text);
        form.push_str(if end >= DATE_DIGITS { "<date>" } else { "<number>" });
        numbers.push(digits[..end].parse().unwrap_or(u64::MAX));
        rest = &digits[end..];
    }
    form.push_str(rest);
    (form, numbers)
}

#[derive(Debug, PartialEq)]
struct Newer {
    /// The newest tag with the same first two numbers, for a version of three.
    patch: Option<String>,
    /// The newest tag of the same major version: `current` itself when only a new major version is there.
    latest: String,
    major: Option<String>,
}

/// Where the numbers of a tag that are a major version are: its first one, and the first of each other thing it names
/// (`25` in `3.9-amazoncorretto-25`, `3` in `8.12-alpine3.18`), not the ones that count builds (`159` in
/// `10.6.109-ls159`, `14` in `2022-CU14`).
fn majors(form: &str) -> Vec<usize> {
    const BUILDS: [&str; 10] = ["", "ls", "cu", "r", "b", "p", "build", "rc", "beta", "alpha"];
    let before: Vec<&str> = form.split("<number>").collect();
    let names_something = |text: &str| {
        let word = text
            .split(|c: char| !c.is_ascii_alphabetic())
            .rfind(|word| !word.is_empty())
            .unwrap_or_default();
        !BUILDS.contains(&word.to_lowercase().as_str())
    };
    (0..before.len() - 1)
        .filter(|&at| at == 0 || (before[at] != "." && names_something(before[at])))
        .collect()
}

/// How many numbers the version at the start of a tag has: two in `17.6-alpine3.23`.
fn version_length(form: &str) -> usize {
    1 + form.split("<number>").skip(1).take_while(|between| *between == ".").count()
}

/// A tag with another major version is told apart, of the image or of something else it names, unless every numbered
/// tag of the image is a single number: those count the builds, and each replaces the one before.
fn newer(current: &str, tags: &[String]) -> Option<Newer> {
    let (form, numbers) = version(current)?;
    let numbered: Vec<(&String, String, Vec<u64>)> = tags.iter().filter_map(|tag| version(tag).map(|(form, n)| (tag, form, n))).collect();
    let builds = numbered.iter().all(|(tag, ..)| tag.bytes().all(|b| b.is_ascii_digit()));
    let newest = |accepted: &dyn Fn(&[u64]) -> bool| {
        numbered
            .iter()
            .filter(|(_, f, n)| *f == form && *n > numbers && accepted(n))
            .max_by_key(|(_, _, n)| n)
            .map(|(tag, ..)| tag.to_string())
    };
    let majors = majors(&form);
    let same_major = |n: &[u64]| builds || majors.iter().all(|&at| n[at] == numbers[at]);
    let latest = newest(&same_major);
    let major = newest(&|n| !same_major(n));
    let patch = (version_length(&form) > 2).then(|| newest(&|n| same_major(n) && n[1] == numbers[1])).flatten();
    (latest.is_some() || major.is_some()).then(|| Newer {
        patch,
        latest: latest.unwrap_or_else(|| current.to_string()),
        major,
    })
}

/// What the publisher of an image has now.
pub struct Published {
    tags: Vec<String>,
    successors: Vec<String>,
}

/// What is published of each image run at a version, by the name of the image, or why it is not known: an image only
/// built locally or a private one without a login, a rate limit.
pub async fn published(
    http: &reqwest::Client,
    images: &BTreeSet<String>,
    logins: &BTreeMap<String, RegistryLogin>,
) -> BTreeMap<String, Result<Published, String>> {
    const AT_ONCE: usize = 4;
    let names: BTreeSet<&str> = images.iter().filter(|image| tag(image).is_some()).map(|image| without_tag(image)).collect();
    futures::stream::iter(names)
        .map(|name| async move {
            let published = async {
                Ok(Published {
                    tags: tags_of(http, name, logins).await?,
                    // the tags are compared all the same
                    successors: successors_of(http, name).await.unwrap_or_else(|e| {
                        eprintln!("[{name}] The images that succeed it are not known: {e:#}");
                        Vec::new()
                    }),
                })
            };
            (name.to_string(), published.await.map_err(|e: anyhow::Error| format!("{e:#}")))
        })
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

/// Only Docker Hub lists the images of a publisher.
async fn successors_of(http: &reqwest::Client, name: &str) -> anyhow::Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Repositories {
        next: Option<String>,
        results: Vec<Repository>,
    }
    #[derive(Deserialize)]
    struct Repository {
        name: String,
    }
    let (registry, repository, _) = reference(name);
    let Some((namespace, image)) = repository.rsplit_once('/').filter(|_| registry == DOCKER_HUB) else {
        return Ok(Vec::new());
    };
    if !image.contains(|c: char| c.is_ascii_digit()) {
        return Ok(Vec::new());
    }
    // without a login only the first page is given: it is enough when the search is for a word few images have, and the
    // last one is the most specific
    for word in image.split(|c: char| !c.is_ascii_alphabetic()).rev().filter(|word| word.len() > 1) {
        let url = Url::parse_with_params(
            &format!("https://hub.docker.com/v2/namespaces/{namespace}/repositories"),
            [("page_size", "100"), ("name", word)],
        )?;
        let found: Repositories = http.get(url).send().await?.error_for_status()?.json().await?;
        if found.next.is_none() {
            let siblings: Vec<String> = found.results.into_iter().map(|repository| repository.name).collect();
            let prefix = name.strip_suffix(image).unwrap_or_default();
            return Ok(successors(image, &siblings)
                .into_iter()
                .map(|successor| format!("{prefix}{successor}"))
                .collect());
        }
    }
    anyhow::bail!("its publisher has too many images with a similar name")
}

/// The images named like this one with higher numbers, raising them one at a time from the left as far as they go:
/// `debian12-postgres16` leads to `debian13-postgres16`, the same thing on a newer base, then to
/// `debian13-postgres19`. The last one is the highest that lowers no number, also when no single step leads there:
/// `debian12-jdk21-tomcat9` to `debian13-jdk25-tomcat11`.
fn successors(image: &str, siblings: &[String]) -> Vec<String> {
    let (form, mut numbers) = form_and_numbers(image);
    let alike: Vec<(&String, Vec<u64>)> = siblings
        .iter()
        .map(|sibling| (sibling, form_and_numbers(sibling)))
        .filter(|(_, (f, _))| *f == form)
        .map(|(sibling, (_, n))| (sibling, n))
        .collect();
    let mut successors = Vec::new();
    for raised in 0..numbers.len() {
        let next = alike
            .iter()
            .filter(|(_, n)| {
                n.iter()
                    .zip(&numbers)
                    .enumerate()
                    .all(|(at, (n, current))| if at == raised { n > current } else { n == current })
            })
            .max_by_key(|(_, n)| n[raised]);
        if let Some((sibling, n)) = next {
            successors.push(sibling.to_string());
            numbers = n.clone();
        }
    }
    let highest = alike
        .iter()
        .filter(|(_, n)| *n != numbers && n.iter().zip(&numbers).all(|(n, current)| n >= current))
        .max_by_key(|(_, n)| n);
    successors.extend(highest.map(|(sibling, _)| sibling.to_string()));
    successors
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

/// Replaces the outdated images of the repository with the ones that have a newer version or a successor. An image
/// whose published versions are not known this time keeps what the last scan said of it.
pub fn compare(repo: &mut RepoStats, published: &BTreeMap<String, Result<Published, String>>) {
    let used: BTreeSet<(&str, String, String, String)> = images_of(repo)
        .filter_map(|(kind, place, image)| Some((kind, place, without_tag(image).to_string(), tag(image)?)))
        .collect();
    let known_now = |name: &String| published.get(name).and_then(|published| published.as_ref().ok());
    if let Some(known) = &mut repo.outdated_dependencies {
        known.retain(|dep| {
            let is_same = |(kind, place, name, current): &(&str, String, String, String)| {
                (*kind, place, name, current) == (dep.kind.as_str(), &dep.project, &dep.artifact, &dep.current)
            };
            !dep.is_image() || (known_now(&dep.artifact).is_none() && used.iter().any(is_same))
        });
    }
    for (kind, place, name, current) in &used {
        let Some(Published { tags, successors }) = known_now(name) else { continue };
        let outdated = repo.outdated_dependencies.get_or_insert_default();
        let newer = newer(current, tags);
        if newer.is_some() || !successors.is_empty() {
            let Newer { patch, latest, major } = newer.unwrap_or_else(|| Newer {
                patch: None,
                latest: current.clone(),
                major: None,
            });
            outdated.push(OutdatedDependency {
                project: place.clone(),
                kind: kind.to_string(),
                artifact: name.clone(),
                current: current.clone(),
                latest,
                patch,
                major,
                successors: successors.clone(),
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
    fn a_patch_keeps_the_first_two_numbers_of_a_version_of_three() {
        let patch = |current: &str, tags: &[&str]| newer(current, &tags.iter().map(|tag| tag.to_string()).collect::<Vec<_>>()).unwrap().patch;
        assert_eq!(patch("4.0.6", &["4.0.9", "4.0.20", "4.1.12", "5.0.9"]), Some("4.0.20".into()));
        assert_eq!(
            patch("v2.1.3-alpine3.18", &["v2.1.4-alpine3.19", "v2.9.4-alpine3.19"]),
            Some("v2.1.4-alpine3.19".into())
        );
        assert_eq!(patch("4.0.20", &["4.0.6", "4.1.12"]), None);
        assert_eq!(patch("17.6", &["17.12", "19.0"]), None);
    }

    #[test]
    fn another_version_in_the_tag_is_a_major_one_too_unless_it_counts_builds() {
        let java = ["3.9-amazoncorretto-27", "3.10-amazoncorretto-27"];
        assert_eq!(
            newer_than("3.9-amazoncorretto-25", &java),
            Some(("3.9-amazoncorretto-25".into(), Some("3.10-amazoncorretto-27".into())))
        );
        let same_java = ["3.10-amazoncorretto-25", "3.10-amazoncorretto-27"];
        assert_eq!(
            newer_than("3.9-amazoncorretto-25", &same_java),
            Some(("3.10-amazoncorretto-25".into(), Some("3.10-amazoncorretto-27".into())))
        );
        assert_eq!(newer_than("10.6.109-ls159", &["10.6.109-ls160"]), Some(("10.6.109-ls160".into(), None)));
        assert_eq!(
            newer_than("2022-CU14-ubuntu-22.04", &["2022-CU27-ubuntu-22.04", "2025-CU11-ubuntu-24.04"]),
            Some(("2022-CU27-ubuntu-22.04".into(), Some("2025-CU11-ubuntu-24.04".into())))
        );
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
    fn an_image_is_succeeded_by_the_ones_with_higher_numbers_in_the_name() {
        let siblings = [
            "debian12-postgres16",
            "debian12-postgres17",
            "debian13-postgres16",
            "debian13-postgres19",
            "debian13-jdk21-keycloak2",
            "debian13-jdk25-keycloak2",
            "debian13-monitoring-postgres",
            "debian12-jdk21-tomcat9",
            "debian13-jdk21-tomcat8",
            "debian13-jdk25-tomcat10",
            "debian13-jdk25-tomcat11",
        ]
        .map(str::to_string);
        assert_eq!(successors("debian12-postgres16", &siblings), ["debian13-postgres16", "debian13-postgres19"]);
        assert_eq!(successors("debian13-jdk21-keycloak2", &siblings), ["debian13-jdk25-keycloak2"]);
        assert_eq!(successors("debian12-jdk21-tomcat9", &siblings), ["debian13-jdk25-tomcat11"]);
        assert!(successors("debian13-postgres19", &siblings).is_empty());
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
        let listed = |tags: &[&str]| {
            Ok(Published {
                tags: tags.iter().map(|tag| tag.to_string()).collect(),
                successors: Vec::new(),
            })
        };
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

        // the same image as the base of a Dockerfile is another entry, dropped once the Dockerfile leaves it
        let base = |image: &str| crate::scanners::BaseImage {
            file: "Dockerfile".into(),
            image: image.into(),
        };
        repo.base_images = vec![base("postgres:17.6")];
        compare(&mut repo, &both);
        let of_postgres: Vec<_> = repo.outdated_dependencies.iter().flatten().filter(|dep| dep.artifact == "postgres").collect();
        assert_eq!(of_postgres.iter().map(|dep| dep.project.as_str()).collect::<Vec<_>>(), ["Dockerfile", ""]);

        repo.base_images = vec![base("alpine:3.21")];
        repo.containers = Some(vec!["postgres:17.6".into()]);
        compare(&mut repo, &BTreeMap::from([("postgres".into(), refused())]));
        assert_eq!(artifacts(&repo), ["postgres"]);
    }
}
