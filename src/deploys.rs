use crate::github::GithubClient;
use anyhow::{Context, Result};
use futures::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A successful deploy, read from the tag `deploy/[<scope>/]<environment>/<timestamp>` left on the deployed commit.
/// Whoever can push to the repository can write such a tag: names and hosts are untrusted text.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Deploy {
    pub scope: Option<String>,
    pub environment: String,
    /// In UTC, to the second.
    pub deployed_at: String,
    /// `None` for a lightweight tag.
    pub deployed_by: Option<String>,
    pub commit: String,
    /// Those with no later deploy of the same scope and environment. Empty when the tag does not name its hosts.
    pub hosts: Vec<String>,
    /// The options that left out a part of the playbook, such as `Tags: nginx`: only a part of the commit reached the
    /// hosts. Empty for a whole deploy, and when the tag does not say.
    pub partial: Vec<String>,
    /// `None` when GitHub did not compare them.
    pub distance: Option<Distance>,
}

/// Of the deployed commit from the default branch, at the last sync.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct Distance {
    /// The commits of the default branch that were not deployed.
    pub behind: u64,
    /// The deployed commits that are not on the default branch.
    pub ahead: u64,
}

#[derive(Deserialize)]
struct Tag {
    name: String,
    target: TagTarget,
}

/// What a tag points to: an annotated tag has a message, a tagger and its own target, a lightweight one is the commit.
#[derive(Deserialize)]
struct TagTarget {
    #[serde(rename = "__typename")]
    kind: String,
    oid: String,
    message: Option<String>,
    tagger: Option<Tagger>,
    target: Option<Box<TagTarget>>,
}

#[derive(Deserialize)]
struct Tagger {
    name: Option<String>,
    date: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page<T> {
    page_info: PageInfo,
    nodes: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageInfo {
    has_next_page: bool,
    end_cursor: Option<String>,
}

impl<T> Page<T> {
    fn next_cursor(&self) -> Option<String> {
        self.page_info.end_cursor.clone().filter(|_| self.page_info.has_next_page)
    }
}

const TAG_FIELDS: &str = "pageInfo { hasNextPage endCursor }
    nodes { name target { __typename oid ... on Tag { message tagger { name date } target { __typename oid } } } }";

/// The latest deploys of every repository not archived that has some, by repository name.
pub async fn read_latest(client: &GithubClient) -> Result<BTreeMap<String, Vec<Deploy>>> {
    #[derive(Deserialize)]
    struct Repository {
        name: String,
        refs: Option<Page<Tag>>,
    }
    let query = format!(
        r#"query($organization: String!, $cursor: String) {{
            organization(login: $organization) {{
                repositories(first: 100, after: $cursor, isArchived: false) {{
                    pageInfo {{ hasNextPage endCursor }}
                    nodes {{ name refs(refPrefix: "refs/tags/deploy/", first: 100) {{ {TAG_FIELDS} }} }}
                }}
            }}
        }}"#
    );
    let mut deploys = BTreeMap::new();
    let mut cursor = None;
    loop {
        let mut data = client.graphql(&query, serde_json::json!({ "cursor": cursor })).await?;
        let page: Page<Repository> = serde_json::from_value(data["organization"]["repositories"].take())?;
        cursor = page.next_cursor();
        for repository in page.nodes {
            let Some(refs) = repository.refs else {
                continue;
            };
            let next_tags = refs.next_cursor();
            let mut tags = refs.nodes;
            if next_tags.is_some() {
                tags.extend(remaining_tags(client, &repository.name, next_tags).await?);
            }
            let latest = latest(&tags);
            if !latest.is_empty() {
                deploys.insert(repository.name, latest);
            }
        }
        if cursor.is_none() {
            break;
        }
    }
    Ok(stream::iter(deploys)
        .map(|(name, mut latest)| async move {
            match distances(client, &name, &latest).await {
                Ok(distances) => latest.iter_mut().for_each(|d| d.distance = distances.get(&d.commit).copied()),
                Err(e) => eprintln!("[{name}] 🔥 The deployed commits were not compared with the default branch: {e:#}"),
            }
            (name, latest)
        })
        .buffered(4)
        .collect()
        .await)
}

async fn remaining_tags(client: &GithubClient, repository: &str, mut cursor: Option<String>) -> Result<Vec<Tag>> {
    let query = format!(
        r#"query($organization: String!, $repository: String!, $cursor: String) {{
            repository(owner: $organization, name: $repository) {{
                refs(refPrefix: "refs/tags/deploy/", first: 100, after: $cursor) {{ {TAG_FIELDS} }}
            }}
        }}"#
    );
    let mut tags = Vec::new();
    while cursor.is_some() {
        let variables = serde_json::json!({ "repository": repository, "cursor": cursor });
        let mut data = client.graphql(&query, variables).await?;
        let page: Page<Tag> = serde_json::from_value(data["repository"]["refs"].take())?;
        cursor = page.next_cursor();
        tags.extend(page.nodes);
    }
    Ok(tags)
}

/// By deployed commit.
async fn distances(client: &GithubClient, repository: &str, deploys: &[Deploy]) -> Result<BTreeMap<String, Distance>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Comparison {
        ahead_by: u64,
        behind_by: u64,
    }
    let commits: BTreeSet<&str> = deploys.iter().map(|d| d.commit.as_str()).collect();
    // an alias cannot start with a digit; the ids are hexadecimal, `parse` let nothing else through
    let comparisons: String = commits
        .iter()
        .map(|oid| format!("c{oid}: compare(headRef: \"{oid}\") {{ aheadBy behindBy }} "))
        .collect();
    let query = format!(
        "query($organization: String!, $repository: String!) {{
            repository(owner: $organization, name: $repository) {{ defaultBranchRef {{ {comparisons} }} }}
        }}"
    );
    let mut data = client.graphql(&query, serde_json::json!({ "repository": repository })).await?;
    let compared: BTreeMap<String, Option<Comparison>> =
        serde_json::from_value(data["repository"]["defaultBranchRef"].take()).context("no comparison in the answer")?;
    Ok(compared
        .into_iter()
        .filter_map(|(alias, c)| {
            let c = c?;
            let distance = Distance {
                behind: c.behind_by,
                ahead: c.ahead_by,
            };
            Some((alias.strip_prefix('c')?.to_string(), distance))
        })
        .collect())
}

/// `None` for a tag that is not the one of a deploy.
fn parse(tag: &Tag) -> Option<Deploy> {
    let is_identifier = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    let parts: Vec<&str> = tag.name.split('/').collect();
    let (scope, environment, timestamp) = match parts[..] {
        [environment, timestamp] => (None, environment, timestamp),
        [scope, environment, timestamp] => (Some(scope), environment, timestamp),
        _ => return None,
    };
    if !is_identifier(environment) || !scope.is_none_or(is_identifier) {
        return None;
    }

    let commit = tag.target.target.as_deref().unwrap_or(&tag.target);
    if commit.kind != "Commit" || !commit.oid.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }

    let utc = |format: &str| {
        let named = jiff::civil::DateTime::strptime(format, timestamp).ok()?;
        jiff::tz::TimeZone::UTC.to_timestamp(named).ok()
    };
    let tagger = tag.target.tagger.as_ref();
    let deployed_at = match utc("%Y%m%dT%H%M%SZ") {
        Some(deployed_at) => deployed_at,
        // The tags older than the callback of optionfactory.services have the local time of who deployed in the name:
        // the tagger has its offset too, a lightweight tag does not and is a few hours off.
        None => {
            let named = utc("%Y-%m-%d_%H-%M-%S")?;
            tagger.and_then(|t| t.date.as_ref()?.parse().ok()).unwrap_or(named)
        }
    };

    let message = tag.target.message.as_deref().unwrap_or_default();
    let field = |key: &str| message.lines().find_map(|line| line.strip_prefix(key)?.strip_prefix(": ")).map(str::trim);
    Some(Deploy {
        scope: scope.map(str::to_string),
        environment: environment.to_string(),
        deployed_at: deployed_at.to_string(),
        deployed_by: tagger.and_then(|t| t.name.clone()),
        commit: commit.oid.clone(),
        hosts: field("Hosts")
            .into_iter()
            .flat_map(|hosts| hosts.split(','))
            .map(|host| host.trim().to_string())
            .filter(|host| !host.is_empty())
            .collect(),
        partial: [("Tags", "all"), ("Skip-tags", "none"), ("Start-at-task", "none")]
            .into_iter()
            .filter_map(|(key, whole)| field(key).filter(|value| *value != whole).map(|value| format!("{key}: {value}")))
            .collect(),
        distance: None,
    })
}

/// The latest deploy of each host of a scope and environment, the most recent first within them. One that names no
/// host counts only while it is the latest of its scope and environment.
fn latest(tags: &[Tag]) -> Vec<Deploy> {
    let mut deploys: Vec<Deploy> = tags.iter().filter_map(parse).collect();
    deploys.sort_by(|a, b| b.deployed_at.cmp(&a.deployed_at));
    let mut deployed_hosts: BTreeMap<(Option<String>, String), BTreeSet<String>> = BTreeMap::new();
    deploys.retain_mut(|deploy| {
        let target = (deploy.scope.clone(), deploy.environment.clone());
        let is_latest = !deployed_hosts.contains_key(&target);
        let hosts = deployed_hosts.entry(target).or_default();
        deploy.hosts.retain(|host| hosts.insert(host.clone()));
        is_latest || !deploy.hosts.is_empty()
    });
    deploys.sort_by(|a, b| (&a.scope, &a.environment).cmp(&(&b.scope, &b.environment)));
    deploys
}

#[cfg(test)]
mod tests {
    use super::*;

    fn annotated(name: &str, oid: &str, message: &str) -> Tag {
        serde_json::from_value(serde_json::json!({ "name": name, "target": {
            "__typename": "Tag", "oid": "ffff", "message": message,
            "tagger": { "name": "Jane Doe", "date": "2026-12-18T11:26:18+01:00" },
            "target": { "__typename": "Commit", "oid": oid },
        }}))
        .unwrap()
    }

    fn lightweight(name: &str) -> Tag {
        serde_json::from_value(serde_json::json!({ "name": name, "target": { "__typename": "Commit", "oid": "aa11" } })).unwrap()
    }

    #[test]
    fn a_tag_of_the_callback_says_who_deployed_what_where() {
        let message = "Playbook: ansible/site.yml\nHosts: 192.0.2.10, 192.0.2.11\nLimit: testing\nTags: nginx\nSkip-tags: none\nStart-at-task: none\n";
        let deploy = parse(&annotated("acme/testing/20261229T101523Z", "aa11", message)).unwrap();
        let expected = Deploy {
            scope: Some("acme".into()),
            environment: "testing".into(),
            deployed_at: "2026-12-29T10:15:23Z".into(),
            deployed_by: Some("Jane Doe".into()),
            commit: "aa11".into(),
            hosts: vec!["192.0.2.10".into(), "192.0.2.11".into()],
            partial: vec!["Tags: nginx".into()],
            distance: None,
        };
        assert_eq!(deploy, expected);
        assert_eq!(parse(&annotated("testing/20261229T101523Z", "aa11", message)).unwrap().scope, None);
    }

    #[test]
    fn an_older_tag_has_the_date_of_its_tagger_or_the_one_in_its_name() {
        let deploy = parse(&annotated("acme/testing/2026-12-18_11-26-18", "aa11", "Deploy on acme done by jane\n")).unwrap();
        assert_eq!(deploy.deployed_at, "2026-12-18T10:26:18Z");
        assert!(deploy.hosts.is_empty() && deploy.partial.is_empty());

        let deploy = parse(&lightweight("acme/testing/2026-12-18_11-26-18")).unwrap();
        assert_eq!((deploy.deployed_at.as_str(), deploy.deployed_by), ("2026-12-18T11:26:18Z", None));
    }

    #[test]
    fn what_is_not_a_deploy_is_ignored() {
        for name in [
            "20261229T101523Z",
            "testing/latest",
            "testing/20261399T101523Z",
            "a/b/testing/20261229T101523Z",
            "<b>/20261229T101523Z",
        ] {
            assert!(parse(&lightweight(name)).is_none(), "{name}");
        }
    }

    #[test]
    fn a_host_has_the_commit_of_the_latest_tag_that_names_it() {
        let tags = [
            annotated("testing/20261201T000000Z", "aa01", "Hosts: web, db"),
            annotated("testing/20261203T000000Z", "aa03", "Hosts: db"),
            annotated("testing/20261202T000000Z", "aa02", "Hosts: web"),
            annotated("production/20261115T000000Z", "aa00", "Hosts: web"),
        ];
        let latest = latest(&tags);
        let deployed: Vec<_> = latest.iter().map(|d| (d.environment.as_str(), d.commit.as_str(), d.hosts.join(" "))).collect();
        assert_eq!(
            deployed,
            [
                ("production", "aa00", "web".to_string()),
                ("testing", "aa03", "db".to_string()),
                ("testing", "aa02", "web".to_string())
            ]
        );
    }

    #[test]
    fn a_deploy_without_hosts_counts_until_the_next_one() {
        let old = "testing/2026-11-01_10-00-00";
        let newer = [lightweight(old), lightweight("testing/2026-11-02_10-00-00")];
        assert_eq!(
            latest(&newer).iter().map(|d| d.deployed_at.as_str()).collect::<Vec<_>>(),
            ["2026-11-02T10:00:00Z"]
        );

        let named = [lightweight(old), annotated("testing/20261201T000000Z", "aa01", "Hosts: web")];
        assert_eq!(latest(&named).iter().map(|d| d.commit.as_str()).collect::<Vec<_>>(), ["aa01"]);
    }
}
