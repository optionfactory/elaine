use crate::scanners::pathcollector::Pattern;
use crate::scanners::{BaseImage, CheckStatus, RepoStats, ScanContext, Scanner, ScannerKind};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

pub struct DockerScanner;
impl Scanner for DockerScanner {
    fn patterns(&self) -> Vec<(&'static str, Pattern)> {
        vec![
            ("docker_files", Pattern::FileNamePattern(Box::new(is_dockerfile))),
            ("docker_compose_files", Pattern::FileNamePattern(Box::new(is_compose_file))),
        ]
    }

    fn scan(&self, ctx: &ScanContext, stats: &mut RepoStats) -> anyhow::Result<()> {
        if stats.is_out_of_scope() {
            return Ok(());
        }
        // a symbolic link could point outside the unpacked archive
        let files = |key: &str| -> Vec<PathBuf> {
            let matches = ctx.matches.get(key).into_iter().flatten();
            matches
                .filter(|path| ctx.root.join(path).symlink_metadata().is_ok_and(|meta| meta.file_type().is_file()))
                .cloned()
                .collect()
        };
        let dockerfiles = files("docker_files");
        let compose_files = files("docker_compose_files");

        for path in &dockerfiles {
            let text = String::from_utf8_lossy(&std::fs::read(ctx.root.join(path))?).into_owned();
            stats
                .base_images
                .extend(base_images(&text).into_iter().map(|image| BaseImage { file: path.clone(), image }));
        }

        let mut run = BTreeSet::new();
        let mut unread = Vec::new();
        for path in &compose_files {
            let document = std::fs::read_to_string(ctx.root.join(path))
                .map_err(|e| e.to_string())
                .and_then(|text| serde_saphyr::from_str::<Value>(&text).map_err(|e| e.to_string()));
            match document {
                Ok(document) => {
                    for image in service_images(&document) {
                        match with_defaults(&image, &HashMap::new()) {
                            Some(image) => {
                                run.insert(image);
                            }
                            None => unread.push(format!("{}: variables without a default in {image}", path.display())),
                        }
                    }
                }
                Err(e) => unread.push(format!("{}: {e}", path.display())),
            }
        }
        if !compose_files.is_empty() {
            let known: BTreeSet<String> = stats.containers.iter().flatten().cloned().collect();
            stats.add_containers(run.difference(&known).cloned().collect());
            for reason in &unread {
                ctx.report_failure("docker", format!("Container images not read from {reason}"));
            }
            let status = if unread.is_empty() { CheckStatus::Ok } else { CheckStatus::Failed };
            stats.record_check(ScannerKind::Docker, "containers", status);
        }

        stats.docker_files = [dockerfiles, compose_files].concat();
        Ok(())
    }
}

fn is_dockerfile(name: &str) -> bool {
    ["Dockerfile", "Containerfile"]
        .iter()
        .any(|kind| name == *kind || name.strip_prefix(kind).is_some_and(|rest| rest.starts_with('.')) || name.ends_with(&format!(".{kind}")))
}

fn is_compose_file(name: &str) -> bool {
    (name.starts_with("docker-compose") || name.starts_with("compose.")) && (name.ends_with(".yml") || name.ends_with(".yaml"))
}

/// The images the services of a compose file run, as written. The one of a service with a `build` is only the name
/// given to what is built.
fn service_images(compose: &Value) -> Vec<String> {
    let services = compose.get("services").and_then(Value::as_object);
    services
        .into_iter()
        .flat_map(|services| services.values())
        .filter(|service| service.get("build").is_none())
        .filter_map(|service| service.get("image")?.as_str())
        .map(str::to_string)
        .collect()
}

/// The images the stages of a Dockerfile start from, without the other stages and `scratch`. Left out: an image with
/// a build argument the file gives no default, whose value only the build command knows.
fn base_images(dockerfile: &str) -> BTreeSet<String> {
    let mut defaults = HashMap::new();
    let mut stages = HashSet::from(["scratch".to_string()]);
    let mut images = BTreeSet::new();
    // a line that continues the one before is no instruction, whatever word it starts with
    let instructions = dockerfile.replace("\\\r\n", " ").replace("\\\n", " ");
    for instruction in instructions.lines() {
        let mut words = instruction.split_whitespace();
        match words.next().map(str::to_ascii_uppercase).as_deref() {
            // only the arguments before the first stage are seen by FROM
            Some("ARG") if stages.len() == 1 && images.is_empty() => {
                defaults.extend(
                    words
                        .filter_map(|word| word.split_once('='))
                        .map(|(name, value)| (name.to_string(), value.trim_matches(['"', '\'']).to_string())),
                );
            }
            Some("FROM") => {
                let words: Vec<&str> = words.filter(|word| !word.starts_with("--")).collect();
                let Some(written) = words.first() else { continue };
                if !stages.contains(&written.to_ascii_lowercase()) {
                    images.extend(with_defaults(written, &defaults));
                }
                if let [_, keyword, stage, ..] = words[..]
                    && keyword.eq_ignore_ascii_case("as")
                {
                    stages.insert(stage.to_ascii_lowercase());
                }
            }
            _ => {}
        }
    }
    images
}

/// The text with `$NAME`, `${NAME}` and `${NAME:-default}` replaced: `None` when a variable has neither a value nor a
/// default.
fn with_defaults(text: &str, values: &HashMap<String, String>) -> Option<String> {
    let variable = Regex::new(r"\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}$]*))?\})").expect("valid regex");
    let mut missing = false;
    let replaced = variable.replace_all(text, |captures: &regex::Captures| {
        let name = captures.get(1).or(captures.get(2)).map_or("", |name| name.as_str());
        let value = values
            .get(name)
            .cloned()
            .or_else(|| captures.get(3).map(|default| default.as_str().to_string()));
        missing |= value.is_none();
        value.unwrap_or_default()
    });
    (!missing && !replaced.contains('$')).then(|| replaced.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dockerfile_is_based_on_the_images_its_stages_start_from() {
        let found = base_images(
            r#"
ARG JDK=example/jdk25:266 NODE_VERSION
ARG ALPINE="3.21"
FROM --platform=linux/amd64 rust:1.92 AS builder
ARG JDK=ignored:1
RUN psql -c "select 1 \
  FROM accounts"
FROM builder AS tests
FROM node:${NODE_VERSION}-slim AS web
from alpine:$ALPINE
FROM ${JDK}
FROM debian:${DEBIAN:-13}
FROM scratch
COPY --from=builder /app /app
"#,
        );
        assert_eq!(
            found.into_iter().collect::<Vec<_>>(),
            ["alpine:3.21", "debian:13", "example/jdk25:266", "rust:1.92"]
        );
    }

    #[test]
    fn a_compose_file_runs_the_images_it_does_not_build() {
        let compose = serde_saphyr::from_str::<Value>(
            r#"
services:
  db:
    image: postgres:${PG:-17.6}
  app:
    image: acme/app:dev
    build: .
  cache:
    image: "redis:8"
volumes:
  data: {}
"#,
        )
        .unwrap();
        let run: BTreeSet<_> = service_images(&compose)
            .iter()
            .filter_map(|image| with_defaults(image, &HashMap::new()))
            .collect();
        assert_eq!(run.into_iter().collect::<Vec<_>>(), ["postgres:17.6", "redis:8"]);
    }

    #[test]
    fn docker_files_are_told_by_their_usual_names() {
        let dockerfiles = ["Dockerfile", "Dockerfile.dev", "app.Dockerfile", "Containerfile", "Dockerfiles", "README.md"].map(is_dockerfile);
        assert_eq!(dockerfiles, [true, true, true, true, false, false]);
        let compose = [
            "docker-compose.yml",
            "docker-compose-local.yaml",
            "compose.yaml",
            "compose.prod.yml",
            "composer.yml",
        ]
        .map(is_compose_file);
        assert_eq!(compose, [true, true, true, true, false]);
    }
}
