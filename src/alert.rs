use crate::config::AlertsConfig;
use crate::images::{self, ImageScan, ImageVulnerability, Severity};
use crate::scanners::secrets::{SECRETS_SINCE, SecretFile, SecretKind};
use crate::scanners::{RepoStats, Vulnerability};
use crate::schema::ServiceTier;
use crate::server::aggregates::{Exposure, tier_weight};
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::net::IpAddr;

/// What one push carried.
pub struct Scan<'a> {
    pub projects: &'a [RepoStats],
    pub images: &'a BTreeMap<String, ImageScan>,
}

/// The vulnerabilities of what the repositories ship in `current` that `previous` did not have, once per repository,
/// artifact and advisory: a new version of a dependency still vulnerable to the same advisory is not new, one that
/// moves from a test dependency into what ships is.
///
/// Without a previous push (the first one, or the first after a restore) nothing is new. A repository counts only when
/// both pushes scanned it for vulnerabilities, so one failed scan does not make all its vulnerabilities look new at the
/// next; one that appears for the first time counts whole. Only the repositories the alerts cover count (see
/// [`RepoStats::is_alerted`]).
pub fn new_vulnerabilities<'a>(previous: Option<&[RepoStats]>, current: &'a [RepoStats]) -> Vec<(&'a RepoStats, &'a Vulnerability)> {
    let Some(previous) = previous else {
        return Vec::new();
    };
    let known: HashMap<&str, Option<HashSet<(&str, &str)>>> = previous
        .iter()
        .map(|repo| {
            let vulns = repo.vulnerabilities.as_ref().map(|vulns| {
                vulns
                    .iter()
                    .filter(|v| !v.build_only)
                    .map(|v| (v.artifact.as_str(), v.vuln_id.as_str()))
                    .collect()
            });
            (repo.name.as_str(), vulns)
        })
        .collect();
    let mut found = Vec::new();
    for repo in current.iter().filter(|repo| repo.is_alerted()) {
        let Some(vulns) = &repo.vulnerabilities else {
            continue;
        };
        let before = match known.get(repo.name.as_str()) {
            Some(None) => continue,
            Some(Some(before)) => Some(before),
            None => None,
        };
        let mut seen = HashSet::new();
        for vuln in vulns.iter().filter(|v| !v.build_only) {
            let key = (vuln.artifact.as_str(), vuln.vuln_id.as_str());
            if before.is_none_or(|before| !before.contains(&key)) && seen.insert(key) {
                found.push((repo, vuln));
            }
        }
    }
    found
}

/// A fixable vulnerability of an image, with the repositories the alerts cover that run it.
pub struct NewImageVulnerability<'a> {
    pub image: &'a str,
    pub vuln: &'a ImageVulnerability,
    pub repos: Vec<&'a str>,
}

/// The fixable high and critical vulnerabilities of the images in `current` that `previous` did not have, once per
/// image, package and advisory. The image is compared without its tag, so that moving a project to a newer tag does not
/// announce again what the newer tag still has.
///
/// The same rules as for the dependencies: nothing when the previous push scanned no image at all (the first one, or
/// the first from a scanning machine with grype); an image counts only when both pushes scanned it, and one that
/// appears for the first time counts whole. A tag the previous push could not scan (the registry rate limits the
/// inspections) is skipped as well, not compared with the other tags of its image, which do not have its packages.
/// An image that no repository covered by the alerts runs is left out.
pub fn new_image_vulnerabilities<'a>(previous: Option<&BTreeMap<String, ImageScan>>, current: &Scan<'a>) -> Vec<NewImageVulnerability<'a>> {
    let Some(previous) = previous.filter(|previous| previous.values().any(|scan| matches!(scan, ImageScan::Scanned { .. }))) else {
        return Vec::new();
    };
    let mut known: HashMap<&str, Option<HashSet<(&str, &str)>>> = HashMap::new();
    for (image, scan) in previous {
        let entry = known.entry(images::without_tag(image)).or_default();
        if let ImageScan::Scanned { vulnerabilities } = scan {
            entry
                .get_or_insert_default()
                .extend(vulnerabilities.iter().map(|v| (v.package.as_str(), v.vuln_id.as_str())));
        }
    }
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for (image, scan) in current.images {
        let ImageScan::Scanned { vulnerabilities } = scan else {
            continue;
        };
        if previous.get(image).is_some_and(|before| !matches!(before, ImageScan::Scanned { .. })) {
            continue;
        }
        let name = images::without_tag(image);
        let before = match known.get(name) {
            Some(None) => continue,
            Some(Some(before)) => Some(before),
            None => None,
        };
        let repos: Vec<&str> = current
            .projects
            .iter()
            .filter(|p| p.is_alerted() && p.containers.iter().flatten().any(|c| c == image))
            .map(|p| p.name.as_str())
            .collect();
        if repos.is_empty() {
            continue;
        }
        for vuln in vulnerabilities.iter().filter(|v| v.severity >= Severity::High) {
            let key = (vuln.package.as_str(), vuln.vuln_id.as_str());
            if before.is_none_or(|before| !before.contains(&key)) && seen.insert((name, key)) {
                found.push(NewImageVulnerability {
                    image,
                    vuln,
                    repos: repos.clone(),
                });
            }
        }
    }
    found
}

/// The files with a secret inside that `previous` did not have, by the same rules: a repository counts only when both
/// pushes looked for secrets, one that appears for the first time counts whole.
pub fn new_secrets<'a>(previous: Option<&[RepoStats]>, current: &'a [RepoStats]) -> Vec<(&'a RepoStats, &'a SecretFile)> {
    let Some(previous) = previous else {
        return Vec::new();
    };
    let known: HashMap<&str, &RepoStats> = previous.iter().map(|repo| (repo.name.as_str(), repo)).collect();
    let mut found = Vec::new();
    for repo in current.iter().filter(|repo| repo.is_alerted()) {
        let before = known.get(repo.name.as_str());
        if before.is_some_and(|before| before.scan_format < SECRETS_SINCE) {
            continue;
        }
        let is_new = |secret: &&SecretFile| before.is_none_or(|before| !before.committed_secrets.contains(secret));
        found.extend(repo.committed_secrets.iter().filter(is_new).map(|secret| (repo, secret)));
    }
    found
}

/// The vulnerabilities a push brought that the push before it did not have, as the mail counts them: kept with the data for the
/// attention page, and replaced at the next push, whether or not mail is configured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastPush {
    /// When the server received the push.
    pub received_at: String,
    pub vulnerabilities: Vec<LastPushVulnerability>,
    pub image_vulnerabilities: Vec<LastPushImageVulnerability>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastPushVulnerability {
    pub repository: String,
    pub artifact: String,
    pub version: String,
    pub advisory: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastPushImageVulnerability {
    pub image: String,
    pub package: String,
    pub version: String,
    pub fixed_in: String,
    pub advisory: String,
    pub repositories: Vec<String>,
}

impl LastPush {
    /// `None` without a previous push: with nothing to compare with, nothing is new, and nothing says so either.
    pub fn between(previous: Option<Scan<'_>>, current: &Scan<'_>, received_at: String) -> Option<Self> {
        let previous = previous?;
        let vulnerabilities = new_vulnerabilities(Some(previous.projects), current.projects)
            .into_iter()
            .map(|(repo, vuln)| LastPushVulnerability {
                repository: repo.name.clone(),
                artifact: vuln.artifact.clone(),
                version: vuln.version.clone(),
                advisory: vuln.vuln_id.clone(),
            })
            .collect();
        let image_vulnerabilities = new_image_vulnerabilities(Some(previous.images), current)
            .into_iter()
            .map(|hit| LastPushImageVulnerability {
                image: hit.image.to_string(),
                package: hit.vuln.package.clone(),
                version: hit.vuln.version.clone(),
                fixed_in: hit.vuln.fixed_in.clone(),
                advisory: hit.vuln.vuln_id.clone(),
                repositories: hit.repos.iter().map(|name| name.to_string()).collect(),
            })
            .collect();
        Some(Self {
            received_at,
            vulnerabilities,
            image_vulnerabilities,
        })
    }
}

/// The entries one mail lists: a push holds whatever its sender wrote, and a mail of thousands helps nobody; the rest
/// is on the dashboard.
const MOST_LISTED: usize = 200;

/// Mails the vulnerabilities and the committed secrets `current` brings over `previous`, if any.
pub async fn notify(alerts: &AlertsConfig, previous: Option<Scan<'_>>, current: Scan<'_>, dashboard: Option<&str>) -> anyhow::Result<()> {
    let found = new_vulnerabilities(previous.as_ref().map(|p| p.projects), current.projects);
    let found_in_images = new_image_vulnerabilities(previous.as_ref().map(|p| p.images), &current);
    let secrets = new_secrets(previous.as_ref().map(|p| p.projects), current.projects);
    if found.is_empty() && found_in_images.is_empty() && secrets.is_empty() {
        return Ok(());
    }
    let mail = Mail::compose(&secrets, &found, &found_in_images, current.projects);
    let message = Message::builder()
        .from(Mailbox::new(Some("Elaine".into()), alerts.from.email.clone()))
        .to(alerts.to.clone())
        .subject(mail.subject())
        .multipart(MultiPart::alternative_plain_html(mail.text(dashboard), mail.html(dashboard)))?;
    let loopback = alerts.smtp_host == "localhost" || alerts.smtp_host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    let builder = if loopback {
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&alerts.smtp_host)
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&alerts.smtp_host)?
    };
    // the relay of Google Workspace refuses an EHLO name outside the domain
    let transport = builder
        .port(alerts.smtp_port)
        .hello_name(ClientId::Domain(alerts.from.email.domain().to_string()))
        .build();
    transport.send(message).await?;
    eprintln!(
        "[Alert] Mailed {} new vulnerabilities and {} new secrets to {}.",
        mail.total, mail.secrets, alerts.to
    );
    Ok(())
}

/// Tier 1 or 2 and reachable from outside: what to look at first, as on the risk matrix of the dashboard.
fn looks_first(repo: &RepoStats) -> bool {
    let tier = repo.manifest.as_ref().and_then(|m| m.tier);
    matches!(tier, Some(ServiceTier::Tier1 | ServiceTier::Tier2)) && Exposure::of(repo).reaches_outside()
}

fn in_tier1(repo: &RepoStats) -> bool {
    repo.manifest.as_ref().and_then(|m| m.tier) == Some(ServiceTier::Tier1)
}

/// A repository the mail names, with what is new in it: its committed secrets, then the vulnerabilities in its own
/// dependencies and in the images it runs.
struct Touched<'a> {
    repo: &'a RepoStats,
    secrets: Vec<&'a SecretFile>,
    found: Vec<&'a Vulnerability>,
    /// Indexes in the new vulnerabilities of the images, which several repositories can share.
    found_in_images: Vec<usize>,
}

impl Touched<'_> {
    fn rows(&self) -> usize {
        self.secrets.len() + self.found.len() + self.found_in_images.len()
    }

    /// A new secret comes first, whatever the tier: it is to be replaced at once. Without a manifest the tier and the exposure are the defaults of the risk matrix: tier 4, unknown.
    fn rank(&self) -> (bool, std::cmp::Reverse<u32>, u32, std::cmp::Reverse<usize>) {
        let tier = self.repo.manifest.as_ref().and_then(|m| m.tier).unwrap_or(ServiceTier::Tier4);
        (
            self.secrets.is_empty(),
            std::cmp::Reverse(tier_weight(tier)),
            Exposure::of(self.repo).priority(),
            std::cmp::Reverse(self.rows()),
        )
    }

    fn label(&self) -> String {
        let Some(manifest) = &self.repo.manifest else {
            return "No manifest".to_string();
        };
        let tier = manifest
            .tier
            .map(|tier| label(&tier).replace("tier", "Tier "))
            .unwrap_or_else(|| "No tier".to_string());
        let exposure = match Exposure::of(self.repo) {
            Exposure::Internet => "internet",
            Exposure::RestrictedVpn => "VPN",
            Exposure::RestrictedIp => "IP list",
            Exposure::RestrictedGeoIp => "geo IP",
            Exposure::RestrictedPam => "PAM",
            Exposure::Local => "local",
            Exposure::NoneExposed => "no ingress",
            Exposure::Unknown => "exposure unknown",
        };
        format!("{tier} · {exposure}")
    }

    /// As the manifest writes them, once each; `None` without a manifest, whose label says so.
    fn stewards(&self) -> Option<String> {
        let manifest = self.repo.manifest.as_ref()?;
        let mut stewards: Vec<&str> = Vec::new();
        for steward in manifest.stewards.iter().flatten() {
            if !stewards.contains(&steward.as_str()) {
                stewards.push(steward);
            }
        }
        if stewards.is_empty() {
            return Some("No steward declared".to_string());
        }
        Some(format!("Stewards: {}", stewards.join(", ")))
    }
}

/// One entry of a repository in the mail: the packages, each with its version, that one advisory hits in the same place.
struct Finding<'a> {
    /// `None` for the repository's own dependencies.
    image: Option<&'a str>,
    packages: Vec<(&'a str, &'a str)>,
    advisory: &'a str,
    /// The scanner for a dependency; for an image, `image` and the severity.
    found_by: String,
    fixed_in: Option<&'a str>,
}

/// What one mail says: the new secrets and vulnerabilities by repository, the most important repository first, and the
/// numbers over them.
struct Mail<'a> {
    /// Files, apart from `total`, which counts vulnerabilities.
    secrets: usize,
    total: usize,
    in_dependencies: usize,
    found_in_images: &'a [NewImageVulnerability<'a>],
    /// Of the new vulnerabilities, those of a repository in tier 1 or 2 reachable from outside, and of one in tier 1.
    first: usize,
    in_tier1: usize,
    touched: usize,
    /// The repositories listed, within the entries one mail lists.
    repositories: Vec<Touched<'a>>,
    left: usize,
    /// Every known vulnerability in what the live repositories ship, new or not.
    shipped_in_all: usize,
}

impl<'a> Mail<'a> {
    fn compose(
        secrets: &[(&'a RepoStats, &'a SecretFile)],
        found: &[(&'a RepoStats, &'a Vulnerability)],
        found_in_images: &'a [NewImageVulnerability<'a>],
        projects: &'a [RepoStats],
    ) -> Self {
        fn touched_at<'a>(repositories: &mut Vec<Touched<'a>>, repo: &'a RepoStats) -> usize {
            repositories.iter().position(|t| std::ptr::eq(t.repo, repo)).unwrap_or_else(|| {
                repositories.push(Touched {
                    repo,
                    secrets: Vec::new(),
                    found: Vec::new(),
                    found_in_images: Vec::new(),
                });
                repositories.len() - 1
            })
        }
        let mut repositories: Vec<Touched> = Vec::new();
        for (repo, secret) in secrets {
            let at = touched_at(&mut repositories, repo);
            repositories[at].secrets.push(secret);
        }
        for (repo, vuln) in found {
            let at = touched_at(&mut repositories, repo);
            repositories[at].found.push(vuln);
        }
        let runners = |hit: &NewImageVulnerability<'a>| {
            hit.repos
                .iter()
                .filter_map(|name| projects.iter().find(|p| p.name == *name))
                .collect::<Vec<_>>()
        };
        for (index, hit) in found_in_images.iter().enumerate() {
            for repo in runners(hit) {
                let at = touched_at(&mut repositories, repo);
                repositories[at].found_in_images.push(index);
            }
        }
        let count = |of: fn(&RepoStats) -> bool| {
            found.iter().filter(|(repo, _)| of(repo)).count() + found_in_images.iter().filter(|hit| runners(hit).into_iter().any(of)).count()
        };
        let first = count(looks_first);
        let in_tier1 = count(in_tier1);
        repositories.sort_by(|a, b| a.rank().cmp(&b.rank()).then_with(|| a.repo.name.cmp(&b.repo.name)));
        let touched = repositories.len();

        let mut room = MOST_LISTED;
        let mut listed_found = 0;
        let mut listed_images = HashSet::new();
        for t in &mut repositories {
            t.secrets.truncate(room);
            room -= t.secrets.len();
            listed_found += t.secrets.len();
            t.found.truncate(room);
            room -= t.found.len();
            listed_found += t.found.len();
            t.found_in_images.truncate(room);
            room -= t.found_in_images.len();
            listed_images.extend(t.found_in_images.iter().copied());
        }
        repositories.retain(|t| t.rows() > 0);
        let total = found.len() + found_in_images.len();
        Self {
            secrets: secrets.len(),
            total,
            in_dependencies: found.len(),
            found_in_images,
            first,
            in_tier1,
            touched,
            repositories,
            left: secrets.len() + total - listed_found - listed_images.len(),
            shipped_in_all: projects
                .iter()
                .filter(|p| !p.archived)
                .filter_map(|p| p.vulnerability_counts())
                .map(|(shipped, _)| shipped)
                .sum(),
        }
    }

    fn subject(&self) -> String {
        let count = self.counts();
        if self.in_tier1 > 0 {
            return format!("Elaine: {count}, {} in tier 1", self.in_tier1);
        }
        if self.first > 0 {
            return format!("Elaine: {count}, {} in tier 2 reachable from outside", self.first);
        }
        format!("Elaine: {count}")
    }

    /// What is new: "1 new file with a secret, 3 new vulnerabilities", without the kind that has none.
    fn counts(&self) -> String {
        let secrets = (self.secrets > 0).then(|| counted(self.secrets, "new file with a secret", "new files with a secret"));
        let vulnerabilities = (self.total > 0).then(|| counted(self.total, "new vulnerability", "new vulnerabilities"));
        secrets.into_iter().chain(vulnerabilities).collect::<Vec<_>>().join(", ")
    }

    fn headline(&self) -> String {
        let count = self.counts();
        if self.total == 0 {
            return count;
        }
        if self.found_in_images.is_empty() {
            return format!("{count} in what you ship");
        }
        if self.in_dependencies == 0 {
            return format!("{count} in the images you run");
        }
        format!("{count} in what you ship and run")
    }

    /// Up to three numbers, each with what it counts and whether it needs a look.
    fn numbers(&self) -> Vec<(usize, String, bool)> {
        let mut numbers = Vec::new();
        if self.secrets > 0 {
            let what = plural(self.secrets, "file with a secret, to replace", "files with a secret, to replace");
            numbers.push((self.secrets, what.to_string(), true));
        }
        if self.total > 0 {
            let what = match self.secrets {
                0 => "in tier 1 or 2, reachable from outside",
                _ => plural(
                    self.first,
                    "vulnerability in tier 1 or 2, reachable from outside",
                    "vulnerabilities in tier 1 or 2, reachable from outside",
                ),
            };
            numbers.push((self.first, what.to_string(), self.first > 0));
        }
        numbers.push((
            self.touched,
            plural(self.touched, "repository touched", "repositories touched").to_string(),
            false,
        ));
        let images: HashSet<&str> = self.found_in_images.iter().map(|hit| hit.image).collect();
        if !images.is_empty() {
            numbers.push((
                images.len(),
                plural(images.len(), "container image, fix available", "container images, fix available").to_string(),
                false,
            ));
        }
        numbers.truncate(3);
        numbers
    }

    /// The new vulnerabilities of a repository, its own dependencies first, one finding for the packages that share the
    /// image, the advisory, the severity and the fix: a base image brings the same advisory in several of its packages.
    fn findings(&self, t: &Touched<'a>) -> Vec<Finding<'a>> {
        let in_dependencies = t.found.iter().map(|vuln| {
            let scanner = vuln.scanner.as_ref().map(label).unwrap_or_default();
            (None, (vuln.artifact.as_str(), vuln.version.as_str()), vuln.vuln_id.as_str(), scanner, None)
        });
        let images: &'a [NewImageVulnerability<'a>] = self.found_in_images;
        let in_images = t.found_in_images.iter().map(|&index| {
            let hit = &images[index];
            let package = (hit.vuln.package.as_str(), hit.vuln.version.as_str());
            let found_by = format!("image, {}", label(&hit.vuln.severity));
            (Some(hit.image), package, hit.vuln.vuln_id.as_str(), found_by, Some(hit.vuln.fixed_in.as_str()))
        });
        let mut findings: Vec<Finding<'a>> = Vec::new();
        for (image, package, advisory, found_by, fixed_in) in in_dependencies.chain(in_images) {
            let same = |f: &&mut Finding| f.image == image && f.advisory == advisory && f.found_by == found_by && f.fixed_in == fixed_in;
            match findings.iter_mut().find(same) {
                Some(finding) => finding.packages.push(package),
                None => findings.push(Finding {
                    image,
                    packages: vec![package],
                    advisory,
                    found_by,
                    fixed_in,
                }),
            }
        }
        findings
    }

    fn in_all(&self) -> String {
        format!(
            "Known across the live repositories: {}.",
            counted(self.shipped_in_all, "shipped vulnerability", "shipped vulnerabilities")
        )
    }

    fn footer(&self) -> String {
        "New means absent from the scan pushed before this one: once per repository, package and advisory, and for the \
         container images once per image whatever its tag, package and advisory, only high and critical ones with a fix. \
         A file with a secret is new when that scan did not have it: taking it out is not enough, the secret has to be \
         replaced. Archived, prototype and end-of-life repositories are left out, as is what only builds or tests a repository."
            .to_string()
    }

    fn text(&self, dashboard: Option<&str>) -> String {
        let mut text = String::new();
        let _ = writeln!(text, "New since the last scan\n{}", self.headline());
        let numbers: Vec<String> = self.numbers().into_iter().map(|(n, what, _)| format!("{n} {what}")).collect();
        let _ = writeln!(text, "{}\n", numbers.join(" · "));
        for t in &self.repositories {
            let _ = writeln!(text, "{}  ({})", t.repo.name, t.label());
            if let Some(href) = repository_href(t.repo, dashboard) {
                let _ = writeln!(text, "{href}");
            }
            if let Some(stewards) = t.stewards() {
                let _ = writeln!(text, "{stewards}");
            }
            for secret in &t.secrets {
                let _ = writeln!(text, "  {}  ({})", secret.file.display(), held_in(secret));
            }
            for finding in self.findings(t) {
                if let Some(image) = finding.image {
                    let _ = writeln!(text, "  {image}");
                }
                let packages: Vec<String> = finding.packages.iter().map(|(name, version)| format!("{name} {version}")).collect();
                let fix = finding.fixed_in.map(|fixed_in| format!(", fixed in {fixed_in}")).unwrap_or_default();
                let _ = writeln!(
                    text,
                    "  {}  ({}{fix})\n  {id}  https://osv.dev/vulnerability/{id}",
                    packages.join(", "),
                    finding.found_by,
                    id = finding.advisory
                );
            }
            text.push('\n');
        }
        if self.left > 0 {
            let _ = writeln!(text, "And {} more, on the dashboard.\n", self.left);
        }
        if let Some(dashboard) = dashboard {
            let _ = writeln!(text, "Open the dashboard: {dashboard}");
        }
        let _ = writeln!(text, "{}\n", self.in_all());
        let _ = writeln!(text, "{}", self.footer());
        text
    }

    /// Tables and inline styles, system fonts and nothing loaded from elsewhere: mail clients drop stylesheets and most
    /// of CSS, Outlook flex and grid. Everything a repository declares goes through `escape`.
    fn html(&self, dashboard: Option<&str>) -> String {
        let mut html = format!(
            "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <meta name=\"color-scheme\" content=\"light\"><title>Elaine</title></head>\n\
             <body style=\"margin:0;padding:0;background:{PAGE};\">\n\
             <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"background:{PAGE};\">\
             <tr><td align=\"center\" style=\"padding:24px 12px 32px;\">\n\
             <table role=\"presentation\" width=\"720\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" \
             style=\"width:100%;max-width:720px;font-family:{FONT};font-size:15px;line-height:1.5;color:{INK};\">\n\
             <tr><td style=\"background:{DARK};border-radius:20px 20px 0 0;padding:24px;\">\
             <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\">\n\
             <tr><td style=\"font-size:18px;line-height:1.4;font-weight:600;color:{ON_DARK};white-space:nowrap;\">\
             <span style=\"font-family:{MONO};font-size:16px;color:{MARK};vertical-align:1px;padding-right:8px;\">{{}}</span>Elaine</td></tr>\n\
             <tr><td style=\"padding-top:24px;font-size:12px;line-height:1.5;font-weight:600;letter-spacing:0.12em;\
             text-transform:uppercase;color:{DARK_ORANGE};\">New since the last scan</td></tr>\n\
             <tr><td style=\"padding-top:8px;font-size:26px;line-height:1.2;font-weight:600;color:{ON_DARK};\">{}</td></tr>\n\
             <tr><td style=\"padding-top:24px;\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"><tr>",
            escape(&self.headline())
        );
        let numbers = self.numbers();
        for slot in 0..3 {
            let gap = if slot < 2 { "padding-right:16px;" } else { "" };
            let Some((figure, what, attention)) = numbers.get(slot) else {
                let _ = write!(html, "<td width=\"33%\" style=\"{gap}\"></td>");
                continue;
            };
            let rule = if *attention { DARK_ORANGE } else { DARK_BLUE };
            let _ = write!(
                html,
                "<td width=\"33%\" valign=\"top\" style=\"{gap}\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" \
                 cellspacing=\"0\" border=\"0\"><tr><td style=\"border-top:2px solid {rule};padding-top:8px;font-size:28px;\
                 line-height:1.2;color:{ON_DARK};\">{figure}</td></tr><tr><td style=\"padding-top:4px;font-size:13px;\
                 line-height:1.4;color:{DARK_SECONDARY};\">{}</td></tr></table></td>",
                escape(what)
            );
        }
        let _ = writeln!(
            html,
            "</tr></table></td></tr>\n</table></td></tr>\n\
             <tr><td style=\"background:{CARD};border-radius:0 0 20px 20px;padding:0 24px 24px;\">"
        );
        for t in &self.repositories {
            let name = escape(&t.repo.name);
            let name = match repository_href(t.repo, dashboard) {
                Some(href) => format!(
                    "<a href=\"{}\" style=\"font-family:{MONO};font-size:16px;font-weight:600;color:{BLUE_TEXT};text-decoration:none;\">{name}</a>",
                    escape(&href)
                ),
                None => format!("<span style=\"font-family:{MONO};font-size:16px;font-weight:600;color:{BLUE_TEXT};\">{name}</span>"),
            };
            let stewards = t
                .stewards()
                .map(|stewards| {
                    format!(
                        "<div style=\"padding-top:4px;font-size:13px;line-height:1.5;color:{SECONDARY};\">{}</div>",
                        escape(&stewards)
                    )
                })
                .unwrap_or_default();
            let (label_background, label_color) = if looks_first(t.repo) { (ORANGE, CARD) } else { (BLUE_TINT, BLUE_TEXT) };
            let _ = writeln!(
                html,
                "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" \
                 style=\"border-bottom:1px solid {DIVIDER};\"><tr><td style=\"padding:24px 0;\">\
                 <table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"><tr>\
                 <td valign=\"top\" style=\"padding-bottom:4px;line-height:1.4;word-wrap:break-word;overflow-wrap:anywhere;\">{name}{stewards}</td>\
                 <td valign=\"top\" align=\"right\" style=\"padding-left:12px;white-space:nowrap;\">\
                 <span style=\"display:inline-block;padding:3px 12px;border-radius:999px;background:{label_background};\
                 color:{label_color};font-size:12px;line-height:1.5;font-weight:600;\">{}</span></td></tr></table>",
                escape(&t.label())
            );
            for secret in &t.secrets {
                let _ = writeln!(
                    html,
                    "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"><tr>\
                     <td style=\"padding-top:8px;\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
                     border=\"0\" style=\"background:{WELL};border-radius:12px;\"><tr><td style=\"padding:12px 16px 0;\
                     font-family:{MONO};font-size:13px;line-height:1.5;font-weight:600;color:{INK};\
                     word-wrap:break-word;overflow-wrap:anywhere;\">{}</td></tr>\
                     <tr><td style=\"padding:8px 16px 12px;font-size:13px;line-height:1.5;color:{ORANGE};\">{}</td></tr></table></td></tr></table>",
                    escape(&secret.file.display().to_string()),
                    held_in(secret)
                );
            }
            for finding in self.findings(t) {
                let id = escape(finding.advisory);
                let image = finding
                    .image
                    .map(|image| {
                        format!(
                            "<tr><td style=\"padding:12px 16px 0;font-family:{MONO};font-size:13px;line-height:1.5;color:{SECONDARY};\
                             word-wrap:break-word;overflow-wrap:anywhere;\">{}</td></tr>",
                            escape(image)
                        )
                    })
                    .unwrap_or_default();
                let packages_top = if image.is_empty() { 12 } else { 4 };
                let last = finding.packages.len() - 1;
                let packages: Vec<String> = finding
                    .packages
                    .iter()
                    .enumerate()
                    .map(|(at, (package, version))| {
                        let comma = if at < last { "," } else { "" };
                        // nested inline blocks: a package that does not fit on a line breaks between its name and its
                        // version before it breaks at a hyphen inside either
                        format!(
                            "<span style=\"display:inline-block;max-width:100%;\"><span style=\"display:inline-block;max-width:100%;\">{}</span> \
                             <span style=\"display:inline-block;max-width:100%;\">{}{comma}</span></span>",
                            escape(package),
                            escape(version)
                        )
                    })
                    .collect();
                let fix = finding
                    .fixed_in
                    .map(|fixed_in| format!(", fixed in <span style=\"white-space:nowrap;\">{}</span>", escape(fixed_in)))
                    .unwrap_or_default();
                let _ = writeln!(
                    html,
                    "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"><tr>\
                     <td style=\"padding-top:8px;\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
                     border=\"0\" style=\"background:{WELL};border-radius:12px;\">{image}<tr><td style=\"padding:{packages_top}px 16px 0;\
                     font-family:{MONO};font-size:13px;line-height:1.5;font-weight:600;color:{INK};\
                     word-wrap:break-word;overflow-wrap:anywhere;\">{}</td></tr>\
                     <tr><td style=\"padding:8px 16px 12px;\"><table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" \
                     border=\"0\"><tr><td valign=\"top\" style=\"padding-right:12px;font-size:13px;line-height:1.5;white-space:nowrap;\">\
                     <a href=\"https://osv.dev/vulnerability/{id}\" style=\"font-family:{MONO};color:{BLUE_TEXT};\">{id}</a></td>\
                     <td valign=\"top\" align=\"right\" style=\"font-size:13px;line-height:1.5;color:{SECONDARY};\">{}{fix}</td>\
                     </tr></table></td></tr></table></td></tr></table>",
                    packages.join(" "),
                    escape(&finding.found_by)
                );
            }
            html.push_str("</td></tr></table>\n");
        }
        if self.left > 0 {
            let _ = writeln!(
                html,
                "<p style=\"margin:16px 0 0;font-size:13px;line-height:1.5;color:{SECONDARY};\">And {} more, on the dashboard.</p>",
                self.left
            );
        }
        let in_all = self.in_all();
        let (button, in_all_top) = match dashboard {
            Some(dashboard) => (
                format!(
                    "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin-top:24px;\"><tr><td>\
                     <a href=\"{}\" style=\"display:inline-block;padding:12px 24px;border-radius:12px;background:{BLUE};color:{CARD};\
                     font-size:15px;line-height:1.5;font-weight:600;text-decoration:none;\">Open the dashboard</a></td></tr></table>",
                    escape(dashboard)
                ),
                12,
            ),
            None => (String::new(), 24),
        };
        let _ = writeln!(
            html,
            "{button}<p style=\"margin:{in_all_top}px 0 0;font-size:13px;line-height:1.5;color:{SECONDARY};\">{in_all}</p>\n\
             </td></tr>\n\
             <tr><td style=\"padding:16px 24px 0;font-size:13px;line-height:1.5;color:{SECONDARY};\">{}</td></tr>\n\
             </table></td></tr></table>\n</body></html>",
            escape(&self.footer())
        );
        html
    }
}

fn held_in(secret: &SecretFile) -> &'static str {
    match secret.kind {
        SecretKind::PrivateKey => "private key in clear",
        SecretKind::TerraformState => "Terraform state with a readable secret",
    }
}

/// The page of the repository on the dashboard when its address is known, on GitHub otherwise.
fn repository_href(repo: &RepoStats, dashboard: Option<&str>) -> Option<String> {
    let Some(dashboard) = dashboard else {
        return (!repo.html_url.is_empty()).then(|| repo.html_url.clone());
    };
    let mut fragment = String::new();
    for byte in repo.name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            fragment.push(byte as char);
        } else {
            let _ = write!(fragment, "%{byte:02X}");
        }
    }
    Some(format!("{}/repository.html#{fragment}", dashboard.trim_end_matches('/')))
}

fn label<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn plural(count: usize, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 { one } else { many }
}

fn counted(count: usize, one: &'static str, many: &'static str) -> String {
    format!("{count} {}", plural(count, one, many))
}

/// Mail clients load no web fonts: each family helps only where it is installed.
const FONT: &str = "Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const MONO: &str = "'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono','Noto Sans Mono','Ubuntu Mono','Liberation Mono',monospace";
const PAGE: &str = "#E7E8EA";
const CARD: &str = "#FBFBFB";
const WELL: &str = "#F4F3F4";
const INK: &str = "#13181C";
const SECONDARY: &str = "#4A5258";
const DIVIDER: &str = "#C9CDD1";
const BLUE: &str = "#1E56D9";
const BLUE_TEXT: &str = "#1A47B0";
const BLUE_TINT: &str = "#DCE5FA";
const ORANGE: &str = "#C2441A";
const DARK: &str = "#13181C";
const ON_DARK: &str = "#F4F3F4";
const DARK_SECONDARY: &str = "#B8BEC4";
const DARK_ORANGE: &str = "#FF6835";
const DARK_BLUE: &str = "#7FA2F0";
/// The violet of the favicon, the mark of elaine.
const MARK: &str = "#8B5CF6";

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::GithubRepository;

    fn repo(name: &str, vulns: Option<&[(&str, &str)]>) -> RepoStats {
        let mut repo = RepoStats::new_from_github(&GithubRepository {
            name: name.to_string(),
            ..Default::default()
        });
        repo.vulnerabilities = vulns.map(|vulns| {
            vulns
                .iter()
                .map(|(artifact, id)| Vulnerability {
                    project: name.to_string(),
                    artifact: artifact.to_string(),
                    version: "1.0".to_string(),
                    vuln_id: id.to_string(),
                    ..Default::default()
                })
                .collect()
        });
        repo
    }

    fn ids(found: &[(&RepoStats, &Vulnerability)]) -> Vec<String> {
        found.iter().map(|(repo, vuln)| format!("{} {}", repo.name, vuln.vuln_id)).collect()
    }

    #[test]
    fn the_first_push_brings_nothing_new() {
        let current = [repo("core", Some(&[("log4j", "GHSA-1")]))];
        assert!(new_vulnerabilities(None, &current).is_empty());
    }

    #[test]
    fn only_the_advisories_missing_from_a_scanned_repository_are_new() {
        let previous = [repo("core", Some(&[("log4j", "GHSA-1")])), repo("web", None)];
        let current = [
            repo("core", Some(&[("log4j", "GHSA-1"), ("jackson", "GHSA-2")])),
            repo("web", Some(&[("lodash", "GHSA-3")])),
            repo("tool", Some(&[("serde", "RUSTSEC-4")])),
        ];
        let found = new_vulnerabilities(Some(&previous), &current);
        assert_eq!(ids(&found), ["core GHSA-2", "tool RUSTSEC-4"]);
    }

    fn scanned(vulns: &[(&str, &str, Severity)]) -> ImageScan {
        ImageScan::Scanned {
            vulnerabilities: vulns
                .iter()
                .map(|(package, id, severity)| ImageVulnerability {
                    package: package.to_string(),
                    version: "1.0".to_string(),
                    fixed_in: "1.1".to_string(),
                    severity: *severity,
                    vuln_id: id.to_string(),
                })
                .collect(),
        }
    }

    #[test]
    fn a_new_tag_brings_only_the_advisories_its_image_did_not_have() {
        let mut runner = repo("web", Some(&[]));
        runner.containers = Some(vec!["acme/nginx:258".into(), "postgres:17".into(), "redis:7".into()]);
        let previous = BTreeMap::from([
            ("acme/nginx:257".to_string(), scanned(&[("openssl", "CVE-1", Severity::High)])),
            ("postgres:17".to_string(), ImageScan::NoSbom),
        ]);
        let images = BTreeMap::from([
            (
                "acme/nginx:258".to_string(),
                scanned(&[
                    ("openssl", "CVE-1", Severity::High),
                    ("zlib", "CVE-2", Severity::Critical),
                    ("curl", "CVE-3", Severity::Medium),
                ]),
            ),
            ("postgres:17".to_string(), scanned(&[("libpq", "CVE-4", Severity::High)])),
            ("redis:7".to_string(), scanned(&[("redis", "CVE-5", Severity::High)])),
        ]);
        let projects = [runner];
        let current = Scan {
            projects: &projects,
            images: &images,
        };
        let found: Vec<_> = new_image_vulnerabilities(Some(&previous), &current)
            .into_iter()
            .map(|hit| format!("{} {} {}", hit.image, hit.vuln.vuln_id, hit.repos.join(",")))
            .collect();
        assert_eq!(found, ["acme/nginx:258 CVE-2 web", "redis:7 CVE-5 web"]);
        let never_scanned = BTreeMap::from([("acme/nginx:257".to_string(), ImageScan::NoSbom)]);
        assert!(new_image_vulnerabilities(Some(&never_scanned), &current).is_empty());
    }

    #[test]
    fn a_tag_the_previous_push_could_not_scan_brings_nothing() {
        let mut runner = repo("web", Some(&[]));
        runner.containers = Some(vec!["acme/nginx:257".into(), "acme/nginx:258".into()]);
        let previous = BTreeMap::from([
            (
                "acme/nginx:257".to_string(),
                ImageScan::Failed {
                    reason: "429 Too Many Requests".into(),
                },
            ),
            ("acme/nginx:258".to_string(), scanned(&[("openssl", "CVE-1", Severity::High)])),
        ]);
        let images = BTreeMap::from([
            (
                "acme/nginx:257".to_string(),
                scanned(&[("openssl", "CVE-1", Severity::High), ("zlib", "CVE-2", Severity::High)]),
            ),
            ("acme/nginx:258".to_string(), scanned(&[("openssl", "CVE-1", Severity::High)])),
        ]);
        let projects = [runner];
        let current = Scan {
            projects: &projects,
            images: &images,
        };
        assert!(new_image_vulnerabilities(Some(&previous), &current).is_empty());
    }

    #[test]
    fn vulnerabilities_only_in_what_builds_or_tests_are_not_mailed() {
        // junit's advisory was in a test dependency, and now ships; mockito's is in a test dependency
        let mut previous = [repo("core", Some(&[("junit", "GHSA-1")]))];
        previous[0].vulnerabilities.as_mut().unwrap()[0].build_only = true;
        let mut current = [repo("core", Some(&[("junit", "GHSA-1"), ("mockito", "GHSA-2"), ("netty", "GHSA-3")]))];
        current[0].vulnerabilities.as_mut().unwrap()[1].build_only = true;
        let found = new_vulnerabilities(Some(&previous), &current);
        assert_eq!(ids(&found), ["core GHSA-1", "core GHSA-3"]);
    }

    #[test]
    fn prototypes_and_ended_repositories_are_not_mailed() {
        let mut prototype = repo("lab", Some(&[("log4j", "GHSA-1")]));
        prototype.manifest = serde_json::from_str(r#"{ "schema_version": 1, "name": "lab", "lifecycle": "prototype" }"#).unwrap();
        let mut deprecated = repo("old", Some(&[("log4j", "GHSA-1")]));
        deprecated.manifest = serde_json::from_str(r#"{ "schema_version": 1, "name": "old", "lifecycle": "deprecated" }"#).unwrap();
        let current = [prototype, deprecated, repo("core", Some(&[("log4j", "GHSA-1")]))];
        let found = new_vulnerabilities(Some(&[]), &current);
        assert_eq!(ids(&found), ["old GHSA-1", "core GHSA-1"]);
    }

    #[test]
    fn an_image_is_mailed_with_only_the_repositories_the_alerts_cover() {
        let mut ended = repo("legacy", Some(&[]));
        ended.manifest = serde_json::from_str(r#"{ "schema_version": 1, "name": "legacy", "lifecycle": "end-of-life" }"#).unwrap();
        ended.containers = Some(vec!["postgres:17".into(), "redis:7".into()]);
        let mut active = repo("web", Some(&[]));
        active.containers = Some(vec!["redis:7".into()]);
        let images = BTreeMap::from([
            ("postgres:17".to_string(), scanned(&[("libpq", "CVE-1", Severity::High)])),
            ("redis:7".to_string(), scanned(&[("redis", "CVE-2", Severity::High)])),
        ]);
        let projects = [ended, active];
        let current = Scan {
            projects: &projects,
            images: &images,
        };
        let found: Vec<_> = new_image_vulnerabilities(Some(&BTreeMap::from([("nginx:1".to_string(), scanned(&[]))])), &current)
            .into_iter()
            .map(|hit| format!("{} {} {}", hit.image, hit.vuln.vuln_id, hit.repos.join(",")))
            .collect();
        assert_eq!(found, ["redis:7 CVE-2 web"]);
    }

    fn with_manifest(mut repo: RepoStats, json: &str) -> RepoStats {
        repo.manifest = serde_json::from_str(json).unwrap();
        repo
    }

    #[test]
    fn the_mail_lists_each_repository_once_the_most_exposed_first() {
        let lab = repo("lab", Some(&[("serde", "RUSTSEC-1"), ("tokio", "RUSTSEC-2")]));
        let mut web = with_manifest(
            repo("web", Some(&[])),
            r#"{ "schema_version": 1, "name": "web", "tier": "tier2", "environments": [ { "name": "prod", "type": "production", "ingress": "local" } ] }"#,
        );
        web.containers = Some(vec!["redis:7".into()]);
        let mut api = with_manifest(
            repo("api", Some(&[("log4j", "GHSA-1")])),
            r#"{ "schema_version": 1, "name": "api", "tier": "tier1", "stewards": ["Ada", "Ada"], "environments": [ { "name": "prod", "type": "production", "ingress": "internet" } ] }"#,
        );
        api.containers = Some(vec!["redis:7".into()]);
        let projects = [lab, web, api];
        let images = BTreeMap::from([("redis:7".to_string(), scanned(&[("redis", "CVE-9", Severity::Critical)]))]);
        let current = Scan {
            projects: &projects,
            images: &images,
        };
        let found = new_vulnerabilities(Some(&[]), &projects);
        let found_in_images = new_image_vulnerabilities(Some(&BTreeMap::from([("nginx:1".to_string(), scanned(&[]))])), &current);
        let mail = Mail::compose(&[], &found, &found_in_images, &projects);

        let listed: Vec<_> = mail
            .repositories
            .iter()
            .map(|t| format!("{} {} {}", t.repo.name, t.label(), mail.findings(t).len()))
            .collect();
        assert_eq!(listed, ["api Tier 1 · internet 2", "web Tier 2 · local 1", "lab No manifest 2"]);
        assert_eq!(mail.repositories[0].stewards().as_deref(), Some("Stewards: Ada"));
        assert_eq!(mail.subject(), "Elaine: 4 new vulnerabilities, 2 in tier 1");
        let numbers: Vec<_> = mail.numbers().into_iter().map(|(n, what, _)| format!("{n} {what}")).collect();
        assert_eq!(
            numbers,
            [
                "2 in tier 1 or 2, reachable from outside",
                "3 repositories touched",
                "1 container image, fix available"
            ]
        );
        let text = mail.text(Some("https://elaine.example.com/"));
        assert!(text.find("api  (Tier 1").unwrap() < text.find("web  (Tier 2").unwrap());
        assert!(text.contains("https://elaine.example.com/repository.html#api"));
    }

    fn key(file: &str) -> SecretFile {
        SecretFile {
            kind: SecretKind::PrivateKey,
            file: file.into(),
        }
    }

    #[test]
    fn only_the_secrets_missing_from_a_scan_that_looked_for_them_are_new_and_come_first() {
        let with_secrets = |name: &str, files: &[&str]| RepoStats {
            committed_secrets: files.iter().map(|file| key(file)).collect(),
            ..repo(name, Some(&[]))
        };
        let before_the_check = RepoStats {
            scan_format: SECRETS_SINCE - 1,
            ..with_secrets("old", &[])
        };
        let previous = [with_secrets("api", &["a.key"]), before_the_check, repo("core", Some(&[]))];
        let core = r#"{ "schema_version": 1, "name": "core", "tier": "tier1" }"#;
        let current = [
            with_manifest(repo("core", Some(&[("log4j", "GHSA-1")])), core),
            with_secrets("api", &["a.key", "certs/b.key"]),
            with_secrets("old", &["c.key"]),
        ];
        assert!(new_secrets(None, &current).is_empty());
        let secrets = new_secrets(Some(&previous), &current);
        let found = new_vulnerabilities(Some(&previous), &current);
        let mail = Mail::compose(&secrets, &found, &[], &current);
        assert_eq!(mail.subject(), "Elaine: 1 new file with a secret, 1 new vulnerability, 1 in tier 1");
        let names: Vec<&str> = mail.repositories.iter().map(|t| t.repo.name.as_str()).collect();
        assert_eq!(names, ["api", "core"]);
        assert!(mail.text(None).contains("certs/b.key  (private key in clear)"));
        assert_eq!(Mail::compose(&secrets, &[], &[], &current).subject(), "Elaine: 1 new file with a secret");
    }

    #[test]
    fn a_mail_lists_at_most_its_cap_of_entries() {
        let many: Vec<(String, String)> = (0..MOST_LISTED + 3).map(|i| (format!("pkg{i}"), format!("GHSA-{i}"))).collect();
        let pairs: Vec<(&str, &str)> = many.iter().map(|(a, id)| (a.as_str(), id.as_str())).collect();
        let projects = [repo("core", Some(&pairs))];
        let found = new_vulnerabilities(Some(&[]), &projects);
        let mail = Mail::compose(&[], &found, &[], &projects);
        assert_eq!(mail.repositories[0].rows(), MOST_LISTED);
        assert_eq!(mail.left, 3);
    }

    #[test]
    fn packages_of_one_image_with_the_same_advisory_and_fix_share_an_entry_and_still_count_one_each() {
        let mut web = repo("web", Some(&[]));
        web.containers = Some(vec!["acme/base:3".into()]);
        let projects = [web];
        let images = BTreeMap::from([(
            "acme/base:3".to_string(),
            scanned(&[
                ("libc6", "CVE-1", Severity::High),
                ("locales", "CVE-1", Severity::High),
                ("zlib", "CVE-1", Severity::Critical),
            ]),
        )]);
        let current = Scan {
            projects: &projects,
            images: &images,
        };
        let found_in_images = new_image_vulnerabilities(Some(&BTreeMap::from([("nginx:1".to_string(), scanned(&[]))])), &current);
        let mail = Mail::compose(&[], &[], &found_in_images, &projects);
        let entries: Vec<_> = mail.findings(&mail.repositories[0]).iter().map(|f| f.packages.len()).collect();
        assert_eq!(entries, [2, 1]);
        assert_eq!(mail.subject(), "Elaine: 3 new vulnerabilities");
        assert!(mail.text(None).contains("libc6 1.0, locales 1.0  (image, high, fixed in 1.1)"));
    }

    #[test]
    fn the_mail_escapes_what_the_repositories_declare() {
        let mut core = with_manifest(
            repo("<b>core</b>", Some(&[("<img src=x>", "GHSA-<1>")])),
            r#"{ "schema_version": 1, "name": "core", "stewards": ["<script>alert(1)</script>"] }"#,
        );
        core.containers = Some(vec!["<i>redis</i>:7".into()]);
        core.committed_secrets = vec![key("<s>server</s>.key")];
        let projects = [core];
        let images = BTreeMap::from([("<i>redis</i>:7".to_string(), scanned(&[("<u>libc</u>", "CVE-1", Severity::High)]))]);
        let current = Scan {
            projects: &projects,
            images: &images,
        };
        let found = new_vulnerabilities(Some(&[]), &projects);
        let found_in_images = new_image_vulnerabilities(Some(&BTreeMap::from([("nginx:1".to_string(), scanned(&[]))])), &current);
        let secrets = new_secrets(Some(&[]), &projects);
        for dashboard in [Some("https://elaine.example.com"), None] {
            let html = Mail::compose(&secrets, &found, &found_in_images, &projects).html(dashboard);
            for raw in ["<img", "<b>", "<script", "<i>", "<u>", "<s>", "GHSA-<1>"] {
                assert!(!html.contains(raw), "{raw} reached the mail as markup");
            }
            assert!(html.contains("&lt;img src=x&gt;") && html.contains("&lt;script&gt;") && html.contains("&lt;i&gt;redis"));
        }
    }
}
