use crate::schema::{ExposureType, LifecycleType, ProjectType, ServiceTier};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    middleware,
    response::IntoResponse,
    routing::{get, put},
};
use axum_extra::extract::Query;
use oidc_login::Session;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;

use super::{AppState, CacheData, FrontendAssets};
use crate::images::{ImageScan, ImageSummary, ImageVulnerability};
use crate::scanners::{RepoStats, ScannerKind};
use crate::stats::StatsStore;

#[derive(Deserialize)]
pub struct ApiQuery {
    pub search: Option<String>,
    pub filter: Option<Vec<String>>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

pub async fn api_config_handler(State(state): State<Arc<AppState>>, session: Option<Session>) -> impl IntoResponse {
    let steward = match &session {
        Some(session) => super::steward::signed_in_steward(&state.cache.read().await.projects, session),
        None => None,
    };
    Json(serde_json::json!({
        "organization": state.config.organization,
        "steward": steward,
        "email": session.map(|s| s.user),
    }))
}

pub async fn api_stats_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let cache = state.cache.read().await;
    Json(cache.stats.clone()).into_response()
}

/// Precalculated analytics for the environments/security/updates/governance pages.
/// Computed once per stats cache refresh (see Aggregates::calculate), not per request.
pub async fn api_aggregates_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let cache = state.cache.read().await;
    Json(cache.aggregates.clone()).into_response()
}

/// What needs a decision, for the attention page; computed with the aggregates.
pub async fn api_attention_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let cache = state.cache.read().await;
    Json(cache.attention.clone()).into_response()
}

#[derive(serde::Serialize)]
struct StalenessRow {
    name: String,
    html_url: String,
    last_commit_at: String,
    months: i64,
    manifest: bool,
    unclassified_fork: bool,
    #[serde(rename = "type")]
    project_type: Option<ProjectType>,
    tier: Option<ServiceTier>,
    lifecycle: Option<LifecycleType>,
}

/// Months since the last commit on the default branch for live repositories. Depends on the current time,
/// so it is computed per request instead of being cached with the aggregates.
pub async fn api_staleness_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    const MONTH_SECONDS: f64 = 30.44 * 24.0 * 3600.0;
    let cache = state.cache.read().await;
    let now = jiff::Timestamp::now();
    let mut rows: Vec<StalenessRow> = cache
        .projects
        .iter()
        .filter(|p| !p.archived)
        .filter_map(|p| {
            let last_commit: jiff::Timestamp = p.last_commit_at().parse().ok()?;
            let months = ((now - last_commit).as_secs() as f64 / MONTH_SECONDS).floor() as i64;
            Some(StalenessRow {
                name: p.name.clone(),
                html_url: p.html_url.clone(),
                last_commit_at: p.last_commit_at().to_string(),
                months,
                manifest: p.manifest.is_some(),
                unclassified_fork: p.is_unclassified_fork(),
                project_type: p.manifest.as_ref().and_then(|m| m.project_type),
                tier: p.manifest.as_ref().and_then(|m| m.tier),
                lifecycle: p.manifest.as_ref().and_then(|m| m.lifecycle),
            })
        })
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.months));
    Json(rows).into_response()
}

/// The generated JSON schema (schema/elaine-v1.schema.json, produced by build.rs from
/// the #[doc] comments in src/schema/manifest.rs). Compile-time static content.
pub async fn api_schema_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        include_str!("../../schema/elaine-v1.schema.json"),
    )
}

pub async fn api_projects_handler(State(state): State<Arc<AppState>>, Query(query): Query<ApiQuery>) -> impl IntoResponse {
    let cache = state.cache.read().await;
    let term = query.search.as_deref().map(|s| s.to_lowercase());
    let filter_values = query.filter.unwrap_or_default();
    let filters: Vec<&str> = filter_values.iter().map(|s| s.as_str()).collect();

    let mut filtered: Vec<&RepoStats> = cache
        .projects
        .iter()
        .filter(|p| {
            if let Some(t) = &term
                && !searched_text(p).any(|text| text.to_lowercase().contains(t))
            {
                return false;
            }
            matches_filters(p, &filters)
        })
        .collect();

    if filters.contains(&"roulette") && !filtered.is_empty() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as usize)
            .unwrap_or(0);
        let pick_index = nanos % filtered.len();
        filtered = vec![filtered[pick_index]];
    }

    let total = filtered.len();
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(5);
    let paginated: Vec<ProjectView> = filtered
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|repo| ProjectView::of(repo, &cache.images))
        .collect();
    ([(TOTAL_COUNT, total.to_string())], Json(paginated)).into_response()
}

/// A repository, whether it is an unclassified fork, and what the last image scan found in each image it runs.
#[derive(serde::Serialize)]
struct ProjectView<'a> {
    #[serde(flatten)]
    repo: &'a RepoStats,
    unclassified_fork: bool,
    images: Vec<ImageSummary>,
}

impl<'a> ProjectView<'a> {
    fn of(repo: &'a RepoStats, images: &BTreeMap<String, ImageScan>) -> Self {
        Self {
            repo,
            unclassified_fork: repo.is_unclassified_fork(),
            images: repo
                .containers
                .iter()
                .flatten()
                .map(|image| ImageSummary::of(image, images.get(image)))
                .collect(),
        }
    }
}

/// A repository as `/api/projects` lists it, plus what only its own page shows: the compliance frameworks still
/// pending and the vulnerabilities found in the images it runs.
#[derive(serde::Serialize)]
struct ProjectDetail<'a> {
    #[serde(flatten)]
    view: ProjectView<'a>,
    pending_frameworks: Vec<&'static str>,
    image_vulnerabilities: BTreeMap<&'a str, &'a [ImageVulnerability]>,
}

fn find_project<'a>(cache: &'a CacheData, name: &str) -> Option<ProjectDetail<'a>> {
    let repo = cache.projects.iter().find(|p| p.name == name)?;
    let compliance = repo.manifest.as_ref().and_then(|m| m.compliance.as_ref());
    Some(ProjectDetail {
        view: ProjectView::of(repo, &cache.images),
        pending_frameworks: super::aggregates::FRAMEWORKS
            .iter()
            .filter(|(_, is_pending)| compliance.is_some_and(is_pending))
            .map(|(framework, _)| *framework)
            .collect(),
        image_vulnerabilities: repo
            .containers
            .iter()
            .flatten()
            .filter_map(|image| match cache.images.get(image) {
                Some(ImageScan::Scanned { vulnerabilities }) if !vulnerabilities.is_empty() => Some((image.as_str(), vulnerabilities.as_slice())),
                _ => None,
            })
            .collect(),
    })
}

pub async fn api_project_handler(State(state): State<Arc<AppState>>, Path(name): Path<String>) -> impl IntoResponse {
    let cache = state.cache.read().await;
    match find_project(&cache, &name) {
        Some(project) => Json(project).into_response(),
        None => (StatusCode::NOT_FOUND, "No such repository").into_response(),
    }
}

/// What the search of the dashboard looks in: the name, the description, and from the manifest the stewards, the
/// commissioner and the domains of the environments.
fn searched_text(p: &RepoStats) -> impl Iterator<Item = &str> {
    let manifest = p.manifest.as_ref();
    std::iter::once(p.name.as_str())
        .chain(p.description.as_deref())
        .chain(manifest.into_iter().flat_map(|m| m.stewards.iter().flatten().map(String::as_str)))
        .chain(manifest.and_then(|m| m.commissioner.as_deref()))
        .chain(
            manifest
                .into_iter()
                .flat_map(|m| m.environments.iter().flatten())
                .flat_map(|environment| environment.domains.iter().flatten().map(String::as_str)),
        )
}

/// How many repositories match the search and the filters, whatever the page asked: the body stays a plain array.
const TOTAL_COUNT: &str = "x-total-count";

pub async fn embedded_assets_handler(uri: axum::http::Uri) -> impl IntoResponse {
    let mut path = uri.path().trim_start_matches('/');
    if path.is_empty() {
        path = "index.html";
    }

    match FrontendAssets::get(path) {
        Some(content) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            ([(axum::http::header::CONTENT_TYPE, mime.as_ref())], content.data).into_response()
        }
        None => (StatusCode::NOT_FOUND, "404 Not Found").into_response(),
    }
}

#[derive(Deserialize)]
pub struct LogQuery {
    pub repo: String,
    pub scanner: String,
}

/// Serves saved scanner failure logs from <data_dir>/stats/logs/<repo>/<scanner>.log.
/// Repo/scanner names are validated (no separators) to prevent path traversal.
pub async fn api_logs_handler(State(state): State<Arc<AppState>>, Query(query): Query<LogQuery>) -> impl IntoResponse {
    if !StatsStore::is_safe_log_name(&query.repo) || !StatsStore::is_safe_log_name(&query.scanner) {
        return (StatusCode::BAD_REQUEST, "Invalid repo or scanner").into_response();
    }
    let path = state.stats.repo_logs_dir(&query.repo).join(format!("{}.log", query.scanner));
    match tokio::fs::read_to_string(&path).await {
        Ok(content) => ([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], content).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Log not found").into_response(),
    }
}

/// Everything is behind the login except the favicon (the browser tab and the monitoring), the pushes (their own
/// token) and the login itself.
pub fn create_router(app_state: Arc<AppState>, dev: bool) -> Router {
    let mut behind_login = Router::new()
        .route("/api/config", get(api_config_handler))
        .route("/api/stats", get(api_stats_handler))
        .route("/api/aggregates", get(api_aggregates_handler))
        .route("/api/attention", get(api_attention_handler))
        .route("/api/staleness", get(api_staleness_handler))
        .route("/api/schema", get(api_schema_handler))
        .route("/api/projects", get(api_projects_handler))
        .route("/api/projects/{name}", get(api_project_handler))
        .route("/api/stewards/{name}", get(super::steward::api_steward_handler))
        .route("/api/logs", get(api_logs_handler));
    if dev {
        behind_login = behind_login.fallback_service(tower_http::services::ServeDir::new("src/frontend"));
    } else {
        behind_login = behind_login.fallback(get(embedded_assets_handler));
    }
    let behind_login = app_state.auth.protect(behind_login);

    Router::new()
        .route("/favicon.svg", get(embedded_assets_handler))
        .route(
            "/api/snapshot",
            put(crate::push::receive_snapshot_handler).layer(DefaultBodyLimit::max(crate::push::MOST_PUSH_BYTES)),
        )
        .merge(app_state.auth.routes())
        .merge(behind_login)
        .layer(middleware::from_fn(add_security_headers))
        .with_state(app_state)
}

/// On every response: no sniffing of the content type and no referrer; on the API, no caching. On a page, a
/// Content-Security-Policy that runs only the site's own scripts and, by their hash, the inline scripts of that very
/// page (its import map and its module): a value that ever reached the page as markup could not run.
async fn add_security_headers(request: axum::extract::Request, next: middleware::Next) -> axum::response::Response {
    use axum::http::{HeaderValue, header};
    let api = request.uri().path().starts_with("/api/");
    let (mut parts, body) = next.run(request).await.into_parts();
    parts.headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    parts.headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if api && !parts.headers.contains_key(header::CACHE_CONTROL) {
        parts.headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    let page = !parts.headers.contains_key(header::CONTENT_SECURITY_POLICY)
        && parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/html"));
    if !page {
        return axum::response::Response::from_parts(parts, body);
    }
    // the pages are a few tens of KB, built into the binary or read from src/frontend
    let Ok(bytes) = axum::body::to_bytes(body, 4 * 1024 * 1024).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let hashes: String = inline_scripts(&String::from_utf8_lossy(&bytes))
        .map(|script| {
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, script.as_bytes());
            format!(" 'sha256-{}'", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, digest))
        })
        .collect();
    let policy = format!(
        "default-src 'self'; script-src 'self'{hashes}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
         font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );
    if let Ok(policy) = HeaderValue::from_str(&policy) {
        parts.headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    }
    parts.headers.remove(header::CONTENT_LENGTH);
    axum::response::Response::from_parts(parts, axum::body::Body::from(bytes))
}

/// The text of the `<script>` elements without a `src`, exactly as the browser hashes it.
fn inline_scripts(page: &str) -> impl Iterator<Item = &str> {
    page.split("<script").skip(1).filter_map(|rest| {
        let (tag, after) = rest.split_once('>')?;
        if tag.contains("src=") {
            return None;
        }
        after.split_once("</script>").map(|(script, _)| script)
    })
}

fn matches_filters(p: &RepoStats, filters: &[&str]) -> bool {
    let live = !p.archived;
    let manifest = p.manifest.is_some();
    let public = !p.private;
    let has_vulns = p.vulnerability_counts().is_some_and(|(shipped, _)| shipped > 0);
    let has_outdated = p.outdated_dependencies.as_ref().map(|v| !v.is_empty()).unwrap_or(false);

    if filters.contains(&"live") && !live {
        return false;
    }
    if filters.contains(&"archived") && live {
        return false;
    }
    if filters.contains(&"forked") && !p.fork {
        return false;
    }
    if filters.contains(&"disabled") && !p.disabled {
        return false;
    }
    if filters.contains(&"public") && !public {
        return false;
    }
    if filters.contains(&"private") && public {
        return false;
    }
    if filters.contains(&"manifest") && !manifest {
        return false;
    }
    if filters.contains(&"nomanifest") && (manifest || p.is_unclassified_fork()) {
        return false;
    }
    if filters.contains(&"unclassified-fork") && !p.is_unclassified_fork() {
        return false;
    }
    if filters.contains(&"vulns") && !has_vulns {
        return false;
    }
    if filters.contains(&"no-vulns") && has_vulns {
        return false;
    }
    if filters.contains(&"outdated") && !has_outdated {
        return false;
    }
    if filters.contains(&"no-outdated") && has_outdated {
        return false;
    }

    if filters.contains(&"tier1") && !p.manifest.as_ref().is_some_and(|a| a.tier == Some(ServiceTier::Tier1)) {
        return false;
    }
    if filters.contains(&"tier2") && !p.manifest.as_ref().is_some_and(|a| a.tier == Some(ServiceTier::Tier2)) {
        return false;
    }
    if filters.contains(&"tier3") && !p.manifest.as_ref().is_some_and(|a| a.tier == Some(ServiceTier::Tier3)) {
        return false;
    }
    if filters.contains(&"tier4") && !p.manifest.as_ref().is_some_and(|a| a.tier == Some(ServiceTier::Tier4)) {
        return false;
    }

    if filters.contains(&"lifecycle-active") && !p.manifest.as_ref().is_some_and(|a| a.lifecycle == Some(LifecycleType::Active)) {
        return false;
    }
    if filters.contains(&"lifecycle-deprecated") && !p.manifest.as_ref().is_some_and(|a| a.lifecycle == Some(LifecycleType::Deprecated)) {
        return false;
    }
    if filters.contains(&"lifecycle-end-of-life") && !p.manifest.as_ref().is_some_and(|a| a.lifecycle == Some(LifecycleType::EndOfLife)) {
        return false;
    }
    if filters.contains(&"lifecycle-maintenance") && !p.manifest.as_ref().is_some_and(|a| a.lifecycle == Some(LifecycleType::Maintenance)) {
        return false;
    }
    if filters.contains(&"lifecycle-prototype") && !p.manifest.as_ref().is_some_and(|a| a.lifecycle == Some(LifecycleType::Prototype)) {
        return false;
    }
    if filters.contains(&"lifecycle-unmaintained") && !p.manifest.as_ref().is_some_and(|a| a.lifecycle == Some(LifecycleType::Unmaintained)) {
        return false;
    }

    let has_ingress = |exposure: ExposureType| {
        p.manifest
            .as_ref()
            .is_some_and(|a| a.environments.as_ref().is_some_and(|envs| envs.iter().any(|e| e.ingress == Some(exposure))))
    };

    if filters.contains(&"ingress-local") && !has_ingress(ExposureType::Local) {
        return false;
    }
    if filters.contains(&"ingress-restricted-vpn") && !has_ingress(ExposureType::RestrictedVpn) {
        return false;
    }
    if filters.contains(&"ingress-restricted-ip") && !has_ingress(ExposureType::RestrictedIp) {
        return false;
    }
    if filters.contains(&"ingress-restricted-geo-ip") && !has_ingress(ExposureType::RestrictedGeoIp) {
        return false;
    }
    if filters.contains(&"ingress-restricted-pam") && !has_ingress(ExposureType::RestrictedPam) {
        return false;
    }
    if filters.contains(&"ingress-internet") && !has_ingress(ExposureType::Internet) {
        return false;
    }
    if filters.contains(&"ingress-none") && !has_ingress(ExposureType::None) {
        return false;
    }

    if filters.contains(&"service") && !p.manifest.as_ref().is_some_and(|a| a.project_type == Some(ProjectType::Service)) {
        return false;
    }
    if filters.contains(&"library") && !p.manifest.as_ref().is_some_and(|a| a.project_type == Some(ProjectType::Library)) {
        return false;
    }
    if filters.contains(&"tool") && !p.manifest.as_ref().is_some_and(|a| a.project_type == Some(ProjectType::Tool)) {
        return false;
    }
    if filters.contains(&"infrastructure") && !p.manifest.as_ref().is_some_and(|a| a.project_type == Some(ProjectType::Infrastructure)) {
        return false;
    }
    if filters.contains(&"documentation") && !p.manifest.as_ref().is_some_and(|a| a.project_type == Some(ProjectType::Documentation)) {
        return false;
    }

    if filters.contains(&"playground") && !p.manifest.as_ref().is_some_and(|a| a.project_type == Some(ProjectType::Playground)) {
        return false;
    }

    for (filter, toolchain) in [
        ("toolchain-maven", ScannerKind::Maven),
        ("toolchain-npm", ScannerKind::Npm),
        ("toolchain-rust", ScannerKind::Rust),
        ("toolchain-go", ScannerKind::Go),
    ] {
        if filters.contains(&filter) && !p.health.contains_key(&toolchain) {
            return false;
        }
    }

    let compliant = p
        .manifest
        .as_ref()
        .and_then(|a| a.compliance.as_ref())
        .map(|c| !super::aggregates::FRAMEWORKS.iter().any(|(_, is_pending)| is_pending(c)));

    if filters.contains(&"compliant") && compliant.is_none_or(|c| !c) {
        return false;
    }
    if filters.contains(&"non-compliant") && compliant.is_none_or(|c| c) {
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::github::GithubRepository;

    #[test]
    fn only_the_inline_scripts_are_hashed_with_their_exact_text() {
        let page = "<script type=\"importmap\">{\"a\":1}</script><script src=\"x.js\"></script>\n<script type=\"module\">\n  run();\n</script>";
        assert_eq!(inline_scripts(page).collect::<Vec<_>>(), ["{\"a\":1}", "\n  run();\n"]);
    }

    fn repo(audit_json: Option<&str>) -> RepoStats {
        let mut r = RepoStats::new_from_github(&GithubRepository {
            name: "x".into(),
            ..Default::default()
        });
        if let Some(json) = audit_json {
            r.manifest = Some(serde_json::from_str(json).unwrap());
        }
        r
    }

    #[test]
    fn toolchain_filters_match_the_scanners_that_ran() {
        let mut maven = repo(None);
        maven.health.insert(ScannerKind::Maven, BTreeMap::new());
        assert!(matches_filters(&maven, &["toolchain-maven"]));
        assert!(!matches_filters(&maven, &["toolchain-npm"]));
    }

    #[test]
    fn ingress_filters_match_any_environment_ingress() {
        let exposed = repo(Some(
            r#"{ "schema_version": 1, "name": "x", "environments": [ { "name": "prod", "type": "production", "ingress": "internet" } ] }"#,
        ));
        assert!(matches_filters(&exposed, &["ingress-internet"]));
        assert!(!matches_filters(&exposed, &["ingress-local"]));
    }

    #[test]
    fn ingress_filter_matches_restricted_geo_ip() {
        let geo = repo(Some(
            r#"{ "schema_version": 1, "name": "x", "environments": [ { "name": "prod", "type": "production", "ingress": "restricted-geo-ip" } ] }"#,
        ));
        let internet = repo(Some(
            r#"{ "schema_version": 1, "name": "x", "environments": [ { "name": "prod", "type": "production", "ingress": "internet" } ] }"#,
        ));
        assert!(matches_filters(&geo, &["ingress-restricted-geo-ip"]));
        assert!(!matches_filters(&internet, &["ingress-restricted-geo-ip"]));
    }

    #[test]
    fn pending_data_residency_is_non_compliant() {
        let pending = repo(Some(
            r#"{ "schema_version": 1, "name": "x", "compliance": { "dora": "non-critical", "cra": "default", "nis2": "out-of-scope", "ai_act": "out-of-scope", "gdpr": "controller", "data_residency": "pending-assessment", "ads": "internal" } }"#,
        ));
        assert!(matches_filters(&pending, &["non-compliant"]));
        assert!(!matches_filters(&pending, &["compliant"]));
    }

    #[test]
    fn a_project_is_found_by_name_with_its_pending_frameworks_and_image_vulnerabilities() {
        let mut x = repo(Some(
            r#"{ "schema_version": 1, "name": "x", "compliance": { "dora": "non-critical", "cra": "default", "nis2": "out-of-scope", "ai_act": "out-of-scope", "gdpr": "pending-assessment", "data_residency": "eu", "ads": "internal" } }"#,
        ));
        x.containers = Some(vec!["acme/nginx:257".into()]);
        let vulnerability = ImageVulnerability {
            package: "openssl".into(),
            version: "3.0".into(),
            fixed_in: "3.1".into(),
            severity: crate::images::Severity::High,
            vuln_id: "CVE-1".into(),
        };
        let cache = CacheData {
            projects: vec![x],
            images: BTreeMap::from([(
                "acme/nginx:257".to_string(),
                ImageScan::Scanned {
                    vulnerabilities: vec![vulnerability],
                },
            )]),
            stats: Default::default(),
            aggregates: Default::default(),
            attention: Default::default(),
        };
        let found = find_project(&cache, "x").unwrap();
        assert_eq!(found.pending_frameworks, ["gdpr"]);
        assert_eq!(found.image_vulnerabilities["acme/nginx:257"].len(), 1);
        assert!(find_project(&cache, "y").is_none());
    }

    #[tokio::test]
    async fn without_a_session_pages_go_to_the_provider_and_the_api_refuses() {
        use crate::server::{DashboardStats, aggregates::Aggregates};
        use axum::http::header;
        use tokio::sync::RwLock;

        let data_dir = tempfile::TempDir::new().unwrap();
        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "organization": "acme",
            "data_dir": data_dir.path(),
            "login": {
                "issuer": "https://accounts.google.com",
                "endpoints": {
                    "authorization": "https://accounts.google.com/o/oauth2/v2/auth",
                    "token": "https://oauth2.googleapis.com/token"
                },
                "client_id": "elaine.apps.googleusercontent.com",
                "client_secret": "",
                "public_url": "https://elaine.example.com",
                "auth_params": { "hd": "example.com", "prompt": "select_account" },
                "allow": "claims.email_verified == true && 'hd' in claims && claims.hd == 'example.com'"
            }
        }))
        .unwrap();
        let auth = oidc_login::axum::OidcAuth::new(config.login.clone())
            .unwrap()
            .cookie_prefix("elaine")
            .api_prefix("/api/")
            .title("Elaine")
            .favicon("/favicon.svg");
        let cookie_name = auth.session_cookie_name().unwrap();
        let signed = auth
            .client()
            .unwrap()
            .seal_session(&Session {
                user: "mario.rossi@example.com".into(),
                expires: jiff::Timestamp::now().as_second() + 60,
                claims: Default::default(),
            })
            .unwrap();
        let state = Arc::new(AppState {
            config,
            auth,
            cache: Arc::new(RwLock::new(CacheData {
                projects: vec![],
                images: Default::default(),
                stats: DashboardStats::calculate(&[]),
                aggregates: Aggregates::calculate(&[], &Default::default()),
                attention: Default::default(),
            })),
            stats: Arc::new(StatsStore::new(data_dir.path()).unwrap()),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(axum::serve(listener, create_router(state, false)).into_future());
        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let get = |path: &str, cookie: Option<&str>| {
            let request = http.get(format!("{url}{path}"));
            match cookie {
                Some(cookie) => request.header(header::COOKIE, cookie),
                None => request,
            }
            .send()
        };

        let page = get("/governance.html", None).await.unwrap();
        let api = get("/api/stats", None).await.unwrap();
        let favicon = get("/favicon.svg", None).await.unwrap();
        let signed_in_api = get("/api/config", Some(&format!("{cookie_name}={signed}"))).await.unwrap();

        assert_eq!(page.status(), StatusCode::SEE_OTHER);
        assert!(page.headers()[header::LOCATION].to_str().unwrap().starts_with("https://accounts.google.com/"));
        assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(api.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(favicon.status(), StatusCode::OK);
        assert_eq!(signed_in_api.json::<serde_json::Value>().await.unwrap()["email"], "mario.rossi@example.com");
    }
}
