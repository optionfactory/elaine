use crate::config::Config;
use crate::github::{GithubClient, GithubRepository};
use crate::repo_cache::RepositoryStore;
use crate::scanners::CentralManifests;
use crate::server::aggregates::{Aggregates, Attention};
use crate::server::{AppState, CacheData, DashboardStats};
use crate::stats::StatsStore;
use anyhow::{Context, Result};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::sync::Arc;
use tokio::sync::{RwLock, Semaphore};

pub struct Elaine {
    config: Config,
    repositories: Arc<RepositoryStore>,
    stats: Arc<StatsStore>,
}

impl Elaine {
    pub fn new(config: Config) -> Result<Self> {
        let repositories = Arc::new(RepositoryStore::new(&config.data_dir)?);
        let stats = Arc::new(StatsStore::new(&config.data_dir)?);

        Ok(Self { config, repositories, stats })
    }

    pub async fn bootstrap(&self, dev: bool) -> Result<()> {
        eprintln!("[Bootstrap] Syncing repositories...");
        if let Err(e) = self.sync(false).await {
            eprintln!("[Bootstrap] Sync failed: {e:#}. Continuing with the cached repositories.");
        }
        eprintln!("[Bootstrap] Scanning repositories...");
        if let Err(e) = self.scan().await {
            eprintln!("[Bootstrap] Scan failed: {e:#}. Serving the last aggregated stats.");
        }
        eprintln!("[Bootstrap] Starting server...");
        self.serve(dev).await
    }

    pub async fn serve(&self, dev: bool) -> Result<()> {
        let address = self.config.address.as_deref().unwrap_or("127.0.0.1");
        let port = self.config.port.unwrap_or(8000);
        let stats_file = self.stats.aggregate_file_path();
        if !stats_file.exists() {
            eprintln!(
                "Stats file {:?} does not exist yet: serving an empty dashboard until a scan or a push writes it.",
                stats_file
            );
        }

        let auth = oidc_login::axum::OidcAuth::new(self.config.login.clone())
            .map_err(|e| anyhow::anyhow!("Invalid login configuration: {e}"))?
            .cookie_prefix("elaine")
            .api_prefix("/api/")
            .title("Elaine")
            .favicon("/favicon.svg");

        let initial_data = fs::read_to_string(&stats_file).unwrap_or_else(|_| "[]".to_string());
        let initial_projects: Vec<crate::scanners::RepoStats> = serde_json::from_str(&initial_data).unwrap_or_default();
        let initial_images = self.stats.load_images().unwrap_or_default();
        let initial_stats = DashboardStats::calculate(&initial_projects);
        let initial_aggregates = Aggregates::calculate(&initial_projects, &initial_images);
        let initial_attention = Attention::calculate(&initial_projects, &initial_aggregates, self.stats.load_last_push().ok().flatten().as_ref());

        let projects_cache = Arc::new(RwLock::new(CacheData {
            projects: initial_projects,
            images: initial_images,
            stats: initial_stats,
            aggregates: initial_aggregates,
            attention: initial_attention,
        }));

        let bg_projects_cache = Arc::clone(&projects_cache);
        let bg_stats = Arc::clone(&self.stats);

        let images_file = self.stats.images_file_path();
        tokio::spawn(async move {
            async fn modified(path: &std::path::Path) -> std::time::SystemTime {
                tokio::fs::metadata(path)
                    .await
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
            }
            // a push writes the images and what it brought before the aggregate, a local scan after it: either change
            // reloads them all
            let mut last_mtimes = (modified(&stats_file).await, modified(&images_file).await);

            let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));

            loop {
                interval.tick().await;
                let mtimes = (modified(&stats_file).await, modified(&images_file).await);
                if mtimes != last_mtimes
                    && let Ok(data) = tokio::fs::read_to_string(&stats_file).await
                    && let Ok(parsed) = serde_json::from_str::<Vec<crate::scanners::RepoStats>>(&data)
                {
                    let images = bg_stats.load_images().unwrap_or_default();
                    let new_stats = DashboardStats::calculate(&parsed);
                    let new_aggregates = Aggregates::calculate(&parsed, &images);
                    let new_attention = Attention::calculate(&parsed, &new_aggregates, bg_stats.load_last_push().ok().flatten().as_ref());
                    let mut w = bg_projects_cache.write().await;
                    w.projects = parsed;
                    w.images = images;
                    w.stats = new_stats;
                    w.aggregates = new_aggregates;
                    w.attention = new_attention;
                    last_mtimes = mtimes;
                    eprintln!("[Background] Detected a change of the scan data. Recalculated stats, aggregates and attention, reloaded memory.");
                }
            }
        });

        let app_state = Arc::new(AppState {
            config: self.config.clone(),
            auth,
            cache: projects_cache,
            stats: Arc::clone(&self.stats),
        });

        let app = crate::server::routes::create_router(app_state, dev);

        let url = format!("http://localhost:{}", port);
        eprintln!("Serving dashboard from {:?} at {}", self.config.data_dir, url);
        if dev {
            eprintln!("Development mode enabled: Serving frontend assets from ./src/frontend/");
        } else {
            eprintln!("Serving embedded frontend assets.");
        }
        let listener = tokio::net::TcpListener::bind((address, port)).await?;
        axum::serve(listener, app).await?;
        Ok(())
    }

    pub async fn sync(&self, force: bool) -> Result<()> {
        let download_worker_count = get_worker_count().min(8);
        let client = Arc::new(
            GithubClient::connect(
                self.config.github_token.clone(),
                self.config.github_app.as_ref(),
                self.config.organization.clone(),
            )
            .await?,
        );

        let multiprogress = MultiProgress::new();
        let pb = multiprogress.add(ProgressBar::new(1));
        pb.set_style(
            ProgressStyle::default_bar()
                .template("[{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta}) {msg}")
                .expect("Invalid progress bar template")
                .progress_chars("=>-"),
        );
        pb.set_message("Fetching repository list...");

        let (fetched, deploys) = tokio::join!(
            async { tokio::try_join!(self.fetch_all_repos(&client, &pb), client.fetch_last_commits()) },
            crate::deploys::read_latest(&client)
        );
        let (mut repos, mut last_commits) = fetched?;
        if let Err(e) = deploys.and_then(|deploys| self.repositories.save_deploys(&deploys)) {
            crate::progress::say(&pb, format!("🔥 The deploy tags were not read, the deploys stay those of the last sync: {e:#}"));
        }
        for repo in &mut repos {
            repo.last_commit = last_commits.remove(&repo.name);
        }

        pb.set_message("Checking for renamed repositories...");
        let cached_by_id: std::collections::HashMap<u64, String> = self
            .repositories
            .load_all_metadata()?
            .into_values()
            .filter(|r| r.id != 0)
            .map(|r| (r.id, r.name))
            .collect();
        for repo in &repos {
            if let Some(old_name) = cached_by_id.get(&repo.id)
                && *old_name != repo.name
            {
                crate::progress::say(
                    &pb,
                    format!("[{}] 🔁 Repository renamed from '{}'; removing stale scan data.", repo.name, old_name),
                );
                if let Err(e) = self.stats.remove_project_scan(old_name) {
                    crate::progress::say(&pb, format!("[{}] 🔥 Failed to remove scan for '{}': {}", repo.name, old_name, e));
                }
            }
        }

        pb.set_message("Checking for deleted repositories to remove from cache...");
        let current_repo_names: HashSet<&str> = repos.iter().map(|r| r.name.as_str()).collect();
        self.repositories.clean_orphans(&current_repo_names)?;

        let total = repos.len() as u64;
        pb.reset();
        pb.set_length(total);
        pb.set_message(format!("Downloading archives with {} workers...", download_worker_count));
        if pb.is_hidden() {
            eprintln!("Syncing {total} repositories with {download_worker_count} workers...");
        }

        let sem = Arc::new(Semaphore::new(download_worker_count));
        let mut tasks = Vec::new();

        for repo in repos {
            let client = Arc::clone(&client);
            let cache = Arc::clone(&self.repositories);
            let sem = Arc::clone(&sem);
            let m_clone = multiprogress.clone();
            let main_pb = pb.clone();

            tasks.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.expect("semaphore closed");
                let task_pb = m_clone.add(ProgressBar::new_spinner());
                task_pb.set_style(
                    ProgressStyle::default_spinner()
                        .template("{spinner:.blue} {msg}")
                        .expect("invalid spinner template"),
                );
                task_pb.enable_steady_tick(std::time::Duration::from_millis(100));
                task_pb.set_message(format!("Syncing {}...", repo.name));

                let res = cache.sync_repo(&client, &repo, force).await;

                m_clone.remove(&task_pb);

                match res {
                    Ok(_) => {
                        crate::progress::advance(&main_pb, "repositories synced");
                        Ok(())
                    }
                    Err(e) => {
                        crate::progress::say(&main_pb, format!("[{}] 🔥 Sync failed: {}", repo.name, e));
                        crate::progress::advance(&main_pb, "repositories synced");
                        Err(e)
                    }
                }
            }));
        }

        let mut failures = 0;
        for t in tasks {
            if !matches!(t.await, Ok(Ok(()))) {
                failures += 1;
            }
        }

        if failures > 0 {
            crate::progress::say(&pb, format!("🔥 {failures} repo(s) failed during sync (see errors above)."));
        }
        pb.finish_with_message("Sync complete!");
        if pb.is_hidden() {
            eprintln!("Sync complete.");
        }
        if failures > 0 {
            anyhow::bail!("sync completed with failures");
        }
        Ok(())
    }

    async fn fetch_all_repos(&self, client: &GithubClient, pb: &ProgressBar) -> Result<Vec<GithubRepository>> {
        use futures::stream::{self, StreamExt};

        const PER_PAGE: usize = 100;
        let max_concurrent = get_worker_count().min(8);

        let mut all_repos = Vec::new();
        let mut next_page = 1;

        loop {
            let batch_size = match all_repos.is_empty() {
                true => max_concurrent,
                false => 1,
            };
            let pages: Vec<usize> = (next_page..next_page + batch_size).collect();
            next_page += batch_size;

            pb.set_message(format!("Fetching pages {}-{}...", pages.first().unwrap_or(&1), pages.last().unwrap_or(&1)));

            let results: Vec<anyhow::Result<Vec<GithubRepository>>> = stream::iter(pages)
                .map(|page| async move { client.fetch_org_repos_page(page).await })
                .buffered(max_concurrent)
                .collect()
                .await;

            let mut short_page = false;
            for result in results {
                let repos = result?;
                if repos.len() < PER_PAGE {
                    short_page = true;
                }
                pb.inc(repos.len() as u64);
                all_repos.extend(repos);
            }
            pb.set_message(format!("{} repositories found so far...", all_repos.len()));

            if short_page {
                break;
            }
        }

        Ok(all_repos)
    }

    pub async fn scan(&self) -> Result<()> {
        let worker_count = get_worker_count();
        let repos = self.repositories.load_all_metadata()?;
        let current_repo_names: HashSet<&str> = repos.keys().map(|s| s.as_str()).collect();
        self.stats.clean_orphans(&current_repo_names)?;
        let central_manifests = Arc::new(self.load_central_manifests(&current_repo_names));
        let unchanged: Vec<String> = repos
            .values()
            .filter(|r| self.stats.is_scan_fresh(r, &central_manifests))
            .map(|r| r.name.clone())
            .collect();
        let names: Vec<String> = repos.keys().cloned().collect();
        let total = repos.len() as u64;

        let sem = Arc::new(Semaphore::new(worker_count.max(1)));
        let multiprogress = MultiProgress::new();
        let pb = multiprogress.add(ProgressBar::new(total));
        pb.set_style(
            ProgressStyle::default_bar()
                .template("[{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta}) {msg}")
                .expect("Invalid progress bar template")
                .progress_chars("=>-"),
        );
        pb.set_message(format!("Scanning with {} workers...", worker_count));
        if pb.is_hidden() {
            eprintln!(
                "Scanning {total} repositories, {} of them unchanged, with {worker_count} workers...",
                unchanged.len()
            );
        }

        let mut tasks = Vec::new();

        for (_name, repo) in repos {
            let cache = Arc::clone(&self.repositories);
            let data_store = Arc::clone(&self.stats);
            let sem = Arc::clone(&sem);
            let multiprogress = multiprogress.clone();
            let pb = pb.clone();
            let central_manifests = Arc::clone(&central_manifests);

            tasks.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.expect("semaphore closed");
                let repo_name = repo.name.clone();

                if data_store.is_scan_fresh(&repo, &central_manifests) {
                    crate::progress::advance(&pb, "repositories scanned");
                    return Ok(());
                }

                let task_pb = multiprogress.add(ProgressBar::new_spinner());
                task_pb.set_style(
                    ProgressStyle::default_spinner()
                        .template("{spinner:.magenta} {msg}")
                        .expect("invalid spinner template"),
                );
                task_pb.enable_steady_tick(std::time::Duration::from_millis(100));
                task_pb.set_message(format!("[{}] Starting...", repo_name));

                let tar_path = cache.tarball_path(&repo_name);

                let result: anyhow::Result<crate::scanners::RepoStats> = if tar_path.exists() {
                    let pb_clone = task_pb.clone();
                    let logs_dir = data_store.repo_logs_dir(&repo_name);
                    tokio::task::spawn_blocking(move || crate::scanners::scan_repository(&repo, &tar_path, &central_manifests, Some(pb_clone), Some(&logs_dir)))
                        .await
                        .context("scanner task failed")?
                } else {
                    Err(anyhow::anyhow!("Tarball missing"))
                };

                multiprogress.remove(&task_pb);
                crate::progress::advance(&pb, "repositories scanned");

                match result {
                    Ok(stat) => {
                        if let Err(e) = data_store.save_project_scan(&stat) {
                            crate::progress::say(&pb, format!("[{}] 🔥 Failed to save scan: {}", repo_name, e));
                        }
                        if let Err(e) = data_store.save_dependencies(&repo_name, &stat.checked_dependencies) {
                            crate::progress::say(&pb, format!("[{}] 🔥 Failed to save the checked dependencies: {}", repo_name, e));
                        }
                        Ok(())
                    }
                    Err(e) => {
                        crate::progress::say(&pb, format!("[{}] 🔥 Failed to inspect: {}", repo_name, e));
                        Err(e)
                    }
                }
            }));
        }

        let mut failures = 0;
        for task in tasks {
            if !matches!(task.await, Ok(Ok(()))) {
                failures += 1;
            }
        }

        if failures > 0 {
            crate::progress::say(&pb, format!("🔥 {failures} repo(s) failed during scan (see errors above)."));
        }
        if let Err(e) = self.recheck_unchanged(&unchanged).await {
            crate::progress::say(
                &pb,
                format!("🔥 Recheck of the unchanged repositories failed, they keep their vulnerabilities: {e:#}"),
            );
        }
        if let Err(e) = self.check_collections(&names).await {
            crate::progress::say(&pb, format!("🔥 The versions of the Ansible collections were not checked: {e:#}"));
        }
        if let Err(e) = self.check_image_versions(&names).await {
            crate::progress::say(&pb, format!("🔥 The versions of the container images were not checked: {e:#}"));
        }
        if let Err(e) = self.add_deploys(&names) {
            crate::progress::say(&pb, format!("🔥 The deploys were not updated: {e:#}"));
        }
        let latest_path = self.stats.aggregate_scans()?;
        crate::progress::say(&pb, format!("Successfully created aggregated data at {:?}", latest_path));
        pb.finish_and_clear();
        self.scan_images(&latest_path).await?;
        if self.config.remote.is_some() {
            self.push().await?;
        }
        if failures > 0 {
            anyhow::bail!("scan completed with failures");
        }
        Ok(())
    }

    /// Empty when the manifests repository does not exist (said on the console only when `manifests_repository` names
    /// it), and when its archive is missing or cannot be read (said on the console): the repositories are then scanned
    /// as if it declared nothing.
    fn load_central_manifests(&self, repository_names: &HashSet<&str>) -> CentralManifests {
        let repository = self.config.manifests_repository_name();
        if !repository_names.contains(repository.as_str()) {
            if self.config.manifests_repository.is_some() {
                eprintln!("🔥 The manifests repository '{repository}' is not among the synced repositories: scanning without central manifests.");
            }
            return CentralManifests::default();
        }
        let tarball = self.repositories.tarball_path(&repository);
        if !tarball.exists() {
            eprintln!("🔥 The archive of the manifests repository '{repository}' is missing: scanning without central manifests.");
            return CentralManifests::default();
        }
        match CentralManifests::load(&repository, &tarball, repository_names) {
            Ok(central_manifests) => central_manifests,
            Err(e) => {
                eprintln!("🔥 The archive of the manifests repository '{repository}' cannot be read, scanning without central manifests: {e:#}");
                CentralManifests::default()
            }
        }
    }

    /// The repositories skipped because they did not change are checked again against OSV with the dependencies their
    /// last full scan recorded: new advisories hit dependencies that did not change.
    async fn recheck_unchanged(&self, names: &[String]) -> Result<()> {
        let mut repos = Vec::new();
        for name in names {
            let recorded = self.stats.load_dependencies(name)?;
            if recorded.is_empty() {
                continue;
            }
            let data = fs::read_to_string(self.stats.project_file_path(name))?;
            repos.push((serde_json::from_str::<crate::scanners::RepoStats>(&data)?, recorded));
        }
        if repos.is_empty() {
            return Ok(());
        }
        eprintln!("Checking {} unchanged repositories again against OSV...", repos.len());
        let stats = Arc::clone(&self.stats);
        tokio::task::spawn_blocking(move || -> Result<()> {
            crate::scanners::recheck::recheck(&reqwest::Client::new(), &mut repos)?;
            for (stat, _) in &repos {
                stats.save_project_scan(stat)?;
            }
            Ok(())
        })
        .await?
    }

    /// Every run, not only for the repositories that changed: a new version of a collection leaves behind the ones that
    /// did not.
    async fn check_collections(&self, names: &[String]) -> Result<()> {
        let mut repos = Vec::new();
        for name in names {
            // missing when the first scan of the repository failed
            let Ok(data) = fs::read_to_string(self.stats.project_file_path(name)) else {
                continue;
            };
            let repo: crate::scanners::RepoStats = serde_json::from_str(&data)?;
            if !repo.ansible_collections.is_empty() {
                repos.push(repo);
            }
        }
        let sources: std::collections::BTreeSet<_> = repos.iter().flat_map(|r| &r.ansible_collections).map(|c| c.source.clone()).collect();
        if sources.is_empty() {
            return Ok(());
        }
        eprintln!("Checking the versions of {} Ansible collections...", sources.len());
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(20)).build()?;
        let latest = crate::scanners::collections::latest_versions(&http, sources).await;
        for reason in latest.values().filter_map(|version| version.as_ref().err()) {
            eprintln!("🔥 {reason}");
        }
        for mut repo in repos {
            let failures = crate::scanners::collections::compare(&mut repo, &latest);
            if !failures.is_empty() {
                let mut log = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(self.stats.repo_logs_dir(&repo.name).join("ansible.log"))?;
                for reason in &failures {
                    writeln!(log, "! {reason}")?;
                }
            }
            self.stats.save_project_scan(&repo)?;
        }
        Ok(())
    }

    /// Every run, like the collections.
    async fn check_image_versions(&self, names: &[String]) -> Result<()> {
        let mut repos = Vec::new();
        for name in names {
            let Ok(data) = fs::read_to_string(self.stats.project_file_path(name)) else {
                continue;
            };
            let repo: crate::scanners::RepoStats = serde_json::from_str(&data)?;
            if !repo.archived && crate::image_versions::images_of(&repo).next().is_some() {
                repos.push(repo);
            }
        }
        let images: std::collections::BTreeSet<String> = repos
            .iter()
            .flat_map(crate::image_versions::images_of)
            .map(|(_, _, image)| image.to_string())
            .collect();
        eprintln!("Checking the versions of {} container images...", images.len());
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(20)).build()?;
        let published = crate::image_versions::published(&http, &images, &self.config.registries).await;
        for (image, published) in &published {
            if let Err(reason) = published {
                eprintln!("[{image}] Its published versions are not known, so not compared: {reason}");
            }
        }
        for mut repo in repos {
            crate::image_versions::compare(&mut repo, &published);
            self.stats.save_project_scan(&repo)?;
        }
        Ok(())
    }

    /// Every run: a deploy does not change the repository.
    fn add_deploys(&self, names: &[String]) -> Result<()> {
        let mut deploys = self.repositories.load_deploys()?;
        for name in names {
            let Ok(data) = fs::read_to_string(self.stats.project_file_path(name)) else {
                continue;
            };
            let mut repo: crate::scanners::RepoStats = serde_json::from_str(&data)?;
            let latest = deploys.remove(name).unwrap_or_default();
            if repo.deploys != latest {
                repo.deploys = latest;
                self.stats.save_project_scan(&repo)?;
            }
        }
        Ok(())
    }

    /// Every run, not only for the repositories that changed: new advisories hit images that did not.
    async fn scan_images(&self, aggregate: &std::path::Path) -> Result<()> {
        let projects: Vec<crate::scanners::RepoStats> = serde_json::from_str(&fs::read_to_string(aggregate)?)?;
        let images: std::collections::BTreeSet<String> = projects
            .iter()
            .filter(|p| !p.archived)
            .flat_map(|p| p.containers.iter().flatten().cloned())
            .collect();
        eprintln!("Scanning {} container images...", images.len());
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(20)).build()?;
        let digests = crate::images::current_digests(&http, &images, &self.config.registries).await;
        let docker_config = crate::images::docker_config(&self.config.registries)?;
        let work_dir = self.stats.base_dir.clone();
        let cache_dir = self.stats.stats_dir.join("sboms");
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700).create(&cache_dir)?;
        let scans = tokio::task::spawn_blocking(move || {
            crate::images::scan_images(&images, &digests, docker_config.as_ref().map(|dir| dir.path()), &cache_dir, &work_dir)
        })
        .await?;
        for (image, scan) in &scans {
            if let crate::images::ImageScan::Failed { reason } = scan {
                eprintln!("[{}] 🔥 Image scan failed: {}", image, reason);
            }
        }
        self.stats.save_images(&scans)?;
        Ok(())
    }

    pub async fn push(&self) -> Result<()> {
        let Some(remote) = &self.config.remote else {
            anyhow::bail!("No 'remote' configured in elaine.conf.json");
        };
        let snapshot = self.stats.load_snapshot()?;
        eprintln!("Pushing {} repositories to {}...", snapshot.projects.len(), remote.url);
        crate::push::send_snapshot(remote, &snapshot).await?;
        eprintln!("Push complete.");
        Ok(())
    }

    pub fn clean_repositories(&self) -> Result<()> {
        self.repositories.clean_all().context("Failed to clean cache directory")?;
        eprintln!("Cleaned cache directory.");
        Ok(())
    }

    pub fn clean_stats(&self) -> Result<()> {
        self.stats.clean_all().context("Failed to clean stats directory")?;
        eprintln!("Cleaned stats directory.");
        Ok(())
    }

    pub fn init() -> Result<()> {
        let path = std::path::Path::new("elaine.yaml");
        if path.exists() {
            anyhow::bail!("elaine.yaml already exists in the current folder");
        }
        let name = std::env::current_dir()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .unwrap_or_else(|| "my-project".to_string());
        let manifest = include_str!("elaine.prototype.yaml").replace("{name}", &serde_json::to_string(&name)?);
        std::fs::write(path, manifest).context("Failed to write elaine.yaml")?;
        eprintln!("Created elaine.yaml stub in the current folder.");
        Ok(())
    }
}

fn get_worker_count() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
}
