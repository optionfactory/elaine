use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "elaine",
    version,
    about = "Multi-ecosystem repository auditor: governance manifests, vulnerabilities, and outdated dependencies",
    infer_subcommands = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(about = "Sync repositories, scan them, then serve the dashboard")]
    Bootstrap {
        #[arg(long, help = "Serve frontend assets from the local filesystem instead of embedded binary")]
        dev: bool,
    },
    #[command(about = "Serve the dashboard and stats data over HTTP")]
    Serve {
        #[arg(long, help = "Serve frontend assets from the local filesystem instead of embedded binary")]
        dev: bool,
    },
    #[command(about = "Fetch repository metadata and cache .tar.gz archives from GitHub")]
    Sync {
        #[arg(long = "force", help = "Force re-downloading archives even of the repositories that did not change")]
        force: bool,
    },
    #[command(about = "Audit cached organization repositories for governance metadata, vulnerabilities, and outdated dependencies")]
    Scan,
    #[command(about = "Send the scan results to the remote server configured in elaine.conf.json")]
    Push,
    #[command(about = "Remove cached per-repository scan data, the aggregated stats file and what the last push brought")]
    CleanStats,

    #[command(about = "Remove cached repository metadata, .tar.gz archives and deploys")]
    CleanRepositories,

    #[command(about = "Create a stub elaine.yaml manifest in the current folder if it does not exist")]
    Init,
}
