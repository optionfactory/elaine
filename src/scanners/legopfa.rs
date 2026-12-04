use crate::scanners::pathcollector::Pattern;
use crate::scanners::{RepoStats, ScanContext, Scanner};

pub struct LegopfaScanner;
impl Scanner for LegopfaScanner {
    fn patterns(&self) -> Vec<(&'static str, Pattern)> {
        vec![(
            "legopfa_confs",
            Pattern::FileNamePattern(Box::new(|name| name.starts_with("legopfa") && name.ends_with(".json"))),
        )]
    }

    fn scan(&self, ctx: &ScanContext, stats: &mut RepoStats) -> anyhow::Result<()> {
        if stats.is_out_of_scope() {
            return Ok(());
        }
        if let Some(files) = ctx.matches.get("legopfa_confs") {
            stats.legopfa_confs = files.clone();
        }
        Ok(())
    }
}
