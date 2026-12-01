//! With no terminal (a service, a pipe) the bars draw nothing and drop what is printed through them: the same lines
//! go to stderr as they are, so that the log of a service shows what failed and that the run is alive.

use indicatif::ProgressBar;

/// A line above the bars on a terminal, a plain line on stderr without one.
pub fn say(pb: &ProgressBar, line: String) {
    if pb.is_hidden() {
        eprintln!("{line}");
    } else {
        pb.println(line);
    }
}

/// One more done; without a terminal, a line every fifty.
pub fn advance(pb: &ProgressBar, done: &str) {
    pb.inc(1);
    if pb.is_hidden() && pb.position().is_multiple_of(50) {
        eprintln!("{}/{} {done}", pb.position(), pb.length().unwrap_or_default());
    }
}
