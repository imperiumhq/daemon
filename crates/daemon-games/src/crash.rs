use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::Result;

pub const TAIL_LINES: usize = 40;
pub const KEPT: usize = 20;
pub const RESTART_WINDOW_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CrashReport {
    pub at: u64,
    pub exit_code: Option<i64>,
    pub oom_killed: bool,
    pub reason: String,
    pub console: Vec<String>,
    pub restarting: bool,
}

static ANSI: LazyLock<Option<regex::Regex>> =
    LazyLock::new(|| regex::Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07").ok());

pub fn clean_tail(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .map(|line| {
            let clean = match &*ANSI {
                Some(ansi) => ansi.replace_all(line, "").into_owned(),
                None => line.clone(),
            };
            let clean = clean.trim_end();
            if clean.chars().count() > 400 {
                format!("{}…", clean.chars().take(400).collect::<String>())
            } else {
                clean.to_string()
            }
        })
        .collect()
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

pub fn should_restart(enabled: bool, last: Option<&CrashReport>, at: u64) -> bool {
    enabled && last.is_none_or(|last| at.saturating_sub(last.at) >= RESTART_WINDOW_SECS)
}

#[derive(Debug, Clone)]
pub struct History {
    path: PathBuf,
}

impl History {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        History { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Vec<CrashReport> {
        std::fs::read(&self.path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn last(&self) -> Option<CrashReport> {
        self.list().pop()
    }

    pub fn record(&self, report: &CrashReport) -> Result<()> {
        let mut all = self.list();
        all.push(report.clone());
        let skip = all.len().saturating_sub(KEPT);
        let all: Vec<_> = all.into_iter().skip(skip).collect();
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let temp = self.path.with_extension("json.tmp");
        std::fs::write(&temp, serde_json::to_vec_pretty(&all)?)?;
        std::fs::rename(temp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(at: u64) -> CrashReport {
        CrashReport {
            at,
            exit_code: Some(1),
            oom_killed: false,
            reason: "exit 1".into(),
            console: Vec::new(),
            restarting: true,
        }
    }

    #[test]
    fn strips_colours_and_cuts_long_lines() {
        let lines = vec!["\u{1b}[31merror\u{1b}[0m  ".to_string(), "x".repeat(500)];
        let tail = clean_tail(&lines);
        assert_eq!(tail[0], "error");
        assert_eq!(tail[1].chars().count(), 401);
    }

    #[test]
    fn a_second_crash_inside_the_window_is_not_restarted() {
        assert!(should_restart(true, None, 100));
        assert!(!should_restart(true, Some(&report(100)), 130));
        assert!(should_restart(true, Some(&report(100)), 161));
        assert!(!should_restart(false, None, 100));
    }

    #[test]
    fn keeps_the_last_twenty() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path().join("crashes.json"));
        for at in 0..25 {
            history.record(&report(at)).unwrap();
        }
        let all = history.list();
        assert_eq!(all.len(), KEPT);
        assert_eq!(all[0].at, 5);
        assert_eq!(history.last().unwrap().at, 24);
    }
}
