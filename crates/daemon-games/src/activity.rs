use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::Result;

pub const KEEP: usize = 1000;
pub const USER_HEADER: &str = "x-imperium-user";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub at: u64,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub metadata: Value,
}

pub struct Activity {
    dir: PathBuf,
    lines: Mutex<HashMap<Uuid, usize>>,
}

pub fn event_for(method: &str, rest: &str) -> Option<String> {
    let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
    let action = match (method, parts.as_slice()) {
        ("GET" | "HEAD" | "OPTIONS", _) => return None,
        (_, []) => return None,
        ("PUT", [_]) => "update".to_string(),
        ("DELETE", [_]) => "delete".to_string(),
        (_, [_, "sftp", "users", _]) => format!("sftp.user.{}", method.to_ascii_lowercase()),
        (_, [_, "schedules", _]) => format!("schedule.{}", method.to_ascii_lowercase()),
        (_, [_, "schedules", _, "run"]) => "schedule.run".to_string(),
        (_, [_, "backups", _]) if method == "DELETE" => "backup.delete".to_string(),
        (_, [_, "backups", _, verb]) => format!("backup.{verb}"),
        (_, [_, "backup"]) => "backup.take".to_string(),
        (_, [_, rest @ ..]) => rest.join(".").replace('-', "_"),
    };
    Some(format!("server:{action}"))
}

impl Activity {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Activity {
            dir: dir.into(),
            lines: Mutex::default(),
        }
    }

    fn file(&self, server: Uuid) -> PathBuf {
        self.dir.join(format!("{server}.jsonl"))
    }

    pub fn record(&self, server: Uuid, entry: Entry) -> Result<()> {
        let mut lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        std::fs::create_dir_all(&self.dir)?;
        let path = self.file(server);
        let count = lines.entry(server).or_insert_with(|| {
            std::fs::read_to_string(&path).map_or(0, |text| text.lines().count())
        });
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?
            .write_all(&line)?;
        *count += 1;
        if *count > KEEP + KEEP / 5 {
            let text = std::fs::read_to_string(&path)?;
            let there = text.lines().count();
            let kept: Vec<&str> = text.lines().skip(there.saturating_sub(KEEP)).collect();
            *count = kept.len();
            let tmp = path.with_extension("jsonl.tmp");
            std::fs::write(&tmp, kept.join("\n") + "\n")?;
            std::fs::rename(tmp, path)?;
        }
        Ok(())
    }

    pub fn note(&self, server: Uuid, event: &str, user: Option<String>, metadata: Value) {
        let entry = Entry {
            at: crate::crash::now(),
            event: event.to_string(),
            user,
            ip: None,
            metadata,
        };
        if let Err(e) = self.record(server, entry) {
            tracing::warn!(%server, error = %e, "couldn't keep the activity entry");
        }
    }

    pub fn list(&self, server: Uuid, limit: usize, before: Option<u64>) -> Vec<Entry> {
        let text = std::fs::read_to_string(self.file(server)).unwrap_or_default();
        let mut out: Vec<Entry> = text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .filter(|e: &Entry| before.is_none_or(|b| e.at < b))
            .collect();
        out.reverse();
        out.truncate(limit);
        out
    }

    pub fn forget_server(&self, server: Uuid) {
        let mut lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        lines.remove(&server);
        let _ = std::fs::remove_file(self.file(server));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_become_event_names() {
        assert_eq!(
            event_for("POST", "/x/power").as_deref(),
            Some("server:power")
        );
        assert_eq!(
            event_for("POST", "/x/files/write").as_deref(),
            Some("server:files.write")
        );
        assert_eq!(
            event_for("POST", "/x/files/create-directory").as_deref(),
            Some("server:files.create_directory")
        );
        assert_eq!(event_for("DELETE", "/x").as_deref(), Some("server:delete"));
        assert_eq!(
            event_for("DELETE", "/x/backups/abc").as_deref(),
            Some("server:backup.delete")
        );
        assert_eq!(
            event_for("POST", "/x/backups/abc/restore").as_deref(),
            Some("server:backup.restore")
        );
        assert_eq!(
            event_for("PUT", "/x/sftp/users/steve").as_deref(),
            Some("server:sftp.user.put")
        );
        assert_eq!(event_for("GET", "/x/files/contents"), None);
        assert_eq!(event_for("POST", "/"), None);
    }

    #[test]
    fn newest_first_and_trimmed() {
        let dir = tempfile::tempdir().unwrap();
        let activity = Activity::new(dir.path());
        let server = Uuid::new_v4();
        for i in 0..(KEEP + KEEP / 5 + 5) as u64 {
            activity
                .record(
                    server,
                    Entry {
                        at: i,
                        event: "server:power".into(),
                        user: Some("steve".into()),
                        ip: None,
                        metadata: Value::Null,
                    },
                )
                .unwrap();
        }
        let all = activity.list(server, usize::MAX, None);
        assert!(all.len() <= KEEP + KEEP / 5);
        assert_eq!(all[0].at, (KEEP + KEEP / 5 + 4) as u64);
        let page = activity.list(server, 10, Some(1000));
        assert_eq!(page.len(), 10);
        assert_eq!(page[0].at, 999);
        activity.forget_server(server);
        assert!(activity.list(server, 10, None).is_empty());
    }
}
