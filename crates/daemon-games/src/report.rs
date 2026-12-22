mod events;
mod link;
mod meter;
pub mod panel;
mod players;
mod queue;
#[cfg(test)]
pub mod testing;
mod watch;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};
use uuid::Uuid;

pub use self::events::Event;
use self::link::Link;
use self::panel::Panel;
use self::queue::Kind;
use self::watch::Watch;
use crate::steady::keep_going;
use crate::{Manager, Result};

#[derive(Default)]
pub struct Reporter {
    link: Option<Arc<Link>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRun {
    pub schedule: Uuid,
    pub started_at: u64,
    pub finished_at: u64,
    pub ok: bool,
    pub skipped: bool,
    pub error: Option<String>,
}

impl Reporter {
    pub fn open(dir: PathBuf, panel: Option<Panel>) -> Result<Self> {
        let link = panel
            .map(|panel| Link::open(dir, Arc::new(panel)).map(Arc::new))
            .transpose()?;
        Ok(Reporter { link })
    }

    pub fn features(&self) -> Vec<&'static str> {
        let mut on = Vec::new();
        if let Some(link) = &self.link {
            on.push("sftp-panel");
            if link.reporting(Instant::now()) {
                on.push("reports");
            }
        }
        if self.local_times() {
            on.push("schedule-timezone");
        }
        on
    }

    pub fn panel(&self) -> Option<Arc<Panel>> {
        self.link.as_ref().map(|link| Arc::clone(&link.panel))
    }

    pub fn local_times(&self) -> bool {
        self.link.as_ref().is_none_or(|link| link.modern())
    }

    pub fn start(&self, manager: &Arc<Manager>) {
        if let Some(link) = &self.link {
            manager.follow_panel(link.follow_modern());
            let (manager, seen, sent) = (Arc::clone(manager), Arc::clone(link), Arc::clone(link));
            tokio::spawn(keep_going("the look at servers", move || {
                Watch::new(Arc::clone(&manager), Arc::clone(&seen), crate::crash::now()).run()
            }));
            tokio::spawn(keep_going("the reports to the panel", move || {
                Arc::clone(&sent).run()
            }));
        }
    }

    pub fn did(&self, session: u64, event: Event) {
        if let Some(link) = &self.link {
            link.groups.add(session, event, crate::crash::now());
        }
    }

    pub fn session_ended(&self, session: u64) {
        if let Some(link) = &self.link {
            link.add(Kind::Activity, &link.groups.ended(session));
        }
    }

    pub fn schedule_ran(&self, server: Uuid, run: &ScheduleRun) {
        if let Some(link) = &self.link {
            let told = json!({
                "server": server,
                "schedule": run.schedule,
                "startedAt": run.started_at,
                "finishedAt": run.finished_at,
                "ok": run.ok,
                "skipped": run.skipped,
                "error": run.error,
            });
            link.add(Kind::Schedules, &[told]);
        }
    }

    pub fn moved(&self, server: Uuid, error: Option<&str>) {
        if let Some(link) = &self.link {
            let body: Value = match error {
                None => json!({"ok": true}),
                Some(error) => json!({"ok": false, "error": error}),
            };
            link.tell(Kind::Transfer, server, &body);
        }
    }

    pub async fn close(&self) {
        if let Some(link) = &self.link {
            link.close().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::FakePanel;
    use super::*;

    #[tokio::test]
    async fn without_a_panel_nothing_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let reporter = Reporter::open(dir.path().join("reports"), None).unwrap();
        reporter.did(1, Event::default());
        reporter.session_ended(1);
        reporter.moved(Uuid::new_v4(), None);
        reporter.close().await;
        assert!(reporter.panel().is_none());
        assert!(reporter.local_times());
        assert!(!dir.path().join("reports").exists());
    }

    #[tokio::test]
    async fn closing_sends_what_is_still_open() {
        let dir = tempfile::tempdir().unwrap();
        let panel = FakePanel::start().await;
        let reporter = Reporter::open(dir.path().join("r"), Some(panel.client())).unwrap();
        assert!(!reporter.local_times());
        let server = Uuid::new_v4();
        let user = Uuid::new_v4();
        reporter.did(
            1,
            Event {
                server,
                event: "sftp.delete",
                user: Some(user),
                ip: Some("203.0.113.4".into()),
                subject: "/a.txt".into(),
                ..Default::default()
            },
        );
        reporter.schedule_ran(
            server,
            &ScheduleRun {
                schedule: Uuid::from_u128(5),
                started_at: 10,
                finished_at: 20,
                ok: false,
                skipped: true,
                error: Some("off".into()),
            },
        );
        reporter.moved(server, Some("no room"));
        reporter.close().await;
        let activity = panel.taken("/api/daemon/activity");
        assert_eq!(activity[0]["events"][0]["user"], json!(user));
        assert_eq!(activity[0]["events"][0]["subject"], "/a.txt");
        assert!(activity[0]["batch"].is_string());
        let runs = panel.taken("/api/daemon/schedules");
        assert_eq!(runs[0]["runs"][0]["skipped"], true);
        assert_eq!(runs[0]["runs"][0]["finishedAt"], 20);
        let moved = panel.taken(&format!("/api/daemon/servers/{server}/transfer"));
        assert_eq!(moved, [json!({"ok": false, "error": "no room"})]);
        assert!(reporter.local_times());
        assert_eq!(
            panel.keys()[0],
            format!("Bearer {}.secret", Uuid::from_u128(7))
        );
    }
}
