use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use crate::backup::Backups;
use crate::console::Event;
use crate::cron::{Cron, When};
use crate::model::{PowerAction, ServerState};
use crate::{Error, Manager, Result};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    Command {
        command: String,
    },
    Power {
        power: PowerAction,
    },
    Backup {
        #[serde(default)]
        adapter: Option<String>,
        #[serde(default)]
        ignore: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Task {
    #[serde(flatten)]
    pub action: Action,
    #[serde(default)]
    pub delay_secs: u64,
    #[serde(default)]
    pub continue_on_failure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Schedule {
    #[serde(default = "Uuid::new_v4")]
    pub id: Uuid,
    pub name: String,
    pub cron: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub only_when_online: bool,
    pub tasks: Vec<Task>,
    #[serde(default)]
    pub last_run: Option<Run>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Run {
    pub started_at: u64,
    pub finished_at: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn yes() -> bool {
    true
}

pub const MAX_TASKS: usize = 20;
pub const MAX_DELAY_SECS: u64 = 900;

impl Schedule {
    pub fn check(&self) -> Result<()> {
        Cron::parse(&self.cron)?;
        if self.name.trim().is_empty() || self.name.len() > 100 {
            return Err(Error::Invalid(
                "a schedule needs a name up to 100 characters".into(),
            ));
        }
        if self.tasks.is_empty() || self.tasks.len() > MAX_TASKS {
            return Err(Error::Invalid(format!(
                "a schedule needs 1 to {MAX_TASKS} tasks"
            )));
        }
        if self.tasks.iter().any(|t| t.delay_secs > MAX_DELAY_SECS) {
            return Err(Error::Invalid(format!(
                "task delays go up to {MAX_DELAY_SECS}s"
            )));
        }
        Ok(())
    }
}

pub struct Schedules {
    dir: PathBuf,
    lock: Mutex<()>,
    running: Mutex<HashSet<Uuid>>,
}

impl Schedules {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Schedules {
            dir: dir.into(),
            lock: Mutex::new(()),
            running: Mutex::new(HashSet::new()),
        }
    }

    fn file(&self, server: Uuid) -> PathBuf {
        self.dir.join(format!("{server}.json"))
    }

    pub fn busy(&self) -> bool {
        !self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    pub fn list(&self, server: Uuid) -> Vec<Schedule> {
        std::fs::read(self.file(server))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, server: Uuid, all: &[Schedule]) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let path = self.file(server);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(all)?)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn servers(&self) -> Vec<Uuid> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                e.file_name()
                    .to_string_lossy()
                    .strip_suffix(".json")
                    .and_then(|s| Uuid::parse_str(s).ok())
            })
            .collect()
    }

    pub fn put(&self, server: Uuid, mut schedule: Schedule) -> Result<Schedule> {
        schedule.check()?;
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = self.list(server);
        match all.iter_mut().find(|s| s.id == schedule.id) {
            Some(existing) => {
                schedule.last_run = existing.last_run.clone();
                *existing = schedule.clone();
            }
            None => {
                if all.len() >= 50 {
                    return Err(Error::Invalid(
                        "a server can have up to 50 schedules".into(),
                    ));
                }
                all.push(schedule.clone());
            }
        }
        self.save(server, &all)?;
        Ok(schedule)
    }

    pub fn remove(&self, server: Uuid, id: Uuid) -> Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let all = self.list(server);
        if !all.iter().any(|s| s.id == id) {
            return Err(Error::Invalid(format!("no schedule {id}")));
        }
        let rest: Vec<Schedule> = all.into_iter().filter(|s| s.id != id).collect();
        self.save(server, &rest)
    }

    pub fn forget_server(&self, server: Uuid) {
        let _ = std::fs::remove_file(self.file(server));
    }

    fn record(&self, server: Uuid, id: Uuid, run: Run) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = self.list(server);
        if let Some(s) = all.iter_mut().find(|s| s.id == id) {
            s.last_run = Some(run);
            let _ = self.save(server, &all);
        }
    }

    pub fn due(&self, server: Uuid, when: When) -> Vec<Schedule> {
        self.list(server)
            .into_iter()
            .filter(|s| s.enabled)
            .filter(|s| Cron::parse(&s.cron).is_ok_and(|c| c.matches(when)))
            .collect()
    }
}

pub struct Runner {
    pub schedules: Arc<Schedules>,
    pub manager: Arc<Manager>,
    pub backups: Backups,
    pub activity: Option<Arc<crate::activity::Activity>>,
}

async fn task(runner: &Runner, server: Uuid, schedule: &str, task: &Task) -> Result<()> {
    match &task.action {
        Action::Command { command } => runner.manager.send_command(server, command).await,
        Action::Power { power } => runner.manager.power(server, *power).await,
        Action::Backup { adapter, ignore } => {
            let volume = runner.manager.store.volume(server);
            let label = crate::remote::Label {
                id: None,
                schedule: schedule.to_string(),
            };
            match adapter.as_deref().unwrap_or("local") {
                "snapshot" => runner
                    .backups
                    .take(server, volume, "schedule")
                    .await
                    .map(|_| ()),
                "local" | "wings" | "archive" => runner
                    .backups
                    .remote
                    .take_as(
                        server,
                        &volume,
                        crate::remote::Adapter::Archive,
                        ignore,
                        label,
                    )
                    .await
                    .map(|_| ()),
                "s3" => runner
                    .backups
                    .remote
                    .take_as(server, &volume, crate::remote::Adapter::S3, ignore, label)
                    .await
                    .map(|_| ()),
                "restic" => runner
                    .backups
                    .remote
                    .take_as(
                        server,
                        &volume,
                        crate::remote::Adapter::Restic,
                        ignore,
                        label,
                    )
                    .await
                    .map(|_| ()),
                other => Err(Error::Invalid(format!("unknown backup adapter {other:?}"))),
            }
        }
    }
}

impl Runner {
    pub async fn run(self: &Arc<Self>, server: Uuid, id: Uuid) -> Result<Run> {
        let schedule = self
            .schedules
            .list(server)
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| Error::Invalid(format!("no schedule {id}")))?;
        {
            let mut running = self
                .schedules
                .running
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !running.insert(id) {
                return Err(Error::Conflict(format!(
                    "{} is already running",
                    schedule.name
                )));
            }
        }
        let started_at = crate::crash::now();
        let mut error = None;
        let live = self.manager.get(server)?;
        if schedule.only_when_online
            && !matches!(live.state(), ServerState::Running | ServerState::Starting)
        {
            error = Some("skipped: the server is offline".to_string());
        } else {
            live.console
                .emit(Event::Daemon(format!("running schedule {}", schedule.name)));
            for t in &schedule.tasks {
                if t.delay_secs > 0 {
                    tokio::time::sleep(Duration::from_secs(t.delay_secs)).await;
                }
                if let Err(e) = task(self, server, &schedule.name, t).await {
                    live.console
                        .emit(Event::Daemon(format!("schedule {}: {e}", schedule.name)));
                    if !t.continue_on_failure {
                        error = Some(e.to_string());
                        break;
                    }
                }
            }
        }
        self.schedules
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        let run = Run {
            started_at,
            finished_at: crate::crash::now(),
            ok: error.is_none(),
            error,
        };
        self.schedules.record(server, id, run.clone());
        if let Some(activity) = &self.activity {
            activity.note(
                server,
                "server:schedule.ran",
                Some(format!("schedule:{}", schedule.name)),
                serde_json::json!({"schedule": id, "ok": run.ok, "error": run.error}),
            );
        }
        Ok(run)
    }

    pub async fn tick(self: &Arc<Self>, when: When) {
        for server in self.schedules.servers() {
            if self.manager.get(server).is_err() {
                continue;
            }
            for schedule in self.schedules.due(server, when) {
                let runner = Arc::clone(self);
                tokio::spawn(async move {
                    if let Err(e) = runner.run(server, schedule.id).await {
                        warn!(%server, schedule = %schedule.id, error = %e, "schedule didn't run");
                    }
                });
            }
        }
    }

    pub fn start(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut last: Option<(i32, u16, u8, u8)> = None;
            loop {
                let now = time::OffsetDateTime::now_utc();
                let key = (now.year(), now.ordinal(), now.hour(), now.minute());
                if last != Some(key) {
                    if last.is_some() {
                        self.tick(When::from(now)).await;
                    }
                    last = Some(key);
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Schedule {
        serde_json::from_value(serde_json::json!({
            "name": "nightly restart",
            "cron": "0 4 * * *",
            "tasks": [
                {"action": "command", "command": "say restarting in 5 minutes"},
                {"action": "power", "power": "restart", "delay_secs": 300},
                {"action": "backup", "adapter": "archive", "ignore": "logs/", "continue_on_failure": true}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn schedules_are_checked_and_kept_per_server() {
        let dir = tempfile::tempdir().unwrap();
        let schedules = Schedules::new(dir.path());
        let server = Uuid::new_v4();
        let saved = schedules.put(server, sample()).unwrap();
        assert!(saved.enabled);
        assert_eq!(schedules.list(server).len(), 1);
        assert_eq!(schedules.servers(), vec![server]);

        let mut bad = sample();
        bad.cron = "every night".into();
        assert!(schedules.put(server, bad).is_err());
        let mut slow = sample();
        slow.tasks[0].delay_secs = 5000;
        assert!(schedules.put(server, slow).is_err());

        let when = When {
            minute: 0,
            hour: 4,
            day: 20,
            month: 12,
            weekday: 0,
        };
        assert_eq!(schedules.due(server, when).len(), 1);
        let mut off = saved.clone();
        off.enabled = false;
        schedules.put(server, off).unwrap();
        assert!(schedules.due(server, when).is_empty());
        assert_eq!(schedules.list(server).len(), 1);

        schedules.remove(server, saved.id).unwrap();
        assert!(schedules.list(server).is_empty());
        assert!(schedules.remove(server, saved.id).is_err());
    }
}
