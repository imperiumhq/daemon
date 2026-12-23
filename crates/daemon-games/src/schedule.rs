mod clean;

use std::collections::{HashMap, HashSet};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use crate::backup::Backups;
use crate::console::Event;
use crate::cron::{Cron, Zone};
use crate::line::BUSY;
use crate::model::{PowerAction, ServerState};
use crate::report::{Reporter, ScheduleRun};
use crate::server::{Hold, Server};
use crate::steady::keep_going;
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
    DeleteFiles {
        files: Vec<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub only_when_online: bool,
    pub tasks: Vec<Task>,
    #[serde(default)]
    pub last_run: Option<Run>,
    #[serde(default)]
    pub since: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running_since: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Run {
    pub started_at: u64,
    pub finished_at: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn yes() -> bool {
    true
}

pub const MAX_TASKS: usize = 20;
pub const MAX_DELAY_SECS: u64 = 900;
const CATCH_UP: i64 = 15;
const LOOK_BACK: i64 = 7 * 24 * 60;
const CLOCK_WENT_BACK: i64 = 120;
const TICK: Duration = Duration::from_secs(2);
const CLOCK: &str = "checked";
const STILL_GOING: &str = "skipped: its last run is still going";
const NODE_WAS_OFF: &str = "skipped: the node was off at that time";
const CUT_OFF: &str = "the node restarted while this was running";

impl Schedule {
    fn when(&self) -> Result<(Cron, Zone)> {
        let zone = Zone::find(self.timezone.as_deref().unwrap_or_default())?;
        Ok((Cron::parse(&self.cron)?, zone))
    }

    fn needs_a_backup(&self) -> bool {
        self.tasks
            .iter()
            .any(|t| matches!(t.action, Action::Backup { .. }) && !t.continue_on_failure)
    }

    pub fn next_run(&self, now: u64) -> Option<i64> {
        let (cron, zone) = self.when().ok().filter(|_| self.enabled)?;
        let minute = i64::try_from(now / 60).ok()?;
        cron.next_after(&zone, minute).map(|m| m * 60)
    }

    fn last_due(&self, minutes: RangeInclusive<i64>) -> Option<i64> {
        let (cron, zone) = self.when().ok().filter(|_| self.enabled)?;
        let since = i64::try_from(self.since).ok()?;
        minutes
            .rev()
            .take_while(|minute| minute * 60 >= since)
            .find(|minute| cron.due(&zone, *minute))
    }

    pub fn check(&self) -> Result<()> {
        self.when()?;
        for task in &self.tasks {
            if let Action::DeleteFiles { files } = &task.action {
                if files.is_empty() || files.len() > clean::MAX_PATTERNS {
                    return Err(Error::Invalid(format!(
                        "deleting files needs 1 to {} names",
                        clean::MAX_PATTERNS
                    )));
                }
                for pattern in files {
                    clean::Pattern::parse(pattern)?;
                }
            }
        }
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

#[derive(Debug, PartialEq, Eq)]
struct Span {
    missed: Option<RangeInclusive<i64>>,
    run: RangeInclusive<i64>,
}

fn span(checked: Option<i64>, now: i64) -> Option<Span> {
    let checked = checked.filter(|at| at - now <= CLOCK_WENT_BACK)?;
    if checked >= now {
        return None;
    }
    let from = checked + 1;
    let run = from.max(now - CATCH_UP + 1);
    Some(Span {
        missed: (from < run).then(|| from.max(now - LOOK_BACK)..=run - 1),
        run: run..=now,
    })
}

pub struct Schedules {
    dir: PathBuf,
    lock: Mutex<()>,
    running: Mutex<HashSet<Uuid>>,
    skips: Mutex<HashMap<Uuid, String>>,
    reporter: OnceLock<Arc<Reporter>>,
}

struct Turn<'a>(&'a Schedules, Uuid);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        lock(&self.0.running).remove(&self.1);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Schedules {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Schedules {
            dir: dir.into(),
            lock: Mutex::new(()),
            running: Mutex::default(),
            skips: Mutex::default(),
            reporter: OnceLock::new(),
        }
    }

    pub fn report_to(&self, reporter: Arc<Reporter>) {
        let _ = self.reporter.set(reporter);
    }

    fn local_times(&self) -> bool {
        self.reporter.get().is_none_or(|r| r.local_times())
    }

    fn checked(&self) -> Option<i64> {
        let text = std::fs::read_to_string(self.dir.join(CLOCK)).ok()?;
        text.trim().parse().ok()
    }

    fn set_checked(&self, minute: i64) {
        let kept = std::fs::create_dir_all(&self.dir).and_then(|_| {
            let tmp = self.dir.join("checked.tmp");
            std::fs::write(&tmp, minute.to_string())?;
            std::fs::rename(tmp, self.dir.join(CLOCK))
        });
        if let Err(e) = kept {
            warn!(error = %e, "couldn't remember which schedules were looked at");
        }
    }

    fn turn(&self, id: Uuid) -> Option<Turn<'_>> {
        let free = lock(&self.running).insert(id);
        free.then(|| Turn(self, id))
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
        self.read(server).unwrap_or_else(|e| {
            warn!(%server, error = %e, "the schedules can't be read");
            Vec::new()
        })
    }

    fn read(&self, server: Uuid) -> Result<Vec<Schedule>> {
        crate::kept::list(&self.file(server))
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
        if !self.local_times() {
            schedule.timezone = None;
        }
        schedule.check()?;
        schedule.since = crate::crash::now();
        schedule.running_since = None;
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = self.read(server)?;
        match all.iter_mut().find(|s| s.id == schedule.id) {
            Some(existing) => {
                schedule.last_run = existing.last_run.clone();
                schedule.running_since = existing.running_since;
                if schedule.cron == existing.cron
                    && schedule.timezone == existing.timezone
                    && schedule.enabled == existing.enabled
                {
                    schedule.since = existing.since;
                }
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
        let all = self.read(server)?;
        if !all.iter().any(|s| s.id == id) {
            return Err(Error::Invalid(format!("no schedule {id}")));
        }
        let rest: Vec<Schedule> = all.into_iter().filter(|s| s.id != id).collect();
        self.save(server, &rest)
    }

    pub fn forget_server(&self, server: Uuid) {
        let _ = std::fs::remove_file(self.file(server));
    }

    fn change(&self, server: Uuid, id: Uuid, change: impl FnOnce(&mut Schedule)) {
        let _guard = lock(&self.lock);
        let Ok(mut all) = self.read(server) else {
            return;
        };
        if let Some(s) = all.iter_mut().find(|s| s.id == id) {
            change(s);
            if let Err(e) = self.save(server, &all) {
                warn!(%server, schedule = %id, error = %e, "couldn't keep how a schedule went");
            }
        }
    }

    fn record(&self, server: Uuid, id: Uuid, run: &Run) {
        if !run.skipped {
            self.change(server, id, |s| {
                s.running_since = None;
                s.last_run = Some(run.clone());
            });
        }
        let mut skips = lock(&self.skips);
        match (&run.error, run.skipped) {
            (Some(why), true) if skips.get(&id) == Some(why) => return,
            (Some(why), true) => skips.insert(id, why.clone()),
            _ => skips.remove(&id),
        };
        drop(skips);
        if let Some(reporter) = self.reporter.get() {
            let told = ScheduleRun {
                schedule: id,
                started_at: run.started_at,
                finished_at: run.finished_at,
                ok: run.ok,
                skipped: run.skipped,
                error: run.error.clone(),
            };
            reporter.schedule_ran(server, &told);
        }
    }
}

pub struct Runner {
    pub schedules: Arc<Schedules>,
    pub manager: Arc<Manager>,
    pub backups: Backups,
    pub activity: Option<Arc<crate::activity::Activity>>,
}

fn stands_still(live: &Server) -> Option<&'static str> {
    if live.gate.suspended() {
        return Some("this server is suspended");
    }
    match live.held() {
        Some(Hold::Moving) => Some("the server is being moved to another node"),
        Some(Hold::Restoring) => Some("a backup is being restored"),
        None if live.state() == ServerState::Installing => Some("the server is still installing"),
        None => None,
    }
}

enum Stop {
    Skipped(&'static str),
    Failed(String),
}

fn taken(e: &Error) -> bool {
    matches!(e, Error::Conflict(why) if why == BUSY)
}

async fn task(runner: &Runner, server: Uuid, schedule: &str, task: &Task) -> Result<()> {
    match &task.action {
        Action::Command { command } => runner.manager.send_command(server, command).await,
        Action::Power { power } => runner.manager.power(server, *power).await,
        Action::DeleteFiles { files } => {
            let store = &runner.manager.store;
            let volume = store.files(&runner.manager.get(server)?.spec())?;
            let patterns = files.clone();
            tokio::task::spawn_blocking(move || {
                clean::delete(&volume, &patterns, clean::TIME_LIMIT)
            })
            .await
            .map_err(|e| Error::Runtime(e.to_string()))?
            .map(|_| ())
        }
        Action::Backup { adapter, ignore } => {
            let line = &runner.backups.remote.line;
            let turn = line.only_place(server)?.turn().await?;
            if let Some(why) = stands_still(&*runner.manager.get(server)?) {
                return Err(Error::Conflict(why.into()));
            }
            let volume = runner.manager.store.volume(server);
            let label = crate::remote::Label {
                id: None,
                schedule: schedule.to_string(),
                ..Default::default()
            };
            match adapter.as_deref().unwrap_or("local") {
                "snapshot" => runner
                    .backups
                    .take_in(&turn, server, volume, "schedule")
                    .await
                    .map(|_| ()),
                "local" | "wings" | "archive" => runner
                    .backups
                    .remote
                    .take_in(
                        &turn,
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
                    .take_in(
                        &turn,
                        server,
                        &volume,
                        crate::remote::Adapter::S3,
                        ignore,
                        label,
                    )
                    .await
                    .map(|_| ()),
                "restic" => runner
                    .backups
                    .remote
                    .take_in(
                        &turn,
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
        let Some(_turn) = self.schedules.turn(id) else {
            let now = crate::crash::now();
            let run = Run {
                started_at: now,
                finished_at: now,
                ok: false,
                skipped: true,
                error: Some(STILL_GOING.into()),
            };
            self.schedules.record(server, id, &run);
            return Err(Error::Conflict(format!(
                "{} is already running",
                schedule.name
            )));
        };
        let live = self.manager.get(server)?;
        let started_at = crate::crash::now();
        let offline = schedule.only_when_online
            && !matches!(live.state(), ServerState::Running | ServerState::Starting);
        let waits = self.backups.remote.line.busy(server) && schedule.needs_a_backup();
        let skip = stands_still(&live)
            .or(offline.then_some("the server is offline"))
            .or(waits.then_some(BUSY));
        let stopped = match skip {
            Some(why) => Some(Stop::Skipped(why)),
            None => {
                self.schedules
                    .change(server, id, |s| s.running_since = Some(started_at));
                self.work(&live, &schedule).await
            }
        };
        let skipped = matches!(stopped, Some(Stop::Skipped(_)));
        if skipped && skip.is_none() {
            self.schedules
                .change(server, id, |s| s.running_since = None);
        }
        let error = stopped.map(|stop| match stop {
            Stop::Skipped(why) => format!("skipped: {why}"),
            Stop::Failed(why) => why,
        });
        let run = Run {
            started_at,
            finished_at: crate::crash::now(),
            ok: error.is_none(),
            skipped,
            error,
        };
        self.schedules.record(server, id, &run);
        if let Some(activity) = self.activity.as_ref().filter(|_| !run.skipped) {
            activity.note(
                server,
                "server:schedule.ran",
                Some(format!("schedule:{}", schedule.name)),
                serde_json::json!({"schedule": id, "ok": run.ok, "error": run.error}),
            );
        }
        Ok(run)
    }

    async fn work(&self, live: &Arc<Server>, schedule: &Schedule) -> Option<Stop> {
        live.console
            .emit(Event::Daemon(format!("running schedule {}", schedule.name)));
        for (nth, t) in schedule.tasks.iter().enumerate() {
            if t.delay_secs > 0 {
                tokio::time::sleep(Duration::from_secs(t.delay_secs)).await;
            }
            if let Some(why) = stands_still(live) {
                return Some(Stop::Failed(format!("stopped halfway: {why}")));
            }
            if let Err(e) = task(self, live.uuid, &schedule.name, t).await {
                live.console
                    .emit(Event::Daemon(format!("schedule {}: {e}", schedule.name)));
                if !t.continue_on_failure {
                    return Some(match nth == 0 && taken(&e) {
                        true => Stop::Skipped(BUSY),
                        false => Stop::Failed(e.to_string()),
                    });
                }
            }
        }
        None
    }

    fn close_cut_off(&self) {
        for server in self.schedules.servers() {
            for schedule in self.schedules.list(server) {
                let Some(started_at) = schedule.running_since else {
                    continue;
                };
                let run = Run {
                    started_at,
                    finished_at: crate::crash::now(),
                    ok: false,
                    skipped: false,
                    error: Some(CUT_OFF.into()),
                };
                self.schedules.record(server, schedule.id, &run);
            }
        }
    }

    fn look(&self, now: i64) -> Vec<(Uuid, Uuid)> {
        let checked = self.schedules.checked();
        let found = span(checked, now);
        if found.is_some() || checked.is_none_or(|at| at - now > CLOCK_WENT_BACK) {
            self.schedules.set_checked(now);
        }
        let Some(found) = found else {
            return Vec::new();
        };
        let mut due = Vec::new();
        for server in self.schedules.servers() {
            let Ok(live) = self.manager.get(server) else {
                continue;
            };
            for schedule in self.schedules.list(server) {
                if schedule.last_due(found.run.clone()).is_some() {
                    due.push((server, schedule.id));
                } else if !live.gate.suspended()
                    && let Some(missed) = found.missed.clone()
                    && let Some(minute) = schedule.last_due(missed)
                {
                    let at = u64::try_from(minute * 60).unwrap_or(0);
                    let run = Run {
                        started_at: at,
                        finished_at: at,
                        ok: false,
                        skipped: true,
                        error: Some(NODE_WAS_OFF.into()),
                    };
                    self.schedules.record(server, schedule.id, &run);
                }
            }
        }
        due
    }

    pub fn start(self: Arc<Self>) {
        self.close_cut_off();
        tokio::spawn(keep_going("the schedules", move || {
            Arc::clone(&self).keep_time()
        }));
    }

    async fn keep_time(self: Arc<Self>) {
        loop {
            let now = i64::try_from(crate::crash::now() / 60).unwrap_or(0);
            for (server, id) in self.look(now) {
                let runner = Arc::clone(&self);
                tokio::spawn(async move {
                    if let Err(e) = runner.run(server, id).await {
                        warn!(%server, schedule = %id, error = %e, "schedule didn't run");
                    }
                });
            }
            tokio::time::sleep(TICK).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::testing::FakePanel;
    use crate::runtime::Runtime;
    use crate::store::Store;
    use time::macros::datetime;

    const FOUR: i64 = datetime!(2026-12-21 04:00 UTC).unix_timestamp() / 60;

    struct Lab {
        dir: tempfile::TempDir,
        runner: Arc<Runner>,
        server: Arc<Server>,
    }

    async fn lab() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("games")).unwrap();
        let runtime = Runtime::connect("/nowhere/docker.sock").unwrap();
        let manager = Manager::new(store, runtime, None);
        let spec = serde_json::from_value(serde_json::json!({
            "uuid": Uuid::new_v4(), "image": "a", "startup": "x"
        }))
        .unwrap();
        let server = manager.create(spec).await.unwrap();
        let runner = Arc::new(Runner {
            schedules: Arc::new(Schedules::new(dir.path().join("schedules"))),
            manager,
            backups: Backups::new(dir.path().join("backups"), 1).unwrap(),
            activity: None,
        });
        Lab {
            dir,
            runner,
            server,
        }
    }

    impl Lab {
        fn add(&self, cron: &str, timezone: Option<&str>, files: &str) -> Uuid {
            let schedule = serde_json::from_value(serde_json::json!({
                "name": "clean", "cron": cron, "timezone": timezone,
                "tasks": [{"action": "delete_files", "files": [files]}]
            }))
            .unwrap();
            let schedules = &self.runner.schedules;
            let id = schedules.put(self.server.uuid, schedule).unwrap().id;
            schedules.change(self.server.uuid, id, |s| s.since = 0);
            id
        }

        fn shown(&self, id: Uuid) -> Schedule {
            let all = self.runner.schedules.list(self.server.uuid);
            all.into_iter().find(|s| s.id == id).unwrap()
        }

        async fn reporting(&self) -> (FakePanel, Arc<Reporter>) {
            let panel = FakePanel::start().await;
            let dir = self.dir.path().join("reports");
            let reporter = Arc::new(Reporter::open(dir, Some(panel.client())).unwrap());
            self.runner.schedules.report_to(Arc::clone(&reporter));
            (panel, reporter)
        }
    }

    #[test]
    fn short_breaks_are_caught_up_and_long_ones_are_missed() {
        assert_eq!(span(None, 100), None);
        assert_eq!(span(Some(100), 100), None);
        assert_eq!(span(Some(101), 100), None);
        assert_eq!(span(Some(100 + CLOCK_WENT_BACK + 1), 100), None);
        let next = span(Some(99), 100).unwrap();
        assert_eq!((next.run, next.missed), (100..=100, None));
        let short = span(Some(85), 100).unwrap();
        assert_eq!((short.run, short.missed), (86..=100, None));
        let long = span(Some(50), 100).unwrap();
        assert_eq!((long.run, long.missed), (86..=100, Some(51..=85)));
        let ages = span(Some(0), 100_000).unwrap();
        assert_eq!(ages.missed, Some(100_000 - LOOK_BACK..=99_985));
    }

    #[tokio::test]
    async fn every_minute_is_looked_at_once_also_over_a_restart() {
        let lab = lab().await;
        let id = lab.add("0 4 * * *", None, "x");
        let due = vec![(lab.server.uuid, id)];
        let runner = &lab.runner;
        assert!(runner.look(FOUR - 1).is_empty());
        assert_eq!(runner.look(FOUR), due);
        assert!(runner.look(FOUR).is_empty());
        runner.schedules.set_checked(FOUR - 3);
        assert_eq!(runner.look(FOUR + 5), due);
        assert!(runner.look(FOUR - 2).is_empty());
        assert!(runner.look(FOUR + 1).is_empty());
        assert_eq!(runner.schedules.checked(), Some(FOUR + 5));
        assert!(runner.look(FOUR - 24 * 60 - 1).is_empty());
        assert_eq!(runner.look(FOUR - 24 * 60), due);
    }

    #[tokio::test]
    async fn local_times_are_used() {
        let lab = lab().await;
        lab.add("30 9 * * *", Some("Asia/Kolkata"), "x");
        assert!(lab.runner.look(FOUR - 1).is_empty());
        assert_eq!(lab.runner.look(FOUR).len(), 1);
        let bad = serde_json::json!({
            "name": "x", "cron": "0 4 * * *", "timezone": "Mars/Olympus",
            "tasks": [{"action": "command", "command": "x"}]
        });
        let bad = serde_json::from_value(bad).unwrap();
        assert!(lab.runner.schedules.put(lab.server.uuid, bad).is_err());
    }

    #[tokio::test]
    async fn a_new_schedule_does_not_catch_up_on_its_past() {
        let lab = lab().await;
        let id = lab.add("* * * * *", None, "x");
        let since = u64::try_from(FOUR * 60 + 30).unwrap();
        let change = |s: &mut Schedule| s.since = since;
        lab.runner.schedules.change(lab.server.uuid, id, change);
        lab.runner.schedules.set_checked(FOUR - 5);
        assert!(lab.runner.look(FOUR).is_empty());
        assert_eq!(lab.runner.look(FOUR + 1).len(), 1);

        let mut renamed = lab.shown(id);
        renamed.name = "other".into();
        renamed.since = 0;
        let kept = lab.runner.schedules.put(lab.server.uuid, renamed.clone());
        assert_eq!(kept.unwrap().since, since);
        renamed.cron = "0 5 * * *".into();
        let moved = lab.runner.schedules.put(lab.server.uuid, renamed).unwrap();
        assert_ne!(moved.since, since);
    }

    #[tokio::test]
    async fn a_run_deletes_files_and_is_reported() {
        let lab = lab().await;
        let (panel, reporter) = lab.reporting().await;
        let id = lab.add("0 4 * * *", None, "logs/*.gz");
        let uuid = lab.server.uuid;
        let files = lab.runner.manager.store.files(&lab.server.spec()).unwrap();
        files.write("logs/a.gz", b"x").unwrap();
        files.write("logs/b.log", b"x").unwrap();
        let run = lab.runner.run(uuid, id).await.unwrap();
        assert!(run.ok, "{run:?}");
        assert!(files.read("logs/a.gz").is_err());
        assert!(files.read("logs/b.log").is_ok());
        assert_eq!(lab.shown(id).last_run, Some(run));
        assert_eq!(lab.shown(id).running_since, None);
        assert!(!lab.runner.schedules.busy());
        reporter.close().await;
        let told = panel.taken("/api/daemon/schedules");
        assert_eq!(told[0]["runs"][0]["schedule"], id.to_string());
        assert_eq!(told[0]["runs"][0]["ok"], true);
    }

    #[tokio::test]
    async fn a_suspended_server_is_left_alone_and_that_is_told_once() {
        let lab = lab().await;
        let (panel, reporter) = lab.reporting().await;
        let id = lab.add("* * * * *", None, "a.txt");
        let uuid = lab.server.uuid;
        let files = lab.runner.manager.store.files(&lab.server.spec()).unwrap();
        files.write("a.txt", b"x").unwrap();
        lab.server.gate.set_suspended(true);
        for _ in 0..3 {
            let run = lab.runner.run(uuid, id).await.unwrap();
            assert!(run.skipped && !run.ok);
        }
        assert!(files.read("a.txt").is_ok());
        assert_eq!(lab.shown(id).last_run, None);
        reporter.close().await;
        let told = panel.taken("/api/daemon/schedules");
        assert_eq!(told[0]["runs"].as_array().unwrap().len(), 1);
        assert_eq!(told[0]["runs"][0]["skipped"], true);
    }

    #[tokio::test]
    async fn what_was_missed_or_cut_off_is_told() {
        let lab = lab().await;
        let (panel, reporter) = lab.reporting().await;
        let missed = lab.add("0 4 * * *", None, "x");
        let cut = lab.add("0 9 * * *", None, "x");
        let uuid = lab.server.uuid;
        let schedules = &lab.runner.schedules;
        schedules.change(uuid, cut, |s| s.running_since = Some(77));
        lab.runner.close_cut_off();
        schedules.set_checked(FOUR - 10);
        assert!(lab.runner.look(FOUR + 120).is_empty());
        let last = lab.shown(cut).last_run.unwrap();
        assert_eq!((last.started_at, last.ok), (77, false));
        assert_eq!(lab.shown(cut).running_since, None);
        assert_eq!(lab.shown(missed).last_run, None);
        reporter.close().await;
        let told = panel.taken("/api/daemon/schedules");
        let runs = told[0]["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[1]["startedAt"], FOUR * 60);
        assert_eq!(runs[1]["skipped"], true);
    }

    #[tokio::test]
    async fn times_from_an_older_panel_stay_in_utc() {
        let lab = lab().await;
        let (_panel, reporter) = lab.reporting().await;
        let before = lab.add("0 4 * * *", Some("Asia/Kolkata"), "x");
        assert_eq!(lab.shown(before).timezone, None);
        reporter.close().await;
        let after = lab.add("0 4 * * *", Some("Asia/Kolkata"), "x");
        assert_eq!(lab.shown(after).timezone.as_deref(), Some("Asia/Kolkata"));
    }

    impl Lab {
        fn plan(&self, server: Uuid, tasks: serde_json::Value) -> Uuid {
            let plan = serde_json::json!({"name": "nightly", "cron": "0 4 * * *", "tasks": tasks});
            let plan = serde_json::from_value(plan).unwrap();
            self.runner.schedules.put(server, plan).unwrap().id
        }

        fn kept(&self, server: Uuid) -> usize {
            self.runner.backups.remote.list(server).len()
        }
    }

    fn backup() -> serde_json::Value {
        serde_json::json!([{"action": "backup"}])
    }

    #[tokio::test]
    async fn many_backups_of_one_server_in_a_minute_make_one() {
        let lab = lab().await;
        let (panel, reporter) = lab.reporting().await;
        let uuid = lab.server.uuid;
        let ids: Vec<Uuid> = (0..50).map(|_| lab.plan(uuid, backup())).collect();
        let runs = ids.iter().map(|id| lab.runner.run(uuid, *id));
        let runs = futures_util::future::join_all(runs).await;
        let runs: Vec<Run> = runs.into_iter().map(|run| run.unwrap()).collect();
        assert_eq!(runs.iter().filter(|run| run.ok).count(), 1);
        let why = format!("skipped: {BUSY}");
        let skipped = |run: &&Run| run.skipped && run.error.as_ref() == Some(&why);
        assert_eq!(runs.iter().filter(skipped).count(), 49);
        assert_eq!(lab.kept(uuid), 1);
        reporter.close().await;
        let told = panel.taken("/api/daemon/schedules");
        let told = told.iter().flat_map(|t| t["runs"].as_array().unwrap());
        assert_eq!(told.filter(|run| run["error"] == why).count(), 49);
        assert!(lab.runner.run(uuid, ids[1]).await.unwrap().ok);
        assert_eq!(lab.kept(uuid), 2);
    }

    #[tokio::test]
    async fn backups_of_many_servers_in_a_minute_wait_and_all_finish() {
        let lab = lab().await;
        let line = &lab.runner.backups.remote.line;
        let mut turns = Vec::new();
        for n in 0..3 {
            let place = line.place(Uuid::from_u128(n)).unwrap();
            turns.push(place.turn().await.unwrap());
        }
        let mut runs = Vec::new();
        for n in 0..40 {
            let spec =
                serde_json::json!({"uuid": Uuid::from_u128(100 + n), "image": "a", "startup": "x"});
            let spec = serde_json::from_value(spec).unwrap();
            let server = lab.runner.manager.create(spec).await.unwrap().uuid;
            let id = lab.plan(server, backup());
            let runner = Arc::clone(&lab.runner);
            runs.push((
                server,
                tokio::spawn(async move { runner.run(server, id).await }),
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(runs.iter().all(|(server, _)| lab.kept(*server) == 0));
        drop(turns);
        for (server, run) in runs {
            let run = run.await.unwrap().unwrap();
            assert!(run.ok, "{run:?}");
            assert_eq!(lab.kept(server), 1);
        }
    }

    #[tokio::test]
    async fn a_backup_step_that_finds_another_one_says_so() {
        let lab = lab().await;
        let uuid = lab.server.uuid;
        let late = serde_json::json!({"action": "backup", "delay_secs": 1});
        let first = serde_json::json!({"action": "delete_files", "files": ["x"]});
        for (tasks, skipped) in [
            (serde_json::json!([late]), true),
            (serde_json::json!([first, late]), false),
        ] {
            let id = lab.plan(uuid, tasks);
            let runner = Arc::clone(&lab.runner);
            let run = tokio::spawn(async move { runner.run(uuid, id).await });
            tokio::time::sleep(Duration::from_millis(200)).await;
            let line = &lab.runner.backups.remote.line;
            let _other = line.place(uuid).unwrap();
            let run = run.await.unwrap().unwrap();
            assert_eq!((run.ok, run.skipped), (false, skipped));
            assert!(run.error.unwrap().ends_with(BUSY));
            let shown = lab.shown(id);
            assert_eq!(shown.running_since, None);
            assert_eq!(shown.last_run.is_none(), skipped);
        }
        assert_eq!(lab.kept(uuid), 0);
    }

    #[tokio::test]
    async fn a_schedule_that_is_still_running_does_not_stop_the_others() {
        let lab = lab().await;
        let id = lab.add("0 4 * * *", None, "x");
        let schedules = Arc::clone(&lab.runner.schedules);
        let (done, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let first = schedules.turn(id);
            let second = schedules.turn(id).is_none();
            let still = schedules.busy();
            drop(first);
            let _ = done.send((second, still, schedules.turn(id).is_some()));
        });
        let told = told.recv_timeout(Duration::from_secs(10));
        assert_eq!(told.expect("it hangs"), (true, true, true));
    }

    #[tokio::test]
    async fn a_step_that_may_fail_never_holds_back_the_rest() {
        let lab = lab().await;
        let uuid = lab.server.uuid;
        let files = lab.runner.manager.store.files(&lab.server.spec()).unwrap();
        files.write("old.gz", b"x").unwrap();
        let id = lab.plan(
            uuid,
            serde_json::json!([
                {"action": "backup", "continue_on_failure": true},
                {"action": "delete_files", "files": ["old.gz"]}
            ]),
        );
        let _other = lab.runner.backups.remote.line.place(uuid).unwrap();
        let strict = lab.plan(
            uuid,
            serde_json::json!([
                {"action": "delete_files", "files": ["old.gz"]},
                {"action": "backup"}
            ]),
        );
        let run = lab.runner.run(uuid, strict).await.unwrap();
        assert!(run.skipped && files.read("old.gz").is_ok());
        assert!(lab.runner.run(uuid, id).await.unwrap().ok);
        assert_eq!(lab.kept(uuid), 0);
        assert!(files.read("old.gz").is_err());
    }

    #[tokio::test]
    async fn a_backup_that_waited_looks_again_before_it_starts() {
        let lab = lab().await;
        let (panel, reporter) = lab.reporting().await;
        let uuid = lab.server.uuid;
        let line = &lab.runner.backups.remote.line;
        let mut turns = Vec::new();
        for n in 0..3 {
            let place = line.place(Uuid::from_u128(n)).unwrap();
            turns.push(place.turn().await.unwrap());
        }
        let id = lab.plan(uuid, backup());
        let runner = Arc::clone(&lab.runner);
        let run = tokio::spawn(async move { runner.run(uuid, id).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(lab.runner.run(uuid, id).await.is_err());
        let _held = lab.server.hold(Hold::Restoring).unwrap();
        drop(turns);
        let run = run.await.unwrap().unwrap();
        assert_eq!(run.error.as_deref(), Some("a backup is being restored"));
        assert_eq!(lab.kept(uuid), 0);
        reporter.close().await;
        let told = panel.taken("/api/daemon/schedules");
        assert_eq!(told[0]["runs"][0]["error"], STILL_GOING);
    }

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

        let mut off = saved.clone();
        off.enabled = false;
        schedules.put(server, off).unwrap();
        assert_eq!(schedules.list(server).len(), 1);

        schedules.remove(server, saved.id).unwrap();
        assert!(schedules.list(server).is_empty());
        assert!(schedules.remove(server, saved.id).is_err());
    }
}
