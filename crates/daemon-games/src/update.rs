use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use daemon_selfupdate::index::{self, release_host, valid_version};
use daemon_selfupdate::rollback::{BootDecision, same_version};
use daemon_selfupdate::{RollbackGuard, install};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::api::{Api, Reply, Shared};
use crate::model::ServerState;
use crate::server::Hold;
use crate::{Error, Result};

pub const PATH: &str = "/api/system/update";
pub const TRIAL: Duration = Duration::from_secs(20);
const QUIET_WAIT: Duration = Duration::from_secs(5 * 60);
const LONGEST_WAIT: Duration = Duration::from_secs(15 * 60);
pub const FEATURE: &str = "update-anyway";
const RESULT: &str = "games-update.json";
const SEEN: &str = "release-index.json";
const SLOW_CHANGE: Duration = Duration::from_secs(30 * 60);

type Changes = Arc<Mutex<(u64, BTreeMap<u64, Instant>)>>;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    #[default]
    Idle,
    Downloading,
    Restarting,
    Trial,
    Done,
    RolledBack,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Progress {
    pub state: Phase,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl Progress {
    fn busy(&self) -> bool {
        matches!(
            self.state,
            Phase::Downloading | Phase::Restarting | Phase::Trial
        )
    }
}

#[derive(Debug)]
pub struct Updates {
    binary: PathBuf,
    state_dir: PathBuf,
    version: String,
    managed: bool,
    progress: Mutex<Progress>,
    pub restart: Notify,
    changing: Changes,
    checks: Vec<Vec<String>>,
}

pub struct Change(Changes, u64);

impl Drop for Change {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .1
            .remove(&self.1);
    }
}

impl Updates {
    pub fn boot(binary: PathBuf, state_dir: PathBuf, version: &str, managed: bool) -> Result<Self> {
        let guard = RollbackGuard {
            binary: binary.clone(),
            state_dir: state_dir.clone(),
        };
        let last: Progress = std::fs::read(state_dir.join(RESULT))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let updates = Self {
            binary,
            state_dir,
            version: version.into(),
            managed,
            progress: Mutex::new(last.clone()),
            restart: Notify::new(),
            changing: Changes::default(),
            checks: Vec::new(),
        };
        match guard.on_boot(version) {
            BootDecision::OnTrial { from, to, .. } => updates.set(Progress {
                state: Phase::Trial,
                from: Some(from),
                to: Some(to),
                error: None,
            }),
            BootDecision::RolledBack { from, to } => {
                updates.set(Progress {
                    state: Phase::RolledBack,
                    error: Some(format!("{to} did not start, so {from} was put back")),
                    from: Some(from),
                    to: Some(to),
                });
                return Err(Error::Runtime(
                    "the new version kept failing; the previous one is back and starts next".into(),
                ));
            }
            BootDecision::Normal if last.busy() => {
                let there = last
                    .to
                    .as_deref()
                    .is_some_and(|to| same_version(to, version));
                updates.set(Progress {
                    state: if there { Phase::Done } else { Phase::Failed },
                    error: (!there).then(|| "the update was interrupted".into()),
                    ..last
                });
            }
            BootDecision::Normal => {}
        }
        Ok(updates)
    }

    pub fn checked_with(mut self, args: Vec<String>) -> Self {
        self.checks.push(args);
        self
    }

    pub fn confirm(&self) {
        let guard = RollbackGuard {
            binary: self.binary.clone(),
            state_dir: self.state_dir.clone(),
        };
        if let Some(marker) = guard.confirm() {
            self.set(Progress {
                state: Phase::Done,
                from: Some(marker.from),
                to: Some(marker.to),
                error: None,
            });
        }
    }

    pub fn supported(&self) -> bool {
        self.managed && self.binary.exists()
    }

    pub fn progress(&self) -> Progress {
        self.progress
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn set(&self, next: Progress) {
        if let Ok(bytes) = serde_json::to_vec(&next)
            && let Err(e) = std::fs::write(self.state_dir.join(RESULT), bytes)
        {
            warn!(error = %e, "couldn't keep the update's state");
        }
        *self.progress.lock().unwrap_or_else(|p| p.into_inner()) = next;
    }

    fn begin(&self, to: &str) -> Result<()> {
        let next = Progress {
            state: Phase::Downloading,
            from: Some(self.version.clone()),
            to: Some(to.into()),
            error: None,
        };
        {
            let mut now = self.progress.lock().unwrap_or_else(|p| p.into_inner());
            if now.busy() {
                return Err(Error::Conflict("an update is already running".into()));
            }
            *now = next.clone();
        }
        self.set(next);
        Ok(())
    }

    pub fn change(&self) -> Change {
        let mut all = self.changing.lock().unwrap_or_else(|p| p.into_inner());
        all.0 += 1;
        let id = all.0;
        all.1.insert(id, Instant::now());
        Change(Arc::clone(&self.changing), id)
    }

    fn changes(&self, ignore_after: Duration) -> usize {
        let all = self.changing.lock().unwrap_or_else(|p| p.into_inner());
        all.1
            .values()
            .filter(|at| at.elapsed() <= ignore_after)
            .count()
    }
}

pub async fn track(State(api): Shared, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let counts = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) && path != PATH
        && !path.ends_with("/commands");
    let _change = counts.then(|| api.updates.change());
    next.run(request).await
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Busy {
    must_finish: Option<&'static str>,
    may_be_cut_off: Option<&'static str>,
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Go,
    Wait,
    Refuse(&'static str),
}

impl Busy {
    fn now(api: &Api) -> Self {
        Busy {
            must_finish: must_finish(api),
            may_be_cut_off: may_be_cut_off(api),
        }
    }

    fn next(self, waited: Duration, anyway: bool) -> Step {
        match (self.must_finish, self.may_be_cut_off) {
            (None, None) => Step::Go,
            _ if anyway && waited >= QUIET_WAIT => Step::Go,
            (None, Some(_)) if waited >= QUIET_WAIT => Step::Go,
            (Some(why), _) if !anyway && waited >= LONGEST_WAIT => Step::Refuse(why),
            _ => Step::Wait,
        }
    }
}

pub fn busy_with(api: &Api) -> Option<&'static str> {
    must_finish(api).or_else(|| may_be_cut_off(api))
}

fn must_finish(api: &Api) -> Option<&'static str> {
    for server in api.manager.list() {
        if server.state() == ServerState::Installing {
            return Some("a server is installing");
        }
        if server.held() == Some(Hold::Restoring) {
            return Some("a backup is being restored");
        }
    }
    match api.transfers.running() || crate::wings::receiving() {
        true => Some("a server is moving to another node"),
        false => None,
    }
}

fn may_be_cut_off(api: &Api) -> Option<&'static str> {
    for server in api.manager.list() {
        if server.state() == ServerState::Stopping {
            return Some("a server is stopping");
        }
        if server.power.try_lock().is_err() {
            return Some("a server is starting or stopping");
        }
    }
    if api.schedules.schedules.busy() {
        return Some("a schedule is running");
    }
    if api.uploads.running() {
        return Some("a backup is uploading");
    }
    if api.tasks.running() {
        return Some("a file job is running");
    }
    if api.updates.changes(SLOW_CHANGE) > 0 {
        return Some("a backup or file change is running");
    }
    None
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    version: String,
    #[serde(default)]
    anyway: bool,
}

pub async fn status(State(api): Shared) -> Json<Value> {
    Json(view(&api))
}

pub fn view(api: &Api) -> Value {
    json!({
        "version": api.version,
        "update": api.updates.progress(),
        "busy": busy_with(api),
    })
}

pub async fn start(State(api): Shared, Json(ask): Json<Ask>) -> Reply<(StatusCode, Json<Value>)> {
    if !valid_version(&ask.version) {
        return Err(Error::Invalid("that is not a release version".into()));
    }
    if !api.updates.supported() {
        return Err(Error::Conflict(
            "this daemon was not set up by the installer, so it can't update itself".into(),
        ));
    }
    if let Some(why) = must_finish(&api).filter(|_| !ask.anyway) {
        return Err(Error::Conflict(format!("{why}; try again when it is done")));
    }
    api.updates.begin(&ask.version)?;
    let task = Arc::clone(&api);
    tokio::spawn(async move {
        if let Err(e) = apply(&task, &ask.version, ask.anyway).await {
            warn!(version = %ask.version, error = %e, "the update was not installed");
            task.updates.set(Progress {
                state: Phase::Failed,
                from: Some(task.updates.version.clone()),
                to: Some(ask.version),
                error: Some(e.to_string()),
            });
        }
    });
    Ok((StatusCode::ACCEPTED, Json(view(&api))))
}

async fn apply(
    api: &Api,
    version: &str,
    anyway: bool,
) -> std::result::Result<(), daemon_selfupdate::UpdateError> {
    use daemon_selfupdate::UpdateError::Refused;

    let updates = &api.updates;
    let index = index::fetch(&updates.version).await?;
    index::not_older_than_seen(&updates.state_dir.join(SEEN), index.issued_at)?;
    let release = index
        .find(version)
        .ok_or_else(|| Refused(format!("{version} is not in the signed list of releases")))?;
    release.allows(&updates.version)?;
    let candidate = release
        .candidate(index::target())
        .ok_or_else(|| Refused(format!("{version} has no build for this machine")))?;
    install(
        &updates.binary,
        &updates.state_dir,
        &updates.version,
        &candidate,
        release_host,
        &updates.checks,
    )
    .await?;

    let began = tokio::time::Instant::now();
    loop {
        match Busy::now(api).next(began.elapsed(), anyway) {
            Step::Go => break,
            Step::Wait => tokio::time::sleep(Duration::from_secs(1)).await,
            Step::Refuse(why) => {
                RollbackGuard {
                    binary: updates.binary.clone(),
                    state_dir: updates.state_dir.clone(),
                }
                .undo()?;
                return Err(Refused(format!(
                    "{why}, and it took too long to finish; nothing was changed"
                )));
            }
        }
    }

    updates.set(Progress {
        state: Phase::Restarting,
        from: Some(updates.version.clone()),
        to: Some(version.into()),
        error: None,
    });
    info!(to = version, "restarting into the new version");
    updates.restart.notify_one();
    Ok(())
}

#[cfg(test)]
mod tests {
    use daemon_selfupdate::Marker;

    use super::*;

    fn boot(dir: &std::path::Path, version: &str) -> Result<Updates> {
        Updates::boot(dir.join("imperiumd"), dir.into(), version, true)
    }

    fn installed(dir: &std::path::Path) {
        std::fs::write(dir.join("imperiumd"), "new").unwrap();
        std::fs::write(dir.join("imperiumd.previous"), "old").unwrap();
        Marker {
            from: "v1.0.0".into(),
            to: "1.1.0".into(),
            installed_at: 0,
            attempts: 0,
        }
        .write(dir)
        .unwrap();
    }

    #[test]
    fn a_new_version_is_on_trial_until_it_has_run_a_while() {
        let dir = tempfile::tempdir().unwrap();
        installed(dir.path());
        let updates = boot(dir.path(), "v1.1.0").unwrap();
        assert_eq!(updates.progress().state, Phase::Trial);
        assert!(updates.begin("1.2.0").is_err());
        updates.confirm();
        assert_eq!(updates.progress().state, Phase::Done);
        assert!(dir.path().join("imperiumd.previous").exists());
        assert_eq!(
            boot(dir.path(), "v1.1.0").unwrap().progress().state,
            Phase::Done
        );
    }

    #[test]
    fn a_version_that_keeps_failing_is_swapped_back_and_remembered() {
        let dir = tempfile::tempdir().unwrap();
        installed(dir.path());
        for _ in 0..3 {
            boot(dir.path(), "v1.1.0").unwrap();
        }
        assert!(boot(dir.path(), "v1.1.0").is_err());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("imperiumd")).unwrap(),
            "old"
        );
        let old = boot(dir.path(), "v1.0.0").unwrap();
        assert_eq!(old.progress().state, Phase::RolledBack);
        assert!(old.begin("1.2.0").is_ok());
    }

    #[test]
    fn an_update_cut_short_does_not_stay_busy() {
        let dir = tempfile::tempdir().unwrap();
        let updates = boot(dir.path(), "v1.0.0").unwrap();
        updates.begin("1.1.0").unwrap();
        let again = boot(dir.path(), "v1.0.0").unwrap();
        assert_eq!(again.progress().state, Phase::Failed);
    }

    #[test]
    fn changes_in_flight_are_counted_and_let_go() {
        let dir = tempfile::tempdir().unwrap();
        let updates = boot(dir.path(), "v1.0.0").unwrap();
        let one = updates.change();
        let two = updates.change();
        assert_eq!(updates.changes(SLOW_CHANGE), 2);
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(updates.changes(Duration::from_millis(1)), 0);
        drop(one);
        drop(two);
        assert_eq!(updates.changes(SLOW_CHANGE), 0);
    }

    #[test]
    fn only_work_that_must_finish_can_hold_an_update_off() {
        let quiet = Busy::default();
        let schedule = Busy {
            may_be_cut_off: Some("a schedule is running"),
            ..quiet
        };
        let moving = Busy {
            must_finish: Some("a server is moving"),
            ..schedule
        };
        let soon = Duration::from_secs(1);
        for (busy, waited, anyway, next) in [
            (quiet, Duration::ZERO, false, Step::Go),
            (schedule, soon, false, Step::Wait),
            (schedule, QUIET_WAIT, false, Step::Go),
            (moving, soon, false, Step::Wait),
            (moving, QUIET_WAIT, false, Step::Wait),
            (
                moving,
                LONGEST_WAIT,
                false,
                Step::Refuse("a server is moving"),
            ),
            (moving, soon, true, Step::Wait),
            (moving, QUIET_WAIT, true, Step::Go),
        ] {
            assert_eq!(
                busy.next(waited, anyway),
                next,
                "{busy:?} {waited:?} {anyway}"
            );
        }
    }

    #[tokio::test]
    async fn what_a_node_is_busy_with_is_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let api = crate::transfer::tests::api_with(dir.path(), None, "a token".into());
        assert_eq!(Busy::now(&api), Busy::default());
        let spec = serde_json::from_value(json!({
            "uuid": uuid::Uuid::new_v4(), "image": "a", "startup": "x"
        }));
        let server = api.manager.create(spec.unwrap()).await.unwrap();
        server.set_state(ServerState::Stopping);
        assert_eq!(must_finish(&api), None);
        assert_eq!(busy_with(&api), Some("a server is stopping"));
        server.set_state(ServerState::Offline);
        let held = api.manager.hold(server.uuid, Hold::Restoring).unwrap();
        assert_eq!(must_finish(&api), Some("a backup is being restored"));
        drop(held);
        server.set_state(ServerState::Installing);
        assert_eq!(busy_with(&api), Some("a server is installing"));
    }

    #[test]
    fn an_older_panel_asks_without_the_new_word() {
        let ask: Ask = serde_json::from_value(json!({"version": "1.2.0"})).unwrap();
        assert!(!ask.anyway);
        let ask: Ask = serde_json::from_value(json!({"version": "1.2.0", "anyway": true})).unwrap();
        assert!(ask.anyway);
    }

    #[test]
    fn a_daemon_nobody_restarts_does_not_offer_updates() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("imperiumd"), "x").unwrap();
        let updates = Updates::boot(
            dir.path().join("imperiumd"),
            dir.path().into(),
            "1.0.0",
            false,
        )
        .unwrap();
        assert!(!updates.supported());
    }
}
