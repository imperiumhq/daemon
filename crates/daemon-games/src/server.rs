use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::console::{Console, Event};
use crate::limits::Unmet;
use crate::model::{Install, ServerSpec, ServerState, Status};
use crate::quota::{Gate, Notice, Usage};
use crate::stats::Stats;
use crate::store::Record;
use crate::{Error, Result};

pub(crate) const WAS_ROOT: &str = "this image starts as root. From the next start on it runs as the game user, with a read-only system and a small /tmp. If it stops working, an admin can set the container user of its template to 0";

const STDIN_WAIT: Duration = match cfg!(test) {
    true => Duration::from_millis(100),
    false => Duration::from_secs(5),
};

pub type Stdin = Pin<Box<dyn AsyncWrite + Send>>;

pub struct Server {
    pub uuid: Uuid,
    pub console: Console,
    spec: RwLock<ServerSpec>,
    state: watch::Sender<ServerState>,
    stats: watch::Sender<Stats>,
    stdin: tokio::sync::Mutex<Option<Stdin>>,
    pub power: tokio::sync::Mutex<()>,
    pub gate: Arc<Gate>,
    pub(crate) notice: Mutex<Notice>,
    started_at: Mutex<Option<u64>>,
    record: Mutex<Record>,
    op: Mutex<Option<(Op, CancellationToken)>>,
    stopped_why: Mutex<Option<String>>,
    work: Mutex<Option<Work>>,
    hold: Mutex<Option<Hold>>,
    unmet: Mutex<Vec<Unmet>>,
    start_error: Mutex<Option<String>>,
    run: AtomicU64,
    asked: AtomicU64,
    waking: AtomicBool,
    docker_away: AtomicBool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Boot,
    Stop,
    Install,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    Moving,
    Restoring,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Work {
    pub action: &'static str,
    pub step: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Condition {
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work: Option<Work>,
}

pub struct Held(Arc<Server>);

impl Drop for Held {
    fn drop(&mut self) {
        *lock(&self.0.hold) = None;
        self.0.gate.set_held(false);
        self.0.gate.forget();
        self.0.announce();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub uuid: Uuid,
    pub name: String,
    pub state: ServerState,
    pub stats: Stats,
    pub install_error: Option<String>,
    pub install: Install,
    pub start_error: Option<String>,
    #[serde(flatten)]
    pub condition: Condition,
    pub disk: Usage,
    pub pending_restart: Vec<&'static str>,
    pub unmet: Vec<Unmet>,
    pub spec: ServerSpec,
}

impl Server {
    pub fn new(spec: ServerSpec, console: Console, gate: Arc<Gate>, record: Record) -> Self {
        gate.set_limit(spec.limits.disk_bytes());
        gate.set_suspended(spec.suspended);
        Server {
            uuid: spec.uuid,
            console,
            spec: RwLock::new(spec),
            state: watch::channel(ServerState::Offline).0,
            stats: watch::channel(Stats::default()).0,
            stdin: tokio::sync::Mutex::new(None),
            power: tokio::sync::Mutex::new(()),
            gate,
            notice: Mutex::default(),
            started_at: Mutex::new(None),
            record: Mutex::new(record),
            op: Mutex::default(),
            stopped_why: Mutex::default(),
            work: Mutex::default(),
            hold: Mutex::default(),
            unmet: Mutex::default(),
            start_error: Mutex::default(),
            run: AtomicU64::new(0),
            asked: AtomicU64::new(0),
            waking: AtomicBool::new(false),
            docker_away: AtomicBool::new(false),
        }
    }

    pub fn spec(&self) -> ServerSpec {
        self.spec.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn set_spec(&self, spec: ServerSpec) {
        self.gate.set_limit(spec.limits.disk_bytes());
        self.gate.set_suspended(spec.suspended);
        *self.spec.write().unwrap_or_else(|p| p.into_inner()) = spec;
    }

    pub fn state(&self) -> ServerState {
        *self.state.borrow()
    }

    pub fn watch_state(&self) -> watch::Receiver<ServerState> {
        self.state.subscribe()
    }

    pub fn set_state(&self, state: ServerState) {
        let changed = self.state.send_if_modified(|current| {
            if *current == state {
                false
            } else {
                *current = state;
                true
            }
        });
        if changed {
            if state == ServerState::Running {
                lock(&self.started_at).get_or_insert_with(now_ms);
            }
            if !state.is_up() {
                *lock(&self.started_at) = None;
                self.stats.send_replace(Stats::default());
            }
            self.console.emit(Event::Status(state));
            self.announce();
        }
    }

    pub fn set_started(&self, at_ms: u64) {
        *lock(&self.started_at) = Some(at_ms);
    }

    pub fn record(&self) -> Record {
        lock(&self.record).clone()
    }

    pub(crate) fn change_record(&self, change: impl FnOnce(&mut Record)) -> Option<Record> {
        let mut record = lock(&self.record);
        let before = record.clone();
        change(&mut record);
        (*record != before).then(|| record.clone())
    }

    pub fn wanted(&self) -> bool {
        lock(&self.record).wanted
    }

    pub(crate) fn begin(&self, op: Op) -> CancellationToken {
        let token = CancellationToken::new();
        *lock(&self.op) = Some((op, token.clone()));
        *lock(&self.stopped_why) = None;
        token
    }

    pub(crate) fn finish(&self) {
        *lock(&self.op) = None;
        self.set_work(None);
    }

    pub fn doing(&self) -> Option<Op> {
        lock(&self.op).as_ref().map(|(op, _)| *op)
    }

    pub(crate) fn interrupt(&self, which: impl Fn(Op) -> bool, why: Option<String>) -> bool {
        let op = lock(&self.op);
        match op.as_ref() {
            Some((op, token)) if which(*op) => {
                *lock(&self.stopped_why) = why;
                token.cancel();
                true
            }
            _ => false,
        }
    }

    pub(crate) fn why_stopped(&self) -> Option<String> {
        lock(&self.stopped_why).take()
    }

    pub(crate) fn set_work(&self, work: Option<Work>) {
        let mut current = lock(&self.work);
        if *current == work {
            return;
        }
        *current = work;
        drop(current);
        self.announce();
    }

    pub fn hold(self: &Arc<Self>, hold: Hold) -> Result<Held> {
        let mut current = lock(&self.hold);
        if current.is_some() {
            return Err(Error::Conflict(
                "the server is already being moved or restored".into(),
            ));
        }
        *current = Some(hold);
        drop(current);
        self.gate.set_held(true);
        self.announce();
        Ok(Held(Arc::clone(self)))
    }

    pub fn held(&self) -> Option<Hold> {
        *lock(&self.hold)
    }

    pub(crate) fn set_unmet(&self, unmet: Vec<Unmet>) {
        *lock(&self.unmet) = unmet;
    }

    pub(crate) fn set_start_error(&self, error: Option<String>) {
        *lock(&self.start_error) = error;
    }

    pub(crate) fn next_run(&self) -> u64 {
        self.run.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub(crate) fn is_run(&self, run: u64) -> bool {
        self.run.load(Ordering::SeqCst) == run
    }

    pub(crate) fn ask(&self) -> u64 {
        self.asked.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub(crate) fn asked(&self) -> u64 {
        self.asked.load(Ordering::SeqCst)
    }

    pub(crate) fn still_asked(&self, asked: u64) -> bool {
        self.asked.load(Ordering::SeqCst) == asked
    }

    pub(crate) fn set_waking(&self, on: bool) -> bool {
        let before = self.waking.swap(on, Ordering::SeqCst);
        if before != on {
            self.announce();
        }
        before
    }

    pub(crate) fn set_docker_away(&self, away: bool) -> bool {
        let before = self.docker_away.swap(away, Ordering::SeqCst);
        if before != away {
            self.announce();
        }
        before
    }

    pub fn condition(&self) -> Condition {
        let record = self.record();
        let away = self
            .docker_away
            .load(Ordering::SeqCst)
            .then(|| "Docker is not answering on this node".to_string());
        let (status, status_detail) = if self.gate.suspended() {
            (Status::Suspended, None)
        } else if let Some(hold) = self.held() {
            match hold {
                Hold::Moving => (Status::Moving, None),
                Hold::Restoring => (Status::Restoring, None),
            }
        } else if self.state() == ServerState::Installing {
            (Status::Installing, away)
        } else if record.install == Install::Failed {
            (Status::InstallFailed, record.install_error)
        } else if record.install == Install::Interrupted {
            (Status::InstallInterrupted, record.install_error)
        } else if away.is_some() {
            (Status::DockerDown, away)
        } else if self.waking.load(Ordering::SeqCst) {
            (Status::NodeStarting, None)
        } else {
            (Status::Ready, None)
        };
        Condition {
            status,
            status_detail,
            work: lock(&self.work).clone(),
        }
    }

    pub(crate) fn announce(&self) {
        self.console
            .emit(Event::Condition(Box::new(self.condition())));
    }

    pub fn stats(&self) -> Stats {
        *self.stats.borrow()
    }

    pub fn set_stats(&self, mut stats: Stats) {
        stats.uptime_ms = lock(&self.started_at)
            .map(|at| now_ms().saturating_sub(at))
            .unwrap_or(0);
        self.stats.send_replace(stats);
        self.console.emit(Event::Stats(stats));
    }

    pub fn install_error(&self) -> Option<String> {
        lock(&self.record).install_error.clone()
    }

    pub async fn set_stdin(&self, stdin: Option<Stdin>) {
        *self.stdin.lock().await = stdin;
    }

    pub async fn write_stdin(&self, line: &str) -> Result<()> {
        if line.contains('\n') || line.contains('\r') {
            return Err(Error::Invalid("a command is one line".into()));
        }
        let written = tokio::time::timeout(STDIN_WAIT, async {
            let mut place = self.stdin.lock().await;
            let Some(mut stdin) = place.take() else {
                return Err(Error::Conflict(
                    "the server isn't running or stopped reading its console".into(),
                ));
            };
            stdin.write_all(format!("{line}\n").as_bytes()).await?;
            stdin.flush().await?;
            *place = Some(stdin);
            Ok(())
        });
        written.await.unwrap_or_else(|_| {
            Err(Error::Conflict(
                "the server stopped reading its console, so commands don't reach it until it is restarted".into(),
            ))
        })
    }

    pub fn summary(&self) -> Summary {
        let spec = self.spec();
        let record = self.record();
        let pending_restart = match &record.applied {
            Some(applied) if self.state().is_up() => {
                crate::limits::waiting_for_restart(applied, &spec)
            }
            _ => Vec::new(),
        };
        let mut unmet = lock(&self.unmet).clone();
        if record.was_root && !spec.has_own_user() {
            unmet.push(Unmet::new("user", WAS_ROOT));
        }
        Summary {
            uuid: self.uuid,
            name: spec.name.clone(),
            state: self.state(),
            stats: self.stats(),
            install_error: record.install_error,
            install: record.install,
            start_error: lock(&self.start_error).clone(),
            condition: self.condition(),
            disk: self.gate.usage(),
            pending_restart,
            unmet,
            spec,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Server {
        let spec: ServerSpec = serde_json::from_value(serde_json::json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11",
            "image": "alpine:3",
            "startup": "cat",
        }))
        .unwrap();
        Server::new(
            spec.clone(),
            Console::new(spec.uuid, None),
            Arc::default(),
            Record::default(),
        )
    }

    #[tokio::test]
    async fn a_console_nobody_reads_does_not_hold_anyone_up() {
        let server = server();
        let (ours, theirs) = tokio::io::duplex(64);
        server.set_stdin(Some(Box::pin(ours))).await;
        server.write_stdin("list").await.unwrap();
        let long = "x".repeat(1000);
        let (one, two) = tokio::join!(server.write_stdin(&long), server.write_stdin("two"));
        assert!(one.is_err() && two.is_err());
        let e = server.write_stdin("three").await.unwrap_err();
        assert!(e.to_string().contains("isn't running"), "{e}");
        server.set_stdin(None).await;
        drop(theirs);
    }

    #[tokio::test]
    async fn a_command_that_was_cut_off_is_not_followed_by_another() {
        use tokio::io::AsyncReadExt;

        let server = server();
        let (ours, mut theirs) = tokio::io::duplex(4);
        server.set_stdin(Some(Box::pin(ours))).await;
        tokio::select! {
            biased;
            _ = server.write_stdin("say hello") => panic!("nobody read it"),
            _ = tokio::task::yield_now() => {}
        }
        assert!(server.write_stdin("stop").await.is_err());
        let mut got = String::new();
        theirs.read_to_string(&mut got).await.unwrap();
        assert_eq!(got, "say ");
    }

    fn states(events: &mut tokio::sync::broadcast::Receiver<Event>) -> Vec<ServerState> {
        std::iter::from_fn(|| events.try_recv().ok())
            .filter_map(|e| match e {
                Event::Status(state) => Some(state),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn state_changes_are_announced_once() {
        let server = server();
        let mut events = server.console.subscribe();
        server.set_state(ServerState::Starting);
        server.set_state(ServerState::Starting);
        server.set_state(ServerState::Running);
        assert_eq!(
            states(&mut events),
            [ServerState::Starting, ServerState::Running]
        );
    }

    #[test]
    fn a_broken_install_is_never_ready() {
        let server = server();
        assert_eq!(server.condition().status, Status::Ready);
        server.change_record(|r| {
            r.install = Install::Interrupted;
            r.install_error = Some("cut off".into());
        });
        let condition = server.condition();
        assert_eq!(condition.status, Status::InstallInterrupted);
        assert_eq!(condition.status_detail.as_deref(), Some("cut off"));
        let shown = serde_json::to_value(server.summary()).unwrap();
        assert_eq!(shown["state"], "offline");
        assert_eq!(shown["status"], "install_interrupted");
        assert_eq!(shown["install"], "interrupted");
        assert_eq!(shown["install_error"], "cut off");
        server.set_state(ServerState::Installing);
        assert_eq!(server.condition().status, Status::Installing);
    }

    #[test]
    fn an_image_that_ran_as_root_is_pointed_out_until_a_user_is_set() {
        let server = server();
        assert!(server.summary().unmet.is_empty());
        server.change_record(|r| r.was_root = true);
        assert_eq!(server.summary().unmet[0].what, "user");
        let mut spec = server.spec();
        spec.egg = Some(serde_json::from_value(serde_json::json!({"user": "0"})).unwrap());
        server.set_spec(spec);
        assert!(server.summary().unmet.is_empty());
    }

    #[test]
    fn suspension_and_holds_show_before_anything_else() {
        let server = Arc::new(server());
        server.set_waking(true);
        assert_eq!(server.condition().status, Status::NodeStarting);
        server.set_docker_away(true);
        assert_eq!(server.condition().status, Status::DockerDown);
        let held = server.hold(Hold::Moving).unwrap();
        assert_eq!(server.condition().status, Status::Moving);
        assert!(server.gate.held());
        assert!(server.hold(Hold::Restoring).is_err());
        let mut spec = server.spec();
        spec.suspended = true;
        server.set_spec(spec);
        assert_eq!(server.condition().status, Status::Suspended);
        drop(held);
        assert!(!server.gate.held());
        assert_eq!(server.held(), None);
    }

    #[test]
    fn only_the_work_that_was_meant_is_interrupted() {
        let server = server();
        assert!(!server.interrupt(|_| true, None));
        let token = server.begin(Op::Install);
        assert!(!server.interrupt(|op| op == Op::Boot, None));
        assert!(!token.is_cancelled());
        assert!(server.interrupt(|op| op == Op::Install, Some("full".into())));
        assert!(token.is_cancelled());
        assert_eq!(server.why_stopped().as_deref(), Some("full"));
        server.finish();
        assert_eq!(server.doing(), None);
    }

    #[test]
    fn changes_that_wait_for_a_restart_are_listed() {
        let server = server();
        let applied = server.spec();
        server.change_record(|r| r.applied = Some(applied));
        let mut spec = server.spec();
        spec.image = "alpine:4".into();
        server.set_spec(spec);
        assert!(server.summary().pending_restart.is_empty());
        server.set_state(ServerState::Running);
        assert_eq!(server.summary().pending_restart, ["image"]);
    }

    #[tokio::test]
    async fn going_offline_clears_stats_and_uptime() {
        let server = server();
        server.set_state(ServerState::Running);
        server.set_stats(Stats {
            memory_bytes: 10,
            ..Default::default()
        });
        assert_eq!(server.stats().memory_bytes, 10);
        server.set_state(ServerState::Crashed);
        assert_eq!(server.stats(), Stats::default());
    }

    #[tokio::test]
    async fn commands_need_a_running_server_and_one_line() {
        let server = server();
        assert!(matches!(
            server.write_stdin("say hi").await,
            Err(Error::Conflict(_))
        ));

        let (writer, mut reader) = tokio::io::duplex(64);
        server.set_stdin(Some(Box::pin(writer))).await;
        server.write_stdin("say hi").await.unwrap();
        assert!(matches!(
            server.write_stdin("a\nb").await,
            Err(Error::Invalid(_))
        ));

        let mut buf = [0u8; 7];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"say hi\n");
    }
}
