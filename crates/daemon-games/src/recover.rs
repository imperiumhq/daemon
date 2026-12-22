use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use tracing::{info, warn};

use crate::console::{Event, HISTORY_LINES};
use crate::crash::CrashReport;
use crate::manager::{done_lines, installer_name};
use crate::model::{Install, PowerAction, ServerState};
use crate::server::Server;
use crate::steady::caught;
use crate::upkeep::GRACE_HOURS;
use crate::{Manager, Result, stats};

const LOOK_AGAIN: Duration = Duration::from_secs(3);
const DOCKER_LEAVES: Duration = Duration::from_secs(1);
const STILL_STARTING_MS: u64 = 10 * 60 * 1000;
const START_WAIT: Duration = Duration::from_secs(120);
const START_GAP: Duration = Duration::from_secs(2);
const SECOND_TRY: Duration = Duration::from_secs(30);

pub(crate) enum End {
    Exit(i64),
    Gone,
    WhileAway,
}

impl Manager {
    pub async fn load(self: &Arc<Self>) -> Result<usize> {
        let specs = self.store.all()?;
        let count = specs.len();
        for spec in specs {
            let known = self.store.record(spec.uuid).is_some();
            let server = self.insert(spec);
            if server.record().install == Install::Running {
                server.set_state(ServerState::Installing);
                self.resume_install(&server);
            } else if !known {
                self.note(&server, |r| r.disk_grace_hours = GRACE_HOURS);
            }
            server.gate.set_lenient(self.lenient(&server));
        }
        if let Err(e) = self.runtime.check().await {
            warn!(error = %e, "Docker isn't ready, servers wait for it");
            self.docker_left();
        } else {
            self.docker_came_back().await;
        }
        Ok(count)
    }

    pub(crate) fn docker_left(&self) {
        for server in self.list() {
            server.set_docker_away(true);
        }
    }

    pub(crate) async fn docker_came_back(self: &Arc<Self>) {
        for server in self.list() {
            server.set_docker_away(false);
            if server.state().is_up()
                || server.state() == ServerState::Installing
                || server.doing().is_some()
            {
                continue;
            }
            match self.reattach(&server).await {
                Ok(true) => {}
                Ok(false) if self.found_installer(&server).await => {}
                Ok(false) => {
                    if self.node().start_on_boot {
                        self.wake(&server);
                    }
                }
                Err(e) => {
                    warn!(server = %server.uuid, error = %e, "could not pick the server back up");
                }
            }
        }
    }

    async fn found_installer(self: &Arc<Self>, server: &Arc<Server>) -> bool {
        if server.record().install != Install::Unknown {
            return false;
        }
        let name = installer_name(&server.spec());
        if !matches!(self.runtime.inspect(&name).await, Ok(Some(_))) {
            return false;
        }
        self.note(server, |r| r.install = Install::Running);
        server.set_state(ServerState::Installing);
        self.resume_install(server);
        true
    }

    async fn reattach(self: &Arc<Self>, server: &Arc<Server>) -> Result<bool> {
        let _power = server.power.lock().await;
        if server.state().is_up() {
            return Ok(true);
        }
        let spec = server.spec();
        let name = spec.container_name();
        let Some(found) = self.runtime.inspect(&name).await? else {
            return Ok(false);
        };
        if !found.running {
            return Ok(false);
        }
        if spec.suspended {
            self.runtime.remove(&name).await?;
            return Ok(false);
        }
        let earlier = self
            .runtime
            .recent(&name, HISTORY_LINES)
            .await
            .unwrap_or_default();
        server.console.preload(&earlier);
        let done = done_lines(&spec);
        let young = found
            .started_ms
            .is_some_and(|at| crate::crash::now() * 1000 < at.saturating_add(STILL_STARTING_MS));
        let ready = done.as_ref().is_none_or(|done| {
            server
                .console
                .history(HISTORY_LINES)
                .iter()
                .any(|line| done.is_in(line))
        });
        if let Some(at) = found.started_ms {
            server.set_started(at);
        }
        self.follow(server, &name).await?;
        match done {
            Some(done) if young && !ready => {
                self.wait_for_done(server, done);
                server.set_state(ServerState::Starting);
            }
            _ => server.set_state(ServerState::Running),
        }
        let was_root = server.record().applied.is_none() && self.starts_as_root(&spec).await;
        self.note(server, |r| {
            r.wanted = true;
            r.was_root |= was_root;
            if r.applied.is_none() {
                r.applied = Some(crate::limits::as_made(&spec, &found.made, self.node()));
            }
        });
        self.watch(server, name);
        info!(server = %server.uuid, "picked up a running server");
        Ok(true)
    }

    pub(crate) fn wake(self: &Arc<Self>, server: &Arc<Server>) {
        if !worth_waking(server) || server.set_waking(true) {
            return;
        }
        let manager = Arc::clone(self);
        let server = Arc::clone(server);
        tokio::spawn(async move {
            caught(manager.wake_up(&server)).await;
            server.set_waking(false);
        });
    }

    async fn wake_up(self: &Arc<Self>, server: &Arc<Server>) {
        for attempt in 0..2 {
            if attempt > 0 {
                tokio::time::sleep(SECOND_TRY).await;
            }
            let Ok(_turn) = self.starting.acquire().await else {
                return;
            };
            if !worth_waking(server) {
                return;
            }
            server.console.emit(Event::Daemon(
                "starting the server again, it was running before".into(),
            ));
            match self.start(server, None).await {
                Ok(()) => {
                    let mut state = server.watch_state();
                    let _ = tokio::time::timeout(
                        START_WAIT,
                        state.wait_for(|s| *s != ServerState::Starting),
                    )
                    .await;
                    tokio::time::sleep(START_GAP).await;
                    return;
                }
                Err(e) => {
                    warn!(server = %server.uuid, error = %e, "couldn't start the server again");
                    server.console.emit(Event::Daemon(e.to_string()));
                }
            }
        }
    }

    pub(crate) async fn follow(&self, server: &Arc<Server>, name: &str) -> Result<()> {
        let attached = self.runtime.attach(name, false).await?;
        server.set_stdin(Some(attached.input)).await;
        let target = Arc::clone(server);
        let mut output = attached.output;
        tokio::spawn(async move {
            while let Some(Ok(chunk)) = output.next().await {
                target.console.push_bytes(&chunk.into_bytes());
            }
            target.console.flush();
        });
        Ok(())
    }

    pub(crate) fn watch(self: &Arc<Self>, server: &Arc<Server>, name: String) {
        let run = server.next_run();
        let manager = Arc::clone(self);
        let target = Arc::clone(server);
        let stats_name = name.clone();
        tokio::spawn(async move {
            let seen = caught(async {
                let end = manager.until_the_end(&target, &name, run).await;
                if target.is_run(run) {
                    manager.ended(&target, &name, end).await;
                }
            });
            if seen.await.is_none() && target.is_run(run) {
                target.set_state(ServerState::Offline);
            }
        });
        let manager = Arc::clone(self);
        let target = Arc::clone(server);
        tokio::spawn(async move {
            manager.sample_stats(&target, &stats_name, run).await;
        });
    }

    async fn until_the_end(&self, server: &Arc<Server>, name: &str, run: u64) -> End {
        let mut away = false;
        loop {
            let waited = self.runtime.wait(name).await;
            if matches!(waited, Ok(137 | 143)) && server.state() != ServerState::Stopping {
                tokio::time::sleep(DOCKER_LEAVES).await;
            }
            if let Ok(code) = waited
                && !away
                && (server.state() == ServerState::Stopping || self.runtime.ping().await.is_ok())
            {
                return End::Exit(code);
            }
            loop {
                if !server.is_run(run) {
                    return End::Gone;
                }
                match self.runtime.inspect(name).await {
                    Ok(Some(found)) if found.running => {
                        if away {
                            away = false;
                            server.set_docker_away(false);
                            if let Err(e) = self.follow(server, name).await {
                                warn!(server = %server.uuid, error = %e, "lost the console");
                            }
                        }
                        tokio::time::sleep(LOOK_AGAIN).await;
                        break;
                    }
                    Ok(found) => {
                        server.set_docker_away(false);
                        return match found {
                            _ if away => End::WhileAway,
                            Some(found) => End::Exit(found.exit_code.unwrap_or(1)),
                            None => End::Gone,
                        };
                    }
                    Err(e) => {
                        if !away {
                            away = true;
                            server.set_docker_away(true);
                            server.console.emit(Event::Daemon(e.to_string()));
                        }
                        tokio::time::sleep(LOOK_AGAIN).await;
                    }
                }
            }
        }
    }

    async fn ended(self: &Arc<Self>, server: &Arc<Server>, name: &str, end: End) {
        server.set_stdin(None).await;
        server.gate.forget();
        let stopping = server.state() == ServerState::Stopping;
        if matches!(end, End::WhileAway) {
            server.set_state(ServerState::Offline);
            if !stopping {
                server.console.emit(Event::Daemon(
                    "the server stopped because Docker was restarted".into(),
                ));
                self.wake(server);
            }
            return;
        }
        let oom = matches!(
            self.runtime.inspect(name).await,
            Ok(Some(found)) if found.oom_killed
        );
        let code = match end {
            End::Exit(code) => Some(code),
            _ => None,
        };
        let clean = code == Some(0) && !oom && !server.spec().crash.clean_exit_is_crash;
        if stopping || clean {
            self.note(server, |r| r.wanted = false);
            server.set_state(ServerState::Offline);
            return;
        }
        let reason = match code {
            Some(code) if oom => {
                format!("the server ran out of memory and stopped (exit code {code})")
            }
            Some(code) => format!("the server stopped on its own with exit code {code}"),
            None => "the server's container was removed by something else".to_string(),
        };
        server.console.emit(Event::Daemon(reason.clone()));
        self.crashed(server, code, oom, reason);
    }

    fn crashed(
        self: &Arc<Self>,
        server: &Arc<Server>,
        exit_code: Option<i64>,
        oom: bool,
        reason: String,
    ) {
        let spec = server.spec();
        let history = self.store.crashes(server.uuid);
        let at = crate::crash::now();
        let restarts = spec.crash.restart && !spec.suspended && server.held().is_none();
        let restarting = crate::crash::should_restart(restarts, history.last().as_ref(), at);
        let report = CrashReport {
            at,
            exit_code,
            oom_killed: oom,
            reason,
            console: crate::crash::clean_tail(&server.console.history(crate::crash::TAIL_LINES)),
            restarting,
        };
        if let Err(e) = history.record(&report) {
            warn!(server = %server.uuid, error = %e, "couldn't keep the crash report");
        }
        if !restarting {
            self.note(server, |r| r.wanted = false);
        }
        server.set_state(ServerState::Crashed);
        if restarting {
            server.console.emit(Event::Daemon(
                "restarting the server after its crash".into(),
            ));
            drop(self.launch(server, PowerAction::Start));
        } else if restarts {
            server.console.emit(Event::Daemon(format!(
                "not restarting: it crashed again within {}s",
                crate::crash::RESTART_WINDOW_SECS
            )));
        }
    }

    async fn sample_stats(&self, server: &Arc<Server>, name: &str, run: u64) {
        let going = || server.is_run(run) && server.state().is_up();
        while going() {
            if let Ok(samples) = self.runtime.stats(name) {
                let mut samples = Box::pin(samples);
                let mut last_cpu: Option<bollard::models::ContainerCpuStats> = None;
                while let Some(Ok(mut raw)) = samples.next().await {
                    if !going() {
                        return;
                    }
                    let first = raw
                        .precpu_stats
                        .as_ref()
                        .and_then(|c| c.system_cpu_usage)
                        .unwrap_or(0)
                        == 0;
                    if first {
                        raw.precpu_stats = last_cpu.take();
                    }
                    last_cpu = raw.cpu_stats.clone();
                    let mut sample = stats::from_docker(&raw);
                    let disk = server.gate.usage();
                    sample.disk_bytes = disk.used_bytes;
                    sample.trash_bytes = disk.trash_bytes;
                    server.set_stats(sample);
                }
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }
}

fn worth_waking(server: &Server) -> bool {
    server.wanted()
        && !server.gate.suspended()
        && server.held().is_none()
        && matches!(server.state(), ServerState::Offline | ServerState::Crashed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ServerSpec, Status};
    use crate::runtime::Runtime;
    use crate::store::{Record, Store};
    use uuid::Uuid;

    fn spec() -> ServerSpec {
        serde_json::from_value(serde_json::json!({
            "uuid": Uuid::new_v4(),
            "image": "alpine:3",
            "startup": "true",
        }))
        .unwrap()
    }

    async fn loaded(dir: &std::path::Path, record: Option<Record>) -> (Arc<Manager>, Arc<Server>) {
        let store = Store::open(dir).unwrap();
        let spec = spec();
        store.save(&spec).unwrap();
        if let Some(record) = record {
            store.save_record(spec.uuid, &record).unwrap();
        }
        let runtime = Runtime::connect("/nowhere/docker.sock").unwrap();
        let manager = Manager::new(store, runtime, None);
        assert_eq!(manager.load().await.unwrap(), 1);
        let server = manager.get(spec.uuid).unwrap();
        (manager, server)
    }

    #[tokio::test]
    async fn the_daemon_loads_its_servers_without_docker() {
        let dir = tempfile::tempdir().unwrap();
        let (_manager, server) = loaded(dir.path(), None).await;
        assert_eq!(server.state(), ServerState::Offline);
        assert_eq!(server.condition().status, Status::DockerDown);
        assert_eq!(server.record().install, Install::Unknown);
        assert_eq!(server.summary().install, Install::Unknown);
    }

    #[tokio::test]
    async fn an_install_cut_off_by_a_restart_is_not_ready() {
        let dir = tempfile::tempdir().unwrap();
        let record = Record {
            install: Install::Running,
            ..Default::default()
        };
        let (_manager, server) = loaded(dir.path(), Some(record)).await;
        assert_eq!(server.state(), ServerState::Installing);
        assert_eq!(server.condition().status, Status::Installing);
    }

    #[tokio::test]
    async fn only_servers_that_should_run_are_woken() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server) = loaded(
            dir.path(),
            Some(Record {
                wanted: true,
                ..Default::default()
            }),
        )
        .await;
        assert!(worth_waking(&server));
        server.gate.set_suspended(true);
        assert!(!worth_waking(&server));
        server.gate.set_suspended(false);
        manager.note(&server, |r| r.wanted = false);
        assert!(!worth_waking(&server));
        manager.wake(&server);
        assert_ne!(server.condition().status, Status::NodeStarting);
    }

    #[tokio::test]
    async fn a_second_crash_turns_the_server_off_for_good() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server) = loaded(
            dir.path(),
            Some(Record {
                wanted: true,
                ..Default::default()
            }),
        )
        .await;
        let before = CrashReport {
            at: crate::crash::now(),
            exit_code: Some(1),
            oom_killed: false,
            reason: "x".into(),
            console: Vec::new(),
            restarting: true,
        };
        manager.store.crashes(server.uuid).record(&before).unwrap();
        manager.crashed(&server, Some(1), false, "again".into());
        assert_eq!(server.state(), ServerState::Crashed);
        assert!(!manager.store.record(server.uuid).unwrap().wanted);
    }
}
