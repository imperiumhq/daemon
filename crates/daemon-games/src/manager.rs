use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bollard::models::{ContainerCreateBody, HostConfig};
use daemon_protocol::StreamFrame;
use futures_util::StreamExt;
use tokio::sync::mpsc;
use tracing::{info, warn};
use uuid::Uuid;

use crate::console::{Console, Event};
use crate::model::{PowerAction, ServerSpec, ServerState, StopMethod};
use crate::runtime::Runtime;
use crate::server::Server;
use crate::store::Store;
use crate::{Error, Result, stats};

const KILL_WAIT: Duration = Duration::from_secs(15);

pub struct Manager {
    pub store: Store,
    pub runtime: Runtime,
    servers: RwLock<HashMap<Uuid, Arc<Server>>>,
    frames: Option<mpsc::Sender<StreamFrame>>,
    aborted: std::sync::Mutex<std::collections::HashSet<Uuid>>,
}

impl Manager {
    pub fn new(
        store: Store,
        runtime: Runtime,
        frames: Option<mpsc::Sender<StreamFrame>>,
    ) -> Arc<Self> {
        Arc::new(Manager {
            store,
            runtime,
            servers: RwLock::default(),
            frames,
            aborted: Default::default(),
        })
    }

    pub async fn load(self: &Arc<Self>) -> Result<usize> {
        let specs = self.store.all()?;
        let count = specs.len();
        for spec in specs {
            let server = self.insert(spec);
            if let Err(e) = self.reattach(&server).await {
                warn!(server = %server.uuid, error = %e, "could not pick the server back up");
            }
        }
        Ok(count)
    }

    fn insert(&self, spec: ServerSpec) -> Arc<Server> {
        let console = Console::new(spec.uuid, self.frames.clone());
        let server = Arc::new(Server::new(spec, console));
        self.servers
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(server.uuid, Arc::clone(&server));
        server
    }

    pub fn list(&self) -> Vec<Arc<Server>> {
        let mut all: Vec<_> = self
            .servers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        all.sort_by_key(|s| s.uuid);
        all
    }

    pub fn get(&self, uuid: Uuid) -> Result<Arc<Server>> {
        self.servers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&uuid)
            .cloned()
            .ok_or(Error::NotFound(uuid))
    }

    pub async fn create(self: &Arc<Self>, spec: ServerSpec) -> Result<Arc<Server>> {
        spec.validate().map_err(Error::Invalid)?;
        if self.get(spec.uuid).is_ok() {
            return Err(Error::Conflict(format!(
                "server {} already exists",
                spec.uuid
            )));
        }
        self.store.save(&spec)?;
        let server = self.insert(spec);
        if server.spec().install.is_some() {
            server.set_state(ServerState::Installing);
            let manager = Arc::clone(self);
            let target = Arc::clone(&server);
            tokio::spawn(async move {
                if let Err(e) = manager.install(&target).await {
                    warn!(server = %target.uuid, error = %e, "install failed");
                }
            });
        }
        Ok(server)
    }

    pub fn adopt(self: &Arc<Self>, spec: ServerSpec) -> Result<Arc<Server>> {
        spec.validate().map_err(Error::Invalid)?;
        if self.get(spec.uuid).is_ok() {
            return Err(Error::Conflict(format!(
                "server {} already exists",
                spec.uuid
            )));
        }
        self.store.save(&spec)?;
        Ok(self.insert(spec))
    }

    pub async fn update(&self, spec: ServerSpec) -> Result<Arc<Server>> {
        spec.validate().map_err(Error::Invalid)?;
        let server = self.get(spec.uuid)?;
        self.store.save(&spec)?;
        server.set_spec(spec);
        Ok(server)
    }

    pub async fn delete(&self, uuid: Uuid) -> Result<()> {
        let server = self.get(uuid)?;
        let _power = server.power.lock().await;
        server.set_state(ServerState::Stopping);
        let spec = server.spec();
        self.runtime.remove(&spec.container_name()).await?;
        self.runtime.remove(&installer_name(&spec)).await?;
        self.store.remove(uuid, true)?;
        self.servers
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&uuid);
        server.set_state(ServerState::Offline);
        Ok(())
    }

    pub async fn power(self: &Arc<Self>, uuid: Uuid, action: PowerAction) -> Result<()> {
        let server = self.get(uuid)?;
        match action {
            PowerAction::Start => self.start(&server).await,
            PowerAction::Stop => self.stop(&server).await,
            PowerAction::Kill => self.kill(&server).await,
            PowerAction::Restart => {
                self.stop(&server).await?;
                self.start(&server).await
            }
        }
    }

    pub async fn send_command(&self, uuid: Uuid, command: &str) -> Result<()> {
        let server = self.get(uuid)?;
        if !matches!(server.state(), ServerState::Running | ServerState::Starting) {
            return Err(Error::Conflict("the server isn't running".into()));
        }
        let stops = matches!(&server.spec().stop.method, StopMethod::Command(stop) if stop.trim() == command.trim());
        server.write_stdin(command).await?;
        if stops {
            server.set_state(ServerState::Stopping);
        }
        Ok(())
    }

    async fn start(self: &Arc<Self>, server: &Arc<Server>) -> Result<()> {
        let _power = server.power.lock().await;
        let state = server.state();
        if state.is_up() {
            return Err(Error::Conflict("the server is already running".into()));
        }
        if state == ServerState::Installing {
            return Err(Error::Conflict("the server is still installing".into()));
        }
        server.set_state(ServerState::Starting);
        if let Err(e) = self.boot(server).await {
            server
                .console
                .emit(Event::Daemon(format!("could not start: {e}")));
            server.set_state(ServerState::Offline);
            return Err(e);
        }
        Ok(())
    }

    async fn boot(self: &Arc<Self>, server: &Arc<Server>) -> Result<()> {
        let spec = server.spec();
        server.console.emit(Event::Daemon(format!(
            "pulling {} if it isn't here yet",
            spec.image
        )));
        self.runtime.ensure_image(&spec.image).await?;
        let volume = self.store.volume(spec.uuid);
        std::fs::create_dir_all(&volume)?;
        if let Some(egg) = &spec.egg {
            self.write_config_files(server, &spec, egg, &volume).await;
        }
        self.own_volume(server, &spec, &volume).await;
        let name = self.runtime.recreate(&spec, &volume).await?;
        let done = spec
            .egg
            .as_ref()
            .map(|e| e.done.clone())
            .unwrap_or_default();
        if !done.is_empty() {
            let strip = spec.egg.as_ref().is_some_and(|e| e.strip_ansi);
            self.wait_for_done(server, done, strip);
        }
        self.follow(server, &name, false).await?;
        self.runtime.start(&name).await?;
        if spec.egg.as_ref().is_none_or(|e| e.done.is_empty()) {
            server.set_state(ServerState::Running);
        }
        self.watch(server, name);
        Ok(())
    }

    async fn own_volume(&self, server: &Arc<Server>, spec: &ServerSpec, volume: &std::path::Path) {
        let Some((uid, gid)) = spec
            .egg
            .as_ref()
            .and_then(|e| e.user.as_deref())
            .and_then(crate::owner::parse)
        else {
            return;
        };
        if !crate::owner::running_as_root() {
            return;
        }
        let root = volume.to_path_buf();
        match tokio::task::spawn_blocking(move || crate::owner::chown_tree(&root, uid, gid)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => server.console.emit(Event::Daemon(format!(
                "gave {n} files to {uid}:{gid} so the server can use them"
            ))),
            Ok(Err(e)) => server.console.emit(Event::Daemon(format!(
                "couldn't hand the files to {uid}:{gid}: {e}"
            ))),
            Err(_) => {}
        }
    }

    async fn write_config_files(
        &self,
        server: &Arc<Server>,
        spec: &ServerSpec,
        egg: &crate::model::EggRuntime,
        volume: &std::path::Path,
    ) {
        let configs = crate::configfiles::from_egg(&egg.config_files);
        if configs.is_empty() {
            return;
        }
        let context = crate::egg::context(spec);
        let volume = volume.to_path_buf();
        let result = tokio::task::spawn_blocking(move || {
            crate::configfiles::apply(&configs, &volume, &context)
        })
        .await;
        match result {
            Ok(Ok(files)) if !files.is_empty() => server
                .console
                .emit(Event::Daemon(format!("updated {}", files.join(", ")))),
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                warn!(server = %server.uuid, error = %e, "couldn't update config files");
                server
                    .console
                    .emit(Event::Daemon(format!("couldn't update config files: {e}")));
            }
            Err(e) => warn!(server = %server.uuid, error = %e, "config file task failed"),
        }
    }

    fn wait_for_done(&self, server: &Arc<Server>, done: Vec<String>, strip: bool) {
        let target = Arc::clone(server);
        let mut events = server.console.subscribe();
        tokio::spawn(async move {
            loop {
                let line = match events.recv().await {
                    Ok(Event::Console(line)) => line,
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => return,
                };
                if target.state() != ServerState::Starting {
                    return;
                }
                let line = if strip { strip_ansi(&line) } else { line };
                if done.iter().any(|d| line.contains(d.as_str())) {
                    target.set_state(ServerState::Running);
                    return;
                }
            }
        });
    }

    async fn reattach(self: &Arc<Self>, server: &Arc<Server>) -> Result<()> {
        let name = server.spec().container_name();
        let Some(running) = self.runtime.inspect(&name).await? else {
            return Ok(());
        };
        if !running.running {
            return Ok(());
        }
        self.follow(server, &name, false).await?;
        server.set_state(ServerState::Running);
        self.watch(server, name);
        info!(server = %server.uuid, "picked up a running server");
        Ok(())
    }

    async fn follow(&self, server: &Arc<Server>, name: &str, logs: bool) -> Result<()> {
        let attached = self.runtime.attach(name, logs).await?;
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

    fn watch(self: &Arc<Self>, server: &Arc<Server>, name: String) {
        let manager = Arc::clone(self);
        let target = Arc::clone(server);
        let stats_name = name.clone();
        tokio::spawn(async move {
            let code = manager.runtime.wait(&name).await;
            target.set_stdin(None).await;
            let oom = matches!(manager.runtime.inspect(&name).await, Ok(Some(r)) if r.oom_killed);
            let next = match (target.state(), &code) {
                (ServerState::Stopping, _) => ServerState::Offline,
                (_, Ok(0)) if !oom && !target.spec().crash.clean_exit_is_crash => {
                    ServerState::Offline
                }
                _ => ServerState::Crashed,
            };
            if next == ServerState::Crashed {
                let exit_code = code.as_ref().ok().copied();
                let why = match code {
                    Ok(code) if oom => {
                        format!("the server ran out of memory and stopped (exit code {code})")
                    }
                    Ok(code) => format!("the server stopped on its own with exit code {code}"),
                    Err(e) => format!("lost track of the server: {e}"),
                };
                target.console.emit(Event::Daemon(why.clone()));
                let history = manager.store.crashes(target.uuid);
                let at = crate::crash::now();
                let restarting = crate::crash::should_restart(
                    target.spec().crash.restart,
                    history.last().as_ref(),
                    at,
                );
                let report = crate::crash::CrashReport {
                    at,
                    exit_code,
                    oom_killed: oom,
                    reason: why,
                    console: crate::crash::clean_tail(
                        &target.console.history(crate::crash::TAIL_LINES),
                    ),
                    restarting,
                };
                if let Err(e) = history.record(&report) {
                    warn!(server = %target.uuid, error = %e, "couldn't keep the crash report");
                }
                target.set_state(next);
                if restarting {
                    target.console.emit(Event::Daemon(
                        "restarting the server after its crash".into(),
                    ));
                    if let Err(e) = manager.power(target.uuid, PowerAction::Start).await {
                        warn!(server = %target.uuid, error = %e, "couldn't restart after a crash");
                    }
                } else if report.exit_code.is_some() && target.spec().crash.restart {
                    target.console.emit(Event::Daemon(format!(
                        "not restarting: it crashed again within {}s",
                        crate::crash::RESTART_WINDOW_SECS
                    )));
                }
                return;
            }
            target.set_state(next);
        });

        let manager = Arc::clone(self);
        let target = Arc::clone(server);
        tokio::spawn(async move {
            manager.sample_stats(&target, &stats_name).await;
        });
    }

    async fn sample_stats(&self, server: &Arc<Server>, name: &str) {
        let mut samples = Box::pin(self.runtime.stats(name));
        let mut last_cpu: Option<bollard::models::ContainerCpuStats> = None;
        let mut disk = 0u64;
        let mut trash = 0u64;
        let mut n = 0u64;
        while let Some(Ok(mut raw)) = samples.next().await {
            if !server.state().is_up() {
                break;
            }
            let pre_empty = raw
                .precpu_stats
                .as_ref()
                .and_then(|c| c.system_cpu_usage)
                .unwrap_or(0)
                == 0;
            if pre_empty {
                raw.precpu_stats = last_cpu.take();
            }
            last_cpu = raw.cpu_stats.clone();
            if n.is_multiple_of(10) {
                let store = self.store.clone();
                let uuid = server.uuid;
                (disk, trash) = tokio::task::spawn_blocking(move || {
                    (store.disk_usage(uuid), store.trash(uuid).bytes())
                })
                .await
                .unwrap_or((disk, trash));
            }
            n += 1;
            let mut sample = stats::from_docker(&raw);
            sample.disk_bytes = disk;
            sample.trash_bytes = trash;
            server.set_stats(sample);
        }
    }

    async fn stop(&self, server: &Arc<Server>) -> Result<()> {
        let _power = server.power.lock().await;
        if !server.state().is_up() {
            return Ok(());
        }
        let spec = server.spec();
        let name = spec.container_name();
        server.set_state(ServerState::Stopping);
        match &spec.stop.method {
            StopMethod::Command(command) => {
                if server.write_stdin(command).await.is_err() {
                    self.runtime.signal(&name, "SIGTERM").await?;
                }
            }
            StopMethod::Signal(signal) => self.runtime.signal(&name, signal).await?,
        }
        let mut state = server.watch_state();
        let stopped = tokio::time::timeout(
            Duration::from_secs(spec.stop.timeout_secs.max(1)),
            state.wait_for(|s| !s.is_up()),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        if !stopped {
            server.console.emit(Event::Daemon(format!(
                "the server didn't stop within {}s, so it was killed",
                spec.stop.timeout_secs
            )));
            self.runtime.signal(&name, "SIGKILL").await?;
            self.wait_down(server).await?;
        }
        Ok(())
    }

    async fn kill(&self, server: &Arc<Server>) -> Result<()> {
        let _power = server.power.lock().await;
        if !server.state().is_up() {
            return Ok(());
        }
        server.set_state(ServerState::Stopping);
        self.runtime
            .signal(&server.spec().container_name(), "SIGKILL")
            .await?;
        self.wait_down(server).await
    }

    async fn wait_down(&self, server: &Arc<Server>) -> Result<()> {
        let mut state = server.watch_state();
        tokio::time::timeout(KILL_WAIT, state.wait_for(|s| !s.is_up()))
            .await
            .map_err(|_| Error::Runtime("the server is still running after being killed".into()))?
            .map_err(|_| Error::Runtime("lost track of the server".into()))?;
        Ok(())
    }

    pub async fn reinstall(self: &Arc<Self>, uuid: Uuid) -> Result<()> {
        let server = self.get(uuid)?;
        if server.spec().install.is_none() {
            return Err(Error::Invalid("the server has no install script".into()));
        }
        if server.state().is_up() || server.state() == ServerState::Installing {
            return Err(Error::Conflict(
                "stop the server before reinstalling it".into(),
            ));
        }
        server.set_state(ServerState::Installing);
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(e) = manager.install(&server).await {
                warn!(server = %server.uuid, error = %e, "install failed");
            }
        });
        Ok(())
    }

    pub async fn abort_install(&self, uuid: Uuid) -> Result<()> {
        let server = self.get(uuid)?;
        if server.state() != ServerState::Installing {
            return Err(Error::Conflict("the server isn't installing".into()));
        }
        self.aborted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(uuid);
        self.runtime
            .signal(&installer_name(&server.spec()), "SIGKILL")
            .await
    }

    pub async fn install(&self, server: &Arc<Server>) -> Result<()> {
        let _power = server.power.lock().await;
        server.set_state(ServerState::Installing);
        server.set_install_error(None);
        let mut result = self.run_installer(server).await;
        let aborted = self
            .aborted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&server.uuid);
        if aborted && result.is_err() {
            result = Err(Error::Runtime("the install was stopped".into()));
        }
        if let Err(e) = &result {
            server.set_install_error(Some(e.to_string()));
            server
                .console
                .emit(Event::Install(format!("install failed: {e}")));
        } else {
            server
                .console
                .emit(Event::Install("install finished".into()));
        }
        server.set_state(ServerState::Offline);
        result
    }

    async fn run_installer(&self, server: &Arc<Server>) -> Result<()> {
        let spec = server.spec();
        let Some(install) = spec.install.clone() else {
            return Ok(());
        };
        server
            .console
            .emit(Event::Install(format!("installing with {}", install.image)));
        self.runtime.ensure_image(&install.image).await?;

        let volume = self.store.volume(spec.uuid);
        std::fs::create_dir_all(&volume)?;
        let scripts = self
            .store
            .root()
            .join("install")
            .join(spec.uuid.to_string());
        std::fs::create_dir_all(&scripts)?;
        std::fs::write(
            scripts.join("install.sh"),
            install.script.replace("\r\n", "\n"),
        )?;

        let name = installer_name(&spec);
        let body = ContainerCreateBody {
            image: Some(install.image.clone()),
            cmd: Some(vec![
                install.entrypoint.clone(),
                "/mnt/install/install.sh".into(),
            ]),
            env: Some(spec.environment()),
            working_dir: Some("/mnt/server".into()),
            tty: Some(false),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            host_config: Some(HostConfig {
                binds: Some(vec![
                    format!("{}:/mnt/server:z", volume.display()),
                    format!("{}:/mnt/install:ro,z", scripts.display()),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        self.runtime.create(&name, body).await?;
        let attached = self.runtime.attach(&name, true).await?;
        let mut output = attached.output;
        let log_target = Arc::clone(server);
        let pump = tokio::spawn(async move {
            while let Some(Ok(chunk)) = output.next().await {
                log_target.console.push_bytes(&chunk.into_bytes());
            }
            log_target.console.flush();
        });
        self.runtime.start(&name).await?;
        let code = self.runtime.wait(&name).await;
        let _ = tokio::time::timeout(Duration::from_secs(5), pump).await;
        self.runtime.remove(&name).await?;
        let _ = std::fs::remove_dir_all(&scripts);
        match code? {
            0 => Ok(()),
            code => Err(Error::Runtime(format!(
                "the install script exited with code {code}"
            ))),
        }
    }

    pub async fn shutdown(&self) {
        for server in self.list() {
            server.set_stdin(None).await;
        }
    }
}

pub fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn installer_name(spec: &ServerSpec) -> String {
    format!("{}-installer", spec.container_name())
}
