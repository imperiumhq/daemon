use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use daemon_protocol::StreamFrame;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::warn;
use uuid::Uuid;

use crate::console::{Console, Done, Event};
use crate::images::Step;
use crate::limits::{self, Unmet};
use crate::model::{Install, PowerAction, ServerSpec, ServerState, StopMethod};
use crate::owner::{self, Identity};
use crate::runtime::{Facts, Plan, Runtime, allowed_mounts, server_container};
use crate::server::{Held, Hold, Op, Server, Work};
use crate::settings::Node;
use crate::steady::{BROKE_OFF, caught};
use crate::store::{Record, Store};
use crate::{Error, Result};

const KILL_WAIT: Duration = Duration::from_secs(15);
const MEASURE_WAIT: Duration = Duration::from_secs(20);

pub struct Manager {
    pub store: Store,
    pub runtime: Runtime,
    servers: RwLock<HashMap<Uuid, Arc<Server>>>,
    frames: Option<mpsc::Sender<StreamFrame>>,
    pub(crate) starting: Semaphore,
    pub(crate) measuring: Semaphore,
    panel: OnceLock<Arc<AtomicBool>>,
}

impl Manager {
    pub fn new(
        store: Store,
        runtime: Runtime,
        frames: Option<mpsc::Sender<StreamFrame>>,
    ) -> Arc<Self> {
        let at_once = runtime.node().start_at_once.clamp(1, 64);
        Arc::new(Manager {
            store,
            runtime,
            servers: RwLock::default(),
            frames,
            starting: Semaphore::new(at_once),
            measuring: Semaphore::new(1),
            panel: OnceLock::new(),
        })
    }

    pub fn follow_panel(&self, modern: Arc<AtomicBool>) {
        let _ = self.panel.set(modern);
    }

    pub(crate) fn panel_shows_disks(&self) -> bool {
        self.panel
            .get()
            .is_none_or(|modern| modern.load(Ordering::Relaxed))
    }

    pub fn node(&self) -> &Node {
        self.runtime.node()
    }

    pub(crate) fn insert(&self, spec: ServerSpec) -> Arc<Server> {
        let console = Console::new(spec.uuid, self.frames.clone());
        let gate = self.store.gate(spec.uuid);
        let record = self.store.record(spec.uuid).unwrap_or_default();
        let server = Arc::new(Server::new(spec, console, gate, record));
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

    pub(crate) fn note(&self, server: &Server, change: impl FnOnce(&mut Record)) {
        if let Some(record) = server.change_record(change)
            && let Err(e) = self.store.save_record(server.uuid, &record)
        {
            warn!(server = %server.uuid, error = %e, "couldn't save what the server was doing");
        }
    }

    pub async fn create(self: &Arc<Self>, spec: ServerSpec) -> Result<Arc<Server>> {
        let server = self.add(spec)?;
        if server.spec().install.is_some() {
            self.launch_install(&server);
        } else {
            self.note(&server, |r| r.install = Install::Done);
        }
        Ok(server)
    }

    pub fn adopt(self: &Arc<Self>, spec: ServerSpec) -> Result<Arc<Server>> {
        let server = self.add(spec)?;
        self.note(&server, |r| {
            r.install = Install::Done;
            r.files_changed = true;
        });
        Ok(server)
    }

    fn add(&self, spec: ServerSpec) -> Result<Arc<Server>> {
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

    pub async fn update(self: &Arc<Self>, spec: ServerSpec) -> Result<Arc<Server>> {
        spec.validate().map_err(Error::Invalid)?;
        let server = self.get(spec.uuid)?;
        self.store.save(&spec)?;
        let was_suspended = server.spec().suspended;
        let suspended = spec.suspended;
        server.set_spec(spec);
        if suspended && !was_suspended {
            server
                .console
                .emit(Event::Daemon("this server was suspended".into()));
            self.note(&server, |r| r.wanted = false);
            drop(self.launch(&server, PowerAction::Stop));
        } else if server.state().is_up() {
            let manager = Arc::clone(self);
            let target = Arc::clone(&server);
            let applying = tokio::spawn(async move { manager.apply_live(&target).await });
            let _ = tokio::time::timeout(Duration::from_secs(5), applying).await;
        }
        server.announce();
        Ok(server)
    }

    async fn apply_live(&self, server: &Arc<Server>) {
        let Some(applied) = server.record().applied else {
            return;
        };
        let Some(facts) = self.runtime.known() else {
            return;
        };
        let spec = server.spec();
        let in_use = server.stats().memory_bytes;
        let live = limits::live(
            &applied.limits,
            &spec.limits,
            self.node(),
            facts.support,
            in_use,
        );
        let Some(live) = live else {
            return;
        };
        match self.runtime.update(&spec.container_name(), live.body).await {
            Ok(()) => {
                self.note(server, |r| {
                    if let Some(applied) = r.applied.as_mut() {
                        applied.limits = live.reached;
                    }
                });
                server
                    .console
                    .emit(Event::Daemon("the new limits are in place".into()));
            }
            Err(e) => {
                warn!(server = %server.uuid, error = %e, "couldn't change the limits live");
                server.console.emit(Event::Daemon(
                    "the new limits will be used after the next restart".into(),
                ));
            }
        }
    }

    pub async fn delete(self: &Arc<Self>, uuid: Uuid) -> Result<()> {
        let server = self.get(uuid)?;
        let manager = Arc::clone(self);
        finished(tokio::spawn(
            async move { manager.delete_now(&server).await },
        ))
        .await
    }

    async fn delete_now(&self, server: &Arc<Server>) -> Result<()> {
        server.ask();
        server.interrupt(|_| true, Some("the server was deleted".into()));
        let _power = server.power.lock().await;
        let spec = server.spec();
        let before = server.state();
        if before.is_up() {
            server.set_state(ServerState::Stopping);
        }
        for name in [spec.container_name(), installer_name(&spec)] {
            if let Err(e) = self.runtime.remove(&name).await {
                server.set_state(before);
                return Err(e);
            }
        }
        server.next_run();
        let store = self.store.clone();
        let uuid = server.uuid;
        let removed = tokio::task::spawn_blocking(move || store.remove(uuid, true))
            .await
            .map_err(|e| Error::Runtime(e.to_string()))
            .flatten();
        if let Err(e) = removed {
            server.set_state(ServerState::Offline);
            return Err(e);
        }
        self.servers
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&uuid);
        server.set_state(ServerState::Offline);
        Ok(())
    }

    pub fn hold(&self, uuid: Uuid, hold: Hold) -> Result<Held> {
        let server = self.get(uuid)?;
        if server.state() == ServerState::Installing {
            return Err(Error::Conflict("the server is still installing".into()));
        }
        server.hold(hold)
    }

    pub fn restoring<T: Send + 'static>(
        self: &Arc<Self>,
        uuid: Uuid,
        work: impl Future<Output = Result<T>> + Send + 'static,
    ) -> Result<impl Future<Output = Result<T>> + Send + 'static> {
        let server = self.get(uuid)?;
        if server.state().is_up()
            || server.state() == ServerState::Installing
            || server.power.try_lock().is_err()
        {
            return Err(Error::Conflict(
                "stop the server before restoring a backup".into(),
            ));
        }
        let held = self.hold(uuid, Hold::Restoring)?;
        let manager = Arc::clone(self);
        Ok(async move {
            let running = tokio::spawn(async move {
                let _held = held;
                manager.note(&server, |r| r.files_changed = true);
                let result = work.await;
                if let Ok(facts) = manager.runtime.check().await
                    && let Err(e) = manager.settle_volume(&server, &facts).await
                {
                    warn!(server = %server.uuid, error = %e, "couldn't hand the files over");
                }
                result
            });
            running
                .await
                .map_err(|_| Error::Runtime("the work stopped before it finished".into()))?
        })
    }

    fn allow(&self, server: &Server, action: PowerAction) -> Result<()> {
        if !matches!(action, PowerAction::Start | PowerAction::Restart) {
            return Ok(());
        }
        may_start(server)?;
        if action == PowerAction::Start {
            if server.state().is_up() {
                return Err(Error::Conflict("the server is already running".into()));
            }
            if server.doing() == Some(Op::Boot) {
                return Err(Error::Conflict("the server is already starting".into()));
            }
        }
        Ok(())
    }

    pub async fn power(self: &Arc<Self>, uuid: Uuid, action: PowerAction) -> Result<()> {
        let server = self.get(uuid)?;
        self.allow(&server, action)?;
        finished(self.launch(&server, action)).await
    }

    pub async fn power_soon(
        self: &Arc<Self>,
        uuid: Uuid,
        action: PowerAction,
    ) -> Result<ServerState> {
        let server = self.get(uuid)?;
        self.allow(&server, action)?;
        if !self.runtime.is_up() || action == PowerAction::Kill {
            self.runtime.check().await?;
        }
        let state = expected(server.state(), action);
        drop(self.launch(&server, action));
        Ok(state)
    }

    pub(crate) fn launch(
        self: &Arc<Self>,
        server: &Arc<Server>,
        action: PowerAction,
    ) -> JoinHandle<Result<()>> {
        let asked = match action {
            PowerAction::Start => server.asked(),
            _ => server.ask(),
        };
        match action {
            PowerAction::Start => {}
            PowerAction::Stop | PowerAction::Restart => {
                server.interrupt(|op| op == Op::Boot, None);
            }
            PowerAction::Kill => {
                server.interrupt(|op| op != Op::Install, None);
            }
        }
        if matches!(action, PowerAction::Stop | PowerAction::Kill) {
            self.note(server, |r| r.wanted = false);
        }
        let manager = Arc::clone(self);
        let server = Arc::clone(server);
        tokio::spawn(async move {
            let work = async {
                match action {
                    PowerAction::Start => manager.start(&server, Some(asked)).await,
                    PowerAction::Stop => manager.stop(&server).await,
                    PowerAction::Kill => manager.kill(&server).await,
                    PowerAction::Restart => match manager.stop(&server).await {
                        Ok(()) if server.still_asked(asked) => {
                            manager.start(&server, Some(asked)).await
                        }
                        other => other,
                    },
                }
            };
            let result = match caught(work).await {
                Some(result) => result,
                None => {
                    manager.look_again(&server).await;
                    Err(Error::Runtime(BROKE_OFF.into()))
                }
            };
            if let Err(e) = &result {
                server.console.emit(Event::Daemon(e.to_string()));
            }
            result
        })
    }

    async fn look_again(&self, server: &Arc<Server>) {
        let _power = server.power.lock().await;
        server.finish();
        if !matches!(
            server.state(),
            ServerState::Starting | ServerState::Stopping
        ) {
            return;
        }
        let found = self.runtime.inspect(&server.spec().container_name()).await;
        server.set_state(match found {
            Ok(found) if found.as_ref().is_none_or(|f| !f.running) => ServerState::Offline,
            _ => ServerState::Running,
        });
    }

    pub async fn send_command(&self, uuid: Uuid, command: &str) -> Result<()> {
        let server = self.get(uuid)?;
        if server.gate.suspended() {
            return Err(Error::Conflict("this server is suspended".into()));
        }
        if !matches!(server.state(), ServerState::Running | ServerState::Starting) {
            return Err(Error::Conflict("the server isn't running".into()));
        }
        let stops = matches!(&server.spec().stop.method, StopMethod::Command(stop) if stop.trim() == command.trim());
        server.write_stdin(command).await?;
        if stops {
            self.note(&server, |r| r.wanted = false);
            server.set_state(ServerState::Stopping);
        }
        Ok(())
    }

    pub(crate) async fn start(
        self: &Arc<Self>,
        server: &Arc<Server>,
        asked: Option<u64>,
    ) -> Result<()> {
        let by_node = asked.is_none();
        let _power = server.power.lock().await;
        if server.state().is_up() {
            return Err(Error::Conflict("the server is already running".into()));
        }
        may_start(server)?;
        if by_node && !server.wanted() {
            return Ok(());
        }
        let stopped = server.begin(Op::Boot);
        if asked.is_some_and(|a| !server.still_asked(a)) {
            stopped.cancel();
        }
        self.note(server, |r| r.wanted = true);
        server.set_start_error(None);
        server.set_state(ServerState::Starting);
        let booted = tokio::select! {
            biased;
            _ = stopped.cancelled() => None,
            result = self.boot(server) => Some(result),
        };
        server.finish();
        let error = match booted {
            Some(Ok(())) => return Ok(()),
            Some(Err(e)) => Some(e),
            None => None,
        };
        server.next_run();
        server.set_stdin(None).await;
        if !matches!(error, Some(Error::Unavailable(_)))
            && let Err(e) = self.runtime.remove(&server.spec().container_name()).await
        {
            warn!(server = %server.uuid, error = %e, "couldn't clear a start that didn't work");
        }
        if !by_node {
            self.note(server, |r| r.wanted = false);
        }
        let error = error.map(started_badly);
        server.set_start_error(error.as_ref().map(|e| e.to_string()));
        server.set_state(ServerState::Offline);
        match error {
            Some(e) => Err(e),
            None => {
                server
                    .console
                    .emit(Event::Daemon("the start was stopped".into()));
                Ok(())
            }
        }
    }

    pub(crate) async fn starts_as_root(&self, spec: &ServerSpec) -> bool {
        spec.egg.is_some()
            && !spec.has_own_user()
            && self
                .runtime
                .image_user(&spec.image)
                .await
                .is_ok_and(|user| owner::is_root(&user))
    }

    async fn boot(self: &Arc<Self>, server: &Arc<Server>) -> Result<()> {
        let spec = server.spec();
        let facts = self.runtime.check().await?;
        self.check_disk(server).await?;
        self.fetch(server, &spec.image, "start").await?;
        let record = server.record();
        let from_before = record.applied.is_none() && record.install == Install::Unknown;
        if record.was_root || (from_before && self.starts_as_root(&spec).await) {
            server
                .console
                .emit(Event::Daemon(crate::server::WAS_ROOT.into()));
        }
        step(server, "start", "prepare");
        let volume = self.store.volume(spec.uuid);
        std::fs::create_dir_all(&volume)?;
        self.let_the_engine_in(&facts);
        let joined = self.runtime.join(&spec).await?;
        if let Some(note) = &joined.note {
            server.console.emit(Event::Daemon(note.clone()));
        }
        let identity = self.identity(&spec, &facts);
        if let Some(identity) = &identity {
            self.own_volume(server, identity).await?;
        }
        if let Some(egg) = &spec.egg {
            self.write_config_files(server, &spec, egg, &volume, &joined.gateway)
                .await;
        }
        let (mounts, refused) = allowed_mounts(&spec, self.node());
        for unmet in &refused {
            server.console.emit(Event::Daemon(format!(
                "{} was left out: {}",
                unmet.what, unmet.reason
            )));
        }
        let mut unmet: Vec<Unmet> = limits::unmet(&spec.limits, facts.support);
        unmet.extend(refused);
        server.set_unmet(unmet);

        step(server, "start", "create");
        let name = spec.container_name();
        let plan = Plan {
            node: self.node(),
            support: facts.support,
            identity,
            joined,
            mounts,
        };
        let warnings = self
            .runtime
            .create(&name, server_container(&spec, &volume, plan))
            .await?;
        for warning in warnings {
            warn!(server = %server.uuid, %warning, "the container runtime has a warning");
        }
        let done = done_lines(&spec);
        let waits = done.is_some();
        if let Some(done) = done {
            self.wait_for_done(server, done);
        }
        self.follow(server, &name).await?;
        self.runtime.start(&name).await?;
        self.note(server, |r| {
            r.applied = Some(spec);
            r.was_root = false;
        });
        if !waits && server.state() == ServerState::Starting {
            server.set_state(ServerState::Running);
        }
        self.watch(server, name);
        Ok(())
    }

    pub(crate) async fn fetch(
        &self,
        server: &Arc<Server>,
        image: &str,
        action: &'static str,
    ) -> Result<()> {
        step(server, action, "image");
        let say = |s: Step| {
            server.console.emit(match action {
                "install" => Event::Install(s.text.clone()),
                _ => Event::Daemon(s.text.clone()),
            });
            server.set_work(Some(Work {
                action,
                step: "image",
                percent: s.percent,
                text: Some(s.text),
            }));
        };
        self.runtime.ensure_image(image, say).await.map(|_| ())
    }

    async fn check_disk(&self, server: &Arc<Server>) -> Result<()> {
        if crate::quota::free(self.store.root()).is_some_and(|f| f < crate::quota::KEEP_FREE) {
            return Err(Error::Full(
                "this node's disk is full, so servers can't start".into(),
            ));
        }
        if server.gate.limit() == 0 || self.lenient(server) {
            return Ok(());
        }
        let due = server
            .gate
            .due(crate::crash::now(), self.node().disk_check_secs);
        if due || server.gate.usage().over {
            step(server, "start", "disk");
            let _ = tokio::time::timeout(MEASURE_WAIT, self.measure(server)).await;
        }
        let stops = self.node().over_disk == crate::settings::OverDisk::Stop;
        if stops && server.gate.usage().over {
            self.free_trash_for(server).await;
            let _ = tokio::time::timeout(MEASURE_WAIT, self.measure(server)).await;
            if server.gate.usage().over {
                return Err(self.store.room(server.uuid).full());
            }
        }
        Ok(())
    }

    fn identity(&self, spec: &ServerSpec, facts: &Facts) -> Option<Identity> {
        let egg = spec.egg.as_ref()?;
        Some(owner::identity(
            &facts.engine,
            owner::me(),
            egg.user.as_deref(),
            self.node().user.as_deref(),
            owner::of(&self.store.volume(spec.uuid)),
        ))
    }

    fn let_the_engine_in(&self, facts: &Facts) {
        let group = facts.engine.group().filter(|_| owner::me().0 == 0);
        if let Some(Err(e)) = group.map(|group| self.store.let_in(group)) {
            warn!(error = %e, "couldn't let the container engine into the data folder");
        }
    }

    pub(crate) async fn prepare_volume(&self, server: &Arc<Server>, facts: &Facts) {
        self.let_the_engine_in(facts);
        let Some((uid, gid)) = self
            .identity(&server.spec(), facts)
            .and_then(|i| i.host)
            .filter(|_| facts.engine.shifted.is_some() || facts.engine.rootless)
        else {
            return;
        };
        let volume = self.store.volume(server.uuid);
        if let Err(e) = std::os::unix::fs::lchown(&volume, Some(uid), Some(gid)) {
            warn!(server = %server.uuid, error = %e, "couldn't hand the folder over");
        }
    }

    pub(crate) async fn settle_volume(&self, server: &Arc<Server>, facts: &Facts) -> Result<()> {
        self.note(server, |r| r.files_changed = true);
        match self.identity(&server.spec(), facts) {
            Some(identity) => self.own_volume(server, &identity).await,
            None => Ok(()),
        }
    }

    async fn own_volume(&self, server: &Arc<Server>, identity: &Identity) -> Result<()> {
        let Some(wanted) = identity.host else {
            return Ok(());
        };
        let root = self.store.volume(server.uuid);
        let changed = server.record().files_changed;
        let as_root = identity.root;
        let settled = tokio::task::spawn_blocking(move || {
            let fine = match as_root {
                true => owner::of(&root) == Some(wanted),
                false => owner::looks_right(&root, wanted),
            };
            match fine && !changed {
                true => Ok(0),
                false => owner::settle(&root, wanted),
            }
        })
        .await
        .map_err(|e| Error::Runtime(e.to_string()))?;
        match settled {
            Ok(n) => {
                self.note(server, |r| r.files_changed = false);
                if n > 0 {
                    server.console.emit(Event::Daemon(format!(
                        "gave {n} files to the user the server runs as"
                    )));
                }
            }
            Err(e) => {
                self.note(server, |r| r.files_changed = true);
                server.console.emit(Event::Daemon(format!(
                    "couldn't give every file to the user the server runs as: {e}"
                )));
            }
        }
        Ok(())
    }

    async fn write_config_files(
        &self,
        server: &Arc<Server>,
        spec: &ServerSpec,
        egg: &crate::model::EggRuntime,
        volume: &std::path::Path,
        gateway: &str,
    ) {
        let configs = crate::configfiles::from_egg(&egg.config_files);
        if configs.is_empty() {
            return;
        }
        let context = crate::egg::context(spec, gateway, self.node());
        let volume = volume.to_path_buf();
        let result = tokio::task::spawn_blocking(move || {
            crate::configfiles::apply(&configs, &volume, &context)
        })
        .await;
        match result {
            Ok(applied) => {
                let say = |line: String| server.console.emit(Event::Daemon(line));
                if !applied.written.is_empty() {
                    say(format!("updated {}", applied.written.join(", ")));
                }
                for (file, why) in applied.left_alone {
                    say(format!(
                        "{file} was left as it is, {why}. Settings like the port may be missing in it"
                    ));
                }
            }
            Err(e) => warn!(server = %server.uuid, error = %e, "config file task failed"),
        }
    }

    pub(crate) fn wait_for_done(&self, server: &Arc<Server>, done: Done) {
        let target = Arc::clone(server);
        let told = server.console.when_done(done);
        tokio::spawn(async move {
            if told.await.is_ok() && target.state() == ServerState::Starting {
                target.set_state(ServerState::Running);
            }
        });
    }

    async fn stop(&self, server: &Arc<Server>) -> Result<()> {
        let _power = server.power.lock().await;
        let before = server.state();
        if !before.is_up() {
            return Ok(());
        }
        let hurry = server.begin(Op::Stop);
        let result = self.stop_now(server, before, &hurry).await;
        server.finish();
        result
    }

    async fn stop_now(
        &self,
        server: &Arc<Server>,
        before: ServerState,
        hurry: &tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        let spec = server.spec();
        let name = spec.container_name();
        server.set_state(ServerState::Stopping);
        let tell = async {
            let told = match &spec.stop.method {
                StopMethod::Command(command) => server.write_stdin(command).await,
                StopMethod::Signal(signal) => self.runtime.signal(&name, signal).await,
            };
            match told {
                Ok(()) => Ok(()),
                Err(_) => self.runtime.signal(&name, "SIGTERM").await,
            }
        };
        let told = tokio::select! {
            biased;
            _ = hurry.cancelled() => Ok(()),
            told = tell => told,
        };
        if let Err(e) = told {
            still_up(server, before);
            return Err(e);
        }
        let mut state = server.watch_state();
        let stopped = tokio::select! {
            _ = hurry.cancelled() => false,
            waited = tokio::time::timeout(
                Duration::from_secs(spec.stop.timeout_secs.max(1)),
                state.wait_for(|s| !s.is_up()),
            ) => waited.is_ok_and(|r| r.is_ok()),
        };
        if stopped {
            return Ok(());
        }
        if !hurry.is_cancelled() {
            server.console.emit(Event::Daemon(format!(
                "the server didn't stop within {}s, so it was killed",
                spec.stop.timeout_secs
            )));
        }
        self.kill_now(server, &name)
            .await
            .inspect_err(|_| still_up(server, before))
    }

    async fn kill(&self, server: &Arc<Server>) -> Result<()> {
        let before = server.state();
        let name = server.spec().container_name();
        if before.is_up() {
            server.set_state(ServerState::Stopping);
            if let Err(e) = self.runtime.signal(&name, "SIGKILL").await {
                warn!(server = %server.uuid, error = %e, "couldn't kill the server at once");
            }
        }
        let _power = server.power.lock().await;
        if !server.state().is_up() {
            return Ok(());
        }
        server.set_state(ServerState::Stopping);
        self.kill_now(server, &name)
            .await
            .inspect_err(|_| still_up(server, before))
    }

    pub(crate) fn keep_suspended(self: &Arc<Self>, server: &Arc<Server>) {
        let runs = matches!(server.state(), ServerState::Running | ServerState::Starting);
        if server.gate.suspended() && runs && server.power.try_lock().is_ok() {
            self.note(server, |r| r.wanted = false);
            drop(self.launch(server, PowerAction::Stop));
        }
    }

    async fn kill_now(&self, server: &Arc<Server>, name: &str) -> Result<()> {
        self.runtime.signal(name, "SIGKILL").await?;
        let mut state = server.watch_state();
        let down = tokio::time::timeout(KILL_WAIT, state.wait_for(|s| !s.is_up()))
            .await
            .is_ok_and(|r| r.is_ok());
        if down {
            return Ok(());
        }
        if self
            .runtime
            .inspect(name)
            .await?
            .is_some_and(|found| found.running)
        {
            return Err(Error::Runtime(
                "the server is still running after being killed".into(),
            ));
        }
        server.next_run();
        server.set_stdin(None).await;
        server.set_state(ServerState::Offline);
        Ok(())
    }

    pub async fn shutdown(&self) {
        for server in self.list() {
            server.set_stdin(None).await;
        }
    }
}

pub(crate) async fn finished(work: JoinHandle<Result<()>>) -> Result<()> {
    work.await
        .map_err(|_| Error::Runtime("the work stopped before it finished".into()))?
}

fn still_up(server: &Server, before: ServerState) {
    if server.state() == ServerState::Stopping {
        server.set_state(match before {
            ServerState::Starting => ServerState::Starting,
            _ => ServerState::Running,
        });
    }
}

fn may_start(server: &Server) -> Result<()> {
    if server.gate.suspended() {
        return Err(Error::Conflict("this server is suspended".into()));
    }
    match server.held() {
        Some(Hold::Moving) => {
            return Err(Error::Conflict(
                "the server is being moved to another node".into(),
            ));
        }
        Some(Hold::Restoring) => {
            return Err(Error::Conflict("a backup is being restored".into()));
        }
        None => {}
    }
    if server.state() == ServerState::Installing {
        return Err(Error::Conflict("the server is still installing".into()));
    }
    Ok(())
}

fn started_badly(e: Error) -> Error {
    match e {
        Error::Unavailable(m) => Error::Unavailable(m),
        Error::Full(m) => Error::Full(m),
        Error::Conflict(m) => Error::Conflict(m),
        e => Error::Runtime(format!("could not start: {e}")),
    }
}

fn expected(now: ServerState, action: PowerAction) -> ServerState {
    match action {
        PowerAction::Start => ServerState::Starting,
        PowerAction::Restart if !now.is_up() => ServerState::Starting,
        _ if now.is_up() => ServerState::Stopping,
        _ => now,
    }
}

pub(crate) fn step(server: &Server, action: &'static str, step: &'static str) {
    server.set_work(Some(Work {
        action,
        step,
        percent: None,
        text: None,
    }));
}

pub(crate) fn done_lines(spec: &ServerSpec) -> Option<Done> {
    let egg = spec.egg.as_ref()?;
    Done::new(&egg.done, egg.strip_ansi)
}

pub fn installer_name(spec: &ServerSpec) -> String {
    format!("{}-installer", spec.container_name())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Status;

    fn spec() -> ServerSpec {
        serde_json::from_value(serde_json::json!({
            "uuid": Uuid::new_v4(),
            "image": "alpine:3",
            "startup": "true",
        }))
        .unwrap()
    }

    fn manager(dir: &std::path::Path) -> Arc<Manager> {
        let runtime = Runtime::connect("/nowhere/docker.sock").unwrap();
        Manager::new(Store::open(dir).unwrap(), runtime, None)
    }

    struct Deaf(Arc<tokio::sync::Notify>);

    impl tokio::io::AsyncWrite for Deaf {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.0.notify_one();
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    type Signals = Arc<std::sync::Mutex<Vec<String>>>;

    async fn with_docker(dir: &std::path::Path) -> (Arc<Manager>, Arc<Server>, Signals) {
        let socket = dir.join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let runtime = Runtime::connect(&socket.display().to_string()).unwrap();
        let manager = Manager::new(Store::open(dir.join("games")).unwrap(), runtime, None);
        let mut spec = spec();
        spec.stop.method = StopMethod::Command("stop".into());
        spec.stop.timeout_secs = 1;
        let server = manager.create(spec).await.unwrap();
        let signals = Signals::default();
        let (seen, target) = (Arc::clone(&signals), Arc::clone(&server));
        let router = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let (seen, target) = (Arc::clone(&seen), Arc::clone(&target));
            async move {
                let query = uri.query().unwrap_or_default();
                if let Some((_, signal)) = query.split_once("signal=") {
                    seen.lock().unwrap().push(signal.to_string());
                    if signal == "SIGKILL" {
                        target.set_state(ServerState::Offline);
                    }
                }
                axum::http::StatusCode::NO_CONTENT
            }
        });
        tokio::spawn(async move { axum::serve(listener, router).await });
        server.set_state(ServerState::Running);
        (manager, server, signals)
    }

    #[tokio::test]
    async fn a_server_that_reads_nothing_is_stopped_in_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server, signals) = with_docker(dir.path()).await;
        server
            .set_stdin(Some(Box::pin(Deaf(Default::default()))))
            .await;
        manager.power(server.uuid, PowerAction::Stop).await.unwrap();
        assert_eq!(server.state(), ServerState::Offline);
        assert_eq!(*signals.lock().unwrap(), ["SIGTERM", "SIGKILL"]);
    }

    #[tokio::test]
    async fn a_kill_and_a_delete_do_not_wait_for_a_stop() {
        for delete in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (manager, server, signals) = with_docker(dir.path()).await;
            let mut spec = server.spec();
            spec.stop.timeout_secs = 100_000;
            server.set_spec(spec);
            let asked = Arc::new(tokio::sync::Notify::new());
            server
                .set_stdin(Some(Box::pin(Deaf(Arc::clone(&asked)))))
                .await;
            let stopping = manager.launch(&server, PowerAction::Stop);
            asked.notified().await;
            match delete {
                true => manager.delete(server.uuid).await.unwrap(),
                false => manager.power(server.uuid, PowerAction::Kill).await.unwrap(),
            }
            stopping.await.unwrap().unwrap();
            assert_eq!(server.state(), ServerState::Offline);
            assert!(signals.lock().unwrap().contains(&"SIGKILL".to_string()));
            assert_eq!(manager.get(server.uuid).is_err(), delete);
        }
    }

    #[tokio::test]
    async fn a_kill_goes_out_while_the_power_lock_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server, signals) = with_docker(dir.path()).await;
        let held = server.power.lock().await;
        let killing = manager.launch(&server, PowerAction::Kill);
        let mut state = server.watch_state();
        state.wait_for(|s| !s.is_up()).await.unwrap();
        assert_eq!(*signals.lock().unwrap(), ["SIGKILL"]);
        drop(held);
        killing.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_server_is_looked_at_again_when_work_on_it_broke_off() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server, _) = with_docker(dir.path()).await;
        server.begin(Op::Stop);
        server.set_state(ServerState::Stopping);
        manager.look_again(&server).await;
        assert_eq!(server.doing(), None);
        assert!(!matches!(server.state(), ServerState::Stopping));
        server.set_state(ServerState::Installing);
        manager.look_again(&server).await;
        assert_eq!(server.state(), ServerState::Installing);
    }

    #[tokio::test]
    async fn a_suspended_server_that_still_runs_is_stopped_again() {
        let dir = tempfile::tempdir().unwrap();
        let (manager, server, signals) = with_docker(dir.path()).await;
        manager.keep_suspended(&server);
        assert_eq!(server.state(), ServerState::Running);
        server.gate.set_suspended(true);
        let mut state = server.watch_state();
        manager.keep_suspended(&server);
        state.wait_for(|s| !s.is_up()).await.unwrap();
        assert!(signals.lock().unwrap().contains(&"SIGKILL".to_string()));
    }

    #[tokio::test]
    async fn a_server_that_can_not_be_killed_is_not_shown_as_stopping() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path());
        let server = manager.create(spec()).await.unwrap();
        for action in [PowerAction::Kill, PowerAction::Stop] {
            server.set_state(ServerState::Running);
            assert!(manager.power(server.uuid, action).await.is_err());
            assert_eq!(server.state(), ServerState::Running);
        }
    }

    #[test]
    fn the_answer_says_where_the_server_is_going() {
        use PowerAction::*;
        use ServerState::*;
        assert_eq!(expected(Offline, Start), Starting);
        assert_eq!(expected(Offline, Restart), Starting);
        assert_eq!(expected(Running, Restart), Stopping);
        assert_eq!(expected(Running, Stop), Stopping);
        assert_eq!(expected(Crashed, Kill), Crashed);
    }

    #[tokio::test]
    async fn without_docker_a_start_fails_at_once_and_leaves_the_server_off() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path());
        let server = manager.create(spec()).await.unwrap();
        let soon = manager.power_soon(server.uuid, PowerAction::Start).await;
        assert!(matches!(soon, Err(Error::Unavailable(_))));
        let now = manager.power(server.uuid, PowerAction::Start).await;
        assert!(matches!(now, Err(Error::Unavailable(_))));
        assert_eq!(server.state(), ServerState::Offline);
        assert!(server.summary().start_error.unwrap().contains("Docker"));
        assert!(!server.wanted());
        manager.power(server.uuid, PowerAction::Stop).await.unwrap();
    }

    #[tokio::test]
    async fn a_suspended_server_can_not_be_started_or_told_anything() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path());
        let server = manager.create(spec()).await.unwrap();
        let mut suspended = server.spec();
        suspended.suspended = true;
        manager.update(suspended.clone()).await.unwrap();
        assert_eq!(server.condition().status, Status::Suspended);
        for action in [PowerAction::Start, PowerAction::Restart] {
            let e = manager.power(server.uuid, action).await.unwrap_err();
            assert!(e.to_string().contains("suspended"), "{e}");
            assert!(manager.power_soon(server.uuid, action).await.is_err());
        }
        assert!(manager.start(&server, None).await.is_err());
        let e = manager.send_command(server.uuid, "hi").await.unwrap_err();
        assert!(e.to_string().contains("suspended"));
        let files = manager.store.files(&suspended).unwrap();
        files.write("a.txt", b"x").unwrap();
        assert_eq!(files.read("a.txt").unwrap(), b"x");
        suspended.suspended = false;
        manager.update(suspended).await.unwrap();
        assert_eq!(server.condition().status, Status::Ready);
    }

    #[tokio::test]
    async fn a_moving_server_can_not_start_until_it_is_let_go() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path());
        let server = manager.create(spec()).await.unwrap();
        let held = manager.hold(server.uuid, Hold::Moving).unwrap();
        let e = manager
            .power(server.uuid, PowerAction::Start)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("moved"));
        drop(held);
        let e = manager
            .power(server.uuid, PowerAction::Start)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Unavailable(_)));
    }

    #[tokio::test]
    async fn a_restore_goes_on_when_nobody_waits_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path());
        let server = manager.create(spec()).await.unwrap();
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        let work = manager
            .restoring(server.uuid, async move {
                let _ = wait.await;
                Ok(7)
            })
            .unwrap();
        assert_eq!(server.condition().status, Status::Restoring);
        assert!(manager.restoring(server.uuid, async { Ok(()) }).is_err());
        let waiting = tokio::time::timeout(Duration::from_millis(50), work).await;
        assert!(waiting.is_err());
        assert_eq!(server.condition().status, Status::Restoring);
        go.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while server.held().is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let refused = manager.restoring(server.uuid, async { Ok(()) }).unwrap();
        drop(refused);
        assert_eq!(server.held(), None);
    }

    #[tokio::test]
    async fn an_adopted_server_is_installed_and_its_files_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let manager = manager(dir.path());
        let server = manager.adopt(spec()).unwrap();
        let record = manager.store.record(server.uuid).unwrap();
        assert_eq!(record.install, Install::Done);
        assert!(record.files_changed);
        assert!(!record.wanted);
    }
}
