use std::sync::Arc;
use std::time::Duration;

use bollard::models::{ContainerCreateBody, HostConfig};
use futures_util::StreamExt;
use tracing::{info, warn};
use uuid::Uuid;

use crate::console::Event;
use crate::limits;
use crate::manager::{installer_name, step};
use crate::model::{Install, InstallSpec, Limits, PowerAction, ServerSpec, ServerState};
use crate::runtime::{Facts, log_config};
use crate::server::{Op, Server};
use crate::settings::Node;
use crate::steady::{BROKE_OFF, caught};
use crate::{Error, Manager, Result};

const CUT_OFF: &str =
    "the install was interrupted before it finished. Reinstall the server to try again";
const LOOK_AGAIN: Duration = Duration::from_secs(3);

pub(crate) enum End {
    Done,
    Failed(Error),
    Interrupted,
}

impl Manager {
    pub async fn reinstall(self: &Arc<Self>, uuid: Uuid) -> Result<()> {
        let server = self.get(uuid)?;
        if server.spec().install.is_none() {
            return Err(Error::Invalid("the server has no install script".into()));
        }
        if server.gate.suspended() {
            return Err(Error::Conflict("this server is suspended".into()));
        }
        if server.held().is_some() {
            return Err(Error::Conflict(
                "the server is being moved or restored".into(),
            ));
        }
        if server.state().is_up()
            || server.state() == ServerState::Installing
            || server.doing().is_some()
        {
            return Err(Error::Conflict(
                "stop the server before reinstalling it".into(),
            ));
        }
        self.runtime.check().await?;
        self.launch_install(&server);
        Ok(())
    }

    pub(crate) fn launch_install(self: &Arc<Self>, server: &Arc<Server>) {
        self.note(server, |r| {
            r.install = Install::Running;
            r.install_error = None;
            r.files_changed = true;
            r.wanted = false;
        });
        server.set_state(ServerState::Installing);
        let manager = Arc::clone(self);
        let server = Arc::clone(server);
        tokio::spawn(async move {
            let ended = match caught(manager.install(&server)).await {
                Some(ended) => ended,
                None => manager.close_install(&server, Some(broke_off())).await,
            };
            if let Err(e) = ended {
                warn!(server = %server.uuid, error = %e, "install failed");
            }
        });
    }

    pub async fn abort_install(&self, uuid: Uuid) -> Result<()> {
        let server = self.get(uuid)?;
        if server.state() != ServerState::Installing
            || !server.interrupt(|op| op == Op::Install, None)
        {
            return Err(Error::Conflict("the server isn't installing".into()));
        }
        Ok(())
    }

    async fn install(self: &Arc<Self>, server: &Arc<Server>) -> Result<()> {
        let _power = server.power.lock().await;
        let stopped = server.begin(Op::Install);
        let end = tokio::select! {
            biased;
            _ = stopped.cancelled() => None,
            end = self.run_installer(server) => Some(end),
        };
        self.close_install(server, end).await
    }

    pub(crate) fn resume_install(self: &Arc<Self>, server: &Arc<Server>) {
        let manager = Arc::clone(self);
        let server = Arc::clone(server);
        tokio::spawn(async move {
            let _power = server.power.lock().await;
            if server.state() != ServerState::Installing || server.doing().is_some() {
                return;
            }
            let stopped = server.begin(Op::Install);
            let name = installer_name(&server.spec());
            let end = caught(async {
                tokio::select! {
                    biased;
                    _ = stopped.cancelled() => None,
                    end = manager.pick_up_installer(&server, &name) => Some(end),
                }
            });
            let end = end.await.unwrap_or_else(|| Some(broke_off()));
            if let Err(e) = manager.close_install(&server, end).await {
                warn!(server = %server.uuid, error = %e, "an earlier install didn't finish");
            }
        });
    }

    async fn close_install(&self, server: &Arc<Server>, end: Option<End>) -> Result<()> {
        let name = installer_name(&server.spec());
        if let Err(e) = self.runtime.remove(&name).await {
            warn!(server = %server.uuid, error = %e, "couldn't remove the install container");
        }
        let _ = std::fs::remove_dir_all(self.scripts(server.uuid));
        let (state, result) = match end {
            Some(End::Done) => {
                step(server, "install", "files");
                if let Ok(facts) = self.runtime.check().await
                    && let Err(e) = self.settle_volume(server, &facts).await
                {
                    warn!(server = %server.uuid, error = %e, "couldn't hand the files over");
                }
                (Install::Done, Ok(()))
            }
            Some(End::Failed(e)) => (Install::Failed, Err(e)),
            Some(End::Interrupted) => (Install::Interrupted, Err(Error::Runtime(CUT_OFF.into()))),
            None => {
                let why = server
                    .why_stopped()
                    .unwrap_or_else(|| "the install was stopped".into());
                (Install::Failed, Err(Error::Runtime(why)))
            }
        };
        server.finish();
        server.gate.forget();
        let error = result.as_ref().err().map(|e| e.to_string());
        self.note(server, |r| {
            r.install = state;
            r.install_error = error.clone();
        });
        server.console.emit(Event::Install(match &error {
            Some(e) => format!("install failed: {e}"),
            None => "install finished".into(),
        }));
        server.set_state(ServerState::Offline);
        result
    }

    fn scripts(&self, uuid: Uuid) -> std::path::PathBuf {
        self.store.root().join("install").join(uuid.to_string())
    }

    async fn run_installer(self: &Arc<Self>, server: &Arc<Server>) -> End {
        let spec = server.spec();
        let Some(install) = spec.install.clone() else {
            return End::Done;
        };
        match self.begin_installer(server, &spec, &install).await {
            Ok(name) => self.wait_installer(server, &name).await,
            Err(e) => End::Failed(e),
        }
    }

    async fn begin_installer(
        self: &Arc<Self>,
        server: &Arc<Server>,
        spec: &ServerSpec,
        install: &InstallSpec,
    ) -> Result<String> {
        server
            .console
            .emit(Event::Install(format!("installing with {}", install.image)));
        let facts = self.runtime.check().await?;
        let room = self.store.room(spec.uuid);
        if crate::quota::free(self.store.root()).is_some_and(|f| f < crate::quota::KEEP_FREE) {
            return Err(Error::Full("this node's disk is full".into()));
        }
        if server.gate.full() {
            return Err(room.full());
        }
        self.fetch(server, &install.image, "install").await?;
        step(server, "install", "prepare");

        let volume = self.store.volume(spec.uuid);
        std::fs::create_dir_all(&volume)?;
        self.prepare_volume(server, &facts).await;
        let scripts = self.scripts(spec.uuid);
        std::fs::create_dir_all(&scripts)?;
        std::fs::write(
            scripts.join("install.sh"),
            install.script.replace("\r\n", "\n"),
        )?;
        let joined = self.runtime.join(spec).await?;
        let name = installer_name(spec);
        let body = installer(
            spec,
            install,
            [&volume, &scripts],
            &joined.mode,
            self.node(),
            &facts,
        );
        self.runtime.create(&name, body).await?;
        self.show_installer(server, &name, false).await?;
        step(server, "install", "script");
        self.runtime.start(&name).await?;
        Ok(name)
    }

    async fn show_installer(&self, server: &Arc<Server>, name: &str, logs: bool) -> Result<()> {
        let attached = self.runtime.attach(name, logs).await?;
        let mut output = attached.output;
        let target = Arc::clone(server);
        tokio::spawn(async move {
            while let Some(Ok(chunk)) = output.next().await {
                target.console.push_bytes(&chunk.into_bytes());
            }
            target.console.flush();
        });
        Ok(())
    }

    async fn wait_installer(&self, server: &Arc<Server>, name: &str) -> End {
        let mut lost = false;
        loop {
            if let Ok(code) = self.runtime.wait(name).await
                && !lost
                && (code == 0 || self.runtime.ping().await.is_ok())
            {
                tokio::time::sleep(Duration::from_millis(300)).await;
                return exited(code, false);
            }
            match self.runtime.inspect(name).await {
                Ok(Some(found)) if found.running => {
                    if lost {
                        lost = false;
                        let _ = self.show_installer(server, name, false).await;
                    }
                }
                Ok(Some(found)) => {
                    return exited(found.exit_code.unwrap_or(1), true);
                }
                Ok(None) => return End::Interrupted,
                Err(_) => {
                    if !lost {
                        lost = true;
                        server.console.emit(Event::Install(
                            "Docker stopped answering, waiting for it to come back".into(),
                        ));
                    }
                }
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }

    async fn pick_up_installer(&self, server: &Arc<Server>, name: &str) -> End {
        loop {
            match self.runtime.inspect(name).await {
                Ok(Some(found)) if found.running => {
                    info!(server = %server.uuid, "following an install that is still running");
                    if let Err(e) = self.show_installer(server, name, true).await {
                        warn!(server = %server.uuid, error = %e, "couldn't show the install");
                    }
                    step(server, "install", "script");
                    return self.wait_installer(server, name).await;
                }
                Ok(Some(found)) if found.started_ms.is_some() => {
                    return exited(found.exit_code.unwrap_or(1), true);
                }
                Ok(_) => return End::Interrupted,
                Err(Error::Unavailable(_)) => tokio::time::sleep(LOOK_AGAIN).await,
                Err(e) => return End::Failed(e),
            }
        }
    }

    pub(crate) fn stop_over_disk(self: &Arc<Self>, server: &Arc<Server>, why: String) {
        if server.state() == ServerState::Installing {
            server.interrupt(|op| op == Op::Install, Some(why));
            return;
        }
        server.console.emit(Event::Daemon(why));
        drop(self.launch(server, PowerAction::Stop));
    }
}

fn broke_off() -> End {
    End::Failed(Error::Runtime(BROKE_OFF.into()))
}

fn exited(code: i64, unseen: bool) -> End {
    match code {
        0 => End::Done,
        137 | 143 | 255 if unseen => End::Interrupted,
        code => End::Failed(Error::Runtime(format!(
            "the install script exited with code {code}"
        ))),
    }
}

fn install_limits(limits: &Limits, node: &Node) -> Limits {
    let most = |own: u64, least: u64| match own {
        0 => 0,
        own => own.max(least),
    };
    Limits {
        memory_mb: most(limits.memory_mb, node.install_memory_mb),
        cpu_percent: most(limits.cpu_percent, node.install_cpu_percent),
        disk_mb: limits.disk_mb,
        swap_mb: limits.swap_mb,
        io_weight: limits.io_weight,
        threads: limits.threads.clone(),
        oom_killer: None,
        pids: limits.pids,
    }
}

fn installer(
    spec: &ServerSpec,
    install: &InstallSpec,
    [volume, scripts]: [&std::path::Path; 2],
    network: &str,
    node: &Node,
    facts: &Facts,
) -> ContainerCreateBody {
    let mut host = HostConfig {
        binds: Some(vec![
            format!("{}:/mnt/server:z", volume.display()),
            format!("{}:/mnt/install:ro,z", scripts.display()),
        ]),
        network_mode: Some(network.to_string()),
        dns: (!node.dns.is_empty()).then(|| node.dns.clone()),
        log_config: Some(log_config(node)),
        ..Default::default()
    };
    limits::resources(&install_limits(&spec.limits, node), node, facts.support).onto(&mut host);
    ContainerCreateBody {
        image: Some(crate::images::parse(&install.image).name),
        cmd: Some(vec![
            install.entrypoint.clone(),
            "/mnt/install/install.sh".into(),
        ]),
        env: Some(spec.environment()),
        working_dir: Some("/mnt/server".into()),
        tty: Some(false),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        labels: Some(std::collections::HashMap::from([(
            crate::runtime::LABEL.to_string(),
            spec.uuid.to_string(),
        )])),
        host_config: Some(host),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::Runtime;
    use crate::store::Store;

    fn spec() -> ServerSpec {
        serde_json::from_value(serde_json::json!({
            "uuid": Uuid::new_v4(),
            "image": "alpine:3",
            "startup": "true",
            "limits": {"memory_mb": 512, "cpu_percent": 0},
            "install": {"image": "alpine", "script": "echo hi"}
        }))
        .unwrap()
    }

    #[test]
    fn a_killed_installer_nobody_watched_was_interrupted() {
        assert!(matches!(exited(0, true), End::Done));
        assert!(matches!(exited(137, true), End::Interrupted));
        assert!(matches!(exited(137, false), End::Failed(_)));
        assert!(matches!(exited(1, true), End::Failed(_)));
    }

    #[test]
    fn installs_are_limited_but_never_below_what_they_need() {
        let node = Node::default();
        let spec = spec();
        let limits = install_limits(&spec.limits, &node);
        assert_eq!((limits.memory_mb, limits.cpu_percent), (2048, 0));
        let body = installer(
            &spec,
            spec.install.as_ref().unwrap(),
            [std::path::Path::new("/v"), std::path::Path::new("/s")],
            "imperium",
            &node,
            &Facts::default(),
        );
        assert_eq!(body.image.as_deref(), Some("alpine:latest"));
        assert_eq!(body.cmd.unwrap(), ["sh", "/mnt/install/install.sh"]);
        let host = body.host_config.unwrap();
        assert!(host.memory.is_some());
        assert_eq!(host.pids_limit, Some(node.pids_limit));
        assert!(host.log_config.is_some());
    }

    #[tokio::test]
    async fn an_install_that_can_not_run_is_saved_as_failed() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = Runtime::connect("/nowhere/docker.sock").unwrap();
        let manager = Manager::new(Store::open(dir.path()).unwrap(), runtime, None);
        let server = manager.create(spec()).await.unwrap();
        let mut state = server.watch_state();
        state
            .wait_for(|s| *s == ServerState::Offline)
            .await
            .unwrap();
        let record = manager.store.record(server.uuid).unwrap();
        assert_eq!(record.install, Install::Failed);
        assert!(record.install_error.unwrap().contains("Docker"));
        assert!(manager.abort_install(server.uuid).await.is_err());
        assert!(matches!(
            manager.reinstall(server.uuid).await,
            Err(Error::Unavailable(_))
        ));
    }
}
