use std::collections::HashMap;
use std::path::Path;

use bollard::Docker;
use bollard::container::AttachContainerResults;
use bollard::models::{ContainerCreateBody, HostConfig, PortBinding as DockerPort};
use bollard::query_parameters::{
    AttachContainerOptionsBuilder, CreateContainerOptionsBuilder, CreateImageOptionsBuilder,
    KillContainerOptionsBuilder, RemoveContainerOptionsBuilder, StatsOptionsBuilder,
};
use futures_util::{Stream, StreamExt};

use crate::model::{Protocol, ServerSpec};
use crate::{Error, Result};

pub const VOLUME_MOUNT: &str = "/home/container";
pub const LABEL: &str = "com.imperiumpanel.server";

#[derive(Clone)]
pub struct Runtime {
    docker: Docker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Running {
    pub running: bool,
    pub exit_code: Option<i64>,
    pub oom_killed: bool,
}

impl Runtime {
    pub fn connect(socket: &str) -> Result<Self> {
        let docker =
            Docker::connect_with_unix(socket, 120, bollard::API_DEFAULT_VERSION).map_err(|e| {
                Error::Runtime(format!(
                    "can't reach the container runtime at {socket}: {e}"
                ))
            })?;
        Ok(Runtime { docker })
    }

    pub async fn negotiate(self) -> Result<Self> {
        let docker = self.docker.negotiate_version().await.map_err(runtime)?;
        Ok(Runtime { docker })
    }

    pub async fn ping(&self) -> Result<()> {
        self.docker.ping().await.map(|_| ()).map_err(runtime)
    }

    pub async fn ensure_image(&self, image: &str) -> Result<()> {
        if self
            .docker
            .inspect_image(
                image,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await
            .is_ok()
        {
            return Ok(());
        }
        let options = CreateImageOptionsBuilder::new().from_image(image).build();
        let mut pull = self.docker.create_image(Some(options), None, None);
        while let Some(step) = pull.next().await {
            step.map_err(|e| Error::Runtime(format!("could not pull {image}: {e}")))?;
        }
        Ok(())
    }

    pub async fn recreate(&self, spec: &ServerSpec, volume: &Path) -> Result<String> {
        let name = spec.container_name();
        self.remove(&name).await?;
        let options = CreateContainerOptionsBuilder::new().name(&name).build();
        self.docker
            .create_container(Some(options), server_container(spec, volume))
            .await
            .map_err(runtime)?;
        Ok(name)
    }

    pub async fn create(&self, name: &str, body: ContainerCreateBody) -> Result<()> {
        self.remove(name).await?;
        let options = CreateContainerOptionsBuilder::new().name(name).build();
        self.docker
            .create_container(Some(options), body)
            .await
            .map_err(runtime)?;
        Ok(())
    }

    pub async fn attach(&self, name: &str, logs: bool) -> Result<AttachContainerResults> {
        let options = AttachContainerOptionsBuilder::new()
            .stdin(true)
            .stdout(true)
            .stderr(true)
            .stream(true)
            .logs(logs)
            .build();
        self.docker
            .attach_container(name, Some(options))
            .await
            .map_err(runtime)
    }

    pub async fn start(&self, name: &str) -> Result<()> {
        self.docker
            .start_container(name, None)
            .await
            .map(|_| ())
            .map_err(runtime)
    }

    pub async fn signal(&self, name: &str, signal: &str) -> Result<()> {
        let options = KillContainerOptionsBuilder::new().signal(signal).build();
        match self.docker.kill_container(name, Some(options)).await {
            Ok(()) => Ok(()),
            Err(e) if not_running(&e) => Ok(()),
            Err(e) => Err(runtime(e)),
        }
    }

    pub async fn wait(&self, name: &str) -> Result<i64> {
        let mut wait = self.docker.wait_container(name, None);
        match wait.next().await {
            Some(Ok(done)) => Ok(done.status_code),
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => Ok(code),
            Some(Err(e)) => Err(runtime(e)),
            None => Ok(0),
        }
    }

    pub async fn inspect(&self, name: &str) -> Result<Option<Running>> {
        match self.docker.inspect_container(name, None).await {
            Ok(info) => {
                let state = info.state.unwrap_or_default();
                Ok(Some(Running {
                    running: state.running.unwrap_or(false),
                    exit_code: state.exit_code,
                    oom_killed: state.oom_killed.unwrap_or(false),
                }))
            }
            Err(e) if is_404(&e) => Ok(None),
            Err(e) => Err(runtime(e)),
        }
    }

    pub async fn remove(&self, name: &str) -> Result<()> {
        let options = RemoveContainerOptionsBuilder::new()
            .force(true)
            .v(true)
            .build();
        match self.docker.remove_container(name, Some(options)).await {
            Ok(()) => Ok(()),
            Err(e) if is_404(&e) => Ok(()),
            Err(e) => Err(runtime(e)),
        }
    }

    pub fn stats(
        &self,
        name: &str,
    ) -> impl Stream<
        Item = std::result::Result<bollard::models::ContainerStatsResponse, bollard::errors::Error>,
    > {
        let options = StatsOptionsBuilder::new().stream(true).build();
        self.docker.stats(name, Some(options))
    }
}

pub fn server_container(spec: &ServerSpec, volume: &Path) -> ContainerCreateBody {
    let mut exposed = Vec::new();
    let mut bindings: HashMap<String, Option<Vec<DockerPort>>> = HashMap::new();
    for port in &spec.ports {
        let inside = port.container_port.unwrap_or(port.port);
        let protocols: &[&str] = match port.protocol {
            Protocol::Tcp => &["tcp"],
            Protocol::Udp => &["udp"],
            Protocol::Both => &["tcp", "udp"],
        };
        for proto in protocols {
            let key = format!("{inside}/{proto}");
            exposed.push(key.clone());
            bindings
                .entry(key)
                .or_insert_with(|| Some(Vec::new()))
                .get_or_insert_with(Vec::new)
                .push(DockerPort {
                    host_ip: Some(port.ip.clone()),
                    host_port: Some(port.port.to_string()),
                });
        }
    }

    let memory = (spec.limits.memory_mb > 0).then(|| (spec.limits.memory_mb * 1024 * 1024) as i64);
    let nano_cpus =
        (spec.limits.cpu_percent > 0).then(|| (spec.limits.cpu_percent * 10_000_000) as i64);

    let egg = spec.egg.as_ref();
    let cmd = match egg {
        Some(_) => None,
        None => Some(vec!["/bin/sh".into(), "-c".into(), spec.rendered_startup()]),
    };

    ContainerCreateBody {
        image: Some(spec.image.clone()),
        cmd,
        env: Some(spec.environment()),
        working_dir: Some(VOLUME_MOUNT.into()),
        hostname: egg.map(|_| spec.uuid.to_string()),
        user: egg.and_then(|e| e.user.clone()),
        tty: Some(egg.is_some()),
        open_stdin: Some(true),
        attach_stdin: Some(true),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        stdin_once: Some(false),
        exposed_ports: (!exposed.is_empty()).then_some(exposed),
        labels: Some(HashMap::from([(LABEL.to_string(), spec.uuid.to_string())])),
        host_config: Some(HostConfig {
            binds: Some(vec![format!("{}:{VOLUME_MOUNT}:z", volume.display())]),
            port_bindings: (!bindings.is_empty()).then_some(bindings),
            memory,
            memory_swap: memory,
            nano_cpus,
            init: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn runtime(e: bollard::errors::Error) -> Error {
    Error::Runtime(e.to_string())
}

fn is_404(e: &bollard::errors::Error) -> bool {
    matches!(
        e,
        bollard::errors::Error::DockerResponseServerError {
            status_code: 404,
            ..
        }
    )
}

fn not_running(e: &bollard::errors::Error) -> bool {
    matches!(
        e,
        bollard::errors::Error::DockerResponseServerError {
            status_code: 404 | 409,
            ..
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_ports_limits_and_the_volume() {
        let spec: ServerSpec = serde_json::from_value(serde_json::json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11",
            "image": "alpine:3",
            "startup": "./run --port {{SERVER_PORT}}",
            "limits": {"memory_mb": 512, "cpu_percent": 150},
            "ports": [
                {"ip": "127.0.0.1", "port": 25565},
                {"ip": "127.0.0.1", "port": 19132, "container_port": 19133, "protocol": "both"}
            ]
        }))
        .unwrap();
        let body = server_container(&spec, Path::new("/srv/games/x"));
        let host = body.host_config.unwrap();

        assert_eq!(host.binds.unwrap(), vec!["/srv/games/x:/home/container:z"]);
        assert_eq!(host.memory, Some(512 * 1024 * 1024));
        assert_eq!(host.nano_cpus, Some(1_500_000_000));
        let ports = host.port_bindings.unwrap();
        assert_eq!(ports.len(), 3);
        let udp = ports["19133/udp"].as_ref().unwrap();
        assert_eq!(udp[0].host_port.as_deref(), Some("19132"));
        assert_eq!(udp[0].host_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(
            body.cmd.unwrap(),
            vec!["/bin/sh", "-c", "./run --port 25565"]
        );
        assert_eq!(body.open_stdin, Some(true));
    }

    #[test]
    fn no_limits_means_none_are_set() {
        let spec: ServerSpec = serde_json::from_value(serde_json::json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11",
            "image": "alpine:3",
            "startup": "true",
        }))
        .unwrap();
        let host = server_container(&spec, Path::new("/v"))
            .host_config
            .unwrap();
        assert_eq!(host.memory, None);
        assert_eq!(host.nano_cpus, None);
        assert!(host.port_bindings.is_none());
    }
}
