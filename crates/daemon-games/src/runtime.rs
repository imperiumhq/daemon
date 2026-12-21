use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bollard::Docker;
use bollard::container::AttachContainerResults;
use bollard::models::{
    ContainerConfig, ContainerCreateBody, ContainerUpdateBody, HostConfig, HostConfigLogConfig,
    Mount, MountType, PortBinding as DockerPort,
};
use bollard::query_parameters::{
    AttachContainerOptionsBuilder, CreateContainerOptionsBuilder, CreateImageOptionsBuilder,
    KillContainerOptionsBuilder, LogsOptionsBuilder, RemoveContainerOptionsBuilder,
    StatsOptionsBuilder,
};
use futures_util::{Stream, StreamExt};

use crate::images::{self, Step};
use crate::limits::{self, Support, Unmet};
use crate::model::{Protocol, ServerSpec};
use crate::network::{self, Choice, Joined};
use crate::owner::{Engine, Identity};
use crate::settings::Node;
use crate::{Error, Result};

pub const VOLUME_MOUNT: &str = "/home/container";
pub const LABEL: &str = "com.imperiumpanel.server";
const ANSWER: Duration = Duration::from_secs(5);
const DROPPED: &[&str] = &[
    "SETPCAP",
    "MKNOD",
    "AUDIT_WRITE",
    "NET_RAW",
    "SYS_CHROOT",
    "SETFCAP",
    "NET_BIND_SERVICE",
];
const DROPPED_FROM_USERS: &[&str] = &["DAC_OVERRIDE", "FOWNER", "FSETID"];

#[derive(Clone)]
pub struct Runtime {
    inner: Arc<Inner>,
}

struct Inner {
    socket: String,
    node: Node,
    docker: RwLock<Option<Docker>>,
    facts: RwLock<Option<Facts>>,
    pulled: Mutex<HashMap<String, Instant>>,
    joined: Mutex<HashMap<String, Joined>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub engine: Engine,
    pub support: Support,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Running {
    pub running: bool,
    pub exit_code: Option<i64>,
    pub oom_killed: bool,
    pub started_ms: Option<u64>,
    pub made: Made,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Made {
    pub image: Option<String>,
    pub env: Vec<String>,
    pub memory: i64,
    pub memory_swap: i64,
    pub cpu_percent: u64,
}

impl Made {
    fn read(config: Option<ContainerConfig>, host: Option<HostConfig>) -> Self {
        let config = config.unwrap_or_default();
        let host = host.unwrap_or_default();
        let nano = host.nano_cpus.unwrap_or(0) / 10_000_000;
        let quota = host.cpu_quota.unwrap_or(0).max(0) * 100
            / host.cpu_period.filter(|p| *p > 0).unwrap_or(100_000);
        Made {
            image: config.image,
            env: config.env.unwrap_or_default(),
            memory: host.memory.unwrap_or(0),
            memory_swap: host.memory_swap.unwrap_or(0),
            cpu_percent: u64::try_from(nano.max(quota)).unwrap_or(0),
        }
    }
}

pub struct Plan<'a> {
    pub node: &'a Node,
    pub support: Support,
    pub identity: Option<Identity>,
    pub joined: Joined,
    pub mounts: Vec<Mount>,
}

fn read<T: Clone>(lock: &RwLock<Option<T>>) -> Option<T> {
    lock.read().unwrap_or_else(|p| p.into_inner()).clone()
}

fn write<T>(lock: &RwLock<Option<T>>, value: Option<T>) {
    *lock.write().unwrap_or_else(|p| p.into_inner()) = value;
}

impl Runtime {
    pub fn connect(socket: &str) -> Result<Self> {
        Ok(Self::with(socket, Node::default()))
    }

    pub fn with(socket: &str, node: Node) -> Self {
        Runtime {
            inner: Arc::new(Inner {
                socket: socket.to_string(),
                node,
                docker: RwLock::new(None),
                facts: RwLock::new(None),
                pulled: Mutex::default(),
                joined: Mutex::default(),
            }),
        }
    }

    pub fn node(&self) -> &Node {
        &self.inner.node
    }

    pub fn socket(&self) -> &str {
        &self.inner.socket
    }

    pub fn is_up(&self) -> bool {
        read(&self.inner.facts).is_some()
    }

    pub fn known(&self) -> Option<Facts> {
        read(&self.inner.facts)
    }

    fn open(&self) -> Result<Docker> {
        Docker::connect_with_unix(&self.inner.socket, 120, bollard::API_DEFAULT_VERSION)
            .map_err(runtime)
    }

    fn docker(&self) -> Result<Docker> {
        match read(&self.inner.docker) {
            Some(docker) => Ok(docker),
            None => self.open(),
        }
    }

    pub async fn ping(&self) -> Result<()> {
        let docker = self.docker()?;
        tokio::time::timeout(ANSWER, docker.ping())
            .await
            .map_err(|_| away("it takes too long to answer"))?
            .map(|_| ())
            .map_err(runtime)
    }

    pub async fn check(&self) -> Result<Facts> {
        if let Err(e) = self.ping().await {
            write(&self.inner.docker, None);
            write(&self.inner.facts, None);
            return Err(e);
        }
        if let Some(facts) = read(&self.inner.facts) {
            return Ok(facts);
        }
        let asked = tokio::time::timeout(ANSWER * 2, async {
            let docker = self.open()?.negotiate_version().await.map_err(runtime)?;
            let info = docker.info().await.map_err(runtime)?;
            Ok::<_, Error>((docker, info))
        });
        let (docker, info) = asked
            .await
            .map_err(|_| away("it takes too long to answer"))??;
        let facts = Facts {
            engine: Engine::read(&info, &self.inner.socket),
            support: Support::read(&info),
            version: info.server_version.unwrap_or_default(),
        };
        self.inner
            .joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        write(&self.inner.docker, Some(docker));
        write(&self.inner.facts, Some(facts.clone()));
        Ok(facts)
    }

    pub async fn ensure_image(
        &self,
        given: &str,
        mut tell: impl FnMut(Step) + Send,
    ) -> Result<String> {
        let image = images::parse(given);
        let docker = self.docker()?;
        let here = match docker
            .inspect_image(
                &image.name,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await
        {
            Ok(_) => true,
            Err(e) if is_404(&e) => false,
            Err(e) => return Err(runtime(e)),
        };
        if image.local_only {
            return match here {
                true => Ok(image.name),
                false => Err(Error::Runtime(format!(
                    "the image {} should already be on this node, but it isn't",
                    image.name
                ))),
            };
        }
        if here && (image.pinned || !self.stale(&image.name)) {
            return Ok(image.name);
        }
        match self.pull(&docker, &image.name, &mut tell).await {
            Ok(()) => {
                self.inner
                    .pulled
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(image.name.clone(), Instant::now());
                Ok(image.name)
            }
            Err(e @ Error::Unavailable(_)) => Err(e),
            Err(e) if here => {
                tracing::info!(image = %image.name, error = %e, "keeping the image that is here");
                tell(Step {
                    percent: None,
                    text: "couldn't check for a newer image, using the one on this node".into(),
                });
                self.inner
                    .pulled
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(image.name.clone(), Instant::now());
                Ok(image.name)
            }
            Err(e) => Err(e),
        }
    }

    fn stale(&self, image: &str) -> bool {
        let hours = self.inner.node.refresh_images_hours;
        hours > 0
            && self
                .inner
                .pulled
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(image)
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(hours.saturating_mul(3600)))
    }

    async fn pull(
        &self,
        docker: &Docker,
        image: &str,
        tell: &mut (impl FnMut(Step) + Send),
    ) -> Result<()> {
        let options = CreateImageOptionsBuilder::new().from_image(image).build();
        let login = images::login(image, &self.inner.node);
        let mut steps = docker.create_image(Some(options), None, login);
        let mut pull = images::Pull::new();
        loop {
            let next = tokio::time::timeout(images::STALLED, steps.next())
                .await
                .map_err(|_| {
                    Error::Runtime(format!(
                        "could not download the image {image}: {} went quiet",
                        images::registry(image)
                    ))
                })?;
            match next {
                None => return Ok(()),
                Some(Ok(info)) => {
                    if let Some(message) = info.error_detail.and_then(|e| e.message) {
                        return Err(Error::Runtime(images::explain(image, &message)));
                    }
                    let info = bollard::models::CreateImageInfo {
                        error_detail: None,
                        id: info.id,
                        status: info.status,
                        progress_detail: info.progress_detail,
                    };
                    if let Some(step) = pull.see(&info, Instant::now()) {
                        tell(step);
                    }
                }
                Some(Err(e)) => {
                    return Err(match runtime(e) {
                        Error::Unavailable(e) => Error::Unavailable(e),
                        e => Error::Runtime(images::explain(image, &e.to_string())),
                    });
                }
            }
        }
    }

    pub async fn join(&self, spec: &ServerSpec) -> Result<Joined> {
        let choice = network::choose(spec, &self.inner.node);
        let (name, outgoing, ours) = match choice {
            Choice::Host => {
                return Ok(Joined {
                    mode: "host".into(),
                    gateway: "127.0.0.1".into(),
                    ports: false,
                    note: None,
                });
            }
            Choice::Existing(name) => (name, None, false),
            Choice::Made { name, outgoing } => (name, outgoing, true),
        };
        let cached = self
            .inner
            .joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&name)
            .cloned();
        if let Some(joined) = cached {
            return Ok(joined);
        }
        let docker = self.docker()?;
        let joined = match self
            .network(&docker, &name, outgoing.as_deref(), ours)
            .await
        {
            Ok(gateway) => Joined {
                mode: name.clone(),
                gateway,
                ports: true,
                note: None,
            },
            Err(e @ Error::Unavailable(_)) => return Err(e),
            Err(e) if ours && outgoing.is_none() => {
                tracing::warn!(network = %name, error = %e, "using the default network");
                let gateway = self
                    .network(&docker, "bridge", None, false)
                    .await
                    .unwrap_or_else(|_| network::FALLBACK_GATEWAY.into());
                return Ok(Joined {
                    mode: "bridge".into(),
                    gateway,
                    ports: true,
                    note: Some(format!(
                        "the network {name} couldn't be made, so the default one is used: {e}"
                    )),
                });
            }
            Err(e) => {
                return Err(Error::Runtime(format!("can't use the network {name}: {e}")));
            }
        };
        self.inner
            .joined
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(name, joined.clone());
        Ok(joined)
    }

    async fn network(
        &self,
        docker: &Docker,
        name: &str,
        outgoing: Option<&str>,
        make: bool,
    ) -> Result<String> {
        let look = || {
            docker.inspect_network(
                name,
                None::<bollard::query_parameters::InspectNetworkOptions>,
            )
        };
        let found = match look().await {
            Ok(found) => found,
            Err(e) if is_404(&e) && make => {
                let node = &self.inner.node;
                let first = docker
                    .create_network(network::request(name, outgoing, node, false))
                    .await;
                if let Err(e) = first {
                    tracing::debug!(network = %name, error = %e, "making it without options");
                    match docker
                        .create_network(network::request(name, outgoing, node, true))
                        .await
                    {
                        Ok(_) => {}
                        Err(e) if status_of(&e) == Some(409) => {}
                        Err(e) => return Err(runtime(e)),
                    }
                }
                look().await.map_err(runtime)?
            }
            Err(e) => return Err(runtime(e)),
        };
        Ok(network::gateway(&found).unwrap_or_else(|| network::FALLBACK_GATEWAY.into()))
    }

    pub async fn create(&self, name: &str, body: ContainerCreateBody) -> Result<Vec<String>> {
        self.remove(name).await?;
        let options = CreateContainerOptionsBuilder::new().name(name).build();
        let made = self
            .docker()?
            .create_container(Some(options), body)
            .await
            .map_err(runtime)?;
        Ok(made.warnings)
    }

    pub async fn update(&self, name: &str, body: ContainerUpdateBody) -> Result<()> {
        self.docker()?
            .update_container(name, body)
            .await
            .map_err(runtime)
    }

    pub async fn recent(&self, name: &str, lines: usize) -> Result<Vec<u8>> {
        let options = LogsOptionsBuilder::new()
            .stdout(true)
            .stderr(true)
            .tail(&lines.to_string())
            .build();
        let docker = self.docker()?;
        let read = async {
            let mut chunks = std::pin::pin!(docker.logs(name, Some(options)));
            let mut out = Vec::new();
            while let Some(chunk) = chunks.next().await {
                out.extend_from_slice(&chunk.map_err(runtime)?.into_bytes());
            }
            Ok(out)
        };
        tokio::time::timeout(ANSWER * 2, read)
            .await
            .map_err(|_| away("it takes too long to answer"))?
    }

    pub async fn attach(&self, name: &str, logs: bool) -> Result<AttachContainerResults> {
        let options = AttachContainerOptionsBuilder::new()
            .stdin(true)
            .stdout(true)
            .stderr(true)
            .stream(true)
            .logs(logs)
            .build();
        self.docker()?
            .attach_container(name, Some(options))
            .await
            .map_err(runtime)
    }

    pub async fn start(&self, name: &str) -> Result<()> {
        self.docker()?
            .start_container(name, None)
            .await
            .map(|_| ())
            .map_err(runtime)
    }

    pub async fn signal(&self, name: &str, signal: &str) -> Result<()> {
        let options = KillContainerOptionsBuilder::new().signal(signal).build();
        match self.docker()?.kill_container(name, Some(options)).await {
            Ok(()) => Ok(()),
            Err(e) if not_running(&e) => Ok(()),
            Err(e) => Err(runtime(e)),
        }
    }

    pub async fn wait(&self, name: &str) -> Result<i64> {
        let docker = self.docker()?;
        let mut wait = std::pin::pin!(docker.wait_container(name, None));
        match wait.next().await {
            Some(Ok(done)) => Ok(done.status_code),
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => Ok(code),
            Some(Err(e)) => Err(runtime(e)),
            None => Err(away("the connection closed")),
        }
    }

    pub async fn inspect(&self, name: &str) -> Result<Option<Running>> {
        match self.docker()?.inspect_container(name, None).await {
            Ok(info) => {
                let state = info.state.unwrap_or_default();
                Ok(Some(Running {
                    running: state.running.unwrap_or(false),
                    exit_code: state.exit_code,
                    oom_killed: state.oom_killed.unwrap_or(false),
                    started_ms: state.started_at.as_deref().and_then(started),
                    made: Made::read(info.config, info.host_config),
                }))
            }
            Err(e) if is_404(&e) => Ok(None),
            Err(e) => Err(runtime(e)),
        }
    }

    pub async fn image_user(&self, image: &str) -> Result<String> {
        let found = self
            .docker()?
            .inspect_image(
                image,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await
            .map_err(runtime)?;
        Ok(found.config.and_then(|c| c.user).unwrap_or_default())
    }

    pub async fn remove(&self, name: &str) -> Result<()> {
        let options = RemoveContainerOptionsBuilder::new()
            .force(true)
            .v(true)
            .build();
        match self.docker()?.remove_container(name, Some(options)).await {
            Ok(()) => Ok(()),
            Err(e) if is_404(&e) => Ok(()),
            Err(e) => Err(runtime(e)),
        }
    }

    pub fn stats(
        &self,
        name: &str,
    ) -> Result<impl Stream<Item = Result<bollard::models::ContainerStatsResponse>> + use<>> {
        let options = StatsOptionsBuilder::new().stream(true).build();
        let samples = self.docker()?.stats(name, Some(options));
        Ok(samples.map(|s| s.map_err(runtime)))
    }
}

fn started(text: &str) -> Option<u64> {
    let at = time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .ok()?
        .unix_timestamp_nanos()
        / 1_000_000;
    u64::try_from(at).ok().filter(|ms| *ms > 0)
}

pub fn allowed_mounts(spec: &ServerSpec, node: &Node) -> (Vec<Mount>, Vec<Unmet>) {
    let mut mounts = Vec::new();
    let mut refused = Vec::new();
    for mount in &spec.mounts {
        match check_mount(mount, &node.allowed_mounts) {
            Ok(source) => mounts.push(Mount {
                target: Some(mount.target.trim_end_matches('/').to_string()),
                source: Some(source),
                typ: Some(MountType::BIND),
                read_only: Some(mount.read_only),
                ..Default::default()
            }),
            Err(why) => refused.push(Unmet::new(format!("mount {}", mount.target), why)),
        }
    }
    (mounts, refused)
}

fn check_mount(
    mount: &crate::model::Mount,
    allowed: &[std::path::PathBuf],
) -> std::result::Result<String, String> {
    let target = Path::new(&mount.target);
    let clean = daemon_capability::roots::normalize(target);
    let taken = ["/", "/proc", "/sys", "/dev", "/etc", VOLUME_MOUNT];
    if !target.is_absolute()
        || taken.iter().any(|t| clean == Path::new(t))
        || ["/proc", "/sys", "/dev"]
            .iter()
            .any(|t| clean.starts_with(t))
        || mount.target.contains("..")
    {
        return Err(format!("{} can't be mounted over", mount.target));
    }
    if !Path::new(&mount.source).is_absolute() {
        return Err(format!("{} isn't a full path", mount.source));
    }
    let real = std::fs::canonicalize(&mount.source)
        .map_err(|_| format!("{} doesn't exist on this node", mount.source))?;
    let ok = allowed
        .iter()
        .filter_map(|a| std::fs::canonicalize(a).ok())
        .any(|a| a != Path::new("/") && real.starts_with(a));
    if !ok {
        return Err(format!(
            "{} isn't in allowed_mounts in this node's games.toml",
            mount.source
        ));
    }
    Ok(real.to_string_lossy().into_owned())
}

pub fn log_config(node: &Node) -> HostConfigLogConfig {
    HostConfigLogConfig {
        typ: Some("json-file".into()),
        config: Some(HashMap::from([
            ("max-size".to_string(), format!("{}m", node.log_mb.max(1))),
            ("max-file".to_string(), "1".to_string()),
        ])),
    }
}

pub fn server_container(spec: &ServerSpec, volume: &Path, plan: Plan<'_>) -> ContainerCreateBody {
    let mut exposed = Vec::new();
    let mut bindings: HashMap<String, Option<Vec<DockerPort>>> = HashMap::new();
    for port in spec.ports.iter().filter(|_| plan.joined.ports) {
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

    let egg = spec.egg.as_ref();
    let cmd = match egg {
        Some(_) => None,
        None => Some(vec!["/bin/sh".into(), "-c".into(), spec.rendered_startup()]),
    };

    let node = plan.node;
    let mut host = HostConfig {
        binds: Some(vec![format!("{}:{VOLUME_MOUNT}:z", volume.display())]),
        mounts: (!plan.mounts.is_empty()).then_some(plan.mounts),
        port_bindings: (!bindings.is_empty()).then_some(bindings),
        network_mode: Some(plan.joined.mode),
        dns: (!node.dns.is_empty()).then(|| node.dns.clone()),
        log_config: Some(log_config(node)),
        init: Some(true),
        ..Default::default()
    };
    if egg.is_some() {
        let root = plan.identity.as_ref().is_none_or(|i| i.root);
        let more: &[&str] = if root { &[] } else { DROPPED_FROM_USERS };
        host.cap_drop = Some(
            DROPPED
                .iter()
                .filter(|cap| !root || **cap != "NET_BIND_SERVICE")
                .chain(more)
                .map(|cap| cap.to_string())
                .collect(),
        );
        host.security_opt = Some(vec!["no-new-privileges".into()]);
        host.readonly_rootfs = Some(node.read_only_root);
        host.tmpfs = Some(HashMap::from([(
            "/tmp".to_string(),
            format!("rw,exec,nosuid,size={}M", node.tmp_mb.max(1)),
        )]));
    }
    limits::resources(&spec.limits, node, plan.support).onto(&mut host);

    ContainerCreateBody {
        image: Some(crate::images::parse(&spec.image).name),
        cmd,
        env: Some(spec.environment()),
        working_dir: Some(VOLUME_MOUNT.into()),
        hostname: egg
            .filter(|_| plan.joined.ports)
            .map(|_| spec.uuid.to_string()),
        user: plan.identity.map(|i| i.container),
        tty: Some(egg.is_some()),
        open_stdin: Some(true),
        attach_stdin: Some(true),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        stdin_once: Some(false),
        exposed_ports: (!exposed.is_empty()).then_some(exposed),
        labels: Some(HashMap::from([(LABEL.to_string(), spec.uuid.to_string())])),
        host_config: Some(host),
        ..Default::default()
    }
}

fn away(why: &str) -> Error {
    Error::Unavailable(format!("Docker is not answering on this node: {why}"))
}

fn status_of(e: &bollard::errors::Error) -> Option<u16> {
    match e {
        bollard::errors::Error::DockerResponseServerError { status_code, .. } => Some(*status_code),
        _ => None,
    }
}

fn runtime(e: bollard::errors::Error) -> Error {
    use bollard::errors::Error as Docker;
    match e {
        Docker::SocketNotFoundError(path) => away(&format!("{path} is missing")),
        Docker::RequestTimeoutError => away("it takes too long to answer"),
        e @ (Docker::IOError { .. }
        | Docker::HyperResponseError { .. }
        | Docker::HyperLegacyError { .. }
        | Docker::HttpClientError { .. }) => away(&e.to_string()),
        Docker::DockerResponseServerError { message, .. } => explain(&message),
        e => explain(&e.to_string()),
    }
}

fn explain(message: &str) -> Error {
    let lower = message.to_ascii_lowercase();
    if lower.contains("no space left on device") {
        return Error::Full("this node's disk is full".into());
    }
    if lower.contains("port is already allocated") || lower.contains("address already in use") {
        return Error::Runtime(format!(
            "one of the server's ports is already used by something else on this node: {message}"
        ));
    }
    if lower.contains("cannot assign requested address") {
        return Error::Runtime(format!(
            "one of the server's addresses isn't on this node: {message}"
        ));
    }
    if lower.contains("requested cpus are not available") {
        return Error::Runtime(format!(
            "the CPU threads picked for this server aren't on this node: {message}"
        ));
    }
    Error::Runtime(message.to_string())
}

fn is_404(e: &bollard::errors::Error) -> bool {
    status_of(e) == Some(404)
}

fn not_running(e: &bollard::errors::Error) -> bool {
    matches!(status_of(e), Some(404 | 409))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(node: &Node) -> Plan<'_> {
        Plan {
            node,
            support: Support::default(),
            identity: None,
            joined: Joined {
                mode: "imperium".into(),
                gateway: "172.18.0.1".into(),
                ports: true,
                note: None,
            },
            mounts: Vec::new(),
        }
    }

    fn spec(extra: serde_json::Value) -> ServerSpec {
        let mut base = serde_json::json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11",
            "image": "alpine:3",
            "startup": "true",
        });
        for (k, v) in extra.as_object().unwrap() {
            base[k] = v.clone();
        }
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn maps_ports_limits_and_the_volume() {
        let spec = spec(serde_json::json!({
            "startup": "./run --port {{SERVER_PORT}}",
            "limits": {"memory_mb": 512, "cpu_percent": 150},
            "ports": [
                {"ip": "127.0.0.1", "port": 25565},
                {"ip": "127.0.0.1", "port": 19132, "container_port": 19133, "protocol": "both"}
            ]
        }));
        let node = Node::default();
        let body = server_container(&spec, Path::new("/srv/games/x"), plan(&node));
        let host = body.host_config.unwrap();

        assert_eq!(host.binds.unwrap(), vec!["/srv/games/x:/home/container:z"]);
        assert_eq!(host.memory, Some(588 * 1024 * 1024));
        assert_eq!(host.cpu_quota, Some(150_000));
        assert_eq!(host.nano_cpus, None);
        assert_eq!(host.pids_limit, Some(2048));
        assert_eq!(host.network_mode.as_deref(), Some("imperium"));
        assert_eq!(host.log_config.unwrap().config.unwrap()["max-size"], "5m");
        assert_eq!(host.readonly_rootfs, None);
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
        assert_eq!(body.user, None);
    }

    #[test]
    fn no_limits_means_none_are_set() {
        let node = Node::default();
        let host = server_container(&spec(serde_json::json!({})), Path::new("/v"), plan(&node))
            .host_config
            .unwrap();
        assert_eq!(host.memory, None);
        assert_eq!(host.cpu_quota, None);
        assert!(host.port_bindings.is_none());
    }

    #[test]
    fn egg_servers_run_as_their_user_and_locked_down() {
        let node = Node::default();
        let spec = spec(serde_json::json!({"egg": {"name": "Paper"}}));
        let mut plan = plan(&node);
        plan.identity = Some(Identity {
            container: "988:988".into(),
            host: Some((988, 988)),
            root: false,
        });
        let body = server_container(&spec, Path::new("/v"), plan);
        assert_eq!(body.user.as_deref(), Some("988:988"));
        assert_eq!(body.cmd, None);
        let host = body.host_config.unwrap();
        assert_eq!(host.readonly_rootfs, Some(true));
        assert!(host.tmpfs.unwrap()["/tmp"].contains("size=100M"));
        assert_eq!(host.security_opt.unwrap(), ["no-new-privileges"]);
        let dropped = host.cap_drop.unwrap();
        assert!(dropped.contains(&"DAC_OVERRIDE".to_string()));
        assert!(dropped.contains(&"NET_RAW".to_string()));
    }

    #[test]
    fn root_in_a_rootless_container_can_still_reach_every_file() {
        let node = Node::default();
        let spec = spec(serde_json::json!({"egg": {"name": "Paper"}}));
        let mut plan = plan(&node);
        plan.identity = Some(Identity {
            container: "0:0".into(),
            host: None,
            root: true,
        });
        let body = server_container(&spec, Path::new("/v"), plan);
        let dropped = body.host_config.unwrap().cap_drop.unwrap();
        assert!(!dropped.contains(&"DAC_OVERRIDE".to_string()));
        assert!(dropped.contains(&"MKNOD".to_string()));
    }

    #[test]
    fn only_listed_folders_are_mounted() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(base.join("shared/maps")).unwrap();
        std::fs::create_dir_all(base.join("private")).unwrap();
        std::os::unix::fs::symlink(base.join("private"), base.join("shared/out")).unwrap();
        let node = Node {
            allowed_mounts: vec![base.join("shared")],
            ..Node::default()
        };
        let mount = |source: &str, target: &str| serde_json::json!({"source": base.join(source), "target": target, "read_only": true});
        let spec = spec(serde_json::json!({"mounts": [
            mount("shared/maps", "/home/container/maps"),
            mount("private", "/private"),
            mount("shared/out", "/out"),
            mount("shared/none", "/none"),
            mount("shared/maps", "/home/container"),
            mount("shared/maps", "/proc/x"),
            mount("shared/maps", "relative"),
        ]}));
        let (mounts, refused) = allowed_mounts(&spec, &node);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].target.as_deref(), Some("/home/container/maps"));
        assert_eq!(mounts[0].read_only, Some(true));
        assert_eq!(refused.len(), 6);
        assert!(refused[0].reason.contains("allowed_mounts"));
        let (none, all) = allowed_mounts(&spec, &Node::default());
        assert!(none.is_empty());
        assert_eq!(all.len(), 7);
    }

    #[test]
    fn docker_errors_are_told_apart() {
        assert!(matches!(
            runtime(bollard::errors::Error::SocketNotFoundError("/x".into())),
            Error::Unavailable(_)
        ));
        assert!(matches!(
            explain("mkdir: no space left on device"),
            Error::Full(_)
        ));
        let port = explain("Bind for 0.0.0.0:25565 failed: port is already allocated");
        assert!(port.to_string().contains("already used"));
    }

    #[tokio::test]
    async fn a_missing_docker_is_an_answer_and_not_a_wait() {
        let runtime = Runtime::connect("/nowhere/docker.sock").unwrap();
        assert!(!runtime.is_up());
        let asked = Instant::now();
        assert!(matches!(runtime.check().await, Err(Error::Unavailable(_))));
        assert!(matches!(
            runtime.ensure_image("alpine", |_| {}).await,
            Err(Error::Unavailable(_))
        ));
        assert!(asked.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn start_times_are_read_from_docker() {
        assert_eq!(started("2026-01-01T00:00:00.5Z"), Some(1_767_225_600_500));
        assert_eq!(started("0001-01-01T00:00:00Z"), None);
    }
}
