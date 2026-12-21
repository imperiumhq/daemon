use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServerSpec {
    pub uuid: Uuid,
    #[serde(default)]
    pub name: String,
    pub image: String,
    pub startup: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub ports: Vec<PortBinding>,
    #[serde(default)]
    pub stop: StopSpec,
    #[serde(default)]
    pub install: Option<InstallSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egg: Option<EggRuntime>,
    #[serde(default)]
    pub crash: CrashSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<Mount>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkSpec>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "known_query"
    )]
    pub query: Option<QuerySpec>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuerySpec {
    pub protocol: crate::query::Protocol,
    pub port: u16,
}

fn known_query<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Option<QuerySpec>, D::Error> {
    let value = serde_json::Value::deserialize(from)?;
    Ok(serde_json::from_value(value).ok())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Mount {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkSpec {
    #[serde(default)]
    pub force_outgoing_ip: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrashSpec {
    #[serde(default = "yes")]
    pub restart: bool,
    #[serde(default = "yes")]
    pub clean_exit_is_crash: bool,
}

impl Default for CrashSpec {
    fn default() -> Self {
        CrashSpec {
            restart: true,
            clean_exit_is_crash: true,
        }
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct EggRuntime {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub done: Vec<String>,
    #[serde(default)]
    pub strip_ansi: bool,
    #[serde(default)]
    pub config_files: serde_json::Value,
    #[serde(default)]
    pub file_denylist: Vec<String>,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub user: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Limits {
    #[serde(default)]
    pub memory_mb: u64,
    #[serde(default)]
    pub cpu_percent: u64,
    #[serde(default)]
    pub disk_mb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_mb: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_weight: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom_killer: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids: Option<i64>,
}

impl Limits {
    pub fn disk_bytes(&self) -> u64 {
        self.disk_mb.saturating_mul(1024 * 1024)
    }

    pub fn cpuset(&self) -> Option<String> {
        self.threads
            .as_deref()
            .map(|t| t.split_whitespace().collect::<String>())
            .filter(|t| !t.is_empty())
    }

    pub fn weight(&self) -> Option<u16> {
        self.io_weight.filter(|w| *w > 0)
    }

    fn validate(&self) -> Result<(), String> {
        if self.weight().is_some_and(|w| !(10..=1000).contains(&w)) {
            return Err("the IO weight goes from 10 to 1000".into());
        }
        if self.swap_mb.is_some_and(|s| s < -1) {
            return Err("swap is -1 for no limit, 0 for none, or a size".into());
        }
        if self.cpuset().is_some_and(|t| !cpu_list(&t)) {
            return Err("CPU threads look like 0-3 or 0,2,5".into());
        }
        Ok(())
    }
}

fn cpu_list(list: &str) -> bool {
    list.split(',').all(|part| match part.split_once('-') {
        Some((from, to)) => match (from.parse::<u16>(), to.parse::<u16>()) {
            (Ok(from), Ok(to)) => from <= to,
            _ => false,
        },
        None => part.parse::<u16>().is_ok(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortBinding {
    #[serde(default = "default_host_ip")]
    pub ip: String,
    pub port: u16,
    #[serde(default)]
    pub container_port: Option<u16>,
    #[serde(default)]
    pub protocol: Protocol,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
    Both,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum StopMethod {
    Command(String),
    Signal(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopSpec {
    #[serde(default = "default_stop")]
    pub method: StopMethod,
    #[serde(default = "default_stop_timeout")]
    pub timeout_secs: u64,
}

impl Default for StopSpec {
    fn default() -> Self {
        StopSpec {
            method: default_stop(),
            timeout_secs: default_stop_timeout(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallSpec {
    pub image: String,
    #[serde(default = "default_entrypoint")]
    pub entrypoint: String,
    pub script: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum ServerState {
    Offline,
    Installing,
    Starting,
    Running,
    Stopping,
    Crashed,
}

impl ServerState {
    pub fn is_up(self) -> bool {
        matches!(
            self,
            ServerState::Starting | ServerState::Running | ServerState::Stopping
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ready,
    NodeStarting,
    DockerDown,
    Installing,
    InstallFailed,
    InstallInterrupted,
    Suspended,
    Moving,
    Restoring,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Install {
    #[default]
    Unknown,
    Running,
    Done,
    Failed,
    Interrupted,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PowerAction {
    Start,
    Stop,
    Restart,
    Kill,
}

impl ServerSpec {
    pub fn validate(&self) -> Result<(), String> {
        if self.image.trim().is_empty() {
            return Err("image is required".into());
        }
        if self.startup.trim().is_empty() {
            return Err("startup is required".into());
        }
        if self.uuid.is_nil() {
            return Err("uuid is required".into());
        }
        for key in self.env.keys() {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(format!("bad environment variable name {key:?}"));
            }
        }
        for port in &self.ports {
            if port.port == 0 {
                return Err("port 0 can't be bound".into());
            }
            if port.ip.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("bad bind address {:?}", port.ip));
            }
        }
        self.limits.validate()
    }

    pub fn container_name(&self) -> String {
        container_name(self.uuid)
    }

    pub fn variables(&self) -> BTreeMap<String, String> {
        let mut vars = self.env.clone();
        if self.limits.memory_mb > 0 {
            vars.insert("SERVER_MEMORY".into(), self.limits.memory_mb.to_string());
        } else {
            vars.entry("SERVER_MEMORY".into())
                .or_insert_with(|| "0".into());
        }
        if let Some(first) = self.ports.first() {
            vars.entry("SERVER_IP".into())
                .or_insert_with(|| first.ip.clone());
            vars.entry("SERVER_PORT".into())
                .or_insert_with(|| first.port.to_string());
        }
        vars
    }

    pub fn rendered_startup(&self) -> String {
        render(&self.startup, &self.variables())
    }

    pub fn has_own_user(&self) -> bool {
        self.egg
            .as_ref()
            .and_then(|egg| egg.user.as_deref())
            .is_some_and(|user| !user.trim().is_empty())
    }

    pub fn environment(&self) -> Vec<String> {
        let mut vars = self.variables();
        vars.insert("STARTUP".into(), self.rendered_startup());
        vars.entry("TZ".into()).or_insert_with(|| "UTC".into());
        vars.entry("P_SERVER_UUID".into())
            .or_insert_with(|| self.uuid.to_string());
        vars.entry("P_SERVER_LOCATION".into())
            .or_insert_with(|| "imperium".into());
        vars.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
    }
}

pub fn container_name(uuid: Uuid) -> String {
    format!("imperium-{uuid}")
}

pub fn render(template: &str, env: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str(&rest[open..]);
            return out;
        };
        let key = after[..close].trim();
        let key = key
            .strip_prefix("env.")
            .or_else(|| key.strip_prefix("server.build.env."))
            .unwrap_or(key);
        match env.get(key) {
            Some(value) => out.push_str(value),
            None => out.push_str(&rest[open..open + 2 + close + 2]),
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

fn default_host_ip() -> String {
    "0.0.0.0".into()
}

fn default_stop() -> StopMethod {
    StopMethod::Signal("SIGTERM".into())
}

fn default_stop_timeout() -> u64 {
    30
}

fn default_entrypoint() -> String {
    "sh".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ServerSpec {
        serde_json::from_value(serde_json::json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11",
            "image": "eclipse-temurin:21-jre",
            "startup": "java -Xmx{{SERVER_MEMORY}}M -jar {{env.SERVER_JARFILE}}",
            "env": {"SERVER_JARFILE": "server.jar", "SERVER_MEMORY": "1024"},
            "ports": [{"port": 25565}]
        }))
        .unwrap()
    }

    #[test]
    fn a_query_this_node_does_not_know_is_left_out() {
        let read = |query: serde_json::Value| {
            let spec: ServerSpec = serde_json::from_value(serde_json::json!({
                "uuid": Uuid::new_v4(), "image": "a", "startup": "x", "query": query
            }))
            .unwrap();
            spec.query
        };
        let known = read(serde_json::json!({"protocol": "source", "port": 27016}));
        assert_eq!(
            known,
            Some(QuerySpec {
                protocol: crate::query::Protocol::Source,
                port: 27016
            })
        );
        assert_eq!(read(serde_json::Value::Null), None);
        assert_eq!(
            read(serde_json::json!({"protocol": "telepathy", "port": 1})),
            None
        );
    }

    #[test]
    fn fills_defaults_from_a_small_request() {
        let spec = spec();
        assert_eq!(spec.ports[0].ip, "0.0.0.0");
        assert_eq!(spec.ports[0].protocol, Protocol::Tcp);
        assert_eq!(spec.stop.method, StopMethod::Signal("SIGTERM".into()));
        assert_eq!(spec.stop.timeout_secs, 30);
        assert!(spec.validate().is_ok());
    }

    #[test]
    fn renders_startup_variables() {
        assert_eq!(spec().rendered_startup(), "java -Xmx1024M -jar server.jar");
        let env = BTreeMap::from([("A".to_string(), "1".to_string())]);
        assert_eq!(render("x {{A}} {{B}} {{", &env), "x 1 {{B}} {{");
    }

    #[test]
    fn sets_the_pterodactyl_environment() {
        let env = spec().environment();
        assert!(env.contains(&"TZ=UTC".to_string()));
        assert!(env.contains(&"P_SERVER_UUID=6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11".to_string()));
        assert!(env.contains(&"SERVER_PORT=25565".to_string()));
        assert!(env.contains(&"STARTUP=java -Xmx1024M -jar server.jar".to_string()));
    }

    #[test]
    fn refuses_bad_specs() {
        let mut bad = spec();
        bad.image = " ".into();
        assert!(bad.validate().is_err());

        let mut bad = spec();
        bad.env.insert("A=B".into(), "x".into());
        assert!(bad.validate().is_err());

        let mut bad = spec();
        bad.ports[0].ip = "nowhere".into();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn stop_command_round_trips() {
        let stop: StopSpec = serde_json::from_value(
            serde_json::json!({"method": {"type": "command", "value": "stop"}}),
        )
        .unwrap();
        assert_eq!(stop.method, StopMethod::Command("stop".into()));
        assert_eq!(stop.timeout_secs, 30);
    }

    #[test]
    fn a_spec_from_an_older_panel_leaves_the_new_fields_empty() {
        let spec = spec();
        assert!(!spec.suspended);
        assert!(spec.mounts.is_empty());
        assert_eq!(spec.limits.swap_mb, None);
        assert_eq!(spec.limits.oom_killer, None);
        let sent = serde_json::to_value(&spec).unwrap();
        for key in ["suspended", "mounts", "network"] {
            assert!(sent.get(key).is_none(), "{key}");
        }
    }

    #[test]
    fn reads_and_checks_the_new_limits() {
        let mut spec = spec();
        spec.limits = serde_json::from_value(serde_json::json!({
            "memory_mb": 1024, "swap_mb": -1, "io_weight": 500,
            "threads": "0-1, 3", "oom_killer": false, "pids": 256
        }))
        .unwrap();
        assert!(spec.validate().is_ok());
        assert_eq!(spec.limits.cpuset().as_deref(), Some("0-1,3"));
        spec.limits.threads = Some(String::new());
        assert_eq!(spec.limits.cpuset(), None);
        assert!(spec.validate().is_ok());
        for bad in ["3-1", "a", "0,,1", "1-"] {
            spec.limits.threads = Some(bad.into());
            assert!(spec.validate().is_err(), "{bad}");
        }
        spec.limits.threads = None;
        spec.limits.io_weight = Some(5);
        assert!(spec.validate().is_err());
        spec.limits.io_weight = Some(0);
        assert!(spec.validate().is_ok());
        spec.limits.swap_mb = Some(-2);
        assert!(spec.validate().is_err());
    }

    #[test]
    fn no_memory_limit_still_fills_the_placeholder() {
        let mut spec = spec();
        spec.env.remove("SERVER_MEMORY");
        assert_eq!(spec.rendered_startup(), "java -Xmx0M -jar server.jar");
    }

    #[test]
    fn exposes_memory_and_port_to_the_container() {
        let env = spec().environment();
        assert!(env.contains(&"SERVER_PORT=25565".to_string()));
        assert!(env.contains(&"SERVER_MEMORY=1024".to_string()));

        let mut limited = spec();
        limited.limits.memory_mb = 2048;
        assert_eq!(limited.rendered_startup(), "java -Xmx2048M -jar server.jar");
        assert!(env.iter().any(|e| e.starts_with("STARTUP=java")));
    }
}
