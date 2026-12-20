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
        Ok(())
    }

    pub fn container_name(&self) -> String {
        container_name(self.uuid)
    }

    pub fn variables(&self) -> BTreeMap<String, String> {
        let mut vars = self.env.clone();
        if self.limits.memory_mb > 0 {
            vars.insert("SERVER_MEMORY".into(), self.limits.memory_mb.to_string());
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
