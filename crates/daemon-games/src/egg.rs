use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::model::{
    EggRuntime, InstallSpec, Limits, PortBinding, ServerSpec, StopMethod, StopSpec,
};
use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Egg {
    pub name: String,
    pub author: String,
    pub description: String,
    pub images: BTreeMap<String, String>,
    pub default_image: String,
    pub startup: String,
    pub stop: StopMethod,
    pub done: Vec<String>,
    pub strip_ansi: bool,
    pub config_files: Value,
    pub logs: Value,
    pub file_denylist: Vec<String>,
    pub features: Vec<String>,
    pub install: Option<InstallSpec>,
    pub variables: Vec<Variable>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Variable {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub env_variable: String,
    #[serde(default, deserialize_with = "stringish")]
    pub default_value: String,
    #[serde(default = "yes", deserialize_with = "boolish")]
    pub user_viewable: bool,
    #[serde(default = "yes", deserialize_with = "boolish")]
    pub user_editable: bool,
    #[serde(default, deserialize_with = "ruleish")]
    pub rules: String,
}

impl Egg {
    pub fn parse(json: &str) -> Result<Egg> {
        let raw: Value = serde_json::from_str(json)?;
        let version = raw
            .pointer("/meta/version")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !matches!(version, "PTDL_v1" | "PTDL_v2") && !version.starts_with("PLCN_") {
            return Err(Error::Invalid(format!(
                "not a Pterodactyl or Pelican egg (meta.version is {version:?})"
            )));
        }
        let text = |key: &str| {
            raw.get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };

        let mut images = BTreeMap::new();
        if let Some(map) = raw.get("docker_images").and_then(Value::as_object) {
            for (label, image) in map {
                if let Some(image) = image.as_str() {
                    images.insert(label.clone(), image.to_string());
                }
            }
        }
        if let Some(list) = raw.get("images").and_then(Value::as_array) {
            for image in list.iter().filter_map(Value::as_str) {
                images.insert(image.to_string(), image.to_string());
            }
        }
        if let Some(image) = raw.get("image").and_then(Value::as_str) {
            images.insert(image.to_string(), image.to_string());
        }
        if images.is_empty() {
            return Err(Error::Invalid("the egg has no docker images".into()));
        }

        let config = raw.get("config").cloned().unwrap_or(Value::Null);
        let startup_config = embedded(config.get("startup"));
        let done = match startup_config.get("done") {
            Some(Value::String(s)) if s.is_empty() => Vec::new(),
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(list)) => list
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        let stop = stop_method(config.get("stop").and_then(Value::as_str).unwrap_or("^C"));

        let install = raw.pointer("/scripts/installation").and_then(|i| {
            let script = i.get("script").and_then(Value::as_str)?.to_string();
            if script.trim().is_empty() {
                return None;
            }
            Some(InstallSpec {
                image: i
                    .get("container")
                    .and_then(Value::as_str)
                    .unwrap_or("ghcr.io/pterodactyl/installers:alpine")
                    .to_string(),
                entrypoint: i
                    .get("entrypoint")
                    .and_then(Value::as_str)
                    .unwrap_or("ash")
                    .to_string(),
                script,
            })
        });

        let variables: Vec<Variable> = match raw.get("variables") {
            Some(Value::Null) | None => Vec::new(),
            Some(v) => serde_json::from_value(v.clone())?,
        };
        let strings = |key: &str| -> Vec<String> {
            raw.get(key)
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };

        Ok(Egg {
            name: text("name"),
            author: text("author"),
            description: text("description"),
            default_image: first_image(json).unwrap_or_default(),
            images,
            startup: match text("startup") {
                s if s.is_empty() => startup_command(raw.get("startup_commands")),
                s => s,
            },
            stop,
            done,
            strip_ansi: startup_config
                .get("strip_ansi")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            config_files: embedded(config.get("files")),
            logs: embedded(config.get("logs")),
            file_denylist: strings("file_denylist"),
            features: strings("features"),
            install,
            variables,
        })
    }

    pub fn environment(
        &self,
        given: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>> {
        let mut env = BTreeMap::new();
        let mut problems = Vec::new();
        for variable in &self.variables {
            let value = given
                .get(&variable.env_variable)
                .cloned()
                .unwrap_or_else(|| variable.default_value.clone());
            if let Err(e) =
                crate::rules::validate(&variable.rules, &variable.env_variable, Some(&value))
            {
                problems.push(e);
            }
            env.insert(variable.env_variable.clone(), value);
        }
        if !problems.is_empty() {
            return Err(Error::Invalid(problems.join("; ")));
        }
        Ok(env)
    }

    pub fn image(&self, choice: Option<&str>) -> Result<String> {
        match choice {
            None if !self.default_image.is_empty() => Ok(self.default_image.clone()),
            None => Ok(self.images.values().next().cloned().unwrap_or_default()),
            Some(c) => self
                .images
                .get(c)
                .cloned()
                .or_else(|| self.images.values().find(|i| *i == c).cloned())
                .ok_or_else(|| Error::Invalid(format!("the egg has no image {c:?}"))),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct FromEgg {
    #[serde(default = "Uuid::new_v4")]
    pub uuid: Uuid,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub ports: Vec<PortBinding>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub skip_install: bool,
}

impl Egg {
    pub fn server(&self, request: FromEgg) -> Result<ServerSpec> {
        let env = self.environment(&request.variables)?;
        let spec = ServerSpec {
            uuid: request.uuid,
            name: if request.name.is_empty() {
                self.name.clone()
            } else {
                request.name
            },
            image: self.image(request.image.as_deref())?,
            startup: self.startup.clone(),
            env,
            limits: request.limits,
            ports: request.ports,
            stop: StopSpec {
                method: self.stop.clone(),
                ..StopSpec::default()
            },
            install: if request.skip_install {
                None
            } else {
                self.install.clone()
            },
            egg: Some(EggRuntime {
                name: self.name.clone(),
                done: self.done.clone(),
                strip_ansi: self.strip_ansi,
                config_files: self.config_files.clone(),
                file_denylist: self.file_denylist.clone(),
                features: self.features.clone(),
                user: request.user,
            }),
            crash: Default::default(),
            mounts: Vec::new(),
            suspended: false,
            query: None,
            network: None,
        };
        spec.validate().map_err(Error::Invalid)?;
        Ok(spec)
    }
}

pub fn context(
    spec: &ServerSpec,
    gateway: &str,
    node: &crate::settings::Node,
) -> crate::configfiles::Context {
    use crate::configfiles::{
        Allocations, Build, Container, Context, DefaultAllocation, EggRef, Meta, Mount,
    };
    let environment = spec
        .variables()
        .into_iter()
        .map(|(k, v)| (k.into(), Value::String(v)))
        .collect();
    Context {
        uuid: spec.uuid,
        suspended: spec.suspended,
        invocation: spec.rendered_startup().into(),
        meta: Meta {
            name: spec.name.as_str().into(),
            description: Default::default(),
        },
        container: Container {
            image: spec.image.as_str().into(),
        },
        egg: EggRef {
            id: spec
                .egg
                .as_ref()
                .map(|e| e.name.as_str())
                .unwrap_or_default()
                .into(),
        },
        allocations: Allocations {
            force_outgoing_ip: spec.network.as_ref().is_some_and(|n| n.force_outgoing_ip),
            default: spec.ports.first().map(|p| DefaultAllocation {
                ip: p.ip.as_str().into(),
                port: p.port,
            }),
        },
        build: Build {
            memory_limit: spec.limits.memory_mb as i64,
            cpu_limit: spec.limits.cpu_percent as i64,
            disk_space: spec.limits.disk_mb,
            overhead_memory: (spec.limits.memory_mb
                * crate::limits::overhead_percent(
                    spec.limits.memory_mb,
                    node.memory_overhead_percent,
                )
                / 100) as i64,
            swap: spec.limits.swap_mb.unwrap_or(0),
            io_weight: spec.limits.weight().map(u32::from),
            threads: spec.limits.cpuset().map(Into::into),
            oom_disabled: spec.limits.oom_killer == Some(false),
        },
        mounts: spec
            .mounts
            .iter()
            .map(|m| Mount {
                source: m.source.as_str().into(),
                target: m.target.as_str().into(),
                read_only: m.read_only,
            })
            .collect(),
        environment,
        interface: gateway.into(),
        ..Context::default()
    }
}

fn startup_command(commands: Option<&Value>) -> String {
    match commands {
        Some(Value::Object(map)) => map
            .get("Default")
            .or_else(|| map.values().next())
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        Some(Value::Array(list)) => list
            .first()
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        _ => String::new(),
    }
}

fn first_image(json: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Shape {
        #[serde(default)]
        docker_images: Option<FirstOf>,
        #[serde(default)]
        images: Option<Value>,
        #[serde(default)]
        image: Option<Value>,
    }

    struct FirstOf(Option<String>);

    impl<'de> Deserialize<'de> for FirstOf {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct Visit;
            impl<'de> serde::de::Visitor<'de> for Visit {
                type Value = FirstOf;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a map of images")
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<FirstOf, A::Error> {
                    let mut first = None;
                    while let Some((_, image)) = map.next_entry::<String, Value>()? {
                        if first.is_none() {
                            first = image.as_str().map(str::to_string);
                        }
                    }
                    Ok(FirstOf(first))
                }

                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<FirstOf, A::Error> {
                    let mut first = None;
                    while let Some(image) = seq.next_element::<Value>()? {
                        if first.is_none() {
                            first = image.as_str().map(str::to_string);
                        }
                    }
                    Ok(FirstOf(first))
                }

                fn visit_unit<E>(self) -> std::result::Result<FirstOf, E> {
                    Ok(FirstOf(None))
                }
            }
            d.deserialize_any(Visit)
        }
    }

    let shape: Shape = serde_json::from_str(json).ok()?;
    shape
        .docker_images
        .and_then(|f| f.0)
        .or_else(|| {
            let list = shape.images?;
            list.as_array()?.first()?.as_str().map(str::to_string)
        })
        .or_else(|| shape.image?.as_str().map(str::to_string))
}

pub fn stop_method(stop: &str) -> StopMethod {
    let stop = stop.trim();
    let signal = stop.trim_start_matches('^');
    if signal.len() > 3
        && signal.starts_with("SIG")
        && signal
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return StopMethod::Signal(signal.into());
    }
    match stop {
        "^C" | "^c" => StopMethod::Signal("SIGINT".into()),
        "^^C" | "^^c" => StopMethod::Signal("SIGKILL".into()),
        "^X" | "^x" => StopMethod::Signal("SIGTERM".into()),
        "" => StopMethod::Signal("SIGTERM".into()),
        command => StopMethod::Command(command.to_string()),
    }
}

fn embedded(value: Option<&Value>) -> Value {
    match value {
        Some(Value::String(s)) if s.trim().is_empty() => Value::Object(Default::default()),
        Some(Value::String(s)) => {
            serde_json::from_str(s).unwrap_or(Value::Object(Default::default()))
        }
        Some(Value::Null) | None => Value::Object(Default::default()),
        Some(other) => other.clone(),
    }
}

fn yes() -> bool {
    true
}

fn boolish<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Bool(b) => b,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        Value::String(s) => matches!(s.as_str(), "1" | "true"),
        _ => false,
    })
}

fn stringish<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(s) => s,
        Value::Null => String::new(),
        other => other.to_string(),
    })
}

fn ruleish<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(s) => s,
        Value::Array(list) => list
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("|"),
        _ => String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAPER: &str = r#"{
        "meta": {"version": "PTDL_v2"},
        "name": "Paper",
        "author": "parker@pterodactyl.io",
        "description": "High performance Spigot fork",
        "features": ["eula", "java_version", "pid_limit"],
        "docker_images": {"Java 21": "ghcr.io/pterodactyl/yolks:java_21", "Java 17": "ghcr.io/pterodactyl/yolks:java_17"},
        "file_denylist": [],
        "startup": "java -jar {{SERVER_JARFILE}}",
        "config": {
            "files": "{\r\n \"server.properties\": {\"parser\": \"properties\", \"find\": {\"server-port\": \"{{server.build.default.port}}\"}}}",
            "startup": "{\r\n    \"done\": \")! For help, type \"\r\n}",
            "logs": "{}",
            "stop": "stop"
        },
        "scripts": {"installation": {"script": "echo hi", "container": "ghcr.io/pterodactyl/installers:alpine", "entrypoint": "ash"}},
        "variables": [
            {"name": "Jar", "env_variable": "SERVER_JARFILE", "default_value": "server.jar", "user_viewable": true, "user_editable": true, "rules": "required|regex:/^([\\w\\d._-]+)(\\.jar)$/"},
            {"name": "Version", "env_variable": "MINECRAFT_VERSION", "default_value": "latest", "user_viewable": 1, "user_editable": 0, "rules": "nullable|string|max:20"}
        ]
    }"#;

    #[test]
    fn reads_a_v2_egg() {
        let egg = Egg::parse(PAPER).unwrap();
        assert_eq!(egg.name, "Paper");
        assert_eq!(egg.images.len(), 2);
        assert_eq!(egg.stop, StopMethod::Command("stop".into()));
        assert_eq!(egg.done, vec![")! For help, type ".to_string()]);
        assert_eq!(
            egg.config_files["server.properties"]["parser"],
            "properties"
        );
        assert_eq!(egg.features, vec!["eula", "java_version", "pid_limit"]);
        assert_eq!(egg.install.as_ref().unwrap().entrypoint, "ash");
        assert!(!egg.variables[1].user_editable);
    }

    #[test]
    fn validates_variables_against_their_rules() {
        let egg = Egg::parse(PAPER).unwrap();
        let env = egg.environment(&BTreeMap::new()).unwrap();
        assert_eq!(env["SERVER_JARFILE"], "server.jar");
        let bad = BTreeMap::from([("SERVER_JARFILE".to_string(), "x.zip".to_string())]);
        assert!(egg.environment(&bad).is_err());
    }

    #[test]
    fn reads_a_v1_egg_with_one_image_and_signals() {
        let egg = Egg::parse(
            r#"{"meta": {"version": "PTDL_v1"}, "name": "Old", "image": "quay.io/x/y:1",
               "startup": "./run", "config": {"stop": "^C", "startup": {"done": ["Ready", "Started"]}}}"#,
        )
        .unwrap();
        assert_eq!(egg.image(None).unwrap(), "quay.io/x/y:1");
        assert_eq!(egg.stop, StopMethod::Signal("SIGINT".into()));
        assert_eq!(egg.done.len(), 2);
        assert!(egg.install.is_none());
    }

    #[test]
    fn builds_a_server_from_an_egg() {
        let egg = Egg::parse(PAPER).unwrap();
        let request: FromEgg = serde_json::from_value(serde_json::json!({
            "image": "Java 17",
            "variables": {"MINECRAFT_VERSION": "1.21.4"},
            "limits": {"memory_mb": 2048},
            "ports": [{"port": 25565}]
        }))
        .unwrap();
        let spec = egg.server(request).unwrap();
        assert_eq!(spec.image, "ghcr.io/pterodactyl/yolks:java_17");
        assert_eq!(spec.env["MINECRAFT_VERSION"], "1.21.4");
        assert_eq!(spec.env["SERVER_JARFILE"], "server.jar");
        assert_eq!(spec.rendered_startup(), "java -jar server.jar");
        let runtime = spec.egg.as_ref().unwrap();
        assert_eq!(runtime.done, vec![")! For help, type ".to_string()]);
        let context = context(&spec, "172.19.0.1", &Default::default());
        assert_eq!(context.interface, "172.19.0.1");
        assert_eq!(context.allocations.default.unwrap().port, 25565);
        assert_eq!(context.build.memory_limit, 2048);
    }

    #[test]
    fn the_first_image_listed_is_the_usual_one() {
        let egg = Egg::parse(PAPER).unwrap();
        assert_eq!(egg.default_image, "ghcr.io/pterodactyl/yolks:java_21");
        assert_eq!(egg.image(None).unwrap(), egg.default_image);
    }

    #[test]
    fn reads_a_pelican_egg() {
        let egg = Egg::parse(
            r#"{"meta": {"version": "PLCN_v3"}, "name": "New",
               "docker_images": {"Z": "a/z:1", "A": "a/a:1"},
               "startup_commands": {"Default": "./run {{PORT}}"},
               "config": {"startup": "{\"done\": \"\", \"strip_ansi\": true}", "stop": "SIGINT"},
               "variables": [{"name": "Port", "env_variable": "PORT", "default_value": 5,
                              "rules": ["required", "integer"]}]}"#,
        )
        .unwrap();
        assert_eq!(egg.startup, "./run {{PORT}}");
        assert_eq!(egg.image(None).unwrap(), "a/z:1");
        assert_eq!(egg.stop, StopMethod::Signal("SIGINT".into()));
        assert!(egg.done.is_empty());
        assert!(egg.strip_ansi);
        assert_eq!(egg.variables[0].rules, "required|integer");
        assert_eq!(egg.environment(&BTreeMap::new()).unwrap()["PORT"], "5");
    }

    #[test]
    fn an_egg_without_variables_is_fine() {
        let egg = Egg::parse(
            r#"{"meta": {"version": "PTDL_v1"}, "image": "a:1", "variables": null, "startup": "x"}"#,
        )
        .unwrap();
        assert!(egg.variables.is_empty());
    }

    #[test]
    fn refuses_what_isnt_an_egg() {
        assert!(Egg::parse(r#"{"name": "x"}"#).is_err());
        assert_eq!(stop_method("^^C"), StopMethod::Signal("SIGKILL".into()));
    }
}
