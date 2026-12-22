use compact_str::ToCompactString;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use daemon_core::safefs::Stat;

use crate::within::{self, Last, Spot};

pub mod ini;
pub mod json;
pub mod plain;
pub mod properties;
pub mod toml;
pub mod xml;
pub mod yaml;

const MAX_CONFIGURATION_FILE_SIZE: u64 = 1024 * 1024;

fn true_fn() -> bool {
    true
}

#[derive(Deserialize, Clone, Copy, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ServerConfigurationFileParser {
    File,
    #[serde(alias = "yml")]
    Yaml,
    Properties,
    Ini,
    Json,
    Xml,
    Toml,
}

#[derive(Deserialize, Clone, Debug)]
pub struct ServerConfigurationFileReplacement {
    pub r#match: compact_str::CompactString,
    pub if_value: Option<compact_str::CompactString>,
    pub insert_new: Option<bool>,
    #[serde(default = "true_fn")]
    pub update_existing: bool,
    #[serde(alias = "value")]
    pub replace_with: serde_json::Value,
}

pub enum Replacement {
    Value,
    Substituted(compact_str::CompactString),
}

impl Replacement {
    pub fn text(self, value: compact_str::CompactString) -> compact_str::CompactString {
        match self {
            Self::Value => value,
            Self::Substituted(text) => text,
        }
    }
}

enum IfValue {
    Exact(compact_str::CompactString),
    Regex(regex::Regex),
    Unusable,
}

pub struct ResolvedReplacement<'a> {
    pub server: &'a Context,
    pub replacement: &'a ServerConfigurationFileReplacement,
    pub value: compact_str::CompactString,
    pub insert_new: bool,
    pub update_existing: bool,
    if_value: Option<IfValue>,
}

impl<'a> ResolvedReplacement<'a> {
    pub fn new(
        server: &'a Context,
        replacement: &'a ServerConfigurationFileReplacement,
        default_insert_new: bool,
    ) -> Result<Self, anyhow::Error> {
        let value =
            ServerConfigurationFile::replace_all_placeholders(server, &replacement.replace_with)?;

        let if_value = replacement.if_value.as_ref().map(|if_value| {
            let Some(pattern) = if_value.strip_prefix("regex:") else {
                return IfValue::Exact(if_value.clone());
            };

            match regex::Regex::new(pattern) {
                Ok(regex) => IfValue::Regex(regex),
                Err(err) => {
                    tracing::warn!(
                        server = %server.uuid,
                        "if_value for '{}' is not a valid regex, no replacement will apply: {:#?}",
                        replacement.r#match, err
                    );

                    IfValue::Unusable
                }
            }
        });

        Ok(Self {
            server,
            replacement,
            value,
            insert_new: replacement.insert_new.unwrap_or(default_insert_new),
            update_existing: replacement.update_existing,
            if_value,
        })
    }

    fn apply_if_value(&self, existing: &str, value: &str) -> Option<Replacement> {
        match self.if_value.as_ref()? {
            IfValue::Unusable => None,
            IfValue::Regex(regex) => regex
                .is_match(existing)
                .then(|| Replacement::Substituted(regex.replace_all(existing, value).into())),
            IfValue::Exact(if_value) => {
                if existing != if_value {
                    tracing::debug!(
                        server = %self.server.uuid,
                        "skipping replacement for '{}': value '{}' != '{}'",
                        self.replacement.r#match, existing, if_value
                    );

                    return None;
                }

                Some(Replacement::Value)
            }
        }
    }

    fn gate_with(&self, existing: Option<&str>, value: &str) -> Option<Replacement> {
        if existing.is_some() {
            if !self.update_existing {
                return None;
            }
        } else if !self.insert_new {
            return None;
        }

        if self.if_value.is_none() {
            return Some(Replacement::Value);
        }

        let Some(existing) = existing else {
            tracing::debug!(
                server = %self.server.uuid,
                "skipping replacement for '{}': nothing exists to match if_value against",
                self.replacement.r#match
            );

            return None;
        };

        self.apply_if_value(existing, value)
    }

    pub fn gate(&self, existing: Option<&str>) -> Option<Replacement> {
        self.gate_with(existing, &self.value)
    }

    pub fn text(&self, existing: Option<&str>) -> Option<compact_str::CompactString> {
        Some(self.gate(existing)?.text(self.value.clone()))
    }

    pub fn text_with(
        &self,
        existing: Option<&str>,
        value: &str,
    ) -> Option<compact_str::CompactString> {
        Some(self.gate_with(existing, value)?.text(value.into()))
    }
}

#[derive(Deserialize, Clone, Debug)]
pub struct ServerConfigurationFile {
    pub file: compact_str::CompactString,
    #[serde(default = "true_fn")]
    pub create_new: bool,
    pub parser: ServerConfigurationFileParser,
    #[serde(default)]
    pub replace: Vec<ServerConfigurationFileReplacement>,
}

impl ServerConfigurationFile {
    fn lookup_value(
        server: &Context,
        replacement: &serde_json::Value,
    ) -> Result<compact_str::CompactString, anyhow::Error> {
        let value = match replacement {
            serde_json::Value::String(s) => s.as_str(),
            serde_json::Value::Number(n) => return Ok(n.to_compact_string()),
            serde_json::Value::Bool(b) => return Ok(b.to_compact_string()),
            serde_json::Value::Null => return Ok(compact_str::CompactString::default()),
            _ => return Ok(replacement.to_compact_string()),
        };

        if !value.starts_with("{{") || !value.ends_with("}}") {
            return Ok(value.to_compact_string());
        }

        let variable = value.trim_start_matches("{{").trim_end_matches("}}").trim();

        tracing::debug!(
            server = %server.uuid,
            "looking up variable: {}",
            variable
        );

        let parts: Vec<&str> = variable.split('.').collect();
        let (Some(section), Some(section_slice)) = (parts.first(), parts.get(1..)) else {
            tracing::error!(
                server = %server.uuid,
                "empty variable path"
            );
            return Ok(compact_str::CompactString::default());
        };

        match *section {
            "server" => Self::lookup_server_variable(server, section_slice),
            "config" => Self::lookup_config_variable(server, section_slice),
            "env" | "environment" => {
                let Some(env_var) = parts.get(1) else {
                    return Ok(compact_str::CompactString::default());
                };

                Ok(Self::lookup_environment_variable(
                    server,
                    &server.environment,
                    env_var,
                ))
            }
            part => {
                tracing::error!(
                    server = %server.uuid,
                    "unknown variable prefix: {}",
                    part
                );
                Ok(compact_str::CompactString::default())
            }
        }
    }

    fn lookup_environment_variable(
        server: &Context,
        environment: &std::collections::HashMap<compact_str::CompactString, serde_json::Value>,
        name: &str,
    ) -> compact_str::CompactString {
        match environment.get(name) {
            Some(value) => value
                .as_str()
                .map_or_else(|| value.to_compact_string(), |v| v.into()),
            None => {
                tracing::warn!(
                    server = %server.uuid,
                    "environment variable not found: {}",
                    name
                );

                compact_str::CompactString::default()
            }
        }
    }

    fn unknown_server_variable(
        server: &Context,
        parts: &[&str],
    ) -> Result<compact_str::CompactString, anyhow::Error> {
        tracing::error!(
            server = %server.uuid,
            "unknown server variable: server.{}",
            parts.join(".")
        );

        Ok(compact_str::CompactString::default())
    }

    fn lookup_server_variable(
        server: &Context,
        parts: &[&str],
    ) -> Result<compact_str::CompactString, anyhow::Error> {
        let Some(section) = parts.first() else {
            return Ok(compact_str::CompactString::default());
        };

        let config = server;

        match *section {
            "uuid" => Ok(config.uuid.to_compact_string()),
            "suspended" => Ok(config.suspended.to_compact_string()),
            "invocation" => Ok(config.invocation.clone()),
            "skip_egg_scripts" => Ok(config.skip_egg_scripts.to_compact_string()),
            "rebuild" => Ok(false.to_compact_string()),
            "meta" => match parts.get(1) {
                Some(&"name") => Ok(config.meta.name.clone()),
                Some(&"description") => Ok(config.meta.description.clone()),
                _ => Self::unknown_server_variable(server, parts),
            },
            "container" => match parts.get(1) {
                Some(&"image") => Ok(config.container.image.clone()),
                Some(&"requires_rebuild") => Ok(false.to_compact_string()),
                _ => Self::unknown_server_variable(server, parts),
            },
            "egg" => match parts.get(1) {
                Some(&"id") => Ok(config.egg.id.to_compact_string()),
                _ => Self::unknown_server_variable(server, parts),
            },
            "service" => match parts.get(1) {
                Some(&"egg") => Ok(config.egg.id.to_compact_string()),
                Some(&"skip_scripts") => Ok(config.skip_egg_scripts.to_compact_string()),
                _ => Self::unknown_server_variable(server, parts),
            },
            "labels" => match parts.get(1..) {
                Some(label) if !label.is_empty() => Ok(config
                    .labels
                    .get(&label.join("."))
                    .map(|value| value.as_str().into())
                    .unwrap_or_default()),
                _ => Self::unknown_server_variable(server, parts),
            },
            "mounts" => {
                let Some(index) = parts.get(1).and_then(|index| index.parse::<usize>().ok()) else {
                    return Self::unknown_server_variable(server, parts);
                };
                let Some(mount) = config.mounts.get(index) else {
                    return Ok(compact_str::CompactString::default());
                };

                match parts.get(2) {
                    Some(&"source") => Ok(mount.source.clone()),
                    Some(&"target") => Ok(mount.target.clone()),
                    Some(&"read_only") => Ok(mount.read_only.to_compact_string()),
                    _ => Self::unknown_server_variable(server, parts),
                }
            }
            "allocations" => match parts.get(1) {
                Some(&"force_outgoing_ip") => {
                    Ok(config.allocations.force_outgoing_ip.to_compact_string())
                }
                Some(&"default") => Self::lookup_default_allocation(server, config, parts),
                _ => Self::unknown_server_variable(server, parts),
            },
            "build" => {
                let Some(subpath) = parts.get(1) else {
                    return Self::unknown_server_variable(server, parts);
                };

                match *subpath {
                    "memory" | "memory_limit" => Ok(config.build.memory_limit.to_compact_string()),
                    "overhead_memory" => Ok(config.build.overhead_memory.to_compact_string()),
                    "swap" => Ok(config.build.swap.to_compact_string()),
                    "io" | "io_weight" => Ok(config
                        .build
                        .io_weight
                        .map_or_else(|| "500".into(), |v| v.to_compact_string())),
                    "cpu" | "cpu_limit" => Ok(config.build.cpu_limit.to_compact_string()),
                    "disk" | "disk_space" => Ok(config.build.disk_space.to_compact_string()),
                    "threads" => Ok(config.build.threads.clone().unwrap_or_default()),
                    "oom_disabled" => Ok(config.build.oom_disabled.to_compact_string()),
                    "oom_killer" => Ok((!config.build.oom_disabled).to_compact_string()),
                    "image" => Ok(config.container.image.clone()),
                    "default" => Self::lookup_default_allocation(server, config, parts),
                    "env" | "environment" => match parts.get(2) {
                        Some(env_var) => Ok(Self::lookup_environment_variable(
                            server,
                            &config.environment,
                            env_var,
                        )),
                        None => Self::unknown_server_variable(server, parts),
                    },
                    _ => Self::unknown_server_variable(server, parts),
                }
            }
            "env" | "environment" => match parts.get(1) {
                Some(env_var) => Ok(Self::lookup_environment_variable(
                    server,
                    &config.environment,
                    env_var,
                )),
                None => Self::unknown_server_variable(server, parts),
            },
            _ => Self::unknown_server_variable(server, parts),
        }
    }

    fn lookup_default_allocation(
        server: &Context,
        config: &Context,
        parts: &[&str],
    ) -> Result<compact_str::CompactString, anyhow::Error> {
        let default = config.allocations.default.as_ref();

        match parts.get(2) {
            Some(&"ip") => Ok(default.map(|d| d.ip.clone()).unwrap_or_default()),
            Some(&"port") => Ok(default
                .map(|d| d.port.to_compact_string())
                .unwrap_or_default()),
            _ => Self::unknown_server_variable(server, parts),
        }
    }

    fn lookup_config_variable(
        server: &Context,
        parts: &[&str],
    ) -> Result<compact_str::CompactString, anyhow::Error> {
        if parts.is_empty() {
            return Ok(compact_str::CompactString::default());
        }

        match parts {
            ["docker", "interface"] | ["docker", "network", "interface"] => {
                Ok(server.interface.clone())
            }
            _ => {
                let joined = parts.join(".");

                tracing::warn!(
                    server = %server.uuid,
                    "config variable is not readable: config.{}",
                    joined
                );

                Ok(compact_str::format_compact!("{{{{config.{}}}}}", joined))
            }
        }
    }

    fn replace_all_placeholders(
        server: &Context,
        input: &serde_json::Value,
    ) -> Result<compact_str::CompactString, anyhow::Error> {
        let input = match input.as_str() {
            Some(s) => s,
            None => return Self::lookup_value(server, input),
        };

        let mut result = compact_str::CompactString::default();
        let mut chars = input.chars().peekable();

        while let Some(ch) = chars.next() {
            if ch == '{' && chars.peek() == Some(&'{') {
                chars.next();
                let mut placeholder = compact_str::CompactString::from("{{");
                let mut found_end = false;

                while let Some(ch) = chars.next() {
                    placeholder.push(ch);
                    if ch == '}' && chars.peek() == Some(&'}') {
                        chars.next();
                        placeholder.push('}');
                        found_end = true;
                        break;
                    }
                }

                if found_end {
                    let value = serde_json::Value::String(placeholder.to_string());
                    match Self::lookup_value(server, &value) {
                        Ok(replacement) => result.push_str(&replacement),
                        Err(err) => {
                            tracing::error!(
                                server = %server.uuid,
                                "failed to lookup variable {}: {:?}",
                                placeholder,
                                err
                            );
                            result.push_str(&placeholder);
                        }
                    }
                } else {
                    result.push_str(&placeholder);
                }
            } else {
                result.push(ch);
            }
        }

        Ok(result)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Context {
    pub uuid: uuid::Uuid,
    pub suspended: bool,
    pub invocation: compact_str::CompactString,
    pub skip_egg_scripts: bool,
    pub meta: Meta,
    pub container: Container,
    pub egg: EggRef,
    pub labels: BTreeMap<String, String>,
    pub mounts: Vec<Mount>,
    pub allocations: Allocations,
    pub build: Build,
    pub environment: HashMap<compact_str::CompactString, serde_json::Value>,
    pub interface: compact_str::CompactString,
}

#[derive(Clone, Debug, Default)]
pub struct Meta {
    pub name: compact_str::CompactString,
    pub description: compact_str::CompactString,
}

#[derive(Clone, Debug, Default)]
pub struct Container {
    pub image: compact_str::CompactString,
}

#[derive(Clone, Debug, Default)]
pub struct EggRef {
    pub id: compact_str::CompactString,
}

#[derive(Clone, Debug, Default)]
pub struct Mount {
    pub source: compact_str::CompactString,
    pub target: compact_str::CompactString,
    pub read_only: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Allocations {
    pub force_outgoing_ip: bool,
    pub default: Option<DefaultAllocation>,
}

#[derive(Clone, Debug, Default)]
pub struct DefaultAllocation {
    pub ip: compact_str::CompactString,
    pub port: u16,
}

#[derive(Clone, Debug, Default)]
pub struct Build {
    pub memory_limit: i64,
    pub overhead_memory: i64,
    pub swap: i64,
    pub io_weight: Option<u32>,
    pub cpu_limit: i64,
    pub disk_space: u64,
    pub threads: Option<compact_str::CompactString>,
    pub oom_disabled: bool,
}

impl Context {
    #[cfg(test)]
    pub fn mock() -> Self {
        Context {
            uuid: uuid::Uuid::new_v4(),
            invocation: "java -jar server.jar".into(),
            meta: Meta {
                name: "Example Server".into(),
                description: "".into(),
            },
            container: Container {
                image: "example/image:latest".into(),
            },
            build: Build {
                memory_limit: 2048,
                swap: 1024,
                cpu_limit: 2,
                disk_space: 10240,
                ..Build::default()
            },
            interface: "172.18.0.1".into(),
            ..Context::default()
        }
    }
}

pub fn yaml_deserialize_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        alias_limits: serde_saphyr::alias_limits! {
            max_alias_expansions_per_anchor: 0,
        },
    }
}

pub fn is_yaml_limit_error(mut err: &serde_saphyr::Error) -> bool {
    while let serde_saphyr::Error::AliasError { error, .. }
    | serde_saphyr::Error::WithSnippet { error, .. } = err
    {
        err = error;
    }

    matches!(
        err,
        serde_saphyr::Error::Budget { .. }
            | serde_saphyr::Error::AliasExpansionLimitExceeded { .. }
            | serde_saphyr::Error::AliasReplayLimitExceeded { .. }
            | serde_saphyr::Error::AliasReplayStackDepthExceeded { .. }
            | serde_saphyr::Error::AliasReplayCounterOverflow { .. }
    )
}

pub fn from_egg(files: &serde_json::Value) -> Vec<ServerConfigurationFile> {
    let Some(files) = files.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (file, spec) in files {
        let parser = spec
            .get("parser")
            .cloned()
            .and_then(|p| serde_json::from_value(p).ok())
            .unwrap_or(ServerConfigurationFileParser::File);
        let mut replace = Vec::new();
        if let Some(find) = spec.get("find").and_then(serde_json::Value::as_object) {
            for (key, value) in find {
                match value {
                    serde_json::Value::Object(choices) => {
                        for (if_value, replace_with) in choices {
                            replace.push(ServerConfigurationFileReplacement {
                                r#match: key.as_str().into(),
                                if_value: Some(if_value.as_str().into()),
                                insert_new: None,
                                update_existing: true,
                                replace_with: replace_with.clone(),
                            });
                        }
                    }
                    other => replace.push(ServerConfigurationFileReplacement {
                        r#match: key.as_str().into(),
                        if_value: None,
                        insert_new: None,
                        update_existing: true,
                        replace_with: other.clone(),
                    }),
                }
            }
        }
        out.push(ServerConfigurationFile {
            file: file.as_str().into(),
            create_new: true,
            parser,
            replace,
        });
    }
    out
}

fn inside(volume: &Path, file: &str) -> Option<PathBuf> {
    let file = Path::new(file.trim_start_matches('/'));
    let plain = |part: Component| matches!(part, Component::Normal(_) | Component::CurDir);
    if !file.components().all(plain) {
        return None;
    }
    within::resolve(volume, file, Last::Follow)
        .ok()
        .filter(|inside| !inside.as_os_str().is_empty())
}

fn read(spot: &Spot) -> std::io::Result<String> {
    let mut content = String::new();
    spot.read()?
        .take(MAX_CONFIGURATION_FILE_SIZE + 1)
        .read_to_string(&mut content)?;
    Ok(content)
}

fn mistake(line: Option<u64>) -> anyhow::Error {
    match line {
        Some(line) => anyhow::anyhow!("there is a mistake in it near line {line}"),
        None => anyhow::anyhow!("there is a mistake in it"),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub written: Vec<String>,
    pub left_alone: Vec<(String, String)>,
}

pub fn apply(configs: &[ServerConfigurationFile], volume: &Path, server: &Context) -> Applied {
    let mut applied = Applied::default();
    for config in configs {
        let file = config.file.to_string();
        match apply_one(config, volume, server) {
            Ok(true) => applied.written.push(file),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(server = %server.uuid, %file, error = %e, "configuration file was left alone");
                applied.left_alone.push((file, e.to_string()));
            }
        }
    }
    applied
}

fn apply_one(
    config: &ServerConfigurationFile,
    volume: &Path,
    server: &Context,
) -> Result<bool, anyhow::Error> {
    let Some(path) = inside(volume, &config.file) else {
        anyhow::bail!("it is outside the server");
    };
    let there = within::spot(volume, &path).and_then(|spot| Ok((spot.stat()?, spot)));
    let (before, content) = match there {
        Ok((stat, spot)) if stat.is_file() => {
            if stat.size > MAX_CONFIGURATION_FILE_SIZE {
                anyhow::bail!("it is too big to edit");
            }
            let content = read(&spot).map_err(|e| match e.kind() {
                std::io::ErrorKind::InvalidData => anyhow::anyhow!("it isn't plain text"),
                _ => e.into(),
            })?;
            (Some(stat), content)
        }
        Ok(_) => anyhow::bail!("it isn't a plain file"),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        Err(_) if config.create_new => (None, String::new()),
        Err(_) => return Ok(false),
    };
    let updated = match config.parser {
        ServerConfigurationFileParser::Properties => {
            properties::PropertiesFileParser::process_file(&content, config, server)?
        }
        ServerConfigurationFileParser::Json => {
            json::JsonFileParser::process_file(&content, config, server)?
        }
        ServerConfigurationFileParser::Yaml => {
            yaml::YamlFileParser::process_file(&content, config, server)?
        }
        ServerConfigurationFileParser::Ini => {
            ini::IniFileParser::process_file(&content, config, server)?
        }
        ServerConfigurationFileParser::Xml => {
            xml::XmlFileParser::process_file(&content, config, server)?
        }
        ServerConfigurationFileParser::File => {
            plain::PlainFileParser::process_file(&content, config, server)?
        }
        ServerConfigurationFileParser::Toml => {
            toml::TomlFileParser::process_file(&content, config, server)?
        }
    };
    let full = volume.join(&path);
    if let Some(parent) = full.parent() {
        crate::owner::make_dirs(volume, parent)?;
    }
    if before.is_none() || updated != content.as_bytes() {
        replace(&within::spot(volume, &path)?, before.as_ref(), &updated)?;
        crate::owner::hand_over(volume, &full);
    }
    Ok(true)
}

fn replace(spot: &Spot, before: Option<&Stat>, content: &[u8]) -> std::io::Result<()> {
    let draft = spot.beside(format!(".{}.draft", uuid::Uuid::new_v4().simple()))?;
    let write = || {
        let mut file = draft.create(0o600)?;
        file.write_all(content)?;
        file.sync_all()?;
        draft.chmod(before.map_or(0o644, |stat| stat.permissions() & 0o777))?;
        if let Some(stat) = before.filter(|_| crate::owner::running_as_root()) {
            draft.chown((stat.uid, stat.gid))?;
        }
        draft.rename(spot)
    };
    write().inspect_err(|_| {
        let _ = draft.remove_file();
    })
}

pub trait ProcessConfigurationFileParser {
    fn process_file(
        content: &str,
        config: &ServerConfigurationFile,
        server: &Context,
    ) -> Result<Vec<u8>, anyhow::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve_with(input: &str, setup: impl FnOnce(&mut Context)) -> compact_str::CompactString {
        let mut server = Context::mock();
        setup(&mut server);
        ServerConfigurationFile::replace_all_placeholders(
            &server,
            &serde_json::Value::String(input.to_string()),
        )
        .unwrap()
    }

    fn resolve(input: &str) -> compact_str::CompactString {
        resolve_with(input, |_| {})
    }

    #[test]
    fn pterodactyl_build_aliases() {
        assert_eq!(resolve("{{server.build.memory}}"), "2048");
        assert_eq!(resolve("{{server.build.swap}}"), "1024");
        assert_eq!(resolve("{{server.build.io}}"), "500");
        assert_eq!(resolve("{{server.build.cpu}}"), "2");
        assert_eq!(resolve("{{server.build.disk}}"), "10240");
        assert_eq!(resolve("{{server.build.image}}"), "example/image:latest");
        assert_eq!(resolve("{{server.build.oom_disabled}}"), "false");
    }

    #[test]
    fn pelican_build_aliases() {
        assert_eq!(resolve("{{server.build.memory_limit}}"), "2048");
        assert_eq!(resolve("{{server.build.io_weight}}"), "500");
        assert_eq!(resolve("{{server.build.cpu_limit}}"), "2");
        assert_eq!(resolve("{{server.build.disk_space}}"), "10240");
        assert_eq!(resolve("{{server.build.oom_killer}}"), "true");
    }

    #[test]
    fn default_allocation_is_reachable_under_both_dialects() {
        let setup = |config: &mut Context| {
            config.allocations.default = Some(DefaultAllocation {
                ip: "10.0.0.4".into(),
                port: 25565,
            });
        };

        assert_eq!(
            resolve_with("{{server.build.default.ip}}", setup),
            "10.0.0.4"
        );
        assert_eq!(
            resolve_with("{{server.allocations.default.ip}}", setup),
            "10.0.0.4"
        );
        assert_eq!(
            resolve_with("{{server.allocations.default.port}}", setup),
            "25565"
        );
    }

    #[test]
    fn missing_default_allocation_resolves_empty() {
        assert_eq!(resolve("{{server.allocations.default.port}}"), "");
    }

    #[test]
    fn environment_aliases_agree() {
        let setup = |config: &mut Context| {
            config
                .environment
                .insert("SERVER_JARFILE".into(), serde_json::json!("server.jar"));
        };

        for path in [
            "{{env.SERVER_JARFILE}}",
            "{{environment.SERVER_JARFILE}}",
            "{{server.env.SERVER_JARFILE}}",
            "{{server.environment.SERVER_JARFILE}}",
            "{{server.build.env.SERVER_JARFILE}}",
            "{{server.build.environment.SERVER_JARFILE}}",
        ] {
            assert_eq!(resolve_with(path, setup), "server.jar", "path: {path}");
        }
    }

    #[test]
    fn server_metadata_is_reachable() {
        let uuid = uuid::Uuid::new_v4();

        assert_eq!(
            resolve_with("{{server.uuid}}", |config| config.uuid = uuid),
            uuid.to_string()
        );
        assert_eq!(resolve("{{server.meta.name}}"), "Example Server");
        assert_eq!(resolve("{{server.suspended}}"), "false");
        assert_eq!(
            resolve("{{server.container.image}}"),
            "example/image:latest"
        );
    }

    #[test]
    fn egg_id_is_reachable_under_both_dialects() {
        let uuid = uuid::Uuid::new_v4();
        let setup = |config: &mut Context| config.egg.id = uuid.to_string().into();

        assert_eq!(resolve_with("{{server.egg.id}}", setup), uuid.to_string());
        assert_eq!(
            resolve_with("{{server.service.egg}}", setup),
            uuid.to_string()
        );
    }

    #[test]
    fn labels_and_mounts_are_indexable() {
        let setup = |config: &mut Context| {
            config
                .labels
                .insert("com.example.tier".to_string(), "gold".to_string());
            config.mounts.push(Mount {
                target: "/data".into(),
                source: "/srv/data".into(),
                read_only: true,
            });
        };

        assert_eq!(
            resolve_with("{{server.labels.com.example.tier}}", setup),
            "gold"
        );
        assert_eq!(resolve_with("{{server.mounts.0.target}}", setup), "/data");
        assert_eq!(resolve_with("{{server.mounts.0.read_only}}", setup), "true");
        assert_eq!(resolve_with("{{server.mounts.3.target}}", setup), "");
    }

    #[test]
    fn unknown_server_paths_resolve_empty() {
        assert_eq!(resolve("{{server.nonsense}}"), "");
        assert_eq!(resolve("{{server.build.nonsense}}"), "");
    }

    #[test]
    fn allowed_config_variables_resolve() {
        let interface = Context::mock().interface;

        assert_eq!(resolve("{{config.docker.interface}}"), interface);
        assert_eq!(resolve("{{config.docker.network.interface}}"), interface);
    }

    #[test]
    fn denied_config_variables_keep_the_placeholder() {
        for path in [
            "{{config.docker}}",
            "{{config.docker.socket}}",
            "{{config.docker.registries.ghcr.username}}",
            "{{config.docker.network.name}}",
            "{{config.docker.log_config.config}}",
            "{{config.token}}",
            "{{config.docker.network.interface.extra}}",
        ] {
            assert_eq!(resolve(path), path, "path: {path}");
        }
    }

    #[test]
    fn placeholders_resolve_inside_surrounding_text() {
        assert_eq!(
            resolve("-Xmx{{server.build.memory}}M -Xms{{server.build.memory}}M"),
            "-Xmx2048M -Xms2048M"
        );
    }

    #[test]
    fn egg_files_are_written_inside_the_volume() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("server.properties"),
            "motd=hi\nserver-port=1\n",
        )
        .unwrap();
        let mut server = Context::mock();
        server.allocations.default = Some(DefaultAllocation {
            ip: "0.0.0.0".into(),
            port: 25565,
        });
        let files = serde_json::json!({
            "server.properties": {"parser": "properties", "find": {
                "server-port": "{{server.build.default.port}}",
                "server-ip": "{{server.build.default.ip}}"
            }},
            "config/app.yml": {"parser": "yaml", "find": {"web.port": "{{server.build.default.port}}"}},
            "../escape.txt": {"parser": "file", "find": {"a": "b"}}
        });
        let configs = from_egg(&files);
        let applied = apply(&configs, dir.path(), &server);
        assert_eq!(applied.written.len(), 2);
        assert_eq!(applied.left_alone.len(), 1);
        let props = std::fs::read_to_string(dir.path().join("server.properties")).unwrap();
        assert!(props.contains("server-port=25565"));
        assert!(props.contains("server-ip=0.0.0.0"));
        assert!(props.contains("motd=hi"));
        let yml = std::fs::read_to_string(dir.path().join("config/app.yml")).unwrap();
        assert!(yml.contains("25565"));
        assert!(!dir.path().parent().unwrap().join("escape.txt").exists());
    }

    #[test]
    fn a_file_with_a_mistake_stays_as_it_is_and_the_others_are_written() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let broken = [
            ("a.toml", "motd = \"hi\"\nsecret = \"no end\nport = 1\n"),
            ("b.yml", "motd: hi\nlist: [1, 2\nsecret: x\n"),
            ("c.json", "{\n  \"secret\": 1,,\n}"),
            ("d.xml", "<a><secret></a>"),
        ];
        let mut files = serde_json::Map::new();
        for (name, content) in broken {
            std::fs::write(dir.path().join(name), content).unwrap();
            let parser = match name.rsplit_once('.').unwrap().1 {
                "yml" => "yaml",
                other => other,
            };
            files.insert(
                name.into(),
                serde_json::json!({"parser": parser, "find": {"port": "25565"}}),
            );
        }
        std::fs::write(dir.path().join("e.bin"), [0xff, 0xfe, 0x00]).unwrap();
        files.insert(
            "e.bin".into(),
            serde_json::json!({"parser": "json", "find": {"port": "25565"}}),
        );
        std::fs::write(dir.path().join("good.json"), "{\"kept\": true}").unwrap();
        let mode = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(dir.path().join("good.json"), mode).unwrap();
        files.insert(
            "good.json".into(),
            serde_json::json!({"parser": "json", "find": {"port": "25565"}}),
        );
        let configs = from_egg(&serde_json::Value::Object(files));
        let applied = apply(&configs, dir.path(), &Context::mock());
        assert_eq!(applied.written, ["good.json"]);
        assert_eq!(applied.left_alone.len(), 5, "{:?}", applied.left_alone);
        for (name, why) in &applied.left_alone {
            assert!(!why.contains("secret"), "{name}: {why}");
        }
        assert!(applied.left_alone[0].1.contains("near line 2"));
        for (name, content) in broken {
            let now = std::fs::read_to_string(dir.path().join(name)).unwrap();
            assert_eq!(now, content, "{name}");
        }
        let good = std::fs::read_to_string(dir.path().join("good.json")).unwrap();
        assert!(good.contains("kept") && good.contains("25565"));
        let meta = std::fs::metadata(dir.path().join("good.json")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 6);
    }

    #[test]
    fn egg_find_objects_become_if_value_replacements() {
        let configs = from_egg(&serde_json::json!({
            "a.ini": {"parser": "ini", "find": {"x.y": {"old": "new"}}}
        }));
        assert_eq!(configs[0].replace[0].if_value.as_deref(), Some("old"));
        assert_eq!(configs[0].replace[0].replace_with, "new");
    }
}
