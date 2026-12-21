use std::collections::HashMap;
use std::time::{Duration, Instant};

use bollard::auth::DockerCredentials;
use bollard::models::CreateImageInfo;

use crate::settings::Node;

pub const STALLED: Duration = Duration::from_secs(180);
const SAY_EVERY: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub name: String,
    pub local_only: bool,
    pub pinned: bool,
}

pub fn parse(given: &str) -> Image {
    let given = given.trim();
    let (name, local_only) = match given.strip_prefix('~') {
        Some(rest) => (rest.trim(), true),
        None => (given, false),
    };
    let pinned = name.contains('@');
    let tagged = pinned
        || name
            .rsplit('/')
            .next()
            .is_some_and(|last| last.contains(':'));
    Image {
        name: if tagged {
            name.to_string()
        } else {
            format!("{name}:latest")
        },
        local_only,
        pinned,
    }
}

pub fn registry(name: &str) -> &str {
    match name.split_once('/') {
        Some((host, _)) if host.contains(['.', ':']) || host == "localhost" => host,
        _ => "docker.io",
    }
}

pub fn login(name: &str, node: &Node) -> Option<DockerCredentials> {
    let host = registry(name);
    node.registries.get(host).map(|r| DockerCredentials {
        username: Some(r.username.clone()),
        password: Some(r.password.clone()),
        serveraddress: Some(match host {
            "docker.io" => "https://index.docker.io/v1/".to_string(),
            host => host.to_string(),
        }),
        ..Default::default()
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub percent: Option<u8>,
    pub text: String,
}

pub struct Pull {
    layers: HashMap<String, (i64, i64, bool)>,
    said: Option<Instant>,
    last: Option<Step>,
}

impl Default for Pull {
    fn default() -> Self {
        Self::new()
    }
}

impl Pull {
    pub fn new() -> Self {
        Pull {
            layers: HashMap::new(),
            said: None,
            last: None,
        }
    }

    pub fn see(&mut self, info: &CreateImageInfo, now: Instant) -> Option<Step> {
        let status = info.status.as_deref().unwrap_or_default();
        let detail = info.progress_detail.as_ref();
        if let Some(id) = &info.id {
            let layer = self.layers.entry(id.clone()).or_insert((0, 0, false));
            match status {
                "Downloading" => {
                    layer.0 = detail.and_then(|d| d.current).unwrap_or(layer.0);
                    layer.1 = detail.and_then(|d| d.total).unwrap_or(layer.1);
                }
                "Verifying Checksum" | "Download complete" | "Extracting" => layer.0 = layer.1,
                "Pull complete" | "Already exists" => {
                    layer.0 = layer.1;
                    layer.2 = true;
                }
                _ => {}
            }
        }
        let step = self.step()?;
        if self.last.as_ref() == Some(&step)
            || self
                .said
                .is_some_and(|at| now.duration_since(at) < SAY_EVERY)
        {
            return None;
        }
        self.said = Some(now);
        self.last = Some(step.clone());
        Some(step)
    }

    fn step(&self) -> Option<Step> {
        let total: i64 = self.layers.values().map(|l| l.1).sum();
        if total <= 0 {
            return None;
        }
        let current: i64 = self.layers.values().map(|l| l.0.min(l.1)).sum();
        if current >= total {
            return Some(Step {
                percent: None,
                text: "unpacking the image".into(),
            });
        }
        let percent = u8::try_from(current.saturating_mul(100) / total).unwrap_or(100);
        Some(Step {
            percent: Some(percent),
            text: format!(
                "downloading the image: {percent}% ({} of {})",
                size(u64::try_from(current).unwrap_or(0)),
                size(u64::try_from(total).unwrap_or(0))
            ),
        })
    }
}

pub fn size(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if bytes >= 1024 * MIB {
        format!("{:.1} GB", bytes as f64 / (1024 * MIB) as f64)
    } else {
        format!("{} MB", bytes / MIB)
    }
}

pub fn explain(image: &str, error: &str) -> String {
    let lower = error.to_ascii_lowercase();
    let why = if lower.contains("no space left") {
        "this node's disk is full".to_string()
    } else if lower.contains("toomanyrequests") || lower.contains("rate limit") {
        format!(
            "{} is limiting downloads right now, try again later",
            registry(image)
        )
    } else if lower.contains("denied") || lower.contains("unauthorized") {
        format!(
            "{} refused it: the image is private or doesn't exist",
            registry(image)
        )
    } else if lower.contains("manifest unknown")
        || lower.contains("not found")
        || lower.contains("does not exist")
        || lower.contains("name unknown")
    {
        "no image has that name".to_string()
    } else if lower.contains("no matching manifest") {
        "the image isn't made for this machine's processor".to_string()
    } else if lower.contains("timeout")
        || lower.contains("no such host")
        || lower.contains("dial tcp")
    {
        format!("this node can't reach {}", registry(image))
    } else {
        error.to_string()
    };
    format!("could not download the image {image}: {why}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_get_a_tag_so_only_one_image_is_downloaded() {
        assert_eq!(parse("alpine").name, "alpine:latest");
        assert_eq!(
            parse("localhost:5000/games/paper").name,
            "localhost:5000/games/paper:latest"
        );
        assert_eq!(
            parse("ghcr.io/pterodactyl/yolks:java_21").name,
            "ghcr.io/pterodactyl/yolks:java_21"
        );
        let local = parse("~my/image:1");
        assert_eq!(
            (local.name.as_str(), local.local_only),
            ("my/image:1", true)
        );
        assert!(parse("a@sha256:00").pinned);
    }

    #[test]
    fn logins_are_picked_by_registry() {
        assert_eq!(registry("alpine:3"), "docker.io");
        assert_eq!(registry("pterodactyl/x:1"), "docker.io");
        assert_eq!(registry("ghcr.io/a/b:1"), "ghcr.io");
        assert_eq!(registry("localhost/a:1"), "localhost");
        let mut node = Node::default();
        node.registries.insert(
            "ghcr.io".into(),
            crate::settings::Registry {
                username: "me".into(),
                password: "x".into(),
            },
        );
        let found = login("ghcr.io/a/b:1", &node).unwrap();
        assert_eq!(found.username.as_deref(), Some("me"));
        assert!(login("alpine:3", &node).is_none());
    }

    fn info(id: &str, status: &str, current: i64, total: i64) -> CreateImageInfo {
        serde_json::from_value(serde_json::json!({
            "id": id, "status": status,
            "progressDetail": {"current": current, "total": total}
        }))
        .unwrap()
    }

    #[test]
    fn progress_adds_the_layers_up_and_does_not_flood() {
        let mut pull = Pull::new();
        let start = Instant::now();
        let mib = 1024 * 1024;
        let first = pull
            .see(&info("a", "Downloading", 10 * mib, 100 * mib), start)
            .unwrap();
        assert_eq!(first.percent, Some(10));
        assert_eq!(first.text, "downloading the image: 10% (10 MB of 100 MB)");
        assert!(
            pull.see(&info("a", "Downloading", 20 * mib, 100 * mib), start)
                .is_none()
        );
        let later = start + SAY_EVERY;
        let second = pull
            .see(&info("b", "Downloading", 0, 100 * mib), later)
            .unwrap();
        assert_eq!(second.percent, Some(10));
        pull.see(&info("a", "Pull complete", 0, 0), later);
        let done = pull
            .see(&info("b", "Download complete", 0, 0), later + SAY_EVERY)
            .unwrap();
        assert_eq!(done.percent, None);
        assert_eq!(done.text, "unpacking the image");
    }

    #[test]
    fn failures_say_what_to_do() {
        let say = |e: &str| explain("ghcr.io/a/b:1", e);
        assert!(say("write /x: no space left on device").contains("disk is full"));
        assert!(say("manifest unknown").contains("no image has that name"));
        assert!(say("denied: denied").contains("private"));
        assert!(say("dial tcp: lookup ghcr.io").contains("can't reach ghcr.io"));
        assert!(say("odd").ends_with("odd"));
    }
}
