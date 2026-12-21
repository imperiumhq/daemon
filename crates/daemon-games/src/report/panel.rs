use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, RETRY_AFTER};
use serde_json::Value;
use uuid::Uuid;

use crate::{Error, Result};

const CONNECT: Duration = Duration::from_secs(5);
const MAX_REPLY: usize = 1024 * 1024;
const NODE_CONF: &str = "node.conf";
const PANEL_CA: &str = "panel-ca.crt";

pub struct Panel {
    base: String,
    bearer: String,
    client: reqwest::Client,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
    pub wait_secs: Option<u64>,
}

impl Reply {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn message(&self) -> String {
        ["/error/message", "/message", "/error"]
            .iter()
            .find_map(|at| self.body.pointer(at).and_then(Value::as_str))
            .unwrap_or("no reason given")
            .chars()
            .take(300)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pairing {
    pub url: String,
    pub node: Uuid,
}

pub fn read_pairing(text: &str) -> Result<Pairing> {
    let value = |name: &str| {
        text.lines()
            .filter_map(|line| line.trim().split_once('='))
            .filter(|(key, _)| key.trim() == name)
            .map(|(_, value)| value.trim().trim_matches(['"', '\'']).to_string())
            .next_back()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| Error::Invalid(format!("{NODE_CONF} has no {name}")))
    };
    let url = value("PANEL_URL")?.trim_end_matches('/').to_string();
    let parsed = reqwest::Url::parse(&url)
        .map_err(|_| Error::Invalid(format!("PANEL_URL in {NODE_CONF} isn't an address")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::Invalid(format!(
            "PANEL_URL in {NODE_CONF} must be http or https"
        )));
    }
    let node = Uuid::parse_str(&value("NODE_UUID")?)
        .map_err(|_| Error::Invalid(format!("NODE_UUID in {NODE_CONF} isn't a uuid")))?;
    Ok(Pairing { url, node })
}

pub fn config_dir(data_dir: &Path) -> PathBuf {
    let usual = Path::new("var/lib/imperium/games");
    match data_dir.ends_with(usual) {
        true => data_dir
            .ancestors()
            .nth(usual.components().count())
            .unwrap_or(Path::new("/"))
            .join("etc/imperium"),
        false => PathBuf::from("/etc/imperium"),
    }
}

impl Panel {
    pub fn new(pairing: &Pairing, token: &str, ca: Option<&[u8]>) -> Result<Self> {
        let mut client = reqwest::Client::builder()
            .connect_timeout(CONNECT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("imperiumd/", env!("CARGO_PKG_VERSION")));
        if let Some(pem) = ca {
            let found = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|e| Error::Invalid(format!("{PANEL_CA}: {e}")))?;
            for certificate in found {
                client = client.add_root_certificate(certificate);
            }
        }
        Ok(Panel {
            base: pairing.url.clone(),
            bearer: format!("{}.{token}", pairing.node),
            client: client.build().map_err(|e| Error::Runtime(e.to_string()))?,
        })
    }

    pub fn load(dir: &Path, token: &str) -> Result<Option<Self>> {
        let text = match std::fs::read_to_string(dir.join(NODE_CONF)) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let ca = match std::fs::read(dir.join(PANEL_CA)) {
            Ok(pem) => Some(pem),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Panel::new(&read_pairing(&text)?, token, ca.as_deref()).map(Some)
    }

    pub fn url(&self) -> &str {
        &self.base
    }

    pub async fn post(&self, path: &str, body: &Value, limit: Duration) -> Result<Reply> {
        let bytes = serde_json::to_vec(body)?;
        let asked = async {
            let mut reply = self
                .client
                .post(format!("{}{path}", self.base))
                .header(CONTENT_TYPE, "application/json")
                .body(bytes)
                .bearer_auth(&self.bearer)
                .send()
                .await
                .map_err(unreachable)?;
            let status = reply.status().as_u16();
            let wait_secs = reply
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse().ok());
            let mut bytes = Vec::new();
            while let Some(chunk) = reply.chunk().await.map_err(unreachable)? {
                if bytes.len() + chunk.len() > MAX_REPLY {
                    return Err(Error::Unavailable("the panel's answer is too long".into()));
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(Reply {
                status,
                body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
                wait_secs,
            })
        };
        tokio::time::timeout(limit, asked)
            .await
            .map_err(|_| Error::Unavailable("the panel took too long to answer".into()))?
    }
}

fn unreachable(e: reqwest::Error) -> Error {
    let text: String = e.without_url().to_string().chars().take(300).collect();
    Error::Unavailable(format!("the panel can't be reached: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "# paired\nPANEL_URL=https://panel.example.com/\nNODE_UUID=6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11\nNODE_ADDRESS=10.0.0.2\n";

    #[test]
    fn reads_what_the_installer_writes() {
        let pairing = read_pairing(CONF).unwrap();
        assert_eq!(pairing.url, "https://panel.example.com");
        assert_eq!(
            pairing.node.to_string(),
            "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11"
        );
    }

    #[test]
    fn a_broken_file_is_an_error_and_not_an_unpaired_node() {
        assert!(read_pairing("PANEL_URL=https://a.example\n").is_err());
        assert!(read_pairing(&CONF.replace("https", "ftp")).is_err());
        assert!(read_pairing(&CONF.replace("6d3c1f0e", "x")).is_err());
        let dir = tempfile::tempdir().unwrap();
        assert!(Panel::load(dir.path(), "secret").unwrap().is_none());
        std::fs::write(dir.path().join(NODE_CONF), "PANEL_URL=\n").unwrap();
        assert!(Panel::load(dir.path(), "secret").is_err());
        std::fs::write(dir.path().join(NODE_CONF), CONF).unwrap();
        let panel = Panel::load(dir.path(), "secret").unwrap().unwrap();
        assert_eq!(panel.bearer, "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11.secret");
    }

    #[test]
    fn the_settings_are_found_next_to_the_data() {
        let dir = |path: &str| config_dir(Path::new(path));
        assert_eq!(dir("/var/lib/imperium/games"), Path::new("/etc/imperium"));
        assert_eq!(
            dir("/tmp/lab/var/lib/imperium/games"),
            Path::new("/tmp/lab/etc/imperium")
        );
        assert_eq!(dir("/srv/games"), Path::new("/etc/imperium"));
    }

    #[test]
    fn the_reason_is_read_from_the_answer() {
        let reply = |body: Value| Reply {
            status: 403,
            body,
            wait_secs: None,
        };
        assert_eq!(
            reply(serde_json::json!({"error": {"code": "x", "message": "no"}})).message(),
            "no"
        );
        assert_eq!(reply(Value::Null).message(), "no reason given");
        assert!(!reply(Value::Null).ok());
    }
}
