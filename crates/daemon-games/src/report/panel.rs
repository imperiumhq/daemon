use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use serde_json::Value;
use uuid::Uuid;

use crate::secure::Channel;
use crate::secure::sign::{self, Call, MAC_HEADER};
use crate::{Error, Result};

const CONNECT: Duration = Duration::from_secs(5);
const MAX_REPLY: usize = 1024 * 1024;
pub const NODE_CONF: &str = "node.conf";
const PANEL_CA: &str = "panel-ca.crt";

pub struct Panel {
    url: String,
    base: String,
    node: Uuid,
    channel: Channel,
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
    pub local: Option<String>,
}

pub fn read_pairing(text: &str) -> Result<Pairing> {
    let found = |name: &str| {
        text.lines()
            .filter_map(|line| line.trim().split_once('='))
            .filter(|(key, _)| key.trim() == name)
            .map(|(_, value)| value.trim().trim_matches(['"', '\'']).to_string())
            .next_back()
            .filter(|value| !value.is_empty())
    };
    let value = |name: &str| {
        found(name).ok_or_else(|| Error::Invalid(format!("{NODE_CONF} has no {name}")))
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
    let local = found("PANEL_LOCAL_URL").map(|url| url.trim_end_matches('/').to_string());
    if local.as_deref().is_some_and(|url| !home(url)) {
        return Err(Error::Invalid(format!(
            "PANEL_LOCAL_URL in {NODE_CONF} must be on this machine, like http://127.0.0.1:3080"
        )));
    }
    Ok(Pairing { url, node, local })
}

fn host_of(url: &str) -> Option<(bool, String)> {
    let url = reqwest::Url::parse(url).ok()?;
    let host = url.host_str()?.trim_matches(['[', ']']).to_string();
    Some((url.scheme() == "https", host))
}

pub fn home(url: &str) -> bool {
    host_of(url).is_some_and(|(_, host)| {
        host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    })
}

fn is_ours(ip: IpAddr) -> bool {
    let borrowed = ["ipv4", "ipv6"].iter().any(|family| {
        std::fs::read_to_string(format!("/proc/sys/net/{family}/ip_nonlocal_bind"))
            .is_ok_and(|on| on.trim() != "0")
    });
    !borrowed && !ip.is_unspecified() && std::net::UdpSocket::bind((ip, 0)).is_ok()
}

pub fn unread(url: &str) -> bool {
    host_of(url)
        .is_some_and(|(tls, host)| tls || home(url) || host.parse::<IpAddr>().is_ok_and(is_ours))
}

pub fn client(ca: Option<&[u8]>) -> Result<reqwest::Client> {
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
    client.build().map_err(|e| Error::Runtime(e.to_string()))
}

pub fn read_ca(dir: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(dir.join(PANEL_CA)) {
        Ok(pem) => Ok(Some(pem)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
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
    pub fn new(pairing: &Pairing, channel: Channel, ca: Option<&[u8]>) -> Result<Self> {
        Ok(Panel {
            url: pairing.url.clone(),
            base: pairing.local.clone().unwrap_or_else(|| pairing.url.clone()),
            node: pairing.node,
            channel,
            client: client(ca)?,
        })
    }

    pub fn load(dir: &Path, channel: Channel) -> Result<Option<Self>> {
        let text = match std::fs::read_to_string(dir.join(NODE_CONF)) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let ca = read_ca(dir)?;
        Panel::new(&read_pairing(&text)?, channel, ca.as_deref()).map(Some)
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn unread(&self) -> bool {
        unread(&self.base)
    }

    pub fn takes_passwords(&self) -> bool {
        self.unread() || self.channel.passwords_allowed()
    }

    pub fn passwords(&self) -> &'static str {
        match (self.unread(), self.channel.passwords_allowed()) {
            (true, _) => "safe",
            (false, true) => "allowed",
            (false, false) => "refused",
        }
    }

    pub async fn post(&self, path: &str, body: &Value, limit: Duration) -> Result<Reply> {
        let bytes = serde_json::to_vec(body)?;
        let asked = async {
            let reply = self.once(path, &bytes).await?;
            match self.channel.only().then(|| other_clock(&reply)).flatten() {
                Some(theirs) => {
                    self.channel.set_clock(theirs);
                    self.once(path, &bytes).await
                }
                None => Ok(reply),
            }
        };
        tokio::time::timeout(limit, asked)
            .await
            .map_err(|_| Error::Unavailable("the panel took too long to answer".into()))?
    }

    async fn once(&self, path: &str, body: &[u8]) -> Result<Reply> {
        let key = self.channel.key();
        let nonce = self.channel.only().then(sign::nonce);
        let node = self.node.to_string();
        let who = match &nonce {
            None => format!("Bearer {node}.{key}"),
            Some(nonce) => sign::call(
                &key,
                &Call {
                    node: &node,
                    at: self.channel.now_ms(),
                    nonce,
                    method: "POST",
                    path,
                    body,
                },
            ),
        };
        let mut reply = self
            .client
            .post(format!("{}{path}", self.base))
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, who)
            .body(body.to_vec())
            .send()
            .await
            .map_err(unreachable)?;
        let status = reply.status().as_u16();
        let header = |name: &str| {
            let value = reply.headers().get(name)?.to_str().ok()?;
            Some(value.trim().to_string())
        };
        let wait_secs = header(RETRY_AFTER.as_str()).and_then(|v| v.parse().ok());
        let given = header(MAC_HEADER).unwrap_or_default();
        let mut bytes = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(unreachable)? {
            if bytes.len() + chunk.len() > MAX_REPLY {
                return Err(Error::Unavailable("the panel's answer is too long".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        if let Some(nonce) = nonce
            && !sign::answer_fits(&key, &nonce, status, &bytes, &given)
        {
            return Err(Error::Unavailable(format!(
                "an answer with status {status} came back that the panel didn't sign"
            )));
        }
        Ok(Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            wait_secs,
        })
    }
}

fn other_clock(reply: &Reply) -> Option<i64> {
    let code = reply.body.pointer("/error/code").and_then(Value::as_str);
    match (reply.status, code) {
        (401, Some("clock")) => reply.body.get("now")?.as_i64(),
        _ => None,
    }
}

fn unreachable(e: reqwest::Error) -> Error {
    let text: String = e.without_url().to_string().chars().take(300).collect();
    Error::Unavailable(format!("the panel can't be reached: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::testing::FakePanel;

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
        assert!(Panel::load(dir.path(), "secret".into()).unwrap().is_none());
        std::fs::write(dir.path().join(NODE_CONF), "PANEL_URL=\n").unwrap();
        assert!(Panel::load(dir.path(), "secret".into()).is_err());
        std::fs::write(dir.path().join(NODE_CONF), CONF).unwrap();
        let panel = Panel::load(dir.path(), "secret".into()).unwrap().unwrap();
        assert_eq!(
            panel.node.to_string(),
            "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11"
        );
        assert_eq!(panel.channel.key(), "secret");
    }

    #[test]
    fn a_panel_on_this_machine_is_called_directly() {
        let local = format!("{CONF}PANEL_LOCAL_URL=http://127.0.0.1:3080/\n");
        let pairing = read_pairing(&local).unwrap();
        assert_eq!(pairing.local.as_deref(), Some("http://127.0.0.1:3080"));
        let panel = Panel::new(&pairing, "secret".into(), None).unwrap();
        assert_eq!(panel.url(), "https://panel.example.com");
        assert_eq!(panel.base, "http://127.0.0.1:3080");
        let elsewhere = format!("{CONF}PANEL_LOCAL_URL=http://203.0.113.9:3080\n");
        assert!(read_pairing(&elsewhere).is_err());
    }

    #[test]
    fn only_https_and_this_machine_can_not_be_read_by_others() {
        for url in [
            "https://panel.example.com",
            "https://203.0.113.9",
            "http://127.0.0.1:3080",
            "http://[::1]:3080",
            "http://localhost:3080",
        ] {
            assert!(unread(url), "{url}");
        }
        for url in [
            "http://203.0.113.9",
            "http://panel.example.com",
            "http://localhost.example.com",
            "http://0.0.0.0:3080",
            "nonsense",
        ] {
            assert!(!unread(url), "{url}");
        }
    }

    const PATH: &str = "/api/daemon/state";
    const KEY: &str = "a-node-key-that-is-long-enough-1234567890";
    const LIMIT: Duration = Duration::from_secs(30);

    fn closed(dir: &Path) -> Channel {
        let conf = dir.join(NODE_CONF);
        std::fs::write(&conf, format!("{CONF}ENCRYPTED_ONLY=yes\n")).unwrap();
        let files = crate::secure::Files {
            key: None,
            conf: Some(conf),
        };
        Channel::open(KEY, files).unwrap()
    }

    #[tokio::test]
    async fn an_older_panel_still_gets_the_key_itself() {
        let fake = FakePanel::start().await;
        let panel = fake.client();
        assert!(panel.post(PATH, &Value::Null, LIMIT).await.unwrap().ok());
        assert!(fake.keys()[0].starts_with("Bearer "));
    }

    #[tokio::test]
    async fn a_newer_panel_never_sees_the_key_and_signs_its_answers() {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakePanel::start().await;
        fake.signs_with(KEY);
        let panel = fake.client_with(closed(dir.path()));
        assert!(panel.post(PATH, &Value::Null, LIMIT).await.unwrap().ok());
        assert!(panel.post(PATH, &Value::Null, LIMIT).await.unwrap().ok());
        let keys = fake.keys();
        assert!(keys.iter().all(|k| k.starts_with("Imperium-1 ")));
        assert!(keys.iter().all(|k| !k.contains(KEY)));
        assert_ne!(keys[0], keys[1]);
    }

    #[tokio::test]
    async fn an_answer_from_someone_else_is_not_believed() {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakePanel::start().await;
        let panel = fake.client_with(closed(dir.path()));
        assert!(panel.post(PATH, &Value::Null, LIMIT).await.is_err());
        fake.signs_with("another key");
        assert!(panel.post(PATH, &Value::Null, LIMIT).await.is_err());
        for status in [401, 404, 500] {
            fake.answer(status);
            assert!(panel.post(PATH, &Value::Null, LIMIT).await.is_err());
        }
        assert!(fake.keys().iter().all(|k| k.starts_with("Imperium-1 ")));
    }

    #[tokio::test]
    async fn a_wrong_clock_is_put_right_once_by_the_panel_only() {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakePanel::start().await;
        let channel = closed(dir.path());
        let panel = fake.client_with(channel.clone());
        let later = channel.now_ms() + 86_400_000;
        let clock = serde_json::json!({"error": {"code": "clock"}, "now": later});
        fake.answer_once(PATH, 401, clock.clone());
        assert!(panel.post(PATH, &Value::Null, LIMIT).await.is_err());
        assert!(channel.now_ms() < later);
        fake.signs_with(KEY);
        fake.answer_once(PATH, 401, clock);
        assert!(panel.post(PATH, &Value::Null, LIMIT).await.unwrap().ok());
        assert!(channel.now_ms() >= later);
        assert_eq!(fake.asked(PATH), 3);
    }

    #[test]
    fn passwords_need_a_connection_nobody_else_can_read() {
        let dir = tempfile::tempdir().unwrap();
        let channel = closed(dir.path());
        let panel = |url: &str| {
            let pairing = Pairing {
                url: url.into(),
                node: Uuid::from_u128(7),
                local: None,
            };
            Panel::new(&pairing, channel.clone(), None).unwrap()
        };
        assert_eq!(panel("https://panel.example.com").passwords(), "safe");
        assert_eq!(panel("http://127.0.0.1:3080").passwords(), "safe");
        let open = panel("http://203.0.113.9");
        assert_eq!(open.passwords(), "refused");
        assert!(!open.takes_passwords());
        channel.allow_passwords(true).unwrap();
        assert_eq!(open.passwords(), "allowed");
        assert!(open.takes_passwords());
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
