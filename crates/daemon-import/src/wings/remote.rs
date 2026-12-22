use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use daemon_games::model::ServerSpec;
use daemon_games::secure::pair::TOKEN_PREFIX;
use daemon_games::secure::sign::{self, MAC_HEADER};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::roll::{Side, Status};

const MAX_REPLY: usize = 256 * 1024 * 1024;

pub struct Http {
    client: reqwest::Client,
    base: String,
    token: String,
    who: &'static str,
    clock: Option<AtomicI64>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_millis()).ok())
        .unwrap_or(0)
}

pub fn signs(token: &str) -> bool {
    token.starts_with(TOKEN_PREFIX)
}

impl Http {
    pub fn new(
        base: &str,
        token: &str,
        who: &'static str,
        own_machine: bool,
    ) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(own_machine)
            .build()?;
        Ok(Http {
            client,
            base: base.trim_end_matches('/').to_string(),
            token: token.to_string(),
            who,
            clock: None,
        })
    }

    pub fn panel(base: &str, token: &str) -> anyhow::Result<Self> {
        Ok(Http {
            clock: signs(token).then(AtomicI64::default),
            ..Http::new(base, token, "the panel", false)?
        })
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> anyhow::Result<Value> {
        let answer = request
            .bearer_auth(&self.token)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("{} did not answer at {}", self.who, self.base))?;
        let status = answer.status().as_u16();
        let text = answer.text().await.unwrap_or_default();
        self.understood(status, text.as_bytes())
    }

    fn understood(&self, status: u16, text: &[u8]) -> anyhow::Result<Value> {
        let body: Value = serde_json::from_slice(text).unwrap_or(Value::Null);
        if (200..300).contains(&status) {
            return Ok(body);
        }
        let said = body
            .pointer("/error/message")
            .or_else(|| body.get("error"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("error {status}"));
        anyhow::bail!("{} said: {said}", self.who)
    }

    async fn signed(&self, clock: &AtomicI64, path: &str, body: &Value) -> anyhow::Result<Value> {
        let body = serde_json::to_vec(body)?;
        let lost = |_| anyhow::anyhow!("{} did not answer at {}", self.who, self.base);
        for again in [true, false] {
            let nonce = sign::nonce();
            let at = now_ms().saturating_add(clock.load(Ordering::Relaxed));
            let mut answer = self
                .client
                .post(format!("{}{path}", self.base))
                .header("accept", "application/json")
                .header("content-type", "application/json")
                .header(
                    "authorization",
                    sign::takeover(&self.token, at, &nonce, path, &body),
                )
                .body(body.clone())
                .send()
                .await
                .map_err(lost)?;
            let status = answer.status().as_u16();
            let given = answer
                .headers()
                .get(MAC_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let mut text = Vec::new();
            while let Some(chunk) = answer.chunk().await.map_err(lost)? {
                if text.len() + chunk.len() > MAX_REPLY {
                    anyhow::bail!("the answer of {} is too long", self.who);
                }
                text.extend_from_slice(&chunk);
            }
            if !sign::takeover_answer_fits(&self.token, &nonce, status, &text, &given) {
                if status == 401 {
                    anyhow::bail!("the panel doesn't take this token: it is wrong, already used or too old. Open the import in the panel and copy the command again");
                }
                anyhow::bail!("the answer (status {status}) didn't come from the panel that made this command, so it was ignored. Something between this machine and the panel changed it");
            }
            let said: Value = serde_json::from_slice(&text).unwrap_or(Value::Null);
            let off = said.pointer("/error/code").and_then(Value::as_str) == Some("clock");
            match said.get("now").and_then(Value::as_i64) {
                Some(now) if status == 401 && off && again => {
                    clock.store(now.saturating_sub(now_ms()), Ordering::Relaxed);
                }
                _ => return self.understood(status, &text),
            }
        }
        anyhow::bail!("{} doesn't agree on the time", self.who)
    }

    pub async fn get(&self, path: &str) -> anyhow::Result<Value> {
        self.send(self.client.get(format!("{}{path}", self.base)))
            .await
    }

    pub async fn post(&self, path: &str, body: &Value) -> anyhow::Result<Value> {
        if let Some(clock) = &self.clock {
            return self.signed(clock, path, body).await;
        }
        self.send(self.client.post(format!("{}{path}", self.base)).json(body))
            .await
    }

    pub async fn put(&self, path: &str, body: &Value) -> anyhow::Result<Value> {
        self.send(self.client.put(format!("{}{path}", self.base)).json(body))
            .await
    }

    pub async fn ask<T: DeserializeOwned>(&self, path: &str, body: &Value) -> anyhow::Result<T> {
        let answer = self.post(path, body).await?;
        serde_json::from_value(answer)
            .map_err(|e| anyhow::anyhow!("{} sent something unexpected: {e}", self.who))
    }
}

pub struct Wings(pub Http);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub uuid: Uuid,
    pub name: String,
    pub status: Status,
}

pub fn wings_status(v: &Value) -> Status {
    match v.get("state").and_then(Value::as_str) {
        Some("running") => Status::Running,
        Some("starting") => Status::Starting,
        Some("stopping") => Status::Stopping,
        Some("offline") => Status::Offline,
        _ => Status::Busy,
    }
}

impl Wings {
    pub async fn list(&self) -> anyhow::Result<Vec<Known>> {
        let all = self.0.get("/api/servers").await?;
        Ok(all
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| {
                let uuid = s
                    .pointer("/configuration/uuid")
                    .or_else(|| s.get("uuid"))
                    .and_then(Value::as_str)?;
                Some(Known {
                    uuid: uuid.parse().ok()?,
                    name: s
                        .pointer("/configuration/meta/name")
                        .and_then(Value::as_str)
                        .unwrap_or(uuid)
                        .to_string(),
                    status: wings_status(s),
                })
            })
            .collect())
    }
}

impl Side for Wings {
    async fn status(&self, uuid: Uuid) -> anyhow::Result<Status> {
        Ok(wings_status(
            &self.0.get(&format!("/api/servers/{uuid}")).await?,
        ))
    }

    async fn start(&self, uuid: Uuid) -> anyhow::Result<()> {
        let body = json!({"action": "start", "wait_seconds": 30});
        self.0
            .post(&format!("/api/servers/{uuid}/power"), &body)
            .await
            .map(|_| ())
    }

    async fn stop(&self, uuid: Uuid) -> anyhow::Result<()> {
        let body = json!({"action": "stop", "wait_seconds": 30});
        self.0
            .post(&format!("/api/servers/{uuid}/power"), &body)
            .await
            .map(|_| ())
    }
}

pub struct Ours(pub Http);

impl Ours {
    pub async fn know(&self, spec: &ServerSpec) -> anyhow::Result<()> {
        let known = self.0.get("/api/servers").await?;
        let id = spec.uuid.to_string();
        let there = known
            .as_array()
            .into_iter()
            .flatten()
            .any(|s| s.get("uuid").and_then(Value::as_str) == Some(id.as_str()));
        if !there {
            let quiet = ServerSpec {
                install: None,
                ..spec.clone()
            };
            self.0
                .post("/api/servers", &serde_json::to_value(quiet)?)
                .await?;
        }
        self.0
            .put(&format!("/api/servers/{id}"), &serde_json::to_value(spec)?)
            .await
            .map(|_| ())
    }
}

pub fn our_status(v: &Value) -> Status {
    match v.get("state").and_then(Value::as_str) {
        Some("running") => Status::Running,
        Some("starting") => Status::Starting,
        Some("stopping") => Status::Stopping,
        Some("crashed") => Status::Crashed,
        Some("offline") => Status::Offline,
        _ => Status::Busy,
    }
}

impl Side for Ours {
    async fn status(&self, uuid: Uuid) -> anyhow::Result<Status> {
        Ok(our_status(
            &self.0.get(&format!("/api/servers/{uuid}")).await?,
        ))
    }

    async fn start(&self, uuid: Uuid) -> anyhow::Result<()> {
        self.0
            .post(
                &format!("/api/servers/{uuid}/power"),
                &json!({"action": "start"}),
            )
            .await
            .map(|_| ())
    }

    async fn stop(&self, uuid: Uuid) -> anyhow::Result<()> {
        self.0
            .post(
                &format!("/api/servers/{uuid}/power"),
                &json!({"action": "stop"}),
            )
            .await
            .map(|_| ())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Plan {
    pub node: PlanNode,
    pub servers: Vec<Value>,
    #[serde(default)]
    pub backups: Vec<PlanBackup>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PlanNode {
    pub uuid: Uuid,
    pub name: String,
    #[serde(default)]
    pub address: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanBackup {
    pub server: Uuid,
    pub id: Uuid,
    pub bytes: u64,
    pub created_at: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Paired {
    pub node_uuid: Uuid,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
}

impl Paired {
    pub fn key(&self, command: &str, ours: &str) -> anyhow::Result<String> {
        match (signs(command), &self.nonce, &self.token) {
            (true, Some(theirs), None) if sign::good_nonce(theirs) => {
                Ok(sign::node_key(command, ours, theirs))
            }
            (false, _, Some(key)) if !key.is_empty() => Ok(key.clone()),
            _ => anyhow::bail!("the panel's answer to the pairing is incomplete"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Reach {
    pub reached: bool,
    #[serde(default)]
    pub why: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const TOKEN: &str = "imp2_the-command-from-the-panel-0123456789";
    const PATH: &str = "/api/import/takeover/plan";

    type Reply = Box<dyn Fn(usize, &str) -> (u16, String, String) + Send + Sync>;

    async fn panel(reply: Reply) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let heard = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let (mut line, _) = listener.accept().await.unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = line.read(&mut buf).await.unwrap();
                    got.extend_from_slice(&buf[..n]);
                    if n == 0 || got.ends_with(b"}") {
                        break;
                    }
                }
                let asked = String::from_utf8(got).unwrap();
                let nonce = asked
                    .split("Imperium-Takeover ")
                    .nth(1)
                    .and_then(|rest| rest.split('.').nth(2))
                    .unwrap_or_default()
                    .to_string();
                let count = {
                    let mut all = heard.lock().unwrap();
                    all.push(asked);
                    all.len()
                };
                let (status, body, mac) = reply(count, &nonce);
                let head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n{MAC_HEADER}: {mac}\r\n\r\n",
                    body.len()
                );
                line.write_all(format!("{head}{body}").as_bytes())
                    .await
                    .unwrap();
            }
        });
        (base, seen)
    }

    fn signed(token: &str, nonce: &str, status: u16, body: &str) -> (u16, String, String) {
        let mac = sign::takeover_answer(token, nonce, status, body.as_bytes());
        (status, body.to_string(), mac)
    }

    #[tokio::test]
    async fn a_signed_command_never_leaves_this_machine() {
        let (base, seen) = panel(Box::new(|_, nonce| {
            signed(TOKEN, nonce, 200, r#"{"ok":true}"#)
        }))
        .await;
        let said = Http::panel(&base, TOKEN).unwrap();
        let body = json!({"wingsUuid": "a"});
        assert_eq!(said.post(PATH, &body).await.unwrap(), json!({"ok": true}));
        assert_eq!(said.post(PATH, &body).await.unwrap(), json!({"ok": true}));
        let seen = seen.lock().unwrap();
        assert!(seen.iter().all(|asked| !asked.contains("imp2_")));
        assert!(seen.iter().all(|asked| !asked.contains("Bearer")));
        assert_ne!(seen[0], seen[1]);
    }

    #[tokio::test]
    async fn an_answer_that_someone_changed_is_ignored() {
        type Change = fn(&str) -> (u16, String, String);
        let changes: [Change; 5] = [
            |_| (200, "{}".into(), String::new()),
            |nonce| signed("imp2_another", nonce, 200, "{}"),
            |_| signed(TOKEN, &"ab".repeat(32), 200, "{}"),
            |nonce| (201, "{}".into(), signed(TOKEN, nonce, 200, "{}").2),
            |nonce| (200, "[]".into(), signed(TOKEN, nonce, 200, "{}").2),
        ];
        for change in changes {
            let (base, seen) = panel(Box::new(move |_, nonce| change(nonce))).await;
            let said = Http::panel(&base, TOKEN).unwrap();
            assert!(said.post(PATH, &json!({})).await.is_err());
            assert_eq!(seen.lock().unwrap().len(), 1);
        }
        let (base, _) = panel(Box::new(|_, _| (401, "{}".into(), String::new()))).await;
        let refused = Http::panel(&base, TOKEN).unwrap();
        let why = refused.post(PATH, &json!({})).await.unwrap_err();
        assert!(why.to_string().contains("already used"));
    }

    #[tokio::test]
    async fn the_time_of_the_panel_is_taken_once() {
        let clock = r#"{"error":{"code":"clock"},"now":4000000000000}"#;
        let (base, seen) = panel(Box::new(move |count, nonce| match count {
            1 => signed(TOKEN, nonce, 401, clock),
            _ => signed(TOKEN, nonce, 200, "{}"),
        }))
        .await;
        let said = Http::panel(&base, TOKEN).unwrap();
        assert!(said.post(PATH, &json!({})).await.is_ok());
        let at = |asked: &str| {
            let rest = asked.split("Imperium-Takeover ").nth(1).unwrap();
            rest.split('.').nth(1).unwrap().parse::<i64>().unwrap()
        };
        assert!(at(&seen.lock().unwrap()[1]) >= 4_000_000_000_000);
        let (base, seen) = panel(Box::new(move |_, nonce| signed(TOKEN, nonce, 401, clock))).await;
        let stuck = Http::panel(&base, TOKEN).unwrap();
        assert!(stuck.post(PATH, &json!({})).await.is_err());
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn the_key_is_worked_out_and_never_taken_from_a_newer_panel() {
        let read = |v: Value| serde_json::from_value::<Paired>(v).unwrap();
        let node = "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11";
        let (ours, theirs) = ("ab".repeat(32), "cd".repeat(32));
        let new = read(json!({"nodeUuid": node, "nonce": theirs}));
        assert_eq!(
            new.key(TOKEN, &ours).unwrap(),
            sign::node_key(TOKEN, &ours, &theirs)
        );
        assert!(new.key("older", &ours).is_err());
        let old = read(json!({"nodeUuid": node, "token": "k"}));
        assert_eq!(old.key("older", &ours).unwrap(), "k");
        assert!(old.key(TOKEN, &ours).is_err());
        let both = read(json!({"nodeUuid": node, "token": "k", "nonce": theirs}));
        assert!(both.key(TOKEN, &ours).is_err());
        let short = read(json!({"nodeUuid": node, "nonce": "x"}));
        assert!(short.key(TOKEN, &ours).is_err());
    }

    #[test]
    fn unknown_states_are_never_taken_for_stopped() {
        assert_eq!(wings_status(&json!({"state": "running"})), Status::Running);
        assert_eq!(wings_status(&json!({"state": "odd"})), Status::Busy);
        assert_eq!(wings_status(&json!({})), Status::Busy);
        assert_eq!(our_status(&json!({"state": "installing"})), Status::Busy);
        assert_eq!(our_status(&json!({})), Status::Busy);
    }
}
