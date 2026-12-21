use std::time::Duration;

use daemon_games::model::ServerSpec;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::roll::{Side, Status};

pub struct Http {
    client: reqwest::Client,
    base: String,
    token: String,
    who: &'static str,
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
        })
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> anyhow::Result<Value> {
        let answer = request
            .bearer_auth(&self.token)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("{} did not answer at {}", self.who, self.base))?;
        let status = answer.status();
        let text = answer.text().await.unwrap_or_default();
        let body: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(body);
        }
        let said = body
            .pointer("/error/message")
            .or_else(|| body.get("error"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("error {}", status.as_u16()));
        anyhow::bail!("{} said: {said}", self.who)
    }

    pub async fn get(&self, path: &str) -> anyhow::Result<Value> {
        self.send(self.client.get(format!("{}{path}", self.base)))
            .await
    }

    pub async fn post(&self, path: &str, body: &Value) -> anyhow::Result<Value> {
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
    pub token: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Reach {
    pub reached: bool,
    #[serde(default)]
    pub why: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_states_are_never_taken_for_stopped() {
        assert_eq!(wings_status(&json!({"state": "running"})), Status::Running);
        assert_eq!(wings_status(&json!({"state": "odd"})), Status::Busy);
        assert_eq!(wings_status(&json!({})), Status::Busy);
        assert_eq!(our_status(&json!({"state": "installing"})), Status::Busy);
        assert_eq!(our_status(&json!({})), Status::Busy);
    }
}
