use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tracing::{debug, warn};
use uuid::Uuid;

use super::sessions::{Question, Rights, Sessions};
use crate::report::panel::{Panel, Reply};

pub const PATIENCE: Duration = Duration::from_secs(10);
const AUTH: &str = "/api/daemon/sftp/auth";
const CHECK: &str = "/api/daemon/sftp/check";
const AT_ONCE: usize = 32;
const LONGEST_NAME: usize = 320;

#[derive(Debug, Clone, Copy)]
pub enum Proof<'a> {
    Password(&'a str),
    Offered(&'a str),
    Signed(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub server: Uuid,
    pub user: Uuid,
    pub name: String,
    pub rights: Rights,
    pub recheck: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Yes(Grant),
    No,
    NotNow,
}

pub struct Asker {
    panel: Arc<Panel>,
    lines: Semaphore,
}

fn grant(name: &str, body: &Value) -> Option<Grant> {
    let id = |key: &str| Uuid::parse_str(body.get(key)?.as_str()?).ok();
    let secs = body
        .get("recheckSecs")
        .and_then(Value::as_u64)
        .unwrap_or(60)
        .clamp(10, 240);
    Some(Grant {
        server: id("server")?,
        user: id("user")?,
        name: name.to_string(),
        rights: Rights::from_panel(body),
        recheck: Duration::from_secs(secs),
    })
}

pub fn judge(name: &str, reply: &Reply) -> Answer {
    match reply.status {
        200 => grant(name, &reply.body).map_or(Answer::NotNow, Answer::Yes),
        403 if reply.body.pointer("/error/code").and_then(Value::as_str) == Some("suspended") => {
            Answer::NotNow
        }
        403 => Answer::No,
        _ => Answer::NotNow,
    }
}

pub fn could_be_a_login(name: &str) -> bool {
    name.len() <= LONGEST_NAME
        && name
            .rsplit_once('.')
            .is_some_and(|(user, server)| !user.is_empty() && !server.is_empty())
}

impl Asker {
    pub fn new(panel: Arc<Panel>) -> Self {
        Asker {
            panel,
            lines: Semaphore::new(AT_ONCE),
        }
    }

    pub async fn login(&self, name: &str, ip: Option<&str>, proof: Proof<'_>) -> Answer {
        if !could_be_a_login(name) {
            return Answer::No;
        }
        let mut body = json!({"username": name, "ip": ip});
        match proof {
            Proof::Password("") => return Answer::NotNow,
            Proof::Password(_) if !self.panel.takes_passwords() => {
                warn!(
                    "an SFTP password was refused: the panel is reached over http, so others could read it. Give the panel https, use an SSH key, or allow it on the node's page"
                );
                return Answer::NotNow;
            }
            Proof::Password(password) => body["password"] = json!(password),
            Proof::Offered(key) => {
                body["publicKey"] = json!(key);
                body["probe"] = json!(true);
            }
            Proof::Signed(key) => body["publicKey"] = json!(key),
        }
        let asked = async {
            let _line = self.lines.acquire().await.ok()?;
            match self.panel.post(AUTH, &body, PATIENCE).await {
                Ok(reply) => Some(judge(name, &reply)),
                Err(e) => {
                    warn!(error = %e, "an SFTP login was refused because the panel didn't answer");
                    None
                }
            }
        };
        tokio::time::timeout(PATIENCE, asked)
            .await
            .ok()
            .flatten()
            .unwrap_or(Answer::NotNow)
    }

    pub async fn check(&self, sessions: &Sessions) {
        let question = sessions.question();
        for part in question.parts() {
            let body = Question::body(part);
            let answered = match self.panel.post(CHECK, &body, PATIENCE).await {
                Ok(reply) if reply.ok() => {
                    let now = std::time::Instant::now();
                    sessions.panel_checks(true, now);
                    question.answered(part, &reply.body, now)
                }
                Ok(reply) if reply.status == 404 => {
                    debug!("the panel is too old to check SFTP sessions");
                    sessions.panel_checks(false, std::time::Instant::now());
                    return;
                }
                _ => false,
            };
            if !answered {
                warn!("the panel didn't say who may stay connected over SFTP");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::testing::FakePanel;

    fn yes() -> Value {
        json!({
            "server": Uuid::from_u128(10), "user": Uuid::from_u128(1), "username": "lucky",
            "permissions": [], "read": true, "write": true, "delete": false, "recheckSecs": 60
        })
    }

    fn reply(status: u16, body: Value) -> Reply {
        Reply {
            status,
            body,
            wait_secs: None,
        }
    }

    #[test]
    fn only_a_whole_yes_lets_someone_in() {
        let Answer::Yes(grant) = judge("lucky.a1b2", &reply(200, yes())) else {
            panic!("this is a yes");
        };
        assert_eq!(grant.recheck, Duration::from_secs(60));
        assert!(grant.rights.write && !grant.rights.delete);
        assert_eq!(judge("a.b", &reply(200, json!({}))), Answer::NotNow);
        assert_eq!(judge("a.b", &reply(403, json!({}))), Answer::No);
        let suspended = json!({"error": {"code": "suspended"}});
        assert_eq!(judge("a.b", &reply(403, suspended)), Answer::NotNow);
        for status in [201, 302, 401, 404, 409, 429, 500] {
            assert_eq!(judge("a.b", &reply(status, yes())), Answer::NotNow);
        }
    }

    #[test]
    fn a_long_wait_between_checks_is_not_taken_over() {
        let mut body = yes();
        body["recheckSecs"] = json!(100_000);
        let Answer::Yes(grant) = judge("a.b", &reply(200, body)) else {
            panic!("this is a yes");
        };
        assert_eq!(grant.recheck, Duration::from_secs(240));
    }

    #[tokio::test]
    async fn a_key_is_offered_first_and_proven_after() {
        let panel = FakePanel::start().await;
        panel.reply(AUTH, yes());
        let asker = Asker::new(Arc::new(panel.client()));
        let ip = Some("203.0.113.4");
        let name = "lucky.a1b2c3d4";
        for proof in [
            Proof::Offered("ssh-ed25519 AAAA"),
            Proof::Signed("ssh-ed25519 AAAA"),
            Proof::Password("secret"),
        ] {
            assert!(matches!(asker.login(name, ip, proof).await, Answer::Yes(_)));
        }
        assert_eq!(
            panel.taken(AUTH),
            [
                json!({"username": name, "ip": ip, "publicKey": "ssh-ed25519 AAAA", "probe": true}),
                json!({"username": name, "ip": ip, "publicKey": "ssh-ed25519 AAAA"}),
                json!({"username": name, "ip": ip, "password": "secret"}),
            ]
        );
    }

    #[tokio::test]
    async fn an_earlier_yes_does_not_help_when_the_panel_is_away() {
        let panel = FakePanel::start().await;
        panel.reply(AUTH, yes());
        let asker = Asker::new(Arc::new(panel.client()));
        let proof = Proof::Password("secret");
        assert!(matches!(
            asker.login("a.b", None, proof).await,
            Answer::Yes(_)
        ));
        panel.answer(503);
        assert_eq!(asker.login("a.b", None, proof).await, Answer::NotNow);
    }

    #[tokio::test]
    async fn a_panel_without_checks_does_not_end_a_session() {
        use crate::sftp::sessions::{Entrance, Rights, SILENCE};
        use std::time::Instant;

        let panel = FakePanel::start().await;
        panel.answer_at(CHECK, 404);
        let asker = Asker::new(Arc::new(panel.client()));
        let sessions = Arc::new(Sessions::default());
        let start = Instant::now();
        let entrance = Entrance {
            name: "lucky.a1b2".into(),
            server: Uuid::from_u128(10),
            user: Some(Uuid::from_u128(1)),
            ip: None,
            rights: Rights::ALL,
            recheck: Some(Duration::from_secs(60)),
            local: None,
        };
        let seat = sessions.enter(sessions.ticket(), entrance, start).unwrap();
        asker.check(&sessions).await;
        assert_eq!(sessions.close_silent(start + SILENCE), 0);
        assert!(!seat.guest.is_closed());
        panel.answer_at(CHECK, 503);
        asker.check(&sessions).await;
        assert_eq!(sessions.close_silent(start + SILENCE), 0);
        panel.answer_at(CHECK, 200);
        panel.reply(CHECK, json!({"nothing": 1}));
        asker.check(&sessions).await;
        assert_eq!(sessions.close_silent(start + SILENCE), 1);
    }

    #[tokio::test]
    async fn a_password_never_leaves_over_an_open_connection() {
        let pairing = crate::report::panel::Pairing {
            url: "http://203.0.113.9".into(),
            node: Uuid::from_u128(7),
            local: None,
        };
        let panel = Panel::new(&pairing, "secret".into(), None).unwrap();
        let asker = Asker::new(Arc::new(panel));
        asker.lines.close();
        let answer = asker.login("a.b", None, Proof::Password("x")).await;
        assert_eq!(answer, Answer::NotNow);
        assert!(!asker.panel.takes_passwords());
    }

    #[tokio::test]
    async fn names_that_can_not_be_right_never_reach_the_panel() {
        let panel = FakePanel::start().await;
        let asker = Asker::new(Arc::new(panel.client()));
        let long = format!("{}.a", "x".repeat(400));
        for name in ["root", ".abc", "abc.", long.as_str()] {
            let answer = asker.login(name, None, Proof::Password("x")).await;
            assert_eq!(answer, Answer::No);
        }
        assert_eq!(panel.asked(AUTH), 0);
    }
}
