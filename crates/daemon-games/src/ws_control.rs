use std::collections::HashMap;
use std::sync::Mutex;

use serde::Deserialize;
use serde_json::Value;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::tokens::Claims;

#[derive(Debug, Clone)]
pub enum Signal {
    Deny {
        server: Uuid,
        ids: Vec<Uuid>,
        users: Vec<String>,
    },
    Permissions {
        server: Uuid,
        user: String,
        permissions: Vec<String>,
    },
    Broadcast {
        server: Uuid,
        users: Option<Vec<String>>,
        permissions: Vec<String>,
        message: Value,
    },
}

pub enum Effect {
    Nothing,
    Close,
    Send(Value),
}

pub struct Control {
    tx: broadcast::Sender<Signal>,
    denied: Mutex<HashMap<Uuid, u64>>,
    pushed: Mutex<HashMap<(Uuid, String), Vec<String>>>,
}

impl Default for Control {
    fn default() -> Self {
        Control {
            tx: broadcast::channel(256).0,
            denied: Mutex::default(),
            pushed: Mutex::default(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct DenyBody {
    #[serde(default)]
    pub ids: Vec<Uuid>,
    #[serde(default)]
    pub users: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct UserPermissions {
    pub user: String,
    pub permissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct PermissionsBody {
    pub user_permissions: Vec<UserPermissions>,
}

#[derive(Debug, Deserialize)]
pub struct BroadcastBody {
    #[serde(default)]
    pub users: Option<Vec<String>>,
    #[serde(default)]
    pub permissions: Vec<String>,
    pub message: Value,
}

impl Control {
    pub fn subscribe(&self) -> broadcast::Receiver<Signal> {
        self.tx.subscribe()
    }

    pub fn deny(&self, server: Uuid, body: DenyBody) {
        let until = crate::crash::now() + crate::tokens::MAX_TTL;
        {
            let mut denied = self.denied.lock().unwrap_or_else(|e| e.into_inner());
            let now = crate::crash::now();
            denied.retain(|_, exp| *exp >= now);
            for id in &body.ids {
                denied.insert(*id, until);
            }
        }
        let _ = self.tx.send(Signal::Deny {
            server,
            ids: body.ids,
            users: body.users,
        });
    }

    pub fn is_denied(&self, id: Uuid) -> bool {
        self.denied
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&id)
    }

    pub fn push(&self, server: Uuid, body: PermissionsBody) {
        for up in body.user_permissions {
            self.pushed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((server, up.user.clone()), up.permissions.clone());
            let _ = self.tx.send(Signal::Permissions {
                server,
                user: up.user,
                permissions: up.permissions,
            });
        }
    }

    pub fn pushed(&self, server: Uuid, user: &str) -> Option<Vec<String>> {
        self.pushed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(server, user.to_string()))
            .cloned()
    }

    pub fn broadcast(&self, server: Uuid, body: BroadcastBody) {
        let _ = self.tx.send(Signal::Broadcast {
            server,
            users: body.users,
            permissions: body.permissions,
            message: body.message,
        });
    }

    pub fn forget_server(&self, server: Uuid) {
        self.pushed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(s, _), _| *s != server);
    }
}

pub fn apply(signal: Signal, here: Uuid, claims: &mut Option<Claims>) -> Effect {
    match signal {
        Signal::Deny { server, ids, users } if server == here => match claims {
            Some(c) if ids.contains(&c.id) => Effect::Close,
            Some(c) if c.user.as_ref().is_some_and(|u| users.contains(u)) => Effect::Close,
            _ => Effect::Nothing,
        },
        Signal::Permissions {
            server,
            user,
            permissions,
        } if server == here => {
            if let Some(c) = claims
                && c.user.as_deref() == Some(user.as_str())
            {
                c.permissions = permissions;
            }
            Effect::Nothing
        }
        Signal::Broadcast {
            server,
            users,
            permissions,
            message,
        } if server == here => {
            let user_ok = match (&users, claims.as_ref()) {
                (None, _) => true,
                (Some(list), Some(c)) => c.user.as_ref().is_some_and(|u| list.contains(u)),
                (Some(_), None) => false,
            };
            let perms_ok = claims
                .as_ref()
                .is_none_or(|c| permissions.iter().all(|p| c.can(p)));
            if user_ok && perms_ok {
                Effect::Send(message)
            } else {
                Effect::Nothing
            }
        }
        _ => Effect::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokens::Kind;

    fn claims(user: &str, permissions: &[&str]) -> Option<Claims> {
        Some(Claims {
            kind: Kind::Websocket,
            server: Uuid::nil(),
            exp: u64::MAX,
            id: Uuid::new_v4(),
            user: Some(user.into()),
            permissions: permissions.iter().map(|p| p.to_string()).collect(),
            file: None,
            backup: None,
        })
    }

    #[test]
    fn denying_a_user_or_token_closes_their_socket() {
        let here = Uuid::new_v4();
        let mut steve = claims("steve", &["websocket.connect"]);
        let id = steve.as_ref().unwrap().id;
        let deny_other = Signal::Deny {
            server: here,
            ids: vec![],
            users: vec!["alex".into()],
        };
        assert!(matches!(
            apply(deny_other, here, &mut steve),
            Effect::Nothing
        ));
        let elsewhere = Signal::Deny {
            server: Uuid::new_v4(),
            ids: vec![id],
            users: vec![],
        };
        assert!(matches!(
            apply(elsewhere, here, &mut steve),
            Effect::Nothing
        ));
        let by_id = Signal::Deny {
            server: here,
            ids: vec![id],
            users: vec![],
        };
        assert!(matches!(apply(by_id, here, &mut steve), Effect::Close));
        let by_user = Signal::Deny {
            server: here,
            ids: vec![],
            users: vec!["steve".into()],
        };
        assert!(matches!(apply(by_user, here, &mut steve), Effect::Close));
        let mut admin = None;
        let all = Signal::Deny {
            server: here,
            ids: vec![id],
            users: vec!["steve".into()],
        };
        assert!(matches!(apply(all, here, &mut admin), Effect::Nothing));
    }

    #[test]
    fn pushed_permissions_replace_the_tokens() {
        let here = Uuid::new_v4();
        let mut steve = claims("steve", &["websocket.connect", "control.console"]);
        let push = Signal::Permissions {
            server: here,
            user: "steve".into(),
            permissions: vec!["websocket.connect".into()],
        };
        apply(push, here, &mut steve);
        assert!(!steve.as_ref().unwrap().can("control.console"));
    }

    #[test]
    fn broadcasts_go_to_the_right_people() {
        let here = Uuid::new_v4();
        let message = serde_json::json!({"event": "notice", "args": ["restart soon"]});
        let to_admins = |users: Option<Vec<String>>, perms: &[&str]| Signal::Broadcast {
            server: here,
            users,
            permissions: perms.iter().map(|p| p.to_string()).collect(),
            message: message.clone(),
        };
        let mut steve = claims("steve", &["control.console"]);
        assert!(matches!(
            apply(to_admins(None, &[]), here, &mut steve),
            Effect::Send(_)
        ));
        assert!(matches!(
            apply(
                to_admins(None, &["admin.websocket.install"]),
                here,
                &mut steve
            ),
            Effect::Nothing
        ));
        assert!(matches!(
            apply(to_admins(Some(vec!["alex".into()]), &[]), here, &mut steve),
            Effect::Nothing
        ));
        assert!(matches!(
            apply(
                to_admins(Some(vec!["steve".into()]), &["control.console"]),
                here,
                &mut steve
            ),
            Effect::Send(_)
        ));
        let mut admin = None;
        assert!(matches!(
            apply(to_admins(None, &["anything"]), here, &mut admin),
            Effect::Send(_)
        ));
    }
}
