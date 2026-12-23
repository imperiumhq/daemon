use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct User {
    pub username: String,
    pub server: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Shown {
    pub username: String,
    pub server: Uuid,
    pub password: bool,
    pub keys: usize,
    pub read_only: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Change {
    pub password: Option<String>,
    pub keys: Option<Vec<String>>,
    pub read_only: Option<bool>,
}

pub struct Users {
    path: PathBuf,
    lock: Mutex<()>,
}

pub fn username_ok(name: &str, server: Uuid) -> bool {
    let Some((user, short)) = name.rsplit_once('.') else {
        return false;
    };
    !user.is_empty()
        && user.len() <= 64
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && short == &server.simple().to_string()[..8]
}

pub fn hash(password: &str) -> Result<String> {
    if password.len() < 8 {
        return Err(Error::Invalid(
            "sftp passwords need at least 8 characters".into(),
        ));
    }
    let salt = SaltString::encode_b64(&rand::random::<[u8; 16]>())
        .map_err(|e| Error::Runtime(e.to_string()))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| Error::Runtime(e.to_string()))
}

pub fn verify(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|parsed| {
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok()
        })
        .unwrap_or(false)
}

impl Users {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let private = std::fs::Permissions::from_mode(0o600);
        if let Err(e) = std::fs::set_permissions(&path, private)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %e, "the SFTP users can't be closed to other users");
        }
        let _ = std::fs::remove_file(path.with_extension("tmp"));
        Users {
            path,
            lock: Mutex::new(()),
        }
    }

    pub fn all(&self) -> Vec<User> {
        self.read().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "the SFTP users can't be read");
            Vec::new()
        })
    }

    fn read(&self) -> Result<Vec<User>> {
        crate::kept::list(&self.path)
    }

    fn save(&self, users: &[User]) -> Result<()> {
        crate::settings::write_private(&self.path, &serde_json::to_string_pretty(users)?)
    }

    pub fn find(&self, username: &str) -> Option<User> {
        self.all().into_iter().find(|u| u.username == username)
    }

    pub fn for_server(&self, server: Uuid) -> Vec<Shown> {
        self.all()
            .into_iter()
            .filter(|u| u.server == server)
            .map(|u| Shown {
                username: u.username,
                server: u.server,
                password: u.password.is_some(),
                keys: u.keys.len(),
                read_only: u.read_only,
            })
            .collect()
    }

    pub fn set(&self, server: Uuid, username: &str, change: Change) -> Result<Shown> {
        if !username_ok(username, server) {
            return Err(Error::Invalid(format!(
                "sftp usernames look like name.{}",
                &server.simple().to_string()[..8]
            )));
        }
        for key in change.keys.iter().flatten() {
            russh::keys::PublicKey::from_openssh(key.trim())
                .map_err(|e| Error::Invalid(format!("bad public key: {e}")))?;
        }
        let password = change.password.as_deref().map(hash).transpose()?;
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut users = self.read()?;
        if let Some(other) = users.iter().find(|u| u.username == username)
            && other.server != server
        {
            return Err(Error::Conflict(format!(
                "{username} belongs to another server"
            )));
        }
        let user = match users.iter_mut().find(|u| u.username == username) {
            Some(user) => user,
            None => {
                users.push(User {
                    username: username.to_string(),
                    server,
                    password: None,
                    keys: Vec::new(),
                    read_only: false,
                });
                users.last_mut().expect("just pushed")
            }
        };
        if let Some(password) = password {
            user.password = Some(password);
        }
        if let Some(keys) = change.keys {
            user.keys = keys.into_iter().map(|k| k.trim().to_string()).collect();
        }
        if let Some(read_only) = change.read_only {
            user.read_only = read_only;
        }
        let shown = Shown {
            username: user.username.clone(),
            server,
            password: user.password.is_some(),
            keys: user.keys.len(),
            read_only: user.read_only,
        };
        self.save(&users)?;
        Ok(shown)
    }

    pub fn remove(&self, server: Uuid, username: &str) -> Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let users = self.read()?;
        if !users
            .iter()
            .any(|u| u.username == username && u.server == server)
        {
            return Err(Error::Invalid(format!("no sftp user {username}")));
        }
        let rest: Vec<User> = users
            .into_iter()
            .filter(|u| !(u.username == username && u.server == server))
            .collect();
        self.save(&rest)
    }

    pub fn remove_server(&self, server: Uuid) -> Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let rest: Vec<User> = self
            .read()?
            .into_iter()
            .filter(|u| u.server != server)
            .collect();
        self.save(&rest)
    }

    pub fn check_password(&self, username: &str, password: &str) -> Option<User> {
        let user = self.find(username)?;
        let hash = user.password.as_deref()?;
        verify(password, hash).then_some(user)
    }

    pub fn check_key(&self, username: &str, key: &russh::keys::PublicKey) -> Option<User> {
        let user = self.find(username)?;
        user.keys
            .iter()
            .filter_map(|k| russh::keys::PublicKey::from_openssh(k).ok())
            .any(|k| k.key_data() == key.key_data())
            .then_some(user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGsEuxc1+n4XeJSYg0kdn10ssuEF10L8qdwkUPn8FtHy test@imperium";

    #[test]
    fn only_the_daemon_reads_the_users() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sftp/users.json");
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let set = |users: &Users| {
            let server = Uuid::new_v4();
            let name = format!("steve.{}", &server.to_string()[..8]);
            let keys = Some(vec![KEY.into()]);
            let change = Change {
                keys,
                password: None,
                read_only: None,
            };
            users.set(server, &name, change).unwrap();
        };
        set(&Users::new(&path));
        assert_eq!(mode(), 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(path.with_extension("tmp"), b"old").unwrap();
        let users = Users::new(&path);
        assert_eq!((mode(), users.all().len()), (0o600, 1));
        assert!(!path.with_extension("tmp").exists());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        set(&users);
        assert_eq!((mode(), users.all().len()), (0o600, 2));
    }

    #[test]
    fn users_are_tied_to_one_server() {
        let dir = tempfile::tempdir().unwrap();
        let users = Users::new(dir.path().join("sftp/users.json"));
        let server = Uuid::parse_str("8f2c0e7a-0000-4000-8000-000000000001").unwrap();
        let other = Uuid::new_v4();
        let name = "steve.8f2c0e7a";

        assert!(
            users
                .set(
                    server,
                    "steve",
                    Change {
                        password: None,
                        keys: None,
                        read_only: None
                    }
                )
                .is_err()
        );
        assert!(
            users
                .set(
                    server,
                    name,
                    Change {
                        password: Some("short".into()),
                        keys: None,
                        read_only: None
                    }
                )
                .is_err()
        );
        let shown = users
            .set(
                server,
                name,
                Change {
                    password: Some("correct horse".into()),
                    keys: Some(vec![KEY.into()]),
                    read_only: None,
                },
            )
            .unwrap();
        assert!(shown.password);
        assert_eq!(shown.keys, 1);
        assert!(
            !std::fs::read_to_string(dir.path().join("sftp/users.json"))
                .unwrap()
                .contains("correct horse")
        );

        assert_eq!(
            users.check_password(name, "correct horse").unwrap().server,
            server
        );
        assert!(users.check_password(name, "wrong horse").is_none());
        let key = russh::keys::PublicKey::from_openssh(KEY).unwrap();
        assert!(users.check_key(name, &key).is_some());

        assert!(
            users
                .set(
                    other,
                    name,
                    Change {
                        password: None,
                        keys: None,
                        read_only: None
                    }
                )
                .is_err()
        );
        assert_eq!(users.for_server(server).len(), 1);
        users.remove(server, name).unwrap();
        assert!(users.find(name).is_none());
    }

    #[test]
    fn bad_keys_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let users = Users::new(dir.path().join("users.json"));
        let server = Uuid::new_v4();
        let name = format!("alex.{}", &server.simple().to_string()[..8]);
        let err = users
            .set(
                server,
                &name,
                Change {
                    password: None,
                    keys: Some(vec!["ssh-rsa nope".into()]),
                    read_only: None,
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("bad public key"));
    }
}
