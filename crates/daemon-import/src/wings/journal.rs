use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    Wings,
    Moving,
    Imperium,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub place: Place,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub was_up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub panel: String,
    pub token: String,
    pub key: String,
    pub node: Uuid,
    pub wings_config: PathBuf,
    pub port: u16,
    pub finished: bool,
    pub servers: BTreeMap<Uuid, Entry>,
}

pub fn path(state_dir: &Path) -> PathBuf {
    state_dir.join("wings-takeover.json")
}

impl Journal {
    pub fn read(state_dir: &Path) -> anyhow::Result<Option<Journal>> {
        let file = path(state_dir);
        match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| anyhow::anyhow!("{} is damaged: {e}", file.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(anyhow::anyhow!("could not read {}: {e}", file.display())),
        }
    }

    pub fn save(&self, state_dir: &Path) -> anyhow::Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        daemon_games::settings::write_private(&path(state_dir), &json)?;
        Ok(())
    }

    pub fn set(&mut self, uuid: Uuid, place: Place, note: Option<String>) {
        if let Some(entry) = self.servers.get_mut(&uuid) {
            entry.place = place;
            entry.note = note;
            entry.was_up = false;
        }
    }

    pub fn moving(&mut self, uuid: Uuid, up: bool) -> bool {
        self.servers.get_mut(&uuid).is_some_and(|entry| {
            entry.was_up = up || (entry.place == Place::Moving && entry.was_up);
            entry.place = Place::Moving;
            entry.note = None;
            entry.was_up
        })
    }

    pub fn left(&self) -> usize {
        self.servers
            .values()
            .filter(|s| s.place != Place::Imperium)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn survives_a_restart_and_stays_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        assert!(Journal::read(dir.path()).unwrap().is_none());
        let uuid = Uuid::from_u128(7);
        let mut j = Journal {
            panel: "https://panel.example.com".into(),
            token: "t".into(),
            key: "k".into(),
            node: Uuid::from_u128(1),
            wings_config: "/etc/pterodactyl/config.yml".into(),
            port: 8090,
            finished: false,
            servers: BTreeMap::from([(
                uuid,
                Entry {
                    name: "a".into(),
                    place: Place::Wings,
                    note: None,
                    was_up: false,
                },
            )]),
        };
        assert_eq!(j.left(), 1);
        assert!(!j.moving(uuid, false));
        assert!(j.moving(uuid, true));
        j.save(dir.path()).unwrap();
        let mut again = Journal::read(dir.path()).unwrap().unwrap();
        assert!(again.moving(uuid, false));
        again.set(uuid, Place::Failed, None);
        assert!(!again.moving(uuid, false));
        j.set(uuid, Place::Imperium, None);
        j.save(dir.path()).unwrap();
        let back = Journal::read(dir.path()).unwrap().unwrap();
        assert_eq!(back.left(), 0);
        let mode = std::fs::metadata(path(dir.path()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
