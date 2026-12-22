use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use daemon_games::remote::{Adapter, Entry};
use daemon_games::settings::{write_private, Node, Registry, Settings};
use uuid::Uuid;

use super::config::WingsConfig;
use super::remote::PlanBackup;

pub fn settings(config: &WingsConfig, port: u16, token_file: PathBuf) -> anyhow::Result<Settings> {
    let network = &config.docker.network;
    let registries: BTreeMap<String, Registry> = config
        .docker
        .registries
        .iter()
        .flatten()
        .map(|(host, r)| {
            (
                host.clone(),
                Registry {
                    username: r.username.clone(),
                    password: r.password.clone(),
                },
            )
        })
        .collect();
    let mode = network.network_mode.trim();
    Ok(Settings {
        listen: Some(std::net::SocketAddr::from(([0, 0, 0, 0], port))),
        token_file: Some(token_file),
        servers: Some(Node {
            user: Some(
                config
                    .container_user()
                    .ok_or_else(|| anyhow::anyhow!("the Wings settings don't say which user owns the server files (system.user.uid). Start Wings once so it fills that in"))?,
            ),
            network: if mode.is_empty() {
                "pterodactyl_nw".into()
            } else {
                mode.into()
            },
            servers_can_reach_each_other: network.enable_icc,
            dns: network.dns.clone().unwrap_or_default(),
            allowed_mounts: config.allowed_mounts.clone().unwrap_or_default(),
            registries,
            ..Node::default()
        }),
        ..Settings::default()
    })
}

pub fn link_volumes(data_dir: &Path, wings: &Path) -> anyhow::Result<()> {
    let link = data_dir.join("volumes");
    let wings = std::fs::canonicalize(wings).map_err(|e| {
        anyhow::anyhow!("the server files at {} can't be read: {e}", wings.display())
    })?;
    match std::fs::symlink_metadata(&link) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if std::fs::canonicalize(&link).ok().as_deref() == Some(wings.as_path()) {
                return Ok(());
            }
            anyhow::bail!("{} points somewhere else already", link.display());
        }
        Ok(_) => std::fs::remove_dir(&link).map_err(|_| {
            anyhow::anyhow!(
                "{} holds files already. This machine runs Imperium servers of its own, so its Wings servers have to be moved one by one from the panel",
                link.display()
            )
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    std::fs::create_dir_all(data_dir)?;
    std::os::unix::fs::symlink(&wings, &link)?;
    Ok(())
}

pub fn unlink_volumes(data_dir: &Path) -> anyhow::Result<()> {
    let link = data_dir.join("volumes");
    match std::fs::symlink_metadata(&link) {
        Ok(meta) if meta.file_type().is_symlink() => Ok(std::fs::remove_file(link)?),
        _ => Ok(()),
    }
}

pub fn spec_file(data_dir: &Path, uuid: Uuid) -> PathBuf {
    data_dir.join("servers").join(format!("{uuid}.json"))
}

pub fn known_specs(data_dir: &Path) -> Vec<Uuid> {
    std::fs::read_dir(data_dir.join("servers"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.strip_suffix(".json")?.parse().ok()
        })
        .collect()
}

pub fn list_backups(
    data_dir: &Path,
    backup_dir: &Path,
    backups: &[PlanBackup],
) -> anyhow::Result<(usize, usize)> {
    let mut by_server: BTreeMap<Uuid, Vec<Entry>> = BTreeMap::new();
    let mut missing = 0;
    for b in backups {
        let file = backup_dir.join(format!("{}.tar.gz", b.id));
        let Ok(meta) = std::fs::metadata(&file) else {
            missing += 1;
            continue;
        };
        by_server.entry(b.server).or_default().push(Entry {
            id: b.id.to_string(),
            adapter: Adapter::Archive,
            created_at: b.created_at,
            bytes: meta.len(),
            files: 0,
            sha256: String::new(),
            location: file.display().to_string(),
            ignored: String::new(),
            schedule: String::new(),
            left_out: Default::default(),
        });
    }
    let mut listed = 0;
    for (server, mut entries) in by_server {
        let file = data_dir
            .join("backups/remote")
            .join(format!("{server}.json"));
        let mut all: Vec<Entry> = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(_) => Vec::new(),
        };
        entries.retain(|e| all.iter().all(|a| a.id != e.id));
        listed += entries.len();
        all.append(&mut entries);
        write_private(&file, &serde_json::to_string_pretty(&all)?)?;
    }
    Ok((listed, missing))
}

pub fn forget_backups(data_dir: &Path, backup_dir: &Path, servers: &[Uuid]) -> anyhow::Result<()> {
    for server in servers {
        let file = data_dir
            .join("backups/remote")
            .join(format!("{server}.json"));
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        let mut all: Vec<Entry> = serde_json::from_slice(&bytes)?;
        all.retain(|e| !Path::new(&e.location).starts_with(backup_dir));
        write_private(&file, &serde_json::to_string_pretty(&all)?)?;
    }
    Ok(())
}

pub fn node_conf(panel: &str, node: Uuid, address: &str) -> String {
    format!(
        "# This node is paired with the panel below. The node key is in games.token.\nPANEL_URL={panel}\nNODE_UUID={node}\nNODE_ADDRESS={address}\n"
    )
}

pub fn unit(binary: &Path) -> String {
    format!(
        "[Unit]\nDescription=Imperium daemon\nDocumentation=https://imperiumpanel.com/docs/install\nAfter=network-online.target docker.service\nWants=network-online.target docker.service\n\n[Service]\nType=simple\nExecStart={} games serve\nRestart=always\nRestartSec=5\nTimeoutStopSec=90\nKillMode=mixed\nLimitNOFILE=65536\nEnvironment=IMPERIUM_LOG=info\n\n[Install]\nWantedBy=multi-user.target\n",
        binary.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> WingsConfig {
        WingsConfig::parse(
            "uuid: 6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11\ntoken: x\nsystem:\n  user:\n    uid: 998\n    gid: 997\ndocker:\n  registries:\n    registry.example.com:\n      username: u\n      password: p\nallowed_mounts: [/srv/maps]\n",
        )
        .unwrap()
    }

    #[test]
    fn keeps_the_owner_network_and_mounts_of_wings() {
        let s = settings(&config(), 8090, "/etc/imperium/games.token".into()).unwrap();
        let node = s.node();
        assert_eq!(node.user.as_deref(), Some("998:997"));
        assert_eq!(node.network, "pterodactyl_nw");
        assert_eq!(node.allowed_mounts, vec![PathBuf::from("/srv/maps")]);
        assert_eq!(node.registries["registry.example.com"].username, "u");
        assert_eq!(s.sftp_listen, None);
        assert!(s.to_toml().is_ok());
        let nobody =
            WingsConfig::parse("uuid: 6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11\ntoken: x\n").unwrap();
        assert!(settings(&nobody, 8090, "/x".into()).is_err());
    }

    #[test]
    fn volumes_are_shared_and_never_copied_or_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let wings = dir.path().join("wings");
        let data = dir.path().join("games");
        std::fs::create_dir_all(wings.join("a")).unwrap();
        std::fs::write(wings.join("a/world"), b"w").unwrap();
        std::fs::create_dir_all(data.join("volumes")).unwrap();
        link_volumes(&data, &wings).unwrap();
        link_volumes(&data, &wings).unwrap();
        assert_eq!(std::fs::read(data.join("volumes/a/world")).unwrap(), b"w");
        unlink_volumes(&data).unwrap();
        assert!(wings.join("a/world").is_file());

        std::fs::create_dir_all(data.join("volumes/own")).unwrap();
        assert!(link_volumes(&data, &wings).is_err());
        unlink_volumes(&data).unwrap();
        assert!(data.join("volumes/own").is_dir());
    }

    #[test]
    fn backups_are_listed_once_and_forgotten_without_deleting_them() {
        let dir = tempfile::tempdir().unwrap();
        let (data, old) = (dir.path().join("games"), dir.path().join("backups"));
        std::fs::create_dir_all(&old).unwrap();
        let (server, id) = (Uuid::from_u128(1), Uuid::from_u128(2));
        std::fs::write(old.join(format!("{id}.tar.gz")), b"12345").unwrap();
        let plan = |id| PlanBackup {
            server,
            id,
            bytes: 5,
            created_at: 1,
        };
        let all = [plan(id), plan(Uuid::from_u128(3))];
        assert_eq!(list_backups(&data, &old, &all).unwrap(), (1, 1));
        assert_eq!(list_backups(&data, &old, &all).unwrap(), (0, 1));
        let remote = daemon_games::remote::Remote::new(data.join("backups"));
        assert_eq!(remote.list(server)[0].bytes, 5);
        forget_backups(&data, &old, &[server]).unwrap();
        assert!(remote.list(server).is_empty());
        assert!(old.join(format!("{id}.tar.gz")).is_file());
    }
}
