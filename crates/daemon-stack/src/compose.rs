use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use daemon_selfupdate::index::{valid_digest, valid_version};

use crate::run::{image_of, Stack};
use crate::{command, env};

const QUICK: Duration = Duration::from_secs(120);
const LONG: Duration = Duration::from_secs(30 * 60);
const DATABASE: &str = "imperium";
const TOO_MANY_RESTARTS: u64 = 5;

pub struct Compose {
    dir: PathBuf,
    plugin: bool,
    registry: String,
    backups: PathBuf,
}

fn tool(program: &str) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/root");
    c
}

fn valid_registry(r: &str) -> bool {
    !r.is_empty()
        && !r.starts_with(['-', '/'])
        && r.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"./:_-".contains(&b))
}

fn free(path: &Path) -> anyhow::Result<u64> {
    let stat = nix::sys::statvfs::statvfs(path)?;
    Ok(stat.blocks_available() * stat.fragment_size())
}

pub fn migration_names(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|n| {
            !n.is_empty()
                && n.len() <= 100
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
        .take(2000)
        .map(String::from)
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Seen {
    container: String,
    image: String,
    state: String,
    restarts: u64,
}

fn seen(text: &str) -> Option<Seen> {
    let mut parts = text.trim().split('|');
    Some(Seen {
        container: parts.next()?.into(),
        image: parts.next()?.into(),
        state: parts.next()?.into(),
        restarts: parts.next()?.parse().ok()?,
    })
}

impl Compose {
    pub fn open(dir: &Path, backups: PathBuf) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(dir.join(".env"))
            .map_err(|e| anyhow::anyhow!("could not read {}: {e}", dir.join(".env").display()))?;
        let registry = env::get(&text, "IMPERIUM_REGISTRY").unwrap_or_default();
        anyhow::ensure!(
            valid_registry(&registry),
            "IMPERIUM_REGISTRY in {} is not a registry address",
            dir.join(".env").display()
        );
        let plugin = command::output(
            "docker compose",
            tool("docker").args(["compose", "version"]),
            QUICK,
        )
        .is_ok();
        Ok(Self {
            dir: dir.into(),
            plugin,
            registry,
            backups,
        })
    }

    fn compose(&self) -> Command {
        let mut c = if self.plugin {
            let mut c = tool("docker");
            c.arg("compose");
            c
        } else {
            tool("docker-compose")
        };
        c.current_dir(&self.dir);
        c
    }

    fn postgres(&self, args: &[&str]) -> Command {
        let mut c = self.compose();
        c.args(["exec", "-T", "postgres"]).args(args);
        c
    }

    fn query(&self, what: &str, sql: &str) -> anyhow::Result<String> {
        command::output(
            what,
            &mut self.postgres(&["psql", "-U", "postgres", "-d", DATABASE, "-tAc", sql]),
            QUICK,
        )
    }

    fn name(&self, image: &str, version: &str) -> String {
        format!("{}/{image}:{version}", self.registry)
    }

    fn image_id(&self, image: &str, version: &str) -> anyhow::Result<String> {
        command::output(
            "looking up the image",
            tool("docker").args([
                "image",
                "inspect",
                "-f",
                "{{.Id}}",
                &self.name(image, version),
            ]),
            QUICK,
        )
        .map(|s| s.trim().to_string())
    }

    fn look(&self, service: &str) -> anyhow::Result<Option<Seen>> {
        let id = command::output(
            "finding the container",
            self.compose().args(["ps", "-a", "-q", service]),
            QUICK,
        )?;
        let Some(id) = id.lines().map(str::trim).find(|l| !l.is_empty()) else {
            return Ok(None);
        };
        let text = command::output(
            "looking at the container",
            tool("docker").args([
                "inspect",
                "-f",
                "{{.Id}}|{{.Image}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}|{{.RestartCount}}",
                id,
            ]),
            QUICK,
        )?;
        Ok(seen(&text))
    }

    fn wait_for_database(&self) -> anyhow::Result<()> {
        let until = Instant::now() + QUICK;
        loop {
            let ready = command::output(
                "the database",
                &mut self.postgres(&["pg_isready", "-U", "postgres", "-d", "postgres"]),
                QUICK,
            );
            match ready {
                Ok(_) => return Ok(()),
                Err(e) if Instant::now() >= until => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_secs(2)),
            }
        }
    }
}

impl Stack for Compose {
    fn installed(&self) -> anyhow::Result<String> {
        let text = std::fs::read_to_string(self.dir.join(".env"))?;
        env::get(&text, "IMPERIUM_VERSION")
            .filter(|v| valid_version(v))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "IMPERIUM_VERSION in {} is not a release version",
                    self.dir.join(".env").display()
                )
            })
    }

    fn services(&self) -> anyhow::Result<Vec<String>> {
        let text = command::output(
            "reading the compose file",
            self.compose().args(["config", "--services"]),
            QUICK,
        )?;
        Ok(text.lines().map(|l| l.trim().to_string()).collect())
    }

    fn image_room(&self) -> anyhow::Result<u64> {
        let root = command::output(
            "asking Docker where it keeps images",
            tool("docker").args(["info", "--format", "{{.DockerRootDir}}"]),
            QUICK,
        )?;
        free(Path::new(root.trim()))
    }

    fn backup_room(&self) -> anyhow::Result<u64> {
        free(&self.backups)
    }

    fn database_bytes(&self) -> anyhow::Result<u64> {
        let text = self.query(
            "measuring the database",
            "select pg_database_size(current_database())",
        )?;
        text.trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("the database did not say how big it is"))
    }

    fn migrations(&self) -> anyhow::Result<Vec<String>> {
        self.query(
            "reading the database version",
            "select name from schema_migrations order by name",
        )
        .map(|t| migration_names(&t))
    }

    fn pull(&self, image: &str, digest: &str, version: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            valid_digest(digest) && valid_version(version),
            "the release names an image that is not valid"
        );
        let exact = format!("{}/{image}@{digest}", self.registry);
        command::output(
            &format!("downloading the {image} image"),
            tool("docker").args(["pull", "-q", &exact]),
            LONG,
        )?;
        command::output(
            &format!("naming the {image} image"),
            tool("docker").args(["tag", &exact, &self.name(image, version)]),
            QUICK,
        )?;
        Ok(())
    }

    fn has(&self, image: &str, version: &str) -> bool {
        self.image_id(image, version).is_ok()
    }

    fn stop(&self, services: &[String]) -> anyhow::Result<()> {
        command::output(
            "stopping the API",
            self.compose().arg("stop").args(services),
            QUICK,
        )
        .map(drop)
    }

    fn dump(&self, to: &Path, limit: u64) -> anyhow::Result<u64> {
        command::to_file(
            "pg_dump",
            &mut self.postgres(&["pg_dump", "-U", "postgres", "-d", DATABASE, "-Fc"]),
            to,
            limit,
            LONG,
        )
    }

    fn load(&self, from: &Path) -> anyhow::Result<()> {
        command::output(
            "removing the old database",
            &mut self.postgres(&[
                "dropdb",
                "-U",
                "postgres",
                "--if-exists",
                "--force",
                DATABASE,
            ]),
            QUICK,
        )?;
        command::output(
            "making an empty database",
            &mut self.postgres(&["createdb", "-U", "postgres", DATABASE]),
            QUICK,
        )?;
        command::from_file(
            "pg_restore",
            &mut self.postgres(&[
                "pg_restore",
                "-U",
                "postgres",
                "-d",
                DATABASE,
                "--no-owner",
                "--exit-on-error",
                "--single-transaction",
            ]),
            from,
            LONG,
        )
    }

    fn set_version(&self, version: &str) -> anyhow::Result<()> {
        anyhow::ensure!(valid_version(version), "{version:?} is not a version");
        let path = self.dir.join(".env");
        let text = std::fs::read_to_string(&path)?;
        env::write(&path, &env::set(&text, "IMPERIUM_VERSION", version))?;
        Ok(())
    }

    fn up(&self, services: &[String]) -> anyhow::Result<()> {
        self.wait_for_database()?;
        command::output(
            "starting the containers",
            self.compose()
                .args(["up", "-d", "--no-deps", "--pull", "never"])
                .args(services),
            LONG,
        )
        .map(drop)
    }

    fn wait(&self, service: &str, version: &str, timeout: Duration) -> anyhow::Result<()> {
        let want = self.image_id(image_of(service).unwrap_or(service), version)?;
        let until = Instant::now() + timeout;
        let mut first: Option<Seen> = None;
        loop {
            if let Ok(Some(now)) = self.look(service) {
                anyhow::ensure!(
                    now.image == want,
                    "the {service} container runs a different image"
                );
                if matches!(now.state.as_str(), "healthy" | "running") {
                    return Ok(());
                }
                match &first {
                    Some(f) if f.container == now.container => anyhow::ensure!(
                        now.restarts < f.restarts + TOO_MANY_RESTARTS,
                        "the {service} container keeps stopping"
                    ),
                    _ => first = Some(now),
                }
            }
            anyhow::ensure!(
                Instant::now() < until,
                "the {service} container was not ready after {} minutes",
                timeout.as_secs() / 60
            );
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    fn forget(&self, image: &str, version: &str) {
        let _ = command::output(
            "removing an old image",
            tool("docker").args(["image", "rm", &self.name(image, version)]),
            QUICK,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registries_can_not_smuggle_options() {
        assert!(valid_registry("ghcr.io/imperiumhq"));
        assert!(valid_registry("10.0.0.2:5000/imperium"));
        for bad in ["", "--privileged", "ghcr.io/x y", "ghcr.io/$(id)", "/x"] {
            assert!(!valid_registry(bad), "{bad}");
        }
    }

    #[test]
    fn only_plain_migration_names_are_kept() {
        assert_eq!(
            migration_names("0001_accounts.sql\n<b>x</b>\n\n 0002_a-b.sql \n"),
            ["0001_accounts.sql", "0002_a-b.sql"]
        );
    }

    #[test]
    fn container_state_is_read_in_one_go() {
        assert_eq!(
            seen("abc|sha256:1|healthy|3\n").unwrap(),
            Seen {
                container: "abc".into(),
                image: "sha256:1".into(),
                state: "healthy".into(),
                restarts: 3
            }
        );
        assert!(seen("abc|x").is_none());
    }
}
