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
const LISTING: usize = 16 * 1024 * 1024;
const WAY_BACK: &str = ".env.before-update";

pub struct Compose {
    dir: PathBuf,
    plugin: bool,
    registry: String,
    backups: PathBuf,
    secrets: Vec<String>,
}

pub fn secrets_in(env: &str) -> Vec<String> {
    env.lines()
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| {
            let k = k.to_ascii_uppercase();
            ["KEY", "PASS", "SECRET", "TOKEN", "DSN", "URL"]
                .iter()
                .any(|w| k.contains(w))
        })
        .map(|(_, v)| v.trim().trim_matches(['"', '\'']).to_string())
        .filter(|v| v.len() >= 6 && !v.starts_with("http"))
        .collect()
}

pub fn without_secrets(message: String, secrets: &[String]) -> String {
    let tells = message.contains(".env")
        || message.contains("variable")
        || secrets.iter().any(|s| message.contains(s.as_str()));
    if tells {
        "Docker Compose could not read the settings in .env or compose.yml. Run on the machine to see why: cd /opt/imperium && sudo docker compose config --quiet".into()
    } else {
        message
    }
}

pub fn plugin_owners(listing: &str) -> Vec<String> {
    let mut owners: Vec<String> = listing
        .lines()
        .filter(|l| !l.starts_with(';'))
        .filter_map(|l| l.split_whitespace().last())
        .filter(|o| {
            o.strip_prefix("plugin_").is_some_and(|rest| {
                !rest.is_empty()
                    && rest.len() <= 56
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            })
        })
        .map(String::from)
        .collect();
    owners.sort();
    owners.dedup();
    owners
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
            secrets: secrets_in(&text),
        })
    }

    fn told(&self, e: anyhow::Error) -> anyhow::Error {
        let said = e.to_string();
        let shown = without_secrets(said.clone(), &self.secrets);
        if shown != said {
            println!("Docker Compose failed; its message was kept out of the panel");
        }
        anyhow::Error::msg(shown)
    }

    fn run(&self, what: &str, command: &mut Command, timeout: Duration) -> anyhow::Result<String> {
        command::output(what, command, timeout).map_err(|e| self.told(e))
    }

    fn admin_query(&self, what: &str, sql: &str) -> anyhow::Result<String> {
        self.run(
            what,
            &mut self.postgres(&["psql", "-U", "postgres", "-d", "postgres", "-tAc", sql]),
            QUICK,
        )
    }

    fn make_plugin_roles(&self, dump: &Path) -> anyhow::Result<()> {
        let listing = command::from_file(
            "reading the backup",
            &mut self.postgres(&["pg_restore", "-l"]),
            dump,
            LISTING,
            LONG,
        )
        .map_err(|e| self.told(e))?;
        for owner in plugin_owners(&listing) {
            let there = self.admin_query(
                "looking up a plugin's database user",
                &format!("select 1 from pg_roles where rolname = '{owner}'"),
            )?;
            if there.trim().is_empty() {
                self.admin_query(
                    "making a plugin's database user",
                    &format!("create role \"{owner}\" nologin"),
                )?;
            }
        }
        Ok(())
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
        self.run(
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
        let id = self.run(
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
            let ready = self.run(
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
        let text = self.run(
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

    fn database_bytes(&self) -> anyhow::Result<Option<u64>> {
        self.wait_for_database()?;
        let text = self.admin_query(
            "measuring the database",
            "select pg_database_size(oid) from pg_database where datname = 'imperium'",
        )?;
        if text.trim().is_empty() {
            return Ok(None);
        }
        text.trim()
            .parse()
            .map(Some)
            .map_err(|_| anyhow::anyhow!("the database did not say how big it is"))
    }

    fn migrations(&self) -> anyhow::Result<Vec<String>> {
        self.query(
            "reading the database version",
            "select name from schema_migrations order by name",
        )
        .map(|t| migration_names(&t))
    }

    fn shipped(&self, version: &str) -> anyhow::Result<Vec<String>> {
        let text = command::output(
            "reading which database changes a version has",
            tool("docker").args([
                "run",
                "--rm",
                "--pull",
                "never",
                "--network",
                "none",
                "--read-only",
                "--entrypoint",
                "ls",
                &self.name("api", version),
                "db/migrations",
            ]),
            QUICK,
        )?;
        let names = migration_names(&text);
        anyhow::ensure!(!names.is_empty(), "{version} lists no database changes");
        Ok(names)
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
        self.run(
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
        .map_err(|e| self.told(e))
    }

    fn load(&self, from: &Path) -> anyhow::Result<()> {
        self.wait_for_database()?;
        self.make_plugin_roles(from)?;
        self.run(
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
        self.run(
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
                "--exit-on-error",
                "--single-transaction",
            ]),
            from,
            0,
            LONG,
        )
        .map(drop)
        .map_err(|e| self.told(e))
    }

    fn prepare_way_back(&self) -> anyhow::Result<()> {
        let text = std::fs::read_to_string(self.dir.join(".env"))?;
        env::replace(&self.dir.join(WAY_BACK), text.as_bytes(), 0o600)?;
        Ok(())
    }

    fn set_version(&self, version: &str) -> anyhow::Result<()> {
        anyhow::ensure!(valid_version(version), "{version:?} is not a version");
        let path = self.dir.join(".env");
        let way_back = self.dir.join(WAY_BACK);
        let is_it = |text: &str| env::get(text, "IMPERIUM_VERSION").as_deref() == Some(version);
        let text = std::fs::read_to_string(&path)?;
        if is_it(&text) {
            return Ok(());
        }
        let Err(e) = env::write(&path, &env::set(&text, "IMPERIUM_VERSION", version)) else {
            return Ok(());
        };
        let kept = std::fs::read_to_string(&way_back).unwrap_or_default();
        anyhow::ensure!(is_it(&kept), "{} could not be saved: {e}", path.display());
        std::fs::rename(&way_back, &path)?;
        Ok(())
    }

    fn up(&self, services: &[String], version: &str) -> anyhow::Result<()> {
        self.wait_for_database()?;
        self.run(
            "starting the containers",
            self.compose()
                .env("IMPERIUM_VERSION", version)
                .args(["up", "-d", "--no-deps", "--pull", "never"])
                .args(services),
            LONG,
        )
        .map(drop)
    }

    fn pause(&self, time: Duration) {
        std::thread::sleep(time);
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
    fn secrets_never_reach_the_status_file() {
        let env = "IMPERIUM_VERSION=1.0.0\nAPP_KEY=c2VjcmV0c2VjcmV0\nPOSTGRES_PASSWORD='hunter22'\nPANEL_URL=https://panel.example\n";
        let secrets = secrets_in(env);
        assert_eq!(secrets, ["c2VjcmV0c2VjcmV0", "hunter22"]);
        for leak in [
            "failed to read /opt/imperium/.env: line 4: unexpected character",
            "starting failed: password hunter22 is wrong",
            "The \"hunter\" variable is not set",
        ] {
            let shown = without_secrets(leak.into(), &secrets);
            assert!(shown.starts_with("Docker Compose could not read"), "{leak}");
        }
        let plain = "port 80 is already allocated";
        assert_eq!(without_secrets(plain.into(), &secrets), plain);
    }

    #[test]
    fn plugin_database_users_are_found_in_a_listing() {
        let listing = ";\n; Archive created at 2026-12-21\n;     dbname: plugin_x\n5; 2615 16500 SCHEMA - plugin_acme_notes plugin_acme_notes\n215; 1259 16400 TABLE plugin_acme_notes notes plugin_acme_notes\n216; 1259 16401 TABLE public users postgres\n217; 1259 1 TABLE public x plugin_bad\"name\n";
        assert_eq!(plugin_owners(listing), ["plugin_acme_notes"]);
    }

    #[test]
    fn a_full_disk_does_not_stop_the_way_back() {
        let dir = tempfile::tempdir().unwrap();
        let stack = Compose {
            dir: dir.path().into(),
            plugin: true,
            registry: "ghcr.io/imperiumhq".into(),
            backups: dir.path().into(),
            secrets: Vec::new(),
        };
        let env = dir.path().join(".env");
        std::fs::write(&env, "IMPERIUM_VERSION=1.0.0\nAPP_KEY=x\n").unwrap();
        stack.prepare_way_back().unwrap();
        stack.set_version("1.1.0").unwrap();
        std::fs::create_dir(dir.path().join(".env.updating")).unwrap();
        assert!(stack.set_version("1.2.0").is_err());
        stack.set_version("1.0.0").unwrap();
        assert_eq!(
            std::fs::read_to_string(&env).unwrap(),
            "IMPERIUM_VERSION=1.0.0\nAPP_KEY=x\n"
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
