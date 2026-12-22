use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use daemon_core::{BuildInfo, Paths};
use daemon_games::model::ServerSpec;
use daemon_games::report::panel::{unread, Panel};
use daemon_games::secure::cert::Identity;
use daemon_games::secure::{sign, with_flag, Channel, Files, ONLY};
use daemon_games::settings::{write_private, Settings};
use serde_json::{json, Value};
use uuid::Uuid;

use super::config::WingsConfig;
use super::journal::{Entry, Journal, Place};
use super::prepare;
use super::remote::{signs, Http, Known, Ours, Paired, Plan, Reach, Wings};
use super::roll::{hand_over, Outcome};

const UNIT: &str = "imperiumd.service";
const WINGS: &str = "wings.service";
const TELL: Duration = Duration::from_secs(30);
const NEEDED: [(&str, &str); 4] = [
    ("limits", "apply every limit"),
    ("mounts", "bind mounts"),
    ("suspend", "keep suspended servers stopped"),
    (
        "sftp-panel",
        "let people sign in over SFTP with their panel password",
    ),
];

#[derive(Debug, Clone)]
pub struct Options {
    pub panel: String,
    pub token: String,
    pub config: PathBuf,
    pub port: u16,
    pub address: Option<String>,
    pub api_url: Option<String>,
    pub only: Vec<String>,
    pub yes: bool,
    pub allow_readable_key: bool,
}

fn safe_way(options: &Options) -> anyhow::Result<()> {
    if signs(&options.token) || unread(&options.panel) || options.allow_readable_key {
        return Ok(());
    }
    anyhow::bail!("this panel is reached over http and is too old to pair without sending the key of this machine. Anyone between this machine and the panel could read that key and control this machine with it. Give the panel https or update it, then copy the command again. To go on anyway, add --allow-readable-key")
}

struct Ready {
    config: WingsConfig,
    panel: Http,
    wings: Wings,
    plan: Plan,
    specs: Vec<ServerSpec>,
    on_wings: Vec<Known>,
    strangers: Vec<String>,
}

fn data_dir(paths: &Paths) -> PathBuf {
    paths.state_dir.join("games")
}

fn systemctl(args: &[&str]) -> anyhow::Result<()> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| anyhow::anyhow!("could not run systemctl: {e}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "systemctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn unit_exists(name: &str) -> bool {
    Command::new("systemctl")
        .args(["cat", name])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn port_taken(port: u16) -> bool {
    std::net::TcpListener::bind(("0.0.0.0", port)).is_err()
}

fn facts(config: &WingsConfig, on_wings: &[Known]) -> Value {
    json!({
        "servers": on_wings.len(),
        "running": on_wings.iter().filter(|s| s.status.up()).count(),
        "volumes": config.system.data,
        "sftpPort": config.system.sftp.bind_port,
        "wingsPort": config.api.port,
    })
}

async fn ready(options: &Options) -> anyhow::Result<Ready> {
    safe_way(options)?;
    let config = WingsConfig::read(&options.config)?;
    if !unit_exists(WINGS) {
        anyhow::bail!("there is no wings.service on this machine. Only Wings that was installed as a systemd service can be taken over; move the servers from the panel instead");
    }
    if options.port == config.api.port || options.port == config.system.sftp.bind_port {
        anyhow::bail!(
            "port {} belongs to Wings until the move is done. Pick another one with --port",
            options.port
        );
    }
    let wings = Wings(Http::new(&config.api_url(), &config.token, "Wings", true)?);
    let on_wings = wings.list().await?;
    let panel = Http::panel(&options.panel, &options.token)?;
    let plan: Plan = panel
        .ask(
            "/api/import/takeover/plan",
            &json!({"wingsUuid": config.uuid, "facts": facts(&config, &on_wings)}),
        )
        .await?;
    let mut specs = Vec::new();
    for raw in &plan.servers {
        let spec: ServerSpec = serde_json::from_value(raw.clone())
            .map_err(|e| anyhow::anyhow!("the panel sent a server that can't be read: {e}"))?;
        spec.validate().map_err(|e| {
            anyhow::anyhow!(
                "{} can't run yet: {e}. Fix it in the panel first",
                spec.name
            )
        })?;
        specs.push(spec);
    }
    let ids: BTreeSet<Uuid> = specs.iter().map(|s| s.uuid).collect();
    let strangers = on_wings
        .iter()
        .filter(|s| !ids.contains(&s.uuid))
        .map(|s| format!("{} ({})", s.name, s.uuid))
        .collect();
    Ok(Ready {
        config,
        panel,
        wings,
        plan,
        specs,
        on_wings,
        strangers,
    })
}

fn describe(r: &Ready, options: &Options) {
    let up = r.on_wings.iter().filter(|s| s.status.up()).count();
    println!("  node:      {}", r.plan.node.name);
    println!(
        "  servers:   {} on Wings, {up} of them running",
        r.on_wings.len()
    );
    println!(
        "  files:     stay in {}, nothing is copied",
        r.config.system.data.display()
    );
    println!("  daemon:    imperiumd listens on port {}", options.port);
    println!(
        "  SFTP:      port {} goes from Wings to imperiumd at the end",
        r.config.system.sftp.bind_port
    );
    for spec in &r.specs {
        let volume = r.config.system.data.join(spec.uuid.to_string());
        if !volume.is_dir() {
            println!("  warning:   {} has no files on this machine", spec.name);
        }
        for port in &spec.ports {
            if port.port == options.port {
                println!(
                    "  warning:   {} uses port {}, which imperiumd needs. Add --port with another number",
                    spec.name, port.port
                );
            }
        }
    }
    for name in &r.strangers {
        println!("  warning:   {name} is not in Imperium. Sync the import again, or Wings has to keep running for it");
    }
    if !unread(&options.panel) {
        println!(
            "  warning:   {}",
            match signs(&options.token) {
                true => "the panel is reached over http, so others on the way can read the settings of these servers. The key of this machine is not sent",
                false => "the panel is reached over http, so others on the way can read the key it hands out here, and control this machine with it",
            }
        );
    }
    println!(
        "  note:      the panel reaches imperiumd on port {} and encrypts that connection by itself, so the port has to be open for the panel",
        options.port
    );
}

pub async fn check(paths: &Paths, options: &Options) -> anyhow::Result<()> {
    println!("Checking this machine. Nothing is changed.");
    println!();
    let r = ready(options).await?;
    describe(&r, options);
    prepare::settings(
        &r.config,
        options.port,
        paths.config_dir.join("games.token"),
    )?;
    let known = prepare::known_specs(&data_dir(paths));
    if Journal::read(&paths.state_dir)?.is_none() && !known.is_empty() {
        anyhow::bail!("this machine runs {} Imperium servers of its own already, so it can't be taken over. Move its Wings servers one by one from the panel", known.len());
    }
    if port_taken(options.port) && Journal::read(&paths.state_dir)?.is_none() {
        anyhow::bail!(
            "port {} is in use. Pick another one with --port",
            options.port
        );
    }
    println!();
    println!("This machine can be taken over.");
    Ok(())
}

fn agreed(yes: bool) -> anyhow::Result<bool> {
    use std::io::{BufRead, Write};
    if yes {
        return Ok(true);
    }
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| anyhow::anyhow!("there is no terminal to ask. Add --yes to go on"))?;
    let mut out = &tty;
    write!(
        out,
        "\nEach running server restarts once, one after the other. Go on? [y/N] "
    )?;
    out.flush()?;
    let mut line = String::new();
    std::io::BufReader::new(&tty).read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

async fn wait_for(ours: &Ours) -> anyhow::Result<()> {
    let mut last = None;
    for _ in 0..30 {
        match ours.0.get("/api/system").await {
            Ok(_) => return Ok(()),
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    anyhow::bail!(
        "imperiumd did not start. Run 'journalctl -u imperiumd' to see why. {}",
        last.map(|e| e.to_string()).unwrap_or_default()
    )
}

fn missing(system: &Value) -> Vec<&'static str> {
    let has = |name: &str| {
        system
            .get("features")
            .and_then(Value::as_array)
            .is_some_and(|all| all.iter().any(|f| f.as_str() == Some(name)))
    };
    NEEDED
        .iter()
        .filter(|(name, _)| !has(name))
        .map(|(_, what)| *what)
        .collect()
}

async fn able(ours: &Ours) -> anyhow::Result<()> {
    let missing = missing(&ours.0.get("/api/system").await?);
    if missing.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "This version of imperiumd can't {} yet, so no server was touched. Update imperiumd, then run the command again.",
        missing.join(", ")
    )
}

async fn forget(ours: &Ours, data: &Path, uuid: Uuid) -> anyhow::Result<()> {
    if up_here(ours, uuid).await {
        return Ok(());
    }
    match std::fs::remove_file(prepare::spec_file(data, uuid)) {
        Ok(()) => {
            systemctl(&["restart", UNIT])?;
            wait_for(ours).await
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

async fn report(
    panel: &Http,
    own: Option<Panel>,
    state: &str,
    journal: &Journal,
    message: Option<&str>,
) {
    let servers: BTreeMap<String, Value> = journal
        .servers
        .iter()
        .map(|(id, e)| (id.to_string(), json!({"state": e.place, "note": e.note})))
        .collect();
    let body = json!({"state": state, "servers": servers, "message": message});
    let Err(e) = panel.post("/api/import/takeover/report", &body).await else {
        return;
    };
    let told = match own {
        Some(own) => own
            .post("/api/daemon/takeover", &body, TELL)
            .await
            .is_ok_and(|reply| reply.ok()),
        None => false,
    };
    if !told {
        eprintln!("  the panel could not be told how it goes: {e}");
    }
}

fn own_voice(paths: &Paths) -> Option<Panel> {
    let dir = &paths.config_dir;
    let key = std::fs::read_to_string(dir.join("games.token")).ok()?;
    let files = Files {
        key: None,
        conf: Some(dir.join("node.conf")),
    };
    Panel::load(dir, Channel::open(key.trim(), files).ok()?)
        .ok()
        .flatten()
}

fn saved_settings(paths: &Paths) -> anyhow::Result<Settings> {
    Ok(Settings::from_file(&paths.config_dir.join("games.toml"))?)
}

fn save_settings(paths: &Paths, settings: &Settings) -> anyhow::Result<()> {
    write_private(&paths.config_dir.join("games.toml"), &settings.to_toml()?)?;
    Ok(())
}

fn ours(paths: &Paths, port: u16) -> anyhow::Result<Ours> {
    let file = paths.config_dir.join("games.token");
    let token = std::fs::read_to_string(&file)
        .map_err(|e| anyhow::anyhow!("could not read {}: {e}", file.display()))?;
    Ok(Ours(Http::new(
        &format!("http://127.0.0.1:{port}"),
        token.trim(),
        "imperiumd",
        false,
    )?))
}

fn host_key(config: &WingsConfig, data: &Path) -> anyhow::Result<bool> {
    let target = data.join("sftp/host_key");
    if target.exists() {
        return Ok(true);
    }
    let Ok(text) = std::fs::read_to_string(config.host_key()) else {
        return Ok(false);
    };
    let Ok(key) = russh::keys::decode_secret_key(&text, None) else {
        return Ok(false);
    };
    let pem = key.to_openssh(russh::keys::ssh_key::LineEnding::LF)?;
    write_private(&target, &pem)?;
    Ok(true)
}

async fn install(paths: &Paths, options: &Options, r: &Ready) -> anyhow::Result<Journal> {
    let data = data_dir(paths);
    if !prepare::known_specs(&data).is_empty() {
        anyhow::bail!("this machine runs Imperium servers of its own already, so it can't be taken over. Move its Wings servers one by one from the panel");
    }
    if paths.config_dir.join("games.toml").exists() || unit_exists(UNIT) {
        anyhow::bail!("imperiumd is set up on this machine already. Remove it first with 'imperiumd uninstall --yes', or move the servers from the panel");
    }
    if port_taken(options.port) {
        anyhow::bail!(
            "port {} is in use. Pick another one with --port",
            options.port
        );
    }
    let token_file = paths.config_dir.join("games.token");
    let settings = prepare::settings(&r.config, options.port, token_file.clone())?;
    prepare::link_volumes(&data, &r.config.system.data)?;

    let address = options
        .address
        .clone()
        .or_else(|| r.plan.node.address.clone())
        .unwrap_or_default();
    let safe = signs(&options.token);
    let api_url = match (&options.api_url, address.is_empty()) {
        (Some(url), _) => url.trim_end_matches('/').to_string(),
        (None, false) => format!("http://{address}:{}", options.port),
        (None, true) => anyhow::bail!(
            "pass --address with the name or IP address the panel can reach this machine on"
        ),
    };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut wish = json!({"wingsUuid": r.config.uuid, "apiUrl": api_url, "version": BuildInfo::current().version, "cpuThreads": threads});
    let nonce = sign::nonce();
    if safe {
        wish["apiUrl"] = json!(encrypted(&api_url));
        wish["certificate"] = json!(Identity::open(&paths.config_dir)?.pem);
        wish["nonce"] = json!(nonce);
    }
    let paired: Paired = r.panel.ask("/api/import/takeover/pair", &wish).await?;
    let key = paired.key(&options.token, &nonce)?;
    let journal = Journal {
        panel: options.panel.clone(),
        token: options.token.clone(),
        key: key.clone(),
        node: paired.node_uuid,
        wings_config: options.config.clone(),
        port: options.port,
        finished: false,
        servers: BTreeMap::new(),
    };
    journal.save(&paths.state_dir)?;
    write_private(&token_file, &key)?;
    write_private(
        &paths.config_dir.join("node.conf"),
        &with_flag(
            &prepare::node_conf(&options.panel, paired.node_uuid, &address),
            ONLY,
            safe,
        ),
    )?;
    save_settings(paths, &settings)?;
    if !host_key(&r.config, &data)? {
        println!("  the SFTP key of Wings could not be read, so SFTP programs will ask people to accept a new one");
    }
    std::fs::write(paths.systemd_unit(), prepare::unit(&paths.binary))?;
    println!("  paired with {}", options.panel);
    Ok(journal)
}

fn encrypted(url: &str) -> String {
    match url.strip_prefix("http://") {
        Some(rest) => format!("https://{rest}"),
        None => url.to_string(),
    }
}

fn wanted(only: &[String], spec: &ServerSpec) -> bool {
    only.is_empty()
        || only.iter().any(|o| {
            let id = spec.uuid.to_string();
            o.len() >= 8 && id.starts_with(&o.to_lowercase())
        })
}

pub async fn takeover(paths: &Paths, options: &Options) -> anyhow::Result<()> {
    let r = ready(options).await?;
    describe(&r, options);
    let found = Journal::read(&paths.state_dir)?;
    if found.as_ref().is_some_and(|j| j.finished) {
        println!();
        println!("This machine runs Imperium already.");
        return Ok(());
    }
    if !agreed(options.yes)? {
        println!("Nothing was changed.");
        return Ok(());
    }
    println!();
    let data = data_dir(paths);
    let mut journal = match found {
        Some(mut j) => {
            j.token = options.token.clone();
            j
        }
        None => install(paths, options, &r).await?,
    };

    for spec in &r.specs {
        let place = journal.servers.get(&spec.uuid).map(|e| e.place);
        if matches!(place, Some(Place::Imperium | Place::Moving)) {
            continue;
        }
        journal.servers.insert(
            spec.uuid,
            Entry {
                name: spec.name.clone(),
                place: Place::Wings,
                note: None,
                was_up: false,
            },
        );
    }
    let ids: Vec<Uuid> = r.specs.iter().map(|s| s.uuid).collect();
    let mine: Vec<_> = r
        .plan
        .backups
        .iter()
        .filter(|b| ids.contains(&b.server))
        .cloned()
        .collect();
    let (listed, missing) = prepare::list_backups(&data, &r.config.system.backup_directory, &mine)?;
    if listed + missing > 0 {
        println!("  {listed} backups added, {missing} no longer on this machine");
    }
    journal.save(&paths.state_dir)?;

    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", UNIT])?;
    systemctl(&["restart", UNIT])?;
    let here = ours(paths, journal.port)?;
    if let Err(e) = wait_for(&here).await {
        report(
            &r.panel,
            own_voice(paths),
            "failed",
            &journal,
            Some(&e.to_string()),
        )
        .await;
        return Err(e);
    }
    if let Err(e) = able(&here).await {
        report(
            &r.panel,
            own_voice(paths),
            "failed",
            &journal,
            Some(&e.to_string()),
        )
        .await;
        return Err(e);
    }
    let reach: Reach = r
        .panel
        .ask("/api/import/takeover/reach", &json!({}))
        .await?;
    if !reach.reached {
        let why = format!(
            "The panel can't reach imperiumd on port {}: {} Open that port for the panel in the firewall, then run the command again. No server was touched.",
            journal.port,
            reach.why.unwrap_or_default()
        );
        report(&r.panel, own_voice(paths), "failed", &journal, Some(&why)).await;
        anyhow::bail!("{why}");
    }
    println!("  the panel reaches this machine");
    println!();

    let status: BTreeMap<Uuid, bool> = r.on_wings.iter().map(|s| (s.uuid, s.status.up())).collect();
    let mut order: Vec<&ServerSpec> = r
        .specs
        .iter()
        .filter(|s| wanted(&options.only, s))
        .filter(|s| journal.servers[&s.uuid].place != Place::Imperium)
        .collect();
    order.sort_by_key(|s| !status.get(&s.uuid).copied().unwrap_or(false));
    let total = order.len();
    for (i, spec) in order.into_iter().enumerate() {
        let up = status.get(&spec.uuid).copied().unwrap_or(false);
        let was_up = journal.moving(spec.uuid, up);
        journal.save(&paths.state_dir)?;
        report(&r.panel, own_voice(paths), "moving", &journal, None).await;
        let outcome = match here.know(spec).await {
            Err(e) => Outcome::Kept(e.to_string()),
            Ok(()) if status.contains_key(&spec.uuid) => {
                hand_over(&r.wings, &here, spec.uuid, was_up).await
            }
            Ok(()) => Outcome::Moved,
        };
        if matches!(outcome, Outcome::Kept(_)) {
            forget(&here, &data, spec.uuid).await?;
        }
        match outcome {
            Outcome::Moved => {
                println!("  {} of {total}  {} runs on Imperium", i + 1, spec.name);
                journal.set(spec.uuid, Place::Imperium, None);
            }
            Outcome::Kept(why) => {
                println!(
                    "  {} of {total}  {} stays on Wings: {why}",
                    i + 1,
                    spec.name
                );
                journal.set(spec.uuid, Place::Failed, Some(why));
            }
        }
        journal.save(&paths.state_dir)?;
    }

    println!();
    let left = journal.left();
    if left > 0 || !r.strangers.is_empty() {
        let why = if left > 0 {
            format!("{left} servers are still on Wings, so Wings and its SFTP keep running. Run the command again to go on.")
        } else {
            format!("Wings still has {} servers that are not in Imperium, so it keeps running. Sync the import, then run the command again.", r.strangers.len())
        };
        report(&r.panel, own_voice(paths), "partly", &journal, Some(&why)).await;
        println!("{why}");
        return Ok(());
    }

    systemctl(&["disable", "--now", WINGS])?;
    let mut settings = saved_settings(paths)?;
    settings.sftp_listen = Some(r.config.sftp_listen()?);
    save_settings(paths, &settings)?;
    systemctl(&["restart", UNIT])?;
    wait_for(&here).await?;
    journal.finished = true;
    journal.save(&paths.state_dir)?;
    report(&r.panel, own_voice(paths), "done", &journal, None).await;
    println!("Done. Every server on this machine runs on Imperium. Wings is stopped, but still installed.");
    println!("To go back: sudo imperiumd wings rollback");
    Ok(())
}

pub async fn rollback(paths: &Paths, leave_new: bool, yes: bool) -> anyhow::Result<()> {
    let Some(mut journal) = Journal::read(&paths.state_dir)? else {
        anyhow::bail!(
            "this machine was not taken over from Wings, so there is nothing to go back to"
        );
    };
    let config = WingsConfig::read(&journal.wings_config)?;
    let data = data_dir(paths);
    let new: Vec<Uuid> = prepare::known_specs(&data)
        .into_iter()
        .filter(|id| !journal.servers.contains_key(id))
        .collect();
    if !new.is_empty() && !leave_new {
        println!("These servers were made on Imperium after the move. Wings does not know them:");
        for id in &new {
            println!(
                "  {id}  files in {}",
                config.system.data.join(id.to_string()).display()
            );
        }
        anyhow::bail!("move them to another node first, or add --leave-new to stop them and keep only their files");
    }
    println!("Every server goes back to Wings, one after the other. Files stay where they are, with everything that changed since the move.");
    if !agreed(yes)? {
        println!("Nothing was changed.");
        return Ok(());
    }
    println!();
    let panel = Http::panel(&journal.panel, &journal.token)?;
    report(&panel, own_voice(paths), "rolling_back", &journal, None).await;
    let here = ours(paths, journal.port)?;
    let mut settings = saved_settings(paths)?;
    if settings.sftp_listen.take().is_some() {
        save_settings(paths, &settings)?;
        systemctl(&["restart", UNIT])?;
    }
    wait_for(&here).await?;
    systemctl(&["enable", "--now", WINGS])?;
    let wings = Wings(Http::new(&config.api_url(), &config.token, "Wings", true)?);
    let mut up = false;
    for _ in 0..60 {
        if wings.list().await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    if !up {
        let why = "Wings did not come back. Run 'journalctl -u wings' to see why. The servers still run on Imperium.";
        report(&panel, own_voice(paths), "failed", &journal, Some(why)).await;
        anyhow::bail!("{why}");
    }
    journal.finished = false;
    let mut stuck = 0;
    let ids: Vec<Uuid> = journal.servers.keys().copied().collect();
    for id in &ids {
        let entry = journal.servers[id].clone();
        if entry.place == Place::Wings
            || (entry.place == Place::Failed && !up_here(&here, *id).await)
        {
            continue;
        }
        let was_up = journal.moving(*id, up_here(&here, *id).await);
        journal.save(&paths.state_dir)?;
        match hand_over(&here, &wings, *id, was_up).await {
            Outcome::Moved => {
                forget(&here, &data, *id).await?;
                println!("  {} is back on Wings", entry.name);
                journal.set(*id, Place::Wings, None);
            }
            Outcome::Kept(why) => {
                println!("  {} could not go back: {why}", entry.name);
                journal.set(*id, Place::Failed, Some(why));
                stuck += 1;
            }
        }
        journal.save(&paths.state_dir)?;
    }
    if stuck > 0 {
        let why =
            format!("{stuck} servers could not go back. Look at them, then run the command again.");
        report(&panel, own_voice(paths), "failed", &journal, Some(&why)).await;
        anyhow::bail!("{why}");
    }
    let mut running = Vec::new();
    for id in &new {
        super::roll::Side::stop(&here, *id).await.ok();
    }
    for id in &new {
        if up_here(&here, *id).await && !super::roll::wait_down(&here, *id).await {
            running.push(id.to_string());
        }
    }
    if !running.is_empty() {
        let why = format!(
            "these servers did not stop within 3 minutes: {}. Stop them, then run the command again.",
            running.join(", ")
        );
        report(&panel, own_voice(paths), "failed", &journal, Some(&why)).await;
        anyhow::bail!("{why}");
    }
    systemctl(&["disable", "--now", UNIT])?;
    let own = own_voice(paths);
    for id in &ids {
        let _ = std::fs::remove_file(prepare::spec_file(&data, *id));
    }
    prepare::forget_backups(&data, &config.system.backup_directory, &ids)?;
    prepare::unlink_volumes(&data)?;
    let _ = std::fs::remove_file(paths.systemd_unit());
    for file in ["games.toml", "games.token", "node.conf"] {
        let _ = std::fs::remove_file(paths.config_dir.join(file));
    }
    systemctl(&["daemon-reload"])?;
    report(&panel, own, "rolled_back", &journal, None).await;
    std::fs::remove_file(super::journal::path(&paths.state_dir))?;
    println!();
    println!("Done. Wings runs every server again, and SFTP is back on Wings.");
    Ok(())
}

async fn up_here(ours: &Ours, id: Uuid) -> bool {
    use super::roll::Side;
    ours.status(id).await.is_ok_and(|s| s.up())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_daemon_that_lacks_something_never_takes_over() {
        assert_eq!(missing(&json!({})).len(), NEEDED.len());
        let some = json!({"features": ["limits", "mounts", "suspend"]});
        assert_eq!(missing(&some).len(), 1);
        let all = json!({"features": ["limits", "mounts", "suspend", "sftp-panel", "x"]});
        assert!(missing(&all).is_empty());
    }

    #[test]
    fn the_machine_speaks_with_the_key_it_has_now() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        assert!(own_voice(&paths).is_none());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(paths.config_dir.join("games.token"), "new-key\n").unwrap();
        assert!(own_voice(&paths).is_none());
        std::fs::write(
            paths.config_dir.join("node.conf"),
            prepare::node_conf("https://panel.example.com", Uuid::new_v4(), "10.0.0.2"),
        )
        .unwrap();
        let own = own_voice(&paths).unwrap();
        assert_eq!(own.url(), "https://panel.example.com");
    }

    #[test]
    fn a_key_is_only_sent_readable_when_someone_says_so() {
        let options = |panel: &str, token: &str, allow_readable_key| Options {
            panel: panel.into(),
            token: token.into(),
            config: PathBuf::new(),
            port: 8090,
            address: None,
            api_url: None,
            only: Vec::new(),
            yes: true,
            allow_readable_key,
        };
        let far = "http://203.0.113.9";
        let why = safe_way(&options(far, "older", false)).unwrap_err();
        assert!(why.to_string().contains("--allow-readable-key"));
        assert!(safe_way(&options("http://panel.example.com", "older", false)).is_err());
        assert!(safe_way(&options(far, "older", true)).is_ok());
        assert!(safe_way(&options(far, "imp2_new", false)).is_ok());
        assert!(safe_way(&options("https://panel.example.com", "older", false)).is_ok());
        assert!(safe_way(&options("http://127.0.0.1:3080", "older", false)).is_ok());
    }

    #[test]
    fn a_paired_machine_is_reached_encrypted_from_the_start() {
        assert_eq!(encrypted("http://10.0.0.2:8090"), "https://10.0.0.2:8090");
        assert_eq!(encrypted("https://a.example:1"), "https://a.example:1");
        let conf = prepare::node_conf("http://203.0.113.9", Uuid::from_u128(1), "10.0.0.2");
        assert!(daemon_games::secure::flag(
            &with_flag(&conf, ONLY, true),
            ONLY
        ));
        assert_eq!(with_flag(&conf, ONLY, false), conf);
    }

    #[test]
    fn single_servers_are_picked_by_id_or_short_id() {
        let spec: ServerSpec = serde_json::from_value(json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11", "image": "a", "startup": "x",
        }))
        .unwrap();
        assert!(wanted(&[], &spec));
        assert!(wanted(&["6D3C1F0E".into()], &spec));
        assert!(!wanted(&["6d".into()], &spec));
        assert!(!wanted(&["ffffffff".into()], &spec));
    }
}
