use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use daemon_core::buildinfo::compare_versions;
use daemon_core::BuildInfo;
use daemon_selfupdate::index::{self, release_host};
use daemon_selfupdate::Index;
use uuid::Uuid;

use crate::compose::Compose;
use crate::request::{self, Request};
use crate::run::{self, Stack};
use crate::store::{Backup, State, Store, API_USER};
use crate::{Config, BINARY, CONFIG, STATE_DIR};

const REFUSAL_PAUSE: Duration = Duration::from_secs(3);

fn root() -> anyhow::Result<()> {
    anyhow::ensure!(
        nix::unistd::geteuid().is_root(),
        "this needs root. Run it again with sudo."
    );
    Ok(())
}

fn open() -> anyhow::Result<(Config, Store, Compose)> {
    root()?;
    let config = Config::load(Path::new(CONFIG))?;
    let store = Store::new(STATE_DIR);
    let compose = Compose::open(&config.dir, store.backups())?;
    Ok((config, store, compose))
}

fn publish(store: &Store, stack: &Compose, config: &Config) -> anyhow::Result<()> {
    store.save_helper(
        BuildInfo::current().version,
        &stack.installed()?,
        stack.services()?,
        config.layout,
    )
}

pub fn setup() -> anyhow::Result<()> {
    root()?;
    anyhow::ensure!(
        daemon_selfupdate::verify::release_key().is_some(),
        "this build carries no release key, so it can not check updates"
    );
    Store::new(STATE_DIR).prepare(Some(API_USER))?;
    let (config, store, stack) = open()?;
    publish(&store, &stack, &config)?;
    println!("the updater is ready");
    Ok(())
}

pub fn serve(rt: &tokio::runtime::Runtime) -> anyhow::Result<()> {
    root()?;
    let started = Instant::now();
    let store = Store::new(STATE_DIR);
    let asked = request::take(&store.inbox()).unwrap_or_else(|e| {
        println!("ignored a request: {e}");
        None
    });
    let ended = answer(rt, asked.as_ref());
    if let (Err(e), Some(asked)) = (&ended, &asked) {
        if store.status().is_none_or(|s| s.state != State::Running) {
            run::refuse(&store, asked.id, "", &asked.version, e.to_string())?;
        }
    }
    if let Some(rest) = REFUSAL_PAUSE.checked_sub(started.elapsed()) {
        std::thread::sleep(rest);
    }
    ended
}

fn answer(rt: &tokio::runtime::Runtime, asked: Option<&Request>) -> anyhow::Result<()> {
    let (config, store, stack) = open()?;
    let _lock = store.lock()?;

    if let Some(done) = run::recover(&stack, &store)? {
        println!("finished an interrupted update: {:?}", done.state);
        publish(&store, &stack, &config)?;
    }
    let Some(asked) = asked else {
        return Ok(());
    };
    println!("asked to update to {}", asked.version);

    let index = rt
        .block_on(index::fetch(BuildInfo::current().version))
        .map_err(|e| anyhow::anyhow!("the release list could not be checked: {e}"))?;
    store.fresh(index.issued_at)?;
    let done = run::update(
        &stack,
        &store,
        &index,
        asked.id,
        &asked.version,
        config.layout,
    )?;
    println!(
        "{:?}: {}",
        done.state,
        done.message.as_deref().unwrap_or("no problems")
    );
    if done.state == State::Done {
        if let Err(e) = rt.block_on(refresh(&index, &asked.version)) {
            println!("the updater itself was not updated: {e}");
        }
    }
    publish(&store, &stack, &config)
}

async fn refresh(index: &Index, version: &str) -> anyhow::Result<()> {
    let current = BuildInfo::current().version;
    if compare_versions(version, current) != Some(std::cmp::Ordering::Greater) {
        return Ok(());
    }
    let candidate = index
        .find(version)
        .and_then(|r| r.candidate(index::target()))
        .ok_or_else(|| anyhow::anyhow!("{version} has no build for this machine"))?;
    let bytes =
        daemon_selfupdate::install::fetch_verified(current, &candidate, release_host).await?;
    daemon_selfupdate::install::swap(Path::new(BINARY), &bytes, version)?;
    Ok(())
}

fn date(at: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(at)
        .ok()
        .map(|t| {
            format!(
                "{} {:02}:{:02} UTC",
                t.date(),
                t.time().hour(),
                t.time().minute()
            )
        })
        .unwrap_or_default()
}

fn describe(b: &Backup) -> String {
    format!(
        "{}  {}  {} MB  version {}",
        b.id,
        date(b.at),
        b.bytes >> 20,
        b.from
    )
}

pub fn status() -> anyhow::Result<()> {
    let (_, store, stack) = open()?;
    println!("installed: {}", stack.installed()?);
    match store.status() {
        Some(s) => println!(
            "last run:  {} to {}, {:?}, {}{}",
            s.from,
            s.to,
            s.state,
            date(s.started_at),
            s.message
                .map(|m| format!("\n           {m}"))
                .unwrap_or_default()
        ),
        None => println!("last run:  none"),
    }
    let backups = store.list_backups();
    if backups.is_empty() {
        println!("backups:   none");
    } else {
        println!("backups:");
        for b in &backups {
            println!("  {}", describe(b));
        }
    }
    Ok(())
}

pub fn restore(id: Option<Uuid>) -> anyhow::Result<()> {
    let (config, store, stack) = open()?;
    let _lock = store.lock()?;
    let backups = store.list_backups();
    let backup = match id {
        Some(id) => backups.iter().find(|b| b.id == id),
        None => backups.iter().find(|b| b.from != b.to),
    }
    .ok_or_else(|| anyhow::anyhow!("there is no such backup. See: imperium-updater status"))?;

    println!(
        "This puts the panel's database back to how it was on {}.",
        date(backup.at)
    );
    println!(
        "Everything changed in the panel since then is lost: users, servers, settings, history."
    );
    println!(
        "Game servers and their files are not touched. The panel goes back to {}.",
        backup.from
    );
    println!("The database as it is now is saved first, next to the other backups.\n");
    anyhow::ensure!(
        std::io::stdin().is_terminal(),
        "a person has to confirm this in a terminal"
    );
    print!("Type restore to go on: ");
    std::io::stdout().flush()?;
    let mut typed = String::new();
    std::io::stdin().lock().read_line(&mut typed)?;
    anyhow::ensure!(typed.trim() == "restore", "nothing was changed");

    let done = run::restore(&stack, &store, backup)?;
    publish(&store, &stack, &config)?;
    match done.state {
        State::Restored => println!("\nDone. The panel runs {} again.", done.from),
        _ => anyhow::bail!("{}", done.message.unwrap_or_default()),
    }
    Ok(())
}
