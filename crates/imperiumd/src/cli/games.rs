use std::path::PathBuf;
use std::sync::Arc;

use daemon_core::{BuildInfo, Paths};
use daemon_games::report::panel::read_ca;
use daemon_games::secure::cert::Identity;
use daemon_games::secure::pair::{self, Machine};
use daemon_games::serve::{self, Ended, Options};
use daemon_games::settings::{write_private, Settings};
use daemon_games::update::Updates;

pub fn config_path(paths: &Paths, config: Option<PathBuf>) -> PathBuf {
    config.unwrap_or_else(|| paths.config_dir.join("games.toml"))
}

fn load(
    paths: &Paths,
    config: Option<PathBuf>,
    flags: Settings,
) -> anyhow::Result<(Settings, String)> {
    let file = Settings::from_file(&config_path(paths, config))?;
    let env = Settings::from_env(|k| std::env::var(k).ok())?;
    let settings = flags.over(env.over(file));
    let token = match &settings.token_file {
        Some(file) => std::fs::read_to_string(file)
            .map_err(|e| anyhow::anyhow!("could not read {}: {e}", file.display()))?,
        None => std::env::var("IMPERIUM_GAMES_TOKEN").map_err(|_| {
            anyhow::anyhow!(
                "set IMPERIUM_GAMES_TOKEN, pass --token-file or run `imperiumd games init` so the API isn't open to anyone"
            )
        })?,
    };
    Ok((settings, token.trim().to_string()))
}

pub fn check(paths: Paths, config: Option<PathBuf>, flags: Settings) -> anyhow::Result<()> {
    load(&paths, config, flags)?;
    println!("the settings are fine");
    Ok(())
}

pub fn serve(paths: Paths, config: Option<PathBuf>, flags: Settings) -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_env("IMPERIUM_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let same_again = std::env::args()
        .skip(1)
        .chain(["--check".to_string()])
        .collect();
    let updates = Arc::new(
        Updates::boot(
            paths.binary.clone(),
            paths.state_dir.clone(),
            BuildInfo::current().version,
            under_systemd(&paths),
        )?
        .checked_with(same_again),
    );
    let (settings, token) = load(&paths, config, flags)?;

    let listen = settings.listen();
    let options = Options {
        listen,
        data_dir: settings
            .data_dir
            .clone()
            .unwrap_or_else(|| paths.state_dir.join("games")),
        socket: settings.socket(),
        token,
        token_file: settings.token_file.clone(),
        backups_kept: settings.backups_kept(),
        version: BuildInfo::current().version.to_string(),
        sftp: settings.sftp_listen,
        node: settings.node(),
        updates,
    };

    let ended = super::runtime()?.block_on(serve::serve(options, shutdown()))?;
    if ended == Ended::Restart {
        std::process::exit(crate::daemon::EXIT_RESTART);
    }
    Ok(())
}

pub struct PairAsk {
    pub config: Option<PathBuf>,
    pub panel: String,
    pub shown_panel: Option<String>,
    pub address: String,
    pub name: Option<String>,
    pub memory_mib: u64,
    pub disk_mib: u64,
}

pub fn pair(paths: Paths, ask: PairAsk) -> anyhow::Result<()> {
    let token = std::env::var("IMPERIUM_NODE_TOKEN")
        .ok()
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
        .ok_or_else(|| anyhow::anyhow!("put the node token in IMPERIUM_NODE_TOKEN"))?;
    let settings = Settings::from_file(&config_path(&paths, ask.config))?;
    let key_file = settings
        .token_file
        .clone()
        .ok_or_else(|| anyhow::anyhow!("run `imperiumd games init` first"))?;
    let dir = &paths.config_dir;
    let identity = Identity::open(dir)?;
    let machine = Machine {
        address: ask.address.clone(),
        port: settings.listen().port(),
        name: ask.name.unwrap_or_default(),
        version: BuildInfo::current().version.to_string(),
        memory_mib: ask.memory_mib,
        disk_mib: ask.disk_mib,
        threads: std::thread::available_parallelism().map_or(1, |n| n.get()),
    };
    let ca = read_ca(dir)?;
    let asked = pair::pair(&ask.panel, &token, &machine, &identity.pem, ca.as_deref());
    let paired = super::runtime()?.block_on(asked)?;
    let conf = pair::node_conf(
        &paired,
        &ask.panel,
        ask.shown_panel.as_deref(),
        &ask.address,
    );
    pair::keep(dir, &key_file, &paired, &conf)?;
    println!("paired with {}", ask.panel);
    println!("fingerprint: {}", identity.fingerprint);
    Ok(())
}

pub fn fingerprint(paths: Paths) -> anyhow::Result<()> {
    let identity = Identity::load(&paths.config_dir)?.ok_or_else(|| {
        anyhow::anyhow!("this node has no certificate yet, it makes one when it starts")
    })?;
    println!("{}", identity.fingerprint);
    Ok(())
}

pub fn renew_certificate(paths: Paths) -> anyhow::Result<()> {
    let identity = Identity::renew(&paths.config_dir)?;
    println!("new fingerprint: {}", identity.fingerprint);
    println!("the old certificate signed it, so the panel takes it by itself");
    println!("start using it with: systemctl restart imperiumd");
    Ok(())
}

fn under_systemd(paths: &Paths) -> bool {
    std::env::var_os("INVOCATION_ID").is_some()
        && super::require_root("updating").is_ok()
        && matches!(
            (std::env::current_exe(), std::fs::canonicalize(&paths.binary)),
            (Ok(running), Ok(installed)) if running == installed
        )
}

pub fn init(
    paths: Paths,
    config: Option<PathBuf>,
    given: Settings,
    force: bool,
) -> anyhow::Result<()> {
    let path = config_path(&paths, config);
    if path.exists() && !force {
        anyhow::bail!(
            "{} already exists; pass --force to write it again",
            path.display()
        );
    }
    let token_file = paths.config_dir.join("games.token");
    let token = hex_token();
    write_private(&token_file, &token)?;
    let settings = Settings {
        token_file: Some(token_file.clone()),
        ..given
    };
    write_private(&path, &settings.to_toml()?)?;
    println!("wrote {} and {}", path.display(), token_file.display());
    println!("api token: {token}");
    println!("start it with: imperiumd games serve");
    Ok(())
}

fn hex_token() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 24];
    if let Ok(mut random) = std::fs::File::open("/dev/urandom") {
        let _ = random.read_exact(&mut bytes);
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn shutdown() {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(term) => term,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

pub fn egg(file: &std::path::Path, vars: &[String], image: Option<&str>) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(file)
        .map_err(|e| anyhow::anyhow!("could not read {}: {e}", file.display()))?;
    let egg = daemon_games::egg::Egg::parse(&text)?;
    let mut given = std::collections::BTreeMap::new();
    for var in vars {
        let (key, value) = var
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--var takes KEY=VALUE, not {var:?}"))?;
        given.insert(key.to_string(), value.to_string());
    }
    println!("{} by {}", egg.name, egg.author);
    println!("image: {}", egg.image(image)?);
    println!("startup: {}", egg.startup);
    if !egg.features.is_empty() {
        println!("features: {}", egg.features.join(", "));
    }
    println!(
        "install: {}",
        egg.install
            .as_ref()
            .map(|i| format!("{} ({})", i.image, i.entrypoint))
            .unwrap_or_else(|| "none".into())
    );
    for variable in &egg.variables {
        let value = given
            .get(&variable.env_variable)
            .unwrap_or(&variable.default_value);
        println!(
            "  {}={} [{}]{}",
            variable.env_variable,
            value,
            variable.rules,
            if variable.user_editable {
                ""
            } else {
                " (admin only)"
            }
        );
    }
    egg.environment(&given)?;
    println!("the variables pass the egg's rules");
    Ok(())
}
