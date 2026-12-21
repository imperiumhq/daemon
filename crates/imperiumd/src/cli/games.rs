use std::path::PathBuf;
use std::sync::Arc;

use daemon_core::{BuildInfo, Paths};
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
    if !listen.ip().is_loopback() {
        tracing::warn!(listen = %listen, "the game server API is listening beyond this machine; put TLS in front of it");
    }
    let options = Options {
        listen,
        data_dir: settings
            .data_dir
            .clone()
            .unwrap_or_else(|| paths.state_dir.join("games")),
        socket: settings.socket(),
        token,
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
