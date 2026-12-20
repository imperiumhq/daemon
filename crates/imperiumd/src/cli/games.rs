use std::net::SocketAddr;
use std::path::PathBuf;

use daemon_core::{BuildInfo, Paths};
use daemon_games::serve::{self, Options};

pub struct ServeArgs {
    pub listen: SocketAddr,
    pub data_dir: Option<PathBuf>,
    pub socket: String,
    pub token_file: Option<PathBuf>,
    pub backups_kept: usize,
}

pub fn serve(paths: Paths, args: ServeArgs) -> anyhow::Result<()> {
    let token = match &args.token_file {
        Some(file) => std::fs::read_to_string(file)
            .map_err(|e| anyhow::anyhow!("could not read {}: {e}", file.display()))?,
        None => std::env::var("IMPERIUM_GAMES_TOKEN").map_err(|_| {
            anyhow::anyhow!(
                "set IMPERIUM_GAMES_TOKEN or pass --token-file so the API isn't open to anyone"
            )
        })?,
    };

    let filter = tracing_subscriber::EnvFilter::try_from_env("IMPERIUM_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    if !args.listen.ip().is_loopback() {
        tracing::warn!(listen = %args.listen, "the game server API is listening beyond this machine; put TLS in front of it");
    }
    let options = Options {
        listen: args.listen,
        data_dir: args
            .data_dir
            .unwrap_or_else(|| paths.state_dir.join("games")),
        socket: args.socket,
        token: token.trim().to_string(),
        backups_kept: args.backups_kept,
        version: BuildInfo::current().version.to_string(),
        sftp: None,
    };

    super::runtime()?.block_on(async move { serve::serve(options, shutdown()).await })?;
    Ok(())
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
