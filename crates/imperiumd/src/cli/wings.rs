use std::path::PathBuf;

use clap::{Args, Subcommand};
use daemon_core::Paths;
use daemon_import::wings::{self, config, Options};

#[derive(Subcommand)]
pub enum WingsCommand {
    Check(Target),
    Takeover {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        only: Vec<String>,
        #[arg(long)]
        yes: bool,
    },
    Rollback {
        #[arg(long)]
        leave_new: bool,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args)]
pub struct Target {
    #[arg(long)]
    panel: String,
    #[arg(long)]
    token: String,
    #[arg(long, default_value = config::DEFAULT)]
    config: PathBuf,
    #[arg(long, default_value_t = 8090)]
    port: u16,
    #[arg(long)]
    address: Option<String>,
    #[arg(long)]
    api_url: Option<String>,
    #[arg(
        long,
        help = "Go on with an older panel on http, although others can read the key of this machine on the way and control it"
    )]
    allow_readable_key: bool,
}

impl Target {
    fn options(self, only: Vec<String>, yes: bool) -> Options {
        Options {
            panel: self.panel.trim_end_matches('/').to_string(),
            token: self.token,
            config: self.config,
            port: self.port,
            address: self.address,
            api_url: self.api_url,
            only,
            yes,
            allow_readable_key: self.allow_readable_key,
        }
    }
}

pub fn run(paths: Paths, command: WingsCommand) -> anyhow::Result<()> {
    super::require_root("moving from Wings")?;
    super::runtime()?.block_on(async {
        match command {
            WingsCommand::Check(target) => {
                wings::check(&paths, &target.options(Vec::new(), false)).await
            }
            WingsCommand::Takeover { target, only, yes } => {
                wings::takeover(&paths, &target.options(only, yes)).await
            }
            WingsCommand::Rollback { leave_new, yes } => {
                wings::rollback(&paths, leave_new, yes).await
            }
        }
    })
}
