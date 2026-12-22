mod cli;
mod daemon;
mod egress;
mod logging;
mod settings;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use daemon_core::error_reports;
use daemon_core::{BuildInfo, Paths};

#[derive(Parser)]
#[command(name = "imperiumd", version = BuildInfo::current().version, about = "The Imperium daemon")]
struct Cli {
    #[arg(long, global = true, hide = true)]
    root: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Run,
    Enrol {
        #[arg(long)]
        token: String,
        #[arg(long, default_value = daemon_core::links::DEFAULT_PANEL_URL)]
        panel: String,
        /// The CA behind the panel's own HTTPS certificate, when it isn't a
        /// public one: the only one trusted for the panel, kept for later.
        #[arg(long)]
        panel_ca: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    Inventory {
        #[arg(long)]
        json: bool,
    },
    Doctor,
    Update {
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        check: bool,
    },
    Disconnect {
        #[arg(long)]
        yes: bool,
    },
    Uninstall {
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        plan: bool,
    },
    Version,
    Games {
        #[command(subcommand)]
        command: GamesCommand,
    },
    Wings {
        #[command(subcommand)]
        command: cli::wings::WingsCommand,
    },
    #[command(hide = true)]
    Updater {
        #[command(subcommand)]
        command: cli::updater::UpdaterCommand,
    },
    /// The egress proxy an agent run's container goes out through; the
    /// daemon starts it in a container of its own for each run.
    #[command(hide = true)]
    EgressProxy {
        #[arg(long, default_value = "0.0.0.0:3128")]
        listen: String,
        /// A host to let through: `host`, `host:port` or `*.domain`.
        #[arg(long)]
        allow: Vec<String>,
    },
    /// Tools for checking a build; not part of the everyday CLI.
    #[command(hide = true)]
    Debug {
        #[command(subcommand)]
        command: DebugCommand,
    },
}

#[derive(Subcommand)]
enum GamesCommand {
    Serve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        socket: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        backups_kept: Option<usize>,
        #[arg(long)]
        sftp_listen: Option<std::net::SocketAddr>,
        #[arg(long, hide = true)]
        check: bool,
    },
    Init {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        #[arg(long)]
        sftp_listen: Option<std::net::SocketAddr>,
        #[arg(long)]
        socket: Option<String>,
        #[arg(long)]
        force: bool,
    },
    Pair {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        panel: String,
        #[arg(long)]
        shown_panel: Option<String>,
        #[arg(long)]
        address: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = 0)]
        memory_mib: u64,
        #[arg(long, default_value_t = 0)]
        disk_mib: u64,
    },
    Fingerprint,
    RenewCertificate,
    Egg {
        file: PathBuf,
        #[arg(long = "var")]
        vars: Vec<String>,
        #[arg(long)]
        image: Option<String>,
    },
}

#[derive(Subcommand)]
enum DebugCommand {
    /// Send one test error report and wait for it to go.
    SentryTest,
}

fn main() {
    let cli = Cli::parse_from(cli::updater::args(std::env::args_os()));
    // Runs in a container with nothing of the machine's: no settings to
    // read and no reports to send.
    if let Command::EgressProxy { listen, allow } = &cli.command {
        error_reports::end_on_panic();
        if let Err(e) = egress::run(listen, allow) {
            eprintln!("imperiumd egress-proxy: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    let paths = cli.root.as_deref().map(Paths::under).unwrap_or_default();

    let file = error_reports::FileSettings::read(&paths.config_file());
    let decision = error_reports::decide(&file);
    let tags = error_reports::daemon_tags(file.machine_id.as_deref());
    let tags: Vec<(&str, &str)> = tags.iter().map(|(k, v)| (*k, v.as_str())).collect();
    // Started even when daemon.toml has reports off, so the panel can
    // switch them on later; nothing leaves until then.
    let reports =
        error_reports::init_switchable("imperiumd", BuildInfo::current().version, &file, &tags);
    let is_run = matches!(cli.command, Command::Run);
    // Game servers share one daemon, so there a panic ends only the work it
    // was in. Everything else is started again as a whole.
    let serves_games = matches!(
        cli.command,
        Command::Games {
            command: GamesCommand::Serve { .. }
        }
    );
    if !serves_games {
        error_reports::end_on_panic();
    }

    let result = match cli.command {
        Command::Run => daemon::run(paths),
        Command::Enrol {
            token,
            panel,
            panel_ca,
            dry_run,
        } => cli::enrol::run(paths, &token, &panel, panel_ca.as_deref(), dry_run),
        Command::Status { json } => cli::status::run(paths, json),
        Command::Inventory { json } => cli::inventory::run(json),
        Command::Doctor => cli::doctor::run(paths),
        Command::Update { to, check } => cli::update::run(paths, to, check),
        Command::Disconnect { yes } => cli::uninstall::disconnect(paths, yes),
        Command::Uninstall { yes, plan } => cli::uninstall::run(paths, yes, plan),
        Command::Version => {
            println!("{}", BuildInfo::current().banner());
            Ok(())
        }
        Command::Games {
            command:
                GamesCommand::Serve {
                    config,
                    listen,
                    data_dir,
                    socket,
                    token_file,
                    backups_kept,
                    sftp_listen,
                    check,
                },
        } => {
            let run = if check {
                cli::games::check
            } else {
                cli::games::serve
            };
            run(
                paths,
                config,
                daemon_games::settings::Settings {
                    listen,
                    data_dir,
                    socket,
                    token_file,
                    backups_kept,
                    sftp_listen,
                    servers: None,
                },
            )
        }
        Command::Games {
            command:
                GamesCommand::Init {
                    config,
                    listen,
                    sftp_listen,
                    socket,
                    force,
                },
        } => cli::games::init(
            paths,
            config,
            daemon_games::settings::Settings {
                listen,
                sftp_listen,
                socket,
                ..Default::default()
            },
            force,
        ),
        Command::Games {
            command:
                GamesCommand::Pair {
                    config,
                    panel,
                    shown_panel,
                    address,
                    name,
                    memory_mib,
                    disk_mib,
                },
        } => cli::games::pair(
            paths,
            cli::games::PairAsk {
                config,
                panel,
                shown_panel,
                address,
                name,
                memory_mib,
                disk_mib,
            },
        ),
        Command::Games {
            command: GamesCommand::Fingerprint,
        } => cli::games::fingerprint(paths),
        Command::Games {
            command: GamesCommand::RenewCertificate,
        } => cli::games::renew_certificate(paths),
        Command::Games {
            command: GamesCommand::Egg { file, vars, image },
        } => cli::games::egg(&file, &vars, image.as_deref()),
        Command::Wings { command } => cli::wings::run(paths, command),
        Command::Updater { command } => cli::updater::run(command),
        Command::Debug {
            command: DebugCommand::SentryTest,
        } => sentry_test(&decision, reports.is_on()),
        Command::EgressProxy { .. } => unreachable!("handled before anything else"),
    };

    if let Err(e) = result {
        // The daemon stopping on an error is worth a report; a CLI command
        // refusing (not root, not enrolled) is not.
        if is_run {
            error_reports::capture_error(&format!("imperiumd run stopped: {e:#}"));
        }
        eprintln!("imperiumd: {e:#}");
        error_reports::flush(std::time::Duration::from_secs(2));
        std::process::exit(1);
    }
}

fn sentry_test(decision: &error_reports::Decision, on: bool) -> anyhow::Result<()> {
    match decision {
        error_reports::Decision::TurnedOff(why) => {
            anyhow::bail!("error reports are off ({why}), so nothing was sent")
        }
        error_reports::Decision::NoDsn => anyhow::bail!(
            "this build has no error report address; set IMPERIUM_SENTRY_DSN or [error_reports] dsn"
        ),
        error_reports::Decision::On { .. } if !on => {
            anyhow::bail!("the error report address isn't a valid Sentry DSN")
        }
        error_reports::Decision::On { .. } => {}
    }

    let id = error_reports::capture_error("imperiumd debug sentry-test: this is a test error");
    let flushed = error_reports::flush(std::time::Duration::from_secs(10));
    let outcome = error_reports::last_delivery().unwrap_or_else(|| "nothing sent".into());

    if !flushed {
        anyhow::bail!("test event {id} did not go out within 10 seconds ({outcome})");
    }
    if !outcome.starts_with("HTTP 2") {
        anyhow::bail!("test event {id} was not accepted: {outcome}");
    }
    println!(
        "sent test event {id} ({}): {outcome}",
        error_reports::environment()
    );
    Ok(())
}
