use std::ffi::OsString;
use std::path::Path;

use clap::Subcommand;
use daemon_stack::service;

#[derive(Subcommand)]
pub enum UpdaterCommand {
    Setup,
    Serve,
    Status,
    Retry,
    Repair,
    Restore { backup: Option<uuid::Uuid> },
}

pub fn run(command: UpdaterCommand) -> anyhow::Result<()> {
    match command {
        UpdaterCommand::Setup => service::setup(),
        UpdaterCommand::Serve => service::serve(&super::runtime()?),
        UpdaterCommand::Status => service::status(),
        UpdaterCommand::Retry => service::retry(),
        UpdaterCommand::Repair => service::repair(),
        UpdaterCommand::Restore { backup } => service::restore(backup),
    }
}

pub fn args(given: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    let mut args: Vec<OsString> = given.into_iter().collect();
    let as_updater = args
        .first()
        .and_then(|a| Path::new(a).file_name())
        .is_some_and(|n| n == "imperium-updater");
    let own = args.get(1).is_some_and(|a| {
        ["setup", "serve", "status", "retry", "repair", "restore"]
            .iter()
            .any(|c| a == c)
    });
    if as_updater && own {
        args.insert(1, "updater".into());
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn go(given: &[&str]) -> Vec<OsString> {
        args(given.iter().map(OsString::from))
    }

    #[test]
    fn the_updater_name_shortens_its_own_commands_only() {
        assert_eq!(
            go(&["/usr/local/sbin/imperium-updater", "status"])[1..],
            ["updater", "status"]
        );
        assert_eq!(go(&["imperium-updater", "version"])[1..], ["version"]);
        assert_eq!(go(&["imperiumd", "status"])[1..], ["status"]);
    }
}
