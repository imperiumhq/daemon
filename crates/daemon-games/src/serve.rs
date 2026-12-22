use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tracing::{error, info, warn};

use crate::api::{self, Api};
use crate::backup::Backups;
use crate::report::panel::Panel;
use crate::runtime::Runtime;
use crate::secure::cert::Identity;
use crate::secure::door::{Door, Peer};
use crate::secure::{Channel, Files};
use crate::{Error, Manager, Result, Store};

pub const DEFAULT_SOCKET: &str = "/var/run/docker.sock";

#[derive(Debug, Clone)]
pub struct Options {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub socket: String,
    pub token: String,
    pub token_file: Option<PathBuf>,
    pub backups_kept: usize,
    pub version: String,
    pub sftp: Option<SocketAddr>,
    pub node: crate::settings::Node,
    pub updates: Arc<crate::update::Updates>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Stopped,
    Restart,
}

pub async fn serve(
    options: Options,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<Ended> {
    if options.token.len() < 16 {
        return Err(Error::Invalid(
            "the API token must be at least 16 characters".into(),
        ));
    }
    if options.token.len() < 32 {
        warn!(
            "the API token is shorter than 32 characters, so it could be guessed. Set a longer random one"
        );
    }
    let runtime = Runtime::with(&options.socket, options.node.clone());
    let store = Store::open(&options.data_dir)?;
    let config_dir = crate::report::panel::config_dir(&options.data_dir);
    let files = Files {
        key: options.token_file.clone(),
        conf: Some(config_dir.join(crate::report::panel::NODE_CONF)),
    };
    let channel = Channel::open(&options.token, files)?;
    match Identity::open(&config_dir) {
        Ok(identity) => channel.show(identity),
        Err(e) if channel.only() => return Err(e),
        Err(e) => {
            error!(error = %e, "this node has no certificate, so the panel can't talk to it encrypted")
        }
    }
    let (panel, unsure) = match Panel::load(&config_dir, channel.clone()) {
        Ok(panel) => (panel, false),
        Err(e) => {
            error!(error = %e, "the pairing with the panel can't be read, so nothing is reported and SFTP stays off");
            (None, true)
        }
    };
    if let Some(panel) = &panel {
        info!(panel = panel.url(), "reporting to the panel");
    }
    let reporter = Arc::new(crate::report::Reporter::open(
        store.root().join("reports"),
        panel,
    )?);
    let activity = Arc::new(crate::activity::Activity::new(
        store.root().join("activity"),
    ));
    let backups = Backups::new(store.backups_dir(), options.backups_kept)?;
    backups.remote.clean();
    let sftp_users = Arc::new(crate::sftp_users::Users::new(
        options.data_dir.join("sftp/users.json"),
    ));
    let desk = Arc::new(crate::sftp::Desk::default());
    if let Some(listen) = options.sftp.filter(|_| !unsure) {
        match crate::sftp::host_key(&options.data_dir.join("sftp/host_key")) {
            Ok(key) => {
                let server = crate::sftp::Server::new(
                    Arc::clone(&sftp_users),
                    store.clone(),
                    Arc::clone(&activity),
                    Arc::clone(&desk),
                    Arc::clone(&reporter),
                );
                tokio::spawn(server.run(key, listen));
            }
            Err(e) => error!(error = %e, "SFTP stays off, its host key can't be used"),
        }
    }
    let schedules_dir = store.root().join("schedules");
    let manager = Manager::new(store, runtime, None);
    let loaded = manager.load().await?;
    info!(servers = loaded, "game servers loaded");
    manager.start_upkeep();
    reporter.start(&manager);
    let schedules = Arc::new(crate::schedule::Runner {
        schedules: Arc::new(crate::schedule::Schedules::new(schedules_dir)),
        manager: Arc::clone(&manager),
        backups: backups.clone(),
        activity: Some(Arc::clone(&activity)),
    });
    schedules.schedules.report_to(Arc::clone(&reporter));

    let api = Arc::new(Api {
        manager: Arc::clone(&manager),
        signer: Arc::new(crate::tokens::Signer::new(&options.token)),
        backups,
        sftp_users,
        schedules,
        transfers: Default::default(),
        activity,
        ws: Default::default(),
        tasks: Default::default(),
        uploads: Default::default(),
        updates: Arc::clone(&options.updates),
        reporter: Arc::clone(&reporter),
        sftp: desk,
        logs: crate::logs::Logs::open(channel.clone()).await,
        jobs: Default::default(),
        token: channel.clone(),
        version: options.version.clone(),
    });
    crate::transfer::resume(&api);
    Arc::clone(&api.schedules).start();
    let listener = tokio::net::TcpListener::bind(options.listen).await?;
    let tls = channel.identity().map(|own| Arc::clone(&own.config));
    let door = Door::new(listener, tls)?;
    info!(listen = %options.listen, encrypted_only = channel.only(), "game server API listening");
    let trial = Arc::clone(&options.updates);
    tokio::spawn(async move {
        tokio::time::sleep(crate::update::TRIAL).await;
        trial.confirm();
    });
    let app = api::router(api).into_make_service_with_connect_info::<Peer>();
    let serving = axum::serve(door, app).with_graceful_shutdown(shutdown);
    let ended = tokio::select! {
        done = std::future::IntoFuture::into_future(serving) => {
            done?;
            Ended::Stopped
        }
        _ = options.updates.restart.notified() => Ended::Restart,
    };
    reporter.close().await;
    manager.shutdown().await;
    Ok(ended)
}
