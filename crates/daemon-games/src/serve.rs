use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tracing::info;

use crate::api::{self, Api};
use crate::backup::Backups;
use crate::runtime::Runtime;
use crate::{Error, Manager, Result, Store};

pub const DEFAULT_SOCKET: &str = "/var/run/docker.sock";

#[derive(Debug, Clone)]
pub struct Options {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub socket: String,
    pub token: String,
    pub backups_kept: usize,
    pub version: String,
}

pub async fn serve(
    options: Options,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    if options.token.len() < 16 {
        return Err(Error::Invalid(
            "the API token must be at least 16 characters".into(),
        ));
    }
    let runtime = Runtime::connect(&options.socket)?;
    runtime.ping().await?;
    let store = Store::open(&options.data_dir)?;
    let backups = Backups::new(store.backups_dir(), options.backups_kept)?;
    let manager = Manager::new(store, runtime, None);
    let loaded = manager.load().await?;
    info!(servers = loaded, "game servers loaded");

    let api = Arc::new(Api {
        manager: Arc::clone(&manager),
        backups,
        token: options.token.clone(),
        version: options.version.clone(),
    });
    let listener = tokio::net::TcpListener::bind(options.listen).await?;
    info!(listen = %options.listen, "game server API listening");
    axum::serve(listener, api::router(api))
        .with_graceful_shutdown(shutdown)
        .await?;
    manager.shutdown().await;
    Ok(())
}
