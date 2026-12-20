pub mod api;
pub mod backup;
pub mod configfiles;
pub mod console;
pub mod egg;
pub mod files;
pub mod manager;
pub mod model;
pub mod rules;
pub mod runtime;
pub mod serve;
pub mod server;
pub mod stats;
pub mod store;

pub use manager::Manager;
pub use model::{PowerAction, ServerSpec, ServerState};
pub use server::Server;
pub use store::Store;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("server {0} not found")]
    NotFound(uuid::Uuid),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Runtime(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
