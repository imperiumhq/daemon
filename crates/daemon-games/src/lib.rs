pub mod activity;
pub mod api;
pub mod archive;
pub mod backup;
pub mod carry;
pub mod configfiles;
pub mod console;
pub mod crash;
pub mod cron;
pub mod egg;
pub mod fileops;
pub mod files;
pub mod host;
pub mod images;
pub mod installer;
pub mod jobs;
mod kept;
pub mod limits;
pub mod line;
pub mod links;
pub mod logs;
pub mod manager;
pub mod model;
pub mod network;
pub mod owner;
pub mod pack;
pub mod parts;
mod paths;
pub mod pull;
pub mod query;
pub mod quota;
pub mod recover;
pub mod remote;
pub mod report;
pub mod restic;
pub mod rules;
pub mod runtime;
pub mod s3;
pub mod schedule;
pub mod search;
pub mod secure;
pub mod serve;
pub mod server;
pub mod settings;
pub mod sftp;
pub mod sftp_limit;
pub mod sftp_users;
pub mod stats;
mod steady;
pub mod store;
pub mod tasks;
pub mod tokens;
pub mod transfer;
pub mod trash;
pub mod update;
pub mod upkeep;
pub mod upload;
pub mod wings;
pub mod within;
pub mod ws_control;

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
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Full(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl Error {
    pub fn status(&self) -> u16 {
        match self {
            Error::NotFound(_) => 404,
            Error::Invalid(_) => 400,
            Error::Conflict(_) => 409,
            Error::Unavailable(_) => 503,
            Error::Full(_) => 507,
            _ => 500,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
