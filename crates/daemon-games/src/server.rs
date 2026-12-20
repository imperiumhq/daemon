use std::pin::Pin;
use std::sync::{Mutex, RwLock};
use std::time::Instant;

use serde::Serialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use uuid::Uuid;

use crate::console::{Console, Event};
use crate::model::{ServerSpec, ServerState};
use crate::stats::Stats;
use crate::{Error, Result};

pub type Stdin = Pin<Box<dyn AsyncWrite + Send>>;

pub struct Server {
    pub uuid: Uuid,
    pub console: Console,
    spec: RwLock<ServerSpec>,
    state: watch::Sender<ServerState>,
    stats: watch::Sender<Stats>,
    stdin: tokio::sync::Mutex<Option<Stdin>>,
    pub power: tokio::sync::Mutex<()>,
    started_at: Mutex<Option<Instant>>,
    install_error: Mutex<Option<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub uuid: Uuid,
    pub name: String,
    pub state: ServerState,
    pub stats: Stats,
    pub install_error: Option<String>,
    pub spec: ServerSpec,
}

impl Server {
    pub fn new(spec: ServerSpec, console: Console) -> Self {
        Server {
            uuid: spec.uuid,
            console,
            spec: RwLock::new(spec),
            state: watch::channel(ServerState::Offline).0,
            stats: watch::channel(Stats::default()).0,
            stdin: tokio::sync::Mutex::new(None),
            power: tokio::sync::Mutex::new(()),
            started_at: Mutex::new(None),
            install_error: Mutex::new(None),
        }
    }

    pub fn spec(&self) -> ServerSpec {
        self.spec.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn set_spec(&self, spec: ServerSpec) {
        *self.spec.write().unwrap_or_else(|p| p.into_inner()) = spec;
    }

    pub fn state(&self) -> ServerState {
        *self.state.borrow()
    }

    pub fn watch_state(&self) -> watch::Receiver<ServerState> {
        self.state.subscribe()
    }

    pub fn set_state(&self, state: ServerState) {
        let changed = self.state.send_if_modified(|current| {
            if *current == state {
                false
            } else {
                *current = state;
                true
            }
        });
        if changed {
            if state == ServerState::Running {
                *self.started_at.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
            }
            if !state.is_up() {
                *self.started_at.lock().unwrap_or_else(|p| p.into_inner()) = None;
                self.stats.send_replace(Stats::default());
            }
            self.console.emit(Event::Status(state));
        }
    }

    pub fn stats(&self) -> Stats {
        *self.stats.borrow()
    }

    pub fn set_stats(&self, mut stats: Stats) {
        stats.uptime_ms = self
            .started_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        self.stats.send_replace(stats);
        self.console.emit(Event::Stats(stats));
    }

    pub fn install_error(&self) -> Option<String> {
        self.install_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn set_install_error(&self, error: Option<String>) {
        *self.install_error.lock().unwrap_or_else(|p| p.into_inner()) = error;
    }

    pub async fn set_stdin(&self, stdin: Option<Stdin>) {
        *self.stdin.lock().await = stdin;
    }

    pub async fn write_stdin(&self, line: &str) -> Result<()> {
        if line.contains('\n') || line.contains('\r') {
            return Err(Error::Invalid("a command is one line".into()));
        }
        let mut stdin = self.stdin.lock().await;
        let Some(stdin) = stdin.as_mut() else {
            return Err(Error::Conflict("the server isn't running".into()));
        };
        stdin.write_all(format!("{line}\n").as_bytes()).await?;
        stdin.flush().await?;
        Ok(())
    }

    pub fn summary(&self) -> Summary {
        let spec = self.spec();
        Summary {
            uuid: self.uuid,
            name: spec.name.clone(),
            state: self.state(),
            stats: self.stats(),
            install_error: self.install_error(),
            spec,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Server {
        let spec: ServerSpec = serde_json::from_value(serde_json::json!({
            "uuid": "6d3c1f0e-8a4b-4c55-9f61-2b9e6f0f7a11",
            "image": "alpine:3",
            "startup": "cat",
        }))
        .unwrap();
        Server::new(spec.clone(), Console::new(spec.uuid, None))
    }

    #[tokio::test]
    async fn state_changes_are_announced_once() {
        let server = server();
        let mut events = server.console.subscribe();
        server.set_state(ServerState::Starting);
        server.set_state(ServerState::Starting);
        server.set_state(ServerState::Running);
        assert_eq!(
            events.try_recv().unwrap(),
            Event::Status(ServerState::Starting)
        );
        assert_eq!(
            events.try_recv().unwrap(),
            Event::Status(ServerState::Running)
        );
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn going_offline_clears_stats_and_uptime() {
        let server = server();
        server.set_state(ServerState::Running);
        server.set_stats(Stats {
            memory_bytes: 10,
            ..Default::default()
        });
        assert_eq!(server.stats().memory_bytes, 10);
        server.set_state(ServerState::Crashed);
        assert_eq!(server.stats(), Stats::default());
    }

    #[tokio::test]
    async fn commands_need_a_running_server_and_one_line() {
        let server = server();
        assert!(matches!(
            server.write_stdin("say hi").await,
            Err(Error::Conflict(_))
        ));

        let (writer, mut reader) = tokio::io::duplex(64);
        server.set_stdin(Some(Box::pin(writer))).await;
        server.write_stdin("say hi").await.unwrap();
        assert!(matches!(
            server.write_stdin("a\nb").await,
            Err(Error::Invalid(_))
        ));

        let mut buf = [0u8; 7];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"say hi\n");
    }
}
