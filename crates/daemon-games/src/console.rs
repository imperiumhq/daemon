use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use daemon_protocol::{StreamFrame, StreamKind};
use serde::Serialize;
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::model::ServerState;
use crate::stats::Stats;

pub const HISTORY_LINES: usize = 500;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "event", content = "args", rename_all = "snake_case")]
pub enum Event {
    Console(String),
    Install(String),
    Status(ServerState),
    Stats(Stats),
    Daemon(String),
}

pub struct Console {
    server: Uuid,
    events: broadcast::Sender<Event>,
    inner: Mutex<Inner>,
    frames: Option<mpsc::Sender<StreamFrame>>,
}

struct Inner {
    history: VecDeque<String>,
    partial: Vec<u8>,
    window: Instant,
    in_window: usize,
    throttled: bool,
}

impl Console {
    pub fn new(server: Uuid, frames: Option<mpsc::Sender<StreamFrame>>) -> Self {
        let (events, _) = broadcast::channel(1024);
        Console {
            server,
            events,
            inner: Mutex::new(Inner {
                history: VecDeque::with_capacity(HISTORY_LINES),
                partial: Vec::new(),
                window: Instant::now(),
                in_window: 0,
                throttled: false,
            }),
            frames,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    pub fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    pub fn history(&self, last: usize) -> Vec<String> {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let skip = inner.history.len().saturating_sub(last);
        inner.history.iter().skip(skip).cloned().collect()
    }

    pub fn push_bytes(&self, bytes: &[u8]) {
        let lines = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            inner.partial.extend_from_slice(bytes);
            let mut lines = Vec::new();
            while let Some(end) = inner.partial.iter().position(|b| *b == b'\n') {
                let raw: Vec<u8> = inner.partial.drain(..=end).collect();
                let line = String::from_utf8_lossy(&raw)
                    .trim_end_matches(['\n', '\r'])
                    .to_string();
                lines.push(line);
            }
            if inner.partial.len() > 64 * 1024 {
                let raw: Vec<u8> = std::mem::take(&mut inner.partial);
                lines.push(String::from_utf8_lossy(&raw).into_owned());
            }
            lines
        };
        for line in lines {
            self.line(line);
        }
    }

    pub fn flush(&self) {
        let rest = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut inner.partial)
        };
        if !rest.is_empty() {
            self.line(String::from_utf8_lossy(&rest).into_owned());
        }
    }

    pub fn line(&self, line: String) {
        let notice = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.window.elapsed() >= Duration::from_secs(1) {
                inner.window = Instant::now();
                inner.in_window = 0;
                inner.throttled = false;
            }
            inner.in_window += 1;
            if inner.history.len() == HISTORY_LINES {
                inner.history.pop_front();
            }
            inner.history.push_back(line.clone());
            if inner.in_window > daemon_streams::LINE_RATE_CAP {
                if inner.throttled {
                    return;
                }
                inner.throttled = true;
                Some("console output is coming too fast; some lines were not sent live".to_string())
            } else {
                None
            }
        };
        if let Some(notice) = notice {
            self.emit(Event::Daemon(notice));
            return;
        }
        if let Some(frames) = &self.frames {
            let _ = frames.try_send(daemon_streams::frame(
                self.server,
                StreamKind::LogLine,
                format!("{line}\n").as_bytes(),
                false,
            ));
        }
        self.emit(Event::Console(line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_chunks_into_lines() {
        let console = Console::new(Uuid::new_v4(), None);
        let mut rx = console.subscribe();
        console.push_bytes(b"[Server] Starting\r\n[Ser");
        console.push_bytes(b"ver] Done (1.2s)!\npartial");
        assert_eq!(
            rx.try_recv().unwrap(),
            Event::Console("[Server] Starting".into())
        );
        assert_eq!(
            rx.try_recv().unwrap(),
            Event::Console("[Server] Done (1.2s)!".into())
        );
        assert!(rx.try_recv().is_err());
        console.flush();
        assert_eq!(rx.try_recv().unwrap(), Event::Console("partial".into()));
    }

    #[test]
    fn keeps_a_bounded_history() {
        let console = Console::new(Uuid::new_v4(), None);
        for n in 0..HISTORY_LINES + 10 {
            console.line(format!("line {n}"));
        }
        let all = console.history(usize::MAX);
        assert_eq!(all.len(), HISTORY_LINES);
        assert_eq!(all[0], "line 10");
        assert_eq!(
            console.history(2),
            vec![
                format!("line {}", HISTORY_LINES + 8),
                format!("line {}", HISTORY_LINES + 9)
            ]
        );
    }

    #[test]
    fn throttles_a_flood_but_keeps_it_in_history() {
        let console = Console::new(Uuid::new_v4(), None);
        let mut rx = console.subscribe();
        for n in 0..daemon_streams::LINE_RATE_CAP + 50 {
            console.line(format!("spam {n}"));
        }
        let mut live = 0;
        let mut notices = 0;
        while let Ok(event) = rx.try_recv() {
            match event {
                Event::Console(_) => live += 1,
                Event::Daemon(_) => notices += 1,
                _ => {}
            }
        }
        assert_eq!(live, daemon_streams::LINE_RATE_CAP);
        assert_eq!(notices, 1);
        assert_eq!(
            console.history(usize::MAX).len(),
            daemon_streams::LINE_RATE_CAP + 50
        );
    }

    #[tokio::test]
    async fn sends_stream_frames_for_the_panel_link() {
        let (tx, mut rx) = mpsc::channel(8);
        let server = Uuid::new_v4();
        let console = Console::new(server, Some(tx));
        console.line("hello".into());
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.session, server);
        assert_eq!(frame.kind, StreamKind::LogLine);
        assert_eq!(daemon_streams::decode(&frame), b"hello\n");
    }

    #[test]
    fn events_serialise_with_their_name_and_args() {
        let json = serde_json::to_value(Event::Console("hi".into())).unwrap();
        assert_eq!(json, serde_json::json!({"event": "console", "args": "hi"}));
        let json = serde_json::to_value(Event::Status(ServerState::Running)).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"event": "status", "args": "running"})
        );
    }
}
