use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use futures_util::StreamExt;
use uuid::Uuid;

use crate::ServerSpec;
use crate::query::{self, Count};

const AT_ONCE: usize = 64;
const GOOD_FOR_SECS: u64 = 90;

#[derive(Default)]
pub struct Players {
    counts: Mutex<HashMap<Uuid, (u64, Count)>>,
    busy: AtomicBool,
}

impl Players {
    fn lock(&self) -> MutexGuard<'_, HashMap<Uuid, (u64, Count)>> {
        self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn count(&self, server: Uuid, now: u64) -> Option<Count> {
        self.lock()
            .get(&server)
            .filter(|(at, _)| now.saturating_sub(*at) <= GOOD_FOR_SECS)
            .map(|(_, count)| *count)
    }

    pub fn ask(self: &Arc<Self>, running: Vec<ServerSpec>, now: u64) {
        if self.busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let players = Arc::clone(self);
        tokio::spawn(async move {
            crate::steady::caught(players.round(&running, now)).await;
            players.busy.store(false, Ordering::SeqCst);
        });
    }

    async fn round(&self, running: &[ServerSpec], now: u64) {
        let asked: Vec<_> = running
            .iter()
            .filter_map(|spec| {
                let how = spec.query?;
                let address = query::address(spec, how.port)?;
                Some((spec.uuid, how.protocol, address))
            })
            .collect();
        let found: Vec<(Uuid, Option<Count>)> = futures_util::stream::iter(asked)
            .map(|(uuid, protocol, address)| async move {
                (uuid, query::count(protocol, address).await)
            })
            .buffer_unordered(AT_ONCE)
            .collect()
            .await;
        let mut counts = self.lock();
        for (uuid, count) in found {
            match count {
                Some(count) => counts.insert(uuid, (now, count)),
                None => counts.remove(&uuid),
            };
        }
        counts.retain(|_, (at, _)| now.saturating_sub(*at) <= GOOD_FOR_SECS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn counts_are_kept_for_a_while_and_dropped_when_the_game_is_quiet() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let game = tokio::spawn(async move {
            let mut buffer = vec![0; 1400];
            while let Ok((_, from)) = socket.recv_from(&mut buffer).await {
                let mut reply = b"\xFF\xFF\xFF\xFFI\x11name\0map\0dir\0game\0\0\0".to_vec();
                reply.extend([12, 60, 2, b'd', b'l', 0, 1]);
                reply.extend(b"1\0\0");
                let _ = socket.send_to(&reply, from).await;
            }
        });
        let spec: ServerSpec = serde_json::from_value(json!({
            "uuid": Uuid::new_v4(), "image": "a", "startup": "x",
            "ports": [{"ip": "127.0.0.1", "port": port}],
            "query": {"protocol": "source", "port": port}
        }))
        .unwrap();
        let mut unasked = spec.clone();
        unasked.uuid = Uuid::new_v4();
        unasked.query = None;
        let (uuid, other) = (spec.uuid, unasked.uuid);
        let running = [spec, unasked];
        let players = Players::default();
        players.round(&running, 1000).await;
        let count = Some(Count {
            players: 10,
            slots: Some(60),
        });
        assert_eq!(players.count(uuid, 1030), count);
        assert_eq!(players.count(uuid, 1200), None);
        assert_eq!(players.count(other, 1030), None);
        game.abort();
        let _ = game.await;
        players.round(&running, 1060).await;
        assert_eq!(players.count(uuid, 1060), None);
    }
}
