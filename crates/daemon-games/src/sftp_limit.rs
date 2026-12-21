use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct Limits {
    pub failures: u32,
    pub cooldown: Duration,
    pub sessions_per_user: usize,
    pub connections: usize,
    pub offers: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            failures: 10,
            cooldown: Duration::from_secs(60),
            sessions_per_user: 6,
            connections: 256,
            offers: 120,
        }
    }
}

#[derive(Default)]
struct State {
    failures: HashMap<IpAddr, (u32, Instant)>,
    offers: HashMap<IpAddr, (u32, Instant)>,
    sessions: HashMap<String, usize>,
    connections: usize,
}

pub struct Limiter {
    limits: Limits,
    state: Mutex<State>,
}

pub struct Session {
    limiter: Arc<Limiter>,
    user: String,
}

pub struct Link {
    limiter: Arc<Limiter>,
}

impl Limiter {
    pub fn new(limits: Limits) -> Arc<Self> {
        Arc::new(Limiter {
            limits,
            state: Mutex::default(),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn blocked(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else {
            return false;
        };
        let mut state = self.state();
        match state.failures.get(&ip) {
            Some((_, at)) if at.elapsed() >= self.limits.cooldown => {
                state.failures.remove(&ip);
                false
            }
            Some((count, _)) => *count >= self.limits.failures,
            None => false,
        }
    }

    pub fn failed(&self, ip: Option<IpAddr>) {
        let Some(ip) = ip else {
            return;
        };
        let mut state = self.state();
        let cooldown = self.limits.cooldown;
        state.failures.retain(|_, (_, at)| at.elapsed() < cooldown);
        let entry = state.failures.entry(ip).or_insert((0, Instant::now()));
        entry.0 += 1;
        entry.1 = Instant::now();
    }

    pub fn may_offer(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip else {
            return true;
        };
        let cooldown = self.limits.cooldown;
        let mut state = self.state();
        state
            .offers
            .retain(|_, (_, since)| since.elapsed() < cooldown);
        let entry = state.offers.entry(ip).or_insert((0, Instant::now()));
        entry.0 += 1;
        entry.0 <= self.limits.offers
    }

    pub fn session(self: &Arc<Self>, ip: Option<IpAddr>, user: &str) -> Option<Session> {
        let mut state = self.state();
        let open = state.sessions.entry(user.to_string()).or_insert(0);
        if *open >= self.limits.sessions_per_user {
            return None;
        }
        *open += 1;
        if let Some(ip) = ip {
            state.failures.remove(&ip);
        }
        Some(Session {
            limiter: Arc::clone(self),
            user: user.to_string(),
        })
    }

    pub fn connect(self: &Arc<Self>) -> Option<Link> {
        let mut state = self.state();
        if state.connections >= self.limits.connections {
            return None;
        }
        state.connections += 1;
        Some(Link {
            limiter: Arc::clone(self),
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let mut state = self.limiter.state();
        if let Some(open) = state.sessions.get_mut(&self.user) {
            *open = open.saturating_sub(1);
            if *open == 0 {
                state.sessions.remove(&self.user);
            }
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let mut state = self.limiter.state();
        state.connections = state.connections.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(cooldown: Duration) -> Arc<Limiter> {
        Limiter::new(Limits {
            failures: 3,
            cooldown,
            sessions_per_user: 2,
            connections: 2,
            offers: 2,
        })
    }

    const LONG: Duration = Duration::from_secs(3600);

    #[test]
    fn too_many_failures_block_an_address_for_a_while() {
        let ip = Some("203.0.113.9".parse().unwrap());
        let other = Some("203.0.113.10".parse().unwrap());
        let strict = limiter(LONG);
        for _ in 0..3 {
            assert!(!strict.blocked(ip));
            strict.failed(ip);
        }
        assert!(strict.blocked(ip));
        assert!(!strict.blocked(other));
        let short = limiter(Duration::ZERO);
        for _ in 0..4 {
            short.failed(ip);
        }
        assert!(!short.blocked(ip));
    }

    #[test]
    fn keys_can_only_be_offered_so_often() {
        let ip = Some("203.0.113.9".parse().unwrap());
        let strict = limiter(LONG);
        assert!(strict.may_offer(ip));
        assert!(strict.may_offer(ip));
        assert!(!strict.may_offer(ip));
        assert!(strict.may_offer(Some("203.0.113.10".parse().unwrap())));
        assert!(!strict.blocked(ip));
        let short = limiter(Duration::ZERO);
        assert!((0..5).all(|_| short.may_offer(ip)));
    }

    #[test]
    fn logging_in_clears_failures() {
        let limiter = limiter(LONG);
        let ip = Some("203.0.113.9".parse().unwrap());
        limiter.failed(ip);
        limiter.failed(ip);
        let _session = limiter.session(ip, "steve.1234abcd").unwrap();
        limiter.failed(ip);
        assert!(!limiter.blocked(ip));
    }

    #[test]
    fn sessions_and_connections_are_capped_and_given_back() {
        let limiter = limiter(LONG);
        let a = limiter.session(None, "steve").unwrap();
        let _b = limiter.session(None, "steve").unwrap();
        assert!(limiter.session(None, "steve").is_none());
        assert!(limiter.session(None, "alex").is_some());
        drop(a);
        assert!(limiter.session(None, "steve").is_some());

        let one = limiter.connect().unwrap();
        let _two = limiter.connect().unwrap();
        assert!(limiter.connect().is_none());
        drop(one);
        assert!(limiter.connect().is_some());
    }
}
