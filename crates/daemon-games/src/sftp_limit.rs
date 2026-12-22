use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct Limits {
    pub failures: u32,
    pub cooldown: Duration,
    pub sessions_per_user: usize,
    pub connections: usize,
    pub offers: u32,
    pub waiting: usize,
    pub waiting_each: usize,
    pub patience: Duration,
    pub handles_per_session: usize,
    pub handles_per_server: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            failures: 10,
            cooldown: Duration::from_secs(60),
            sessions_per_user: 6,
            connections: 256,
            offers: 120,
            waiting: 128,
            waiting_each: 16,
            patience: Duration::from_secs(60),
            handles_per_session: 128,
            handles_per_server: 512,
        }
    }
}

#[derive(Default)]
struct State {
    failures: HashMap<IpAddr, (u32, Instant)>,
    offers: HashMap<IpAddr, (u32, Instant)>,
    sessions: HashMap<String, usize>,
    next: u64,
    waiting: BTreeMap<u64, (Option<IpAddr>, CancellationToken)>,
    handles: HashMap<Owner, usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Owner {
    Session(u64),
    Server(Uuid),
}

impl State {
    fn oldest_of(&self, from: Option<IpAddr>) -> Option<u64> {
        let own = self.waiting.iter().find(|(_, (ip, _))| *ip == from);
        own.map(|(id, _)| *id)
    }

    fn busiest(&self) -> Option<Option<IpAddr>> {
        let mut all: HashMap<Option<IpAddr>, (usize, Reverse<u64>)> = HashMap::new();
        for (id, (ip, _)) in &self.waiting {
            all.entry(*ip).or_insert((0, Reverse(*id))).0 += 1;
        }
        all.into_iter().max_by_key(|(_, n)| *n).map(|(ip, _)| ip)
    }

    fn send_away(&mut self, id: Option<u64>) {
        if let Some((_, leave)) = id.and_then(|id| self.waiting.remove(&id)) {
            leave.cancel();
        }
    }
}

fn group(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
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
    id: u64,
    leave: CancellationToken,
    inside: CancellationToken,
}

pub struct Held {
    limiter: Arc<Limiter>,
    owners: [Owner; 2],
}

impl Link {
    pub fn sent_away(&self) -> bool {
        self.leave.is_cancelled()
    }

    pub fn signed_in(&self) {
        self.inside.cancel();
        self.limiter.state().waiting.remove(&self.id);
    }

    pub fn too_long(&self) -> impl Future<Output = ()> + Send + 'static {
        let (leave, inside) = (self.leave.clone(), self.inside.clone());
        let patience = self.limiter.limits.patience;
        async move {
            tokio::select! {
                biased;
                _ = inside.cancelled() => std::future::pending().await,
                _ = leave.cancelled() => {}
                _ = tokio::time::sleep(patience) => {}
            }
        }
    }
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
        if state.sessions.values().sum::<usize>() >= self.limits.connections {
            return None;
        }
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

    pub fn connect(self: &Arc<Self>, ip: Option<IpAddr>) -> Link {
        let from = ip.map(group);
        let leave = CancellationToken::new();
        let mut state = self.state();
        let own = state.waiting.values().filter(|(ip, _)| *ip == from).count();
        if own >= self.limits.waiting_each {
            let oldest = state.oldest_of(from);
            state.send_away(oldest);
        } else if state.waiting.len() >= self.limits.waiting {
            let oldest = state.busiest().and_then(|ip| state.oldest_of(ip));
            state.send_away(oldest);
        }
        let id = state.next;
        state.next += 1;
        state.waiting.insert(id, (from, leave.clone()));
        Link {
            limiter: Arc::clone(self),
            id,
            leave,
            inside: CancellationToken::new(),
        }
    }

    pub fn hold(self: &Arc<Self>, session: u64, server: Uuid) -> Option<Held> {
        let owners = [Owner::Session(session), Owner::Server(server)];
        let most = [
            self.limits.handles_per_session,
            self.limits.handles_per_server,
        ];
        let mut state = self.state();
        let open = |owner: &Owner| state.handles.get(owner).copied().unwrap_or(0);
        if owners
            .iter()
            .zip(most)
            .any(|(owner, most)| open(owner) >= most)
        {
            return None;
        }
        for owner in owners {
            *state.handles.entry(owner).or_insert(0) += 1;
        }
        Some(Held {
            limiter: Arc::clone(self),
            owners,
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
        self.limiter.state().waiting.remove(&self.id);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut state = self.limiter.state();
        for owner in &self.owners {
            if let Some(open) = state.handles.get_mut(owner) {
                *open = open.saturating_sub(1);
                if *open == 0 {
                    state.handles.remove(owner);
                }
            }
        }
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
            connections: 3,
            offers: 2,
            waiting: 5,
            waiting_each: 3,
            patience: LONG,
            handles_per_session: 2,
            handles_per_server: 3,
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
    fn sessions_are_capped_and_given_back() {
        let limiter = limiter(LONG);
        let a = limiter.session(None, "steve").unwrap();
        let _b = limiter.session(None, "steve").unwrap();
        assert!(limiter.session(None, "steve").is_none());
        let _c = limiter.session(None, "alex").unwrap();
        assert!(limiter.session(None, "kai").is_none());
        drop(a);
        assert!(limiter.session(None, "steve").is_some());
    }

    #[test]
    fn whoever_waits_longest_makes_room_for_a_newcomer() {
        let limiter = limiter(LONG);
        let ip = |text: &str| Some(text.parse().unwrap());
        let mut crowd: Vec<Link> = (0..5).map(|_| limiter.connect(ip("203.0.113.9"))).collect();
        let away = |links: &[Link]| links.iter().filter(|l| l.sent_away()).count();
        assert_eq!(away(&crowd), 2);
        assert!(crowd[0].sent_away() && crowd[1].sent_away());
        let two = [limiter.connect(ip("2001:db8::1")), limiter.connect(None)];
        assert_eq!((away(&crowd), away(&two)), (2, 0));
        let another = limiter.connect(ip("2001:db8::2"));
        assert_eq!((away(&crowd), away(&two)), (3, 0));
        crowd[4].signed_in();
        for _ in 0..3 {
            crowd.push(limiter.connect(ip("203.0.113.9")));
        }
        assert!(!crowd[4].sent_away() && !another.sent_away());
        drop((crowd, two, another));
        assert!(limiter.state().waiting.is_empty());
    }

    #[tokio::test]
    async fn only_a_connection_without_a_login_runs_out_of_time() {
        let hasty = Limiter::new(Limits {
            patience: Duration::ZERO,
            ..Default::default()
        });
        hasty.connect(None).too_long().await;
        let link = hasty.connect(None);
        link.signed_in();
        tokio::select! {
            biased;
            _ = link.too_long() => panic!("it signed in"),
            _ = tokio::task::yield_now() => {}
        }
    }

    #[test]
    fn open_handles_are_capped_for_a_session_and_a_server() {
        let limiter = limiter(LONG);
        let (one, two) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let a = limiter.hold(1, one).unwrap();
        let _b = limiter.hold(1, one).unwrap();
        assert!(limiter.hold(1, one).is_none());
        let _c = limiter.hold(2, one).unwrap();
        assert!(limiter.hold(2, one).is_none());
        assert!(limiter.hold(3, two).is_some());
        drop(a);
        assert!(limiter.hold(1, one).is_some());
        assert_eq!(limiter.state().handles.len(), 3);
    }
}
