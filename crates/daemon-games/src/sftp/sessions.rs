use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::sftp_users::User;

pub const SILENCE: Duration = Duration::from_secs(300);
pub const WITHOUT_CHECKS: Duration = Duration::from_secs(60 * 60);
const ASK_AN_OLD_PANEL_EVERY: Duration = Duration::from_secs(60);
const REMEMBERED: usize = 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rights {
    pub read: bool,
    pub write: bool,
    pub delete: bool,
}

impl Rights {
    pub const ALL: Rights = Rights {
        read: true,
        write: true,
        delete: true,
    };

    pub fn local(read_only: bool) -> Self {
        Rights {
            read: true,
            write: !read_only,
            delete: !read_only,
        }
    }

    pub fn from_panel(answer: &Value) -> Self {
        let told = |name: &str| answer.get(name).and_then(Value::as_bool);
        let has = |permission: &str| {
            answer
                .get("permissions")
                .and_then(Value::as_array)
                .is_some_and(|all| all.iter().any(|p| p.as_str() == Some(permission)))
        };
        if ["read", "write", "delete"]
            .iter()
            .all(|n| told(n).is_none())
        {
            return Rights {
                read: has("files.read") && has("files.read-content"),
                write: has("files.write"),
                delete: has("files.delete"),
            };
        }
        Rights {
            read: told("read").unwrap_or(false),
            write: told("write").unwrap_or(false),
            delete: told("delete").unwrap_or(false),
        }
    }

    fn bits(self) -> u8 {
        u8::from(self.read) | (u8::from(self.write) << 1) | (u8::from(self.delete) << 2)
    }

    fn from_bits(bits: u8) -> Self {
        Rights {
            read: bits & 1 > 0,
            write: bits & 2 > 0,
            delete: bits & 4 > 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Entrance {
    pub name: String,
    pub server: Uuid,
    pub user: Option<Uuid>,
    pub ip: Option<String>,
    pub rights: Rights,
    pub recheck: Option<Duration>,
    pub local: Option<User>,
}

pub struct Guest {
    pub id: u64,
    pub entrance: Entrance,
    rights: AtomicU8,
    heard: Mutex<Instant>,
    closed: CancellationToken,
    left: CancellationToken,
}

impl Guest {
    pub fn alone(server: Uuid, rights: Rights) -> Arc<Self> {
        let entrance = Entrance {
            name: String::new(),
            server,
            user: None,
            ip: None,
            rights,
            recheck: None,
            local: None,
        };
        Arc::new(Guest::new(0, entrance, Instant::now()))
    }

    fn new(id: u64, entrance: Entrance, now: Instant) -> Self {
        Guest {
            id,
            rights: AtomicU8::new(entrance.rights.bits()),
            entrance,
            heard: Mutex::new(now),
            closed: CancellationToken::new(),
            left: CancellationToken::new(),
        }
    }

    pub fn rights(&self) -> Rights {
        match self.closed.is_cancelled() {
            true => Rights::default(),
            false => Rights::from_bits(self.rights.load(Ordering::SeqCst)),
        }
    }

    pub fn close(&self) {
        self.closed.cancel();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }

    pub async fn told_to_go(&self) -> bool {
        tokio::select! {
            _ = self.closed.cancelled() => true,
            _ = self.left.cancelled() => false,
        }
    }

    fn allow(&self, rights: Rights) {
        self.rights.store(rights.bits(), Ordering::SeqCst);
    }

    fn heard(&self) -> Instant {
        *lock(&self.heard)
    }

    fn pair(&self) -> Option<(Uuid, Uuid)> {
        self.entrance.recheck?;
        Some((self.entrance.user?, self.entrance.server))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Revoked {
    #[serde(default)]
    pub user: Option<Uuid>,
    #[serde(default)]
    pub server: Option<Uuid>,
}

impl Revoked {
    fn covers(&self, user: Option<Uuid>, server: Uuid) -> bool {
        self.user.is_none_or(|u| user == Some(u)) && self.server.is_none_or(|s| s == server)
    }
}

#[derive(Default)]
struct Past {
    count: u64,
    last: VecDeque<Revoked>,
}

#[derive(Default)]
pub struct Sessions {
    all: Mutex<HashMap<u64, Arc<Guest>>>,
    past: Mutex<Past>,
    next: AtomicU64,
    no_checks: Mutex<Option<Instant>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket(u64);

pub struct Seat {
    sessions: Arc<Sessions>,
    pub guest: Arc<Guest>,
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.guest.left.cancel();
        lock(&self.sessions.all).remove(&self.guest.id);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Sessions {
    pub fn ticket(&self) -> Ticket {
        Ticket(lock(&self.past).count)
    }

    pub fn enter(
        self: &Arc<Self>,
        ticket: Ticket,
        entrance: Entrance,
        now: Instant,
    ) -> Option<Seat> {
        let past = lock(&self.past);
        let since = usize::try_from(past.count - ticket.0).unwrap_or(usize::MAX);
        let revoked = since > past.last.len()
            || past
                .last
                .iter()
                .rev()
                .take(since)
                .any(|r| r.covers(entrance.user, entrance.server));
        if revoked {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let guest = Arc::new(Guest::new(id, entrance, now));
        lock(&self.all).insert(id, Arc::clone(&guest));
        Some(Seat {
            sessions: Arc::clone(self),
            guest,
        })
    }

    pub fn guests(&self) -> Vec<Arc<Guest>> {
        lock(&self.all).values().cloned().collect()
    }

    pub fn revoke(&self, revoked: &[Revoked]) -> usize {
        let mut past = lock(&self.past);
        for one in revoked {
            past.count += 1;
            past.last.push_back(*one);
            if past.last.len() > REMEMBERED {
                past.last.pop_front();
            }
        }
        let mut closed = 0;
        for guest in self.guests() {
            let at = &guest.entrance;
            if revoked.iter().any(|r| r.covers(at.user, at.server)) {
                guest.close();
                closed += 1;
            }
        }
        closed
    }

    pub fn panel_checks(&self, able: bool, now: Instant) {
        *lock(&self.no_checks) = (!able).then_some(now);
    }

    pub fn due(&self, now: Instant) -> bool {
        let told = *lock(&self.no_checks);
        if told.is_some_and(|at| now.saturating_duration_since(at) < ASK_AN_OLD_PANEL_EVERY) {
            return false;
        }
        self.guests().iter().any(|guest| {
            !guest.is_closed()
                && guest
                    .entrance
                    .recheck
                    .is_some_and(|every| now.saturating_duration_since(guest.heard()) >= every)
        })
    }

    pub fn question(&self) -> Question {
        let guests: Vec<Arc<Guest>> = self
            .guests()
            .into_iter()
            .filter(|guest| !guest.is_closed() && guest.pair().is_some())
            .collect();
        let pairs: HashSet<(Uuid, Uuid)> = guests.iter().filter_map(|g| g.pair()).collect();
        Question {
            guests,
            pairs: pairs.into_iter().collect(),
        }
    }

    pub fn close_silent(&self, now: Instant) -> usize {
        let longest = match *lock(&self.no_checks) {
            Some(_) => WITHOUT_CHECKS,
            None => SILENCE,
        };
        let mut closed = 0;
        for guest in self.guests() {
            if guest.pair().is_some()
                && !guest.is_closed()
                && now.saturating_duration_since(guest.heard()) >= longest
            {
                guest.close();
                closed += 1;
            }
        }
        closed
    }

    pub fn follow_local(&self, find: impl Fn(&str) -> Option<User>) {
        for guest in self.guests() {
            let Some(was) = &guest.entrance.local else {
                continue;
            };
            match find(&was.username) {
                Some(now) if now.password == was.password && now.keys == was.keys => {
                    guest.allow(Rights::local(now.read_only));
                }
                _ => guest.close(),
            }
        }
    }
}

pub struct Question {
    guests: Vec<Arc<Guest>>,
    pairs: Vec<(Uuid, Uuid)>,
}

impl Question {
    pub fn parts(&self) -> impl Iterator<Item = &[(Uuid, Uuid)]> {
        self.pairs.chunks(500)
    }

    pub fn body(part: &[(Uuid, Uuid)]) -> Value {
        let sessions: Vec<Value> = part
            .iter()
            .map(|(user, server)| json!({"user": user, "server": server}))
            .collect();
        json!({"sessions": sessions})
    }

    pub fn answered(&self, part: &[(Uuid, Uuid)], answer: &Value, now: Instant) -> bool {
        let Some(list) = answer.get("sessions").and_then(Value::as_array) else {
            return false;
        };
        let id = |one: &Value, key: &str| Uuid::parse_str(one.get(key)?.as_str()?).ok();
        let fine: HashMap<(Uuid, Uuid), Rights> = list
            .iter()
            .filter(|one| one.get("ok").and_then(Value::as_bool) == Some(true))
            .filter_map(|one| {
                let pair = (id(one, "user")?, id(one, "server")?);
                Some((pair, Rights::from_panel(one)))
            })
            .collect();
        for guest in &self.guests {
            let Some(pair) = guest.pair().filter(|pair| part.contains(pair)) else {
                continue;
            };
            match fine.get(&pair) {
                Some(rights) => {
                    guest.allow(*rights);
                    *lock(&guest.heard) = now;
                }
                None => guest.close(),
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVERY: Duration = Duration::from_secs(60);

    fn entrance(user: u128, server: u128) -> Entrance {
        Entrance {
            name: format!("u{user}.s{server}"),
            server: Uuid::from_u128(server),
            user: Some(Uuid::from_u128(user)),
            ip: None,
            rights: Rights::ALL,
            recheck: Some(EVERY),
            local: None,
        }
    }

    fn enter(sessions: &Arc<Sessions>, user: u128, server: u128, now: Instant) -> Seat {
        sessions
            .enter(sessions.ticket(), entrance(user, server), now)
            .unwrap()
    }

    fn revoked(user: Option<u128>, server: Option<u128>) -> Revoked {
        Revoked {
            user: user.map(Uuid::from_u128),
            server: server.map(Uuid::from_u128),
        }
    }

    #[test]
    fn a_revocation_takes_every_right_at_once() {
        let sessions = Arc::new(Sessions::default());
        let now = Instant::now();
        let a = enter(&sessions, 1, 10, now);
        let b = enter(&sessions, 1, 20, now);
        let c = enter(&sessions, 2, 10, now);
        assert_eq!(sessions.revoke(&[revoked(Some(1), Some(10))]), 1);
        assert!(a.guest.is_closed());
        assert_eq!(a.guest.rights(), Rights::default());
        assert_eq!(b.guest.rights(), Rights::ALL);
        assert_eq!(sessions.revoke(&[revoked(None, Some(10))]), 2);
        assert!(c.guest.is_closed());
        assert_eq!(sessions.revoke(&[revoked(Some(9), None)]), 0);
        assert!(!b.guest.is_closed());
        sessions.revoke(&[revoked(None, None)]);
        assert!(b.guest.is_closed());
    }

    #[test]
    fn a_login_that_was_revoked_while_it_ran_does_not_get_in() {
        let sessions = Arc::new(Sessions::default());
        let now = Instant::now();
        let ticket = sessions.ticket();
        sessions.revoke(&[revoked(Some(1), None)]);
        assert!(sessions.enter(ticket, entrance(1, 10), now).is_none());
        assert!(sessions.enter(ticket, entrance(2, 10), now).is_some());
        assert!(
            sessions
                .enter(sessions.ticket(), entrance(1, 10), now)
                .is_some()
        );
        let many = vec![revoked(Some(5), None); REMEMBERED + 1];
        let ticket = sessions.ticket();
        sessions.revoke(&many);
        assert!(sessions.enter(ticket, entrance(2, 10), now).is_none());
    }

    #[test]
    fn leaving_frees_the_seat() {
        let sessions = Arc::new(Sessions::default());
        let seat = enter(&sessions, 1, 10, Instant::now());
        assert_eq!(sessions.guests().len(), 1);
        drop(seat);
        assert!(sessions.guests().is_empty());
    }

    #[test]
    fn a_check_changes_rights_and_closes_what_is_not_fine() {
        let sessions = Arc::new(Sessions::default());
        let start = Instant::now();
        let stays = enter(&sessions, 1, 10, start);
        let goes = enter(&sessions, 2, 10, start);
        let missing = enter(&sessions, 3, 10, start);
        assert!(!sessions.due(start + Duration::from_secs(59)));
        let later = start + EVERY;
        assert!(sessions.due(later));
        let question = sessions.question();
        let part: Vec<(Uuid, Uuid)> = question.parts().next().unwrap().to_vec();
        assert_eq!(part.len(), 3);
        assert!(!question.answered(&part, &json!({"nothing": 1}), later));
        assert!(!goes.guest.is_closed());
        let answer = json!({"sessions": [
            {"user": Uuid::from_u128(1), "server": Uuid::from_u128(10), "ok": true, "read": true, "write": false, "delete": false},
            {"user": Uuid::from_u128(2), "server": Uuid::from_u128(10), "ok": false}
        ]});
        assert!(question.answered(&part, &answer, later));
        assert_eq!(stays.guest.rights(), Rights::local(true));
        assert!(goes.guest.is_closed());
        assert!(missing.guest.is_closed());
        assert!(!sessions.due(later + Duration::from_secs(30)));
    }

    #[test]
    fn a_silent_panel_closes_everything_after_five_minutes() {
        let sessions = Arc::new(Sessions::default());
        let start = Instant::now();
        let panel = enter(&sessions, 1, 10, start);
        let mut own = entrance(2, 10);
        own.recheck = None;
        let own = sessions.enter(sessions.ticket(), own, start).unwrap();
        assert_eq!(sessions.close_silent(start + Duration::from_secs(299)), 0);
        assert_eq!(sessions.close_silent(start + SILENCE), 1);
        assert!(panel.guest.is_closed());
        assert!(!own.guest.is_closed());
    }

    #[test]
    fn a_panel_that_can_not_check_keeps_sessions_for_an_hour() {
        let sessions = Arc::new(Sessions::default());
        let start = Instant::now();
        let seat = enter(&sessions, 1, 10, start);
        let asked = start + EVERY;
        assert!(sessions.due(asked));
        sessions.panel_checks(false, asked);
        assert!(!sessions.due(asked + Duration::from_secs(30)));
        assert!(sessions.due(asked + EVERY));
        assert_eq!(sessions.close_silent(start + SILENCE * 2), 0);
        assert_eq!(sessions.close_silent(start + WITHOUT_CHECKS), 1);
        assert!(seat.guest.is_closed());

        let seat = enter(&sessions, 1, 10, start);
        sessions.panel_checks(true, asked);
        assert_eq!(sessions.close_silent(start + SILENCE), 1);
        assert!(seat.guest.is_closed());
    }

    #[test]
    fn local_users_are_followed_too() {
        let sessions = Arc::new(Sessions::default());
        let user = User {
            username: "steve.0000".into(),
            server: Uuid::from_u128(10),
            password: Some("hash".into()),
            keys: Vec::new(),
            read_only: false,
        };
        let mut entrance = entrance(1, 10);
        entrance.local = Some(user.clone());
        let seat = sessions
            .enter(sessions.ticket(), entrance, Instant::now())
            .unwrap();
        sessions.follow_local(|_| Some(user.clone()));
        assert_eq!(seat.guest.rights(), Rights::ALL);
        let mut quiet = user.clone();
        quiet.read_only = true;
        sessions.follow_local(|_| Some(quiet.clone()));
        assert_eq!(seat.guest.rights(), Rights::local(true));
        let mut other = user;
        other.password = Some("new".into());
        sessions.follow_local(|_| Some(other.clone()));
        assert!(seat.guest.is_closed());
    }

    #[test]
    fn rights_come_from_the_answer_or_from_the_permissions_of_an_older_panel() {
        let new = json!({"permissions": ["files.delete"], "read": true, "write": true});
        assert_eq!(
            Rights::from_panel(&new),
            Rights {
                read: true,
                write: true,
                delete: false
            }
        );
        let old = json!({"permissions": ["files.sftp", "files.read", "files.read-content"]});
        assert_eq!(Rights::from_panel(&old), Rights::local(true));
        assert_eq!(Rights::from_panel(&json!({})), Rights::default());
    }

    #[tokio::test]
    async fn a_closed_guest_is_told_to_go() {
        let sessions = Arc::new(Sessions::default());
        let seat = enter(&sessions, 1, 10, Instant::now());
        let guest = Arc::clone(&seat.guest);
        guest.close();
        assert!(guest.told_to_go().await);
        let seat = enter(&sessions, 1, 10, Instant::now());
        let guest = Arc::clone(&seat.guest);
        drop(seat);
        assert!(!guest.told_to_go().await);
    }
}
