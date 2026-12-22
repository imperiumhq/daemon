use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Sleep;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub each: usize,
    pub all: usize,
    pub patience: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            each: 512,
            all: 4096,
            patience: Duration::from_secs(10),
        }
    }
}

#[derive(Default)]
struct Room {
    next: u64,
    count: usize,
    seats: HashMap<IpAddr, BTreeMap<u64, oneshot::Sender<()>>>,
}

impl Room {
    fn remove(&mut self, from: IpAddr, id: u64) {
        let Some(own) = self.seats.get_mut(&from) else {
            return;
        };
        if own.remove(&id).is_some() {
            self.count -= 1;
        }
        if own.is_empty() {
            self.seats.remove(&from);
        }
    }

    fn drop_oldest(&mut self, from: IpAddr) {
        let oldest = self.seats.get(&from).and_then(|own| own.keys().next());
        if let Some(id) = oldest.copied() {
            self.remove(from, id);
        }
    }

    fn busiest(&self) -> Option<IpAddr> {
        let key = |own: &BTreeMap<u64, _>| {
            let oldest = own.keys().next().copied().unwrap_or(u64::MAX);
            (own.len(), std::cmp::Reverse(oldest))
        };
        let most = self.seats.iter().max_by_key(|(_, own)| key(own));
        most.map(|(from, _)| *from)
    }
}

#[derive(Clone, Default)]
pub struct Queue {
    limits: Limits,
    room: Arc<Mutex<Room>>,
}

fn group(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let network = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(network.into())
        }
        v4 => v4,
    }
}

fn lock(room: &Mutex<Room>) -> MutexGuard<'_, Room> {
    room.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Seat {
    from: IpAddr,
    id: u64,
    room: Arc<Mutex<Room>>,
    dropped: oneshot::Receiver<()>,
    late: Pin<Box<Sleep>>,
    over: bool,
}

impl Queue {
    #[cfg(test)]
    pub fn new(limits: Limits) -> Self {
        Queue {
            limits,
            room: Arc::default(),
        }
    }

    pub fn sit(&self, ip: IpAddr) -> Seat {
        let from = group(ip);
        let (keep, dropped) = oneshot::channel();
        let mut room = lock(&self.room);
        if room.seats.get(&from).map_or(0, BTreeMap::len) >= self.limits.each {
            room.drop_oldest(from);
        } else if room.count >= self.limits.all
            && let Some(busiest) = room.busiest()
        {
            room.drop_oldest(busiest);
        }
        let id = room.next;
        room.next += 1;
        room.count += 1;
        room.seats.entry(from).or_default().insert(id, keep);
        drop(room);
        Seat {
            from,
            id,
            room: Arc::clone(&self.room),
            dropped,
            late: Box::pin(tokio::time::sleep(self.limits.patience)),
            over: false,
        }
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        lock(&self.room).count
    }
}

impl Seat {
    pub fn poll_over(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.over = self.over
            || Pin::new(&mut self.dropped).poll(cx).is_ready()
            || self.late.as_mut().poll(cx).is_ready();
        match self.over {
            true => Poll::Ready(()),
            false => Poll::Pending,
        }
    }

    pub async fn over(&mut self) {
        std::future::poll_fn(|cx| self.poll_over(cx)).await;
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        lock(&self.room).remove(self.from, self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    fn queue(each: usize, all: usize) -> Queue {
        Queue::new(Limits {
            each,
            all,
            patience: DAY,
        })
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn gone(seat: &mut Seat) -> bool {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        seat.poll_over(&mut cx).is_ready()
    }

    fn left(seats: &mut [Seat]) -> Vec<usize> {
        let stay = |(at, seat): (usize, &mut Seat)| (!gone(seat)).then_some(at);
        seats.iter_mut().enumerate().filter_map(stay).collect()
    }

    #[tokio::test]
    async fn one_address_only_pushes_out_its_own_oldest() {
        let queue = queue(3, 100);
        let mut panel = queue.sit(ip("198.51.100.7"));
        let mut crowd: Vec<_> = (0..5).map(|_| queue.sit(ip("203.0.113.9"))).collect();
        assert_eq!(left(&mut crowd), [2, 3, 4]);
        assert!(!gone(&mut panel));
        assert_eq!(queue.waiting(), 4);
    }

    #[tokio::test]
    async fn a_full_queue_pushes_out_the_busiest_and_never_the_newcomer() {
        let queue = queue(4, 6);
        let mut panel = queue.sit(ip("198.51.100.7"));
        let mut one: Vec<_> = (0..4).map(|_| queue.sit(ip("203.0.113.1"))).collect();
        let mut two = vec![queue.sit(ip("203.0.113.2"))];
        two.push(queue.sit(ip("203.0.113.2")));
        assert_eq!(left(&mut one), [1, 2, 3]);
        let mut more = queue.sit(ip("198.51.100.7"));
        assert_eq!(left(&mut one), [2, 3]);
        assert_eq!(left(&mut two), [0, 1]);
        assert!(!gone(&mut panel) && !gone(&mut more));
        assert_eq!(queue.waiting(), 6);
    }

    #[tokio::test]
    async fn seats_are_given_back_and_a_whole_v6_network_counts_as_one() {
        let queue = queue(2, 100);
        let mut six: Vec<_> = ["2001:db8::1", "2001:db8::2:1", "2001:db8:0:0:f::"]
            .into_iter()
            .map(|a| queue.sit(ip(a)))
            .collect();
        assert_eq!(left(&mut six), [1, 2]);
        let mut other = queue.sit(ip("2001:db8:0:1::1"));
        assert!(!gone(&mut other));
        drop(six);
        assert_eq!(queue.waiting(), 1);
        drop(other);
        assert_eq!(queue.waiting(), 0);
        assert!(lock(&queue.room).seats.is_empty());
        let mapped = [ip("203.0.113.9"), ip("::ffff:203.0.113.9")].map(group);
        assert_eq!(mapped[0], mapped[1]);
    }

    #[tokio::test]
    async fn nobody_waits_for_ever() {
        let queue = Queue::new(Limits {
            patience: Duration::ZERO,
            ..Limits::default()
        });
        let mut seat = queue.sit(ip("203.0.113.9"));
        seat.over().await;
        assert!(gone(&mut seat));
    }
}
