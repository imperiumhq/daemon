use crate::stats::{Network, Stats};

const MIB: u64 = 1024 * 1024;

#[derive(Debug, Default, Clone)]
pub struct Meter {
    seen: Option<Network>,
    cpu: f64,
    peak: f64,
    ticks: u32,
    memory: u64,
    moved: Network,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Minute {
    pub cpu: f64,
    pub peak: f64,
    pub memory_mib: u64,
    pub moved: Network,
}

fn since(before: u64, now: u64) -> u64 {
    now.checked_sub(before).unwrap_or(now)
}

pub fn mib(bytes: u64) -> u64 {
    (bytes + MIB / 2) / MIB
}

impl Meter {
    pub fn stopped(&mut self) {
        self.seen = Some(Network::default());
    }

    pub fn read(&mut self, stats: &Stats) {
        if stats.memory_bytes == 0 {
            return;
        }
        if let Some(before) = self.seen {
            self.moved.rx_bytes += since(before.rx_bytes, stats.network.rx_bytes);
            self.moved.tx_bytes += since(before.tx_bytes, stats.network.tx_bytes);
        }
        self.seen = Some(stats.network);
        self.cpu += stats.cpu_absolute;
        self.peak = self.peak.max(stats.cpu_absolute);
        self.memory = stats.memory_bytes;
        self.ticks += 1;
    }

    pub fn take(&mut self) -> Option<Minute> {
        let read = std::mem::replace(
            self,
            Meter {
                seen: self.seen,
                ..Meter::default()
            },
        );
        (read.ticks > 0).then(|| Minute {
            cpu: (read.cpu / f64::from(read.ticks) * 100.0).round() / 100.0,
            peak: read.peak,
            memory_mib: mib(read.memory),
            moved: read.moved,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(cpu: f64, rx: u64, tx: u64) -> Stats {
        Stats {
            cpu_absolute: cpu,
            memory_bytes: 3 * MIB,
            network: Network {
                rx_bytes: rx,
                tx_bytes: tx,
            },
            ..Default::default()
        }
    }

    #[test]
    fn a_minute_has_an_average_a_peak_and_its_own_traffic() {
        let mut meter = Meter::default();
        meter.read(&stats(10.0, 5000, 100));
        meter.read(&stats(30.0, 5600, 150));
        let minute = meter.take().unwrap();
        assert_eq!(minute.cpu, 20.0);
        assert_eq!(minute.peak, 30.0);
        assert_eq!(minute.memory_mib, 3);
        assert_eq!(minute.moved.rx_bytes, 600);
        assert_eq!(minute.moved.tx_bytes, 50);
        assert_eq!(meter.take(), None);
        meter.read(&stats(1.0, 5700, 150));
        assert_eq!(meter.take().unwrap().moved.rx_bytes, 100);
    }

    #[test]
    fn a_new_container_counts_from_nothing() {
        let mut meter = Meter::default();
        meter.stopped();
        meter.read(&stats(1.0, 300, 30));
        meter.read(&stats(1.0, 20, 2));
        let moved = meter.take().unwrap().moved;
        assert_eq!((moved.rx_bytes, moved.tx_bytes), (320, 32));
    }

    #[test]
    fn without_numbers_there_is_no_minute() {
        let mut meter = Meter::default();
        meter.read(&Stats::default());
        assert_eq!(meter.take(), None);
    }
}
