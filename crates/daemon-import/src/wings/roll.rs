use std::time::Duration;

use uuid::Uuid;

pub const STOP_WAIT: Duration = Duration::from_secs(180);
pub const START_WAIT: Duration = Duration::from_secs(180);
const START_GRACE: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Offline,
    Starting,
    Running,
    Stopping,
    Crashed,
    Busy,
}

impl Status {
    pub fn up(self) -> bool {
        matches!(self, Status::Starting | Status::Running | Status::Stopping)
    }
}

#[allow(async_fn_in_trait)]
pub trait Side {
    async fn status(&self, uuid: Uuid) -> anyhow::Result<Status>;
    async fn start(&self, uuid: Uuid) -> anyhow::Result<()>;
    async fn stop(&self, uuid: Uuid) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Moved,
    Kept(String),
}

pub async fn wait_down(side: &impl Side, uuid: Uuid) -> bool {
    let end = tokio::time::Instant::now() + STOP_WAIT;
    while tokio::time::Instant::now() < end {
        if matches!(
            side.status(uuid).await,
            Ok(Status::Offline | Status::Crashed)
        ) {
            return true;
        }
        tokio::time::sleep(POLL).await;
    }
    false
}

async fn wait_up(side: &impl Side, uuid: Uuid) -> Result<(), String> {
    let begun = tokio::time::Instant::now();
    loop {
        let spent = begun.elapsed();
        match side.status(uuid).await {
            Ok(Status::Running) => return Ok(()),
            Ok(Status::Starting) if spent > START_WAIT => return Ok(()),
            Ok(Status::Crashed) => return Err("it crashed while starting".into()),
            Ok(Status::Offline) if spent > START_GRACE => return Err("it did not start".into()),
            Err(e) if spent > START_WAIT => return Err(e.to_string()),
            _ => {}
        }
        if spent > START_WAIT * 2 {
            return Err("it did not start in time".into());
        }
        tokio::time::sleep(POLL).await;
    }
}

pub async fn hand_over(from: &impl Side, to: &impl Side, uuid: Uuid, was_up: bool) -> Outcome {
    let was = match from.status(uuid).await {
        Ok(Status::Busy) => {
            return Outcome::Kept("it is installing, moving or restoring a backup".into());
        }
        Ok(status) => status,
        Err(e) => return Outcome::Kept(e.to_string()),
    };
    if was.up() {
        if was != Status::Stopping {
            if let Err(e) = from.stop(uuid).await {
                return Outcome::Kept(format!("it could not be stopped: {e}"));
            }
        }
        if !wait_down(from, uuid).await {
            return Outcome::Kept(
                "it did not stop within 3 minutes. Stop it by hand, then run the command again"
                    .into(),
            );
        }
    }
    if !matches!(was, Status::Running | Status::Starting) {
        let there = to.status(uuid).await.is_ok_and(|status| status.up());
        if was.up() || !was_up || there {
            return Outcome::Moved;
        }
    }
    let started = match to.start(uuid).await {
        Ok(()) => wait_up(to, uuid).await,
        Err(e) => Err(e.to_string()),
    };
    let Err(why) = started else {
        return Outcome::Moved;
    };
    let _ = to.stop(uuid).await;
    if !wait_down(to, uuid).await {
        return Outcome::Kept(format!(
            "{why}, and it could not be stopped again. Look at it before you start it anywhere"
        ));
    }
    match from.start(uuid).await {
        Ok(()) => Outcome::Kept(format!("{why}, so it was started where it came from")),
        Err(e) => Outcome::Kept(format!("{why}, and it could not be started again: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct Fake {
        now: Mutex<Status>,
        starts: Status,
        stops: bool,
        log: Mutex<Vec<&'static str>>,
    }

    impl Fake {
        fn new(now: Status) -> Self {
            Fake {
                now: Mutex::new(now),
                starts: Status::Running,
                stops: true,
                log: Mutex::default(),
            }
        }

        fn log(&self) -> Vec<&'static str> {
            self.log.lock().unwrap().clone()
        }
    }

    impl Side for Fake {
        async fn status(&self, _: Uuid) -> anyhow::Result<Status> {
            Ok(*self.now.lock().unwrap())
        }

        async fn start(&self, _: Uuid) -> anyhow::Result<()> {
            self.log.lock().unwrap().push("start");
            *self.now.lock().unwrap() = self.starts;
            Ok(())
        }

        async fn stop(&self, _: Uuid) -> anyhow::Result<()> {
            self.log.lock().unwrap().push("stop");
            if self.stops {
                *self.now.lock().unwrap() = Status::Offline;
            }
            Ok(())
        }
    }

    const ID: Uuid = Uuid::from_u128(1);

    #[tokio::test(start_paused = true)]
    async fn a_running_server_stops_there_and_starts_here() {
        let (wings, ours) = (Fake::new(Status::Running), Fake::new(Status::Offline));
        assert_eq!(hand_over(&wings, &ours, ID, false).await, Outcome::Moved);
        assert_eq!(wings.log(), ["stop"]);
        assert_eq!(ours.log(), ["start"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_server_stays_stopped() {
        let (wings, ours) = (Fake::new(Status::Offline), Fake::new(Status::Offline));
        assert_eq!(hand_over(&wings, &ours, ID, false).await, Outcome::Moved);
        assert!(wings.log().is_empty());
        assert!(ours.log().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_move_that_was_cut_off_is_finished() {
        let (wings, ours) = (Fake::new(Status::Offline), Fake::new(Status::Offline));
        assert_eq!(hand_over(&wings, &ours, ID, true).await, Outcome::Moved);
        assert_eq!(ours.log(), ["start"]);
        assert_eq!(hand_over(&wings, &ours, ID, true).await, Outcome::Moved);
        assert_eq!(ours.log(), ["start"]);
        assert!(wings.log().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_will_not_stop_is_never_started_twice() {
        let mut wings = Fake::new(Status::Running);
        wings.stops = false;
        let ours = Fake::new(Status::Offline);
        assert!(matches!(
            hand_over(&wings, &ours, ID, false).await,
            Outcome::Kept(_)
        ));
        assert!(ours.log().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_crashes_here_goes_back() {
        let wings = Fake::new(Status::Running);
        let mut ours = Fake::new(Status::Offline);
        ours.starts = Status::Crashed;
        let Outcome::Kept(why) = hand_over(&wings, &ours, ID, false).await else {
            panic!("it moved");
        };
        assert!(why.contains("crashed"));
        assert_eq!(wings.log(), ["stop", "start"]);
        assert_eq!(ours.log(), ["start", "stop"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_busy_server_is_left_alone() {
        let (wings, ours) = (Fake::new(Status::Busy), Fake::new(Status::Offline));
        assert!(matches!(
            hand_over(&wings, &ours, ID, false).await,
            Outcome::Kept(_)
        ));
        assert!(wings.log().is_empty());
    }
}
