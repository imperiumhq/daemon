use std::panic::AssertUnwindSafe;
use std::time::Duration;

use futures_util::FutureExt;
use tracing::error;

const AGAIN: Duration = match cfg!(test) {
    true => Duration::from_millis(1),
    false => Duration::from_secs(5),
};
pub const BROKE_OFF: &str = "something went wrong inside the daemon, its log says what";

pub async fn caught<T>(work: impl Future<Output = T>) -> Option<T> {
    AssertUnwindSafe(work).catch_unwind().await.ok()
}

pub async fn keep_going<F>(what: &'static str, mut work: impl FnMut() -> F)
where
    F: Future<Output = ()>,
{
    loop {
        let started = std::panic::catch_unwind(AssertUnwindSafe(&mut work));
        let done = match started {
            Ok(work) => caught(work).await,
            Err(_) => None,
        };
        if done.is_some() {
            return;
        }
        error!(what, "a part of the daemon broke off, starting it again");
        tokio::time::sleep(AGAIN).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn work_that_breaks_off_starts_again_and_nothing_else_stops() {
        let mut turn = 0;
        keep_going("a test", || {
            turn += 1;
            let now = turn;
            assert!(now != 1, "before it begins");
            async move { assert!(now >= 4, "while it runs") }
        })
        .await;
        assert_eq!(turn, 4);
        assert_eq!(caught(async { 7 }).await, Some(7));
        assert_eq!(caught(async { panic!("expected") }).await, None::<()>);
    }
}
