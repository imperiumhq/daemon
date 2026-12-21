use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::{Error, Result};

pub const MAX_RUNNING: usize = 8;
pub const KEEP: Duration = Duration::from_secs(60 * 60);
pub const KEEP_COUNT: usize = 200;
pub const MAX_WAIT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
enum Outcome {
    Done(Value),
    Failed { status: u16, error: String },
}

type Progress = Option<(Instant, Outcome)>;
pub type HowFar = Box<dyn Fn() -> Value + Send + Sync>;

struct Task {
    server: Uuid,
    kind: &'static str,
    progress: watch::Receiver<Progress>,
    abort: AbortHandle,
    how_far: Option<Arc<HowFar>>,
}

impl Task {
    fn running(&self) -> bool {
        self.progress.borrow().is_none() && self.progress.has_changed().is_ok()
    }

    fn finished_at(&self) -> Option<Instant> {
        self.progress.borrow().as_ref().map(|(at, _)| *at)
    }
}

#[derive(Default)]
pub struct Tasks {
    all: Mutex<HashMap<Uuid, Task>>,
}

fn view(id: Uuid, kind: &str, progress: &Progress, alive: bool) -> Value {
    match progress {
        Some((_, Outcome::Done(result))) => {
            json!({"task": id, "kind": kind, "state": "done", "result": result})
        }
        Some((_, Outcome::Failed { status, error })) => {
            json!({"task": id, "kind": kind, "state": "failed", "status": status, "error": error})
        }
        None if alive => json!({"task": id, "kind": kind, "state": "running"}),
        None => {
            json!({"task": id, "kind": kind, "state": "failed", "status": 500, "error": "the work stopped before it finished"})
        }
    }
}

impl Tasks {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Task>> {
        self.all.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn start(
        &self,
        server: Uuid,
        kind: &'static str,
        work: impl Future<Output = Result<Value>> + Send + 'static,
    ) -> Result<Value> {
        self.start_with(server, kind, None, work)
    }

    pub fn start_with(
        &self,
        server: Uuid,
        kind: &'static str,
        how_far: Option<HowFar>,
        work: impl Future<Output = Result<Value>> + Send + 'static,
    ) -> Result<Value> {
        let mut all = self.lock();
        prune(&mut all);
        let running = all
            .values()
            .filter(|t| t.server == server && t.running())
            .count();
        if running >= MAX_RUNNING {
            return Err(Error::Conflict(format!(
                "this server already has {MAX_RUNNING} file jobs running"
            )));
        }
        let id = Uuid::new_v4();
        let (sender, progress) = watch::channel(None);
        let handle = tokio::spawn(async move {
            let outcome = match work.await {
                Ok(result) => Outcome::Done(result),
                Err(e) => Outcome::Failed {
                    status: e.status(),
                    error: e.to_string(),
                },
            };
            sender.send_replace(Some((Instant::now(), outcome)));
        });
        all.insert(
            id,
            Task {
                server,
                kind,
                progress,
                abort: handle.abort_handle(),
                how_far: how_far.map(Arc::new),
            },
        );
        Ok(view(id, kind, &None, true))
    }

    pub async fn get(&self, server: Uuid, id: Uuid, wait: Duration) -> Option<Value> {
        let (kind, mut progress, how_far) = {
            let mut all = self.lock();
            prune(&mut all);
            let task = all.get(&id).filter(|t| t.server == server)?;
            (task.kind, task.progress.clone(), task.how_far.clone())
        };
        let _ = tokio::time::timeout(wait.min(MAX_WAIT), progress.wait_for(Option::is_some)).await;
        let alive = progress.has_changed().is_ok();
        let now = progress.borrow().clone();
        let mut shown = view(id, kind, &now, alive);
        if let Some(how_far) = how_far {
            shown["progress"] = how_far();
        }
        Some(shown)
    }

    pub fn stop(&self, server: Uuid, id: Uuid, kind: &str) -> Option<bool> {
        let mut all = self.lock();
        let task = all.get(&id).filter(|t| t.server == server)?;
        if task.kind != kind {
            return Some(false);
        }
        task.abort.abort();
        all.remove(&id);
        Some(true)
    }

    pub fn running(&self) -> bool {
        self.lock().values().any(Task::running)
    }

    pub fn forget_server(&self, server: Uuid) {
        self.lock().retain(|_, task| {
            if task.server == server {
                task.abort.abort();
            }
            task.server != server
        });
    }
}

fn prune(all: &mut HashMap<Uuid, Task>) {
    all.retain(|_, t| t.finished_at().is_none_or(|at| at.elapsed() < KEEP));
    let mut finished: Vec<(Instant, Uuid)> = all
        .iter()
        .filter_map(|(id, t)| t.finished_at().map(|at| (at, *id)))
        .collect();
    if finished.len() > KEEP_COUNT {
        finished.sort();
        for (_, id) in &finished[..finished.len() - KEEP_COUNT] {
            all.remove(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_secs(5);

    fn id_of(v: &Value) -> Uuid {
        v["task"].as_str().unwrap().parse().unwrap()
    }

    #[tokio::test]
    async fn work_starts_at_once_and_can_be_asked_about() {
        let tasks = Tasks::default();
        let server = Uuid::new_v4();
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        let started = tasks
            .start(server, "pull", async move {
                let _ = wait.await;
                Ok(json!({"path": "/a"}))
            })
            .unwrap();
        assert_eq!(started["state"], "running");
        let id = id_of(&started);
        let now = tasks.get(server, id, Duration::ZERO).await.unwrap();
        assert_eq!(now["state"], "running");
        go.send(()).unwrap();
        let done = tasks.get(server, id, SOON).await.unwrap();
        assert_eq!(done["state"], "done");
        assert_eq!(done["kind"], "pull");
        assert_eq!(done["result"]["path"], "/a");
    }

    #[tokio::test]
    async fn failures_keep_their_status_and_message() {
        let tasks = Tasks::default();
        let server = Uuid::new_v4();
        let started = tasks
            .start(server, "decompress", async {
                Err(Error::Invalid("not an archive".into()))
            })
            .unwrap();
        let done = tasks.get(server, id_of(&started), SOON).await.unwrap();
        assert_eq!(done["state"], "failed");
        assert_eq!(done["status"], 400);
        assert_eq!(done["error"], "not an archive");
    }

    #[tokio::test]
    async fn work_tells_how_far_it_is_and_can_be_stopped() {
        struct Gone(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = self.0.take().map(|tell| tell.send(()));
            }
        }
        let tasks = Tasks::default();
        let server = Uuid::new_v4();
        let (tell, told) = tokio::sync::oneshot::channel();
        let gone = Gone(Some(tell));
        let started = tasks
            .start_with(
                server,
                "remote",
                Some(Box::new(|| json!({"files_done": 3}))),
                async move {
                    let _gone = gone;
                    std::future::pending().await
                },
            )
            .unwrap();
        let id = id_of(&started);
        let now = tasks.get(server, id, Duration::ZERO).await.unwrap();
        assert_eq!(now["progress"]["files_done"], 3);
        assert_eq!(tasks.stop(server, id, "pull"), Some(false));
        assert_eq!(tasks.stop(Uuid::new_v4(), id, "remote"), None);
        assert_eq!(tasks.stop(server, id, "remote"), Some(true));
        tokio::time::timeout(SOON, told).await.unwrap().unwrap();
        assert!(tasks.get(server, id, Duration::ZERO).await.is_none());
    }

    #[tokio::test]
    async fn a_panic_ends_as_a_failure() {
        let tasks = Tasks::default();
        let server = Uuid::new_v4();
        let started = tasks
            .start(server, "compress", async { panic!("boom") })
            .unwrap();
        let done = tasks.get(server, id_of(&started), SOON).await.unwrap();
        assert_eq!(done["state"], "failed");
        assert_eq!(done["status"], 500);
    }

    #[tokio::test]
    async fn tasks_belong_to_one_server() {
        let tasks = Tasks::default();
        let server = Uuid::new_v4();
        let started = tasks
            .start(server, "pull", async { Ok(Value::Null) })
            .unwrap();
        let id = id_of(&started);
        assert!(tasks.get(Uuid::new_v4(), id, SOON).await.is_none());
        assert!(tasks.get(server, id, SOON).await.is_some());
        tasks.forget_server(server);
        assert!(tasks.get(server, id, SOON).await.is_none());
    }

    #[tokio::test]
    async fn one_server_cannot_start_endless_work() {
        let tasks = Tasks::default();
        let server = Uuid::new_v4();
        for _ in 0..MAX_RUNNING {
            tasks.start(server, "pull", std::future::pending()).unwrap();
        }
        assert!(matches!(
            tasks.start(server, "pull", std::future::pending()),
            Err(Error::Conflict(_))
        ));
        tasks
            .start(Uuid::new_v4(), "pull", async { Ok(Value::Null) })
            .unwrap();
    }
}
