use std::sync::Arc;
use std::time::Duration;

use daemon_games::console::Event;
use daemon_games::runtime::Runtime;
use daemon_games::{Manager, PowerAction, ServerSpec, ServerState, Store};
use tokio::sync::broadcast;
use uuid::Uuid;

fn socket() -> Option<String> {
    std::env::var("IMPERIUM_LIVE_DOCKER")
        .ok()
        .filter(|s| !s.is_empty())
}

fn image() -> String {
    std::env::var("IMPERIUM_LIVE_IMAGE")
        .unwrap_or_else(|_| "docker.io/library/alpine:latest".into())
}

fn spec(startup: &str) -> ServerSpec {
    serde_json::from_value(serde_json::json!({
        "uuid": Uuid::new_v4(),
        "name": "live test",
        "image": image(),
        "startup": startup,
        "env": {"GREETING": "ready"},
        "stop": {"method": {"type": "command", "value": "stop"}, "timeout_secs": 10},
        "install": {
            "image": image(),
            "script": "echo installing\necho hello > /mnt/server/installed.txt\n"
        }
    }))
    .unwrap()
}

async fn until(events: &mut broadcast::Receiver<Event>, want: impl Fn(&Event) -> bool) {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match events.recv().await {
                Ok(event) if want(&event) => return,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(e) => panic!("events ended: {e}"),
            }
        }
    })
    .await
    .expect("timed out waiting for an event");
}

async fn manager(dir: &std::path::Path) -> Arc<Manager> {
    let runtime = Runtime::connect(&socket().unwrap()).unwrap();
    runtime.ping().await.unwrap();
    Manager::new(Store::open(dir).unwrap(), runtime, None)
}

const ECHO: &str = r#"echo {{GREETING}}; while read line; do [ "$line" = stop ] && echo bye && exit 0; echo "got $line"; done"#;

#[tokio::test]
async fn installs_starts_takes_commands_and_stops() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let spec = spec(ECHO);
    let uuid = spec.uuid;

    let server = manager.create(spec).await.unwrap();
    let mut state = server.watch_state();
    tokio::time::timeout(
        Duration::from_secs(120),
        state.wait_for(|s| *s == ServerState::Offline),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(server.install_error(), None);
    assert_eq!(
        std::fs::read_to_string(manager.store.volume(uuid).join("installed.txt")).unwrap(),
        "hello\n"
    );

    let mut events = server.console.subscribe();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    until(&mut events, |e| e == &Event::Console("ready".into())).await;
    assert_eq!(server.state(), ServerState::Running);

    manager.send_command(uuid, "hello").await.unwrap();
    until(&mut events, |e| e == &Event::Console("got hello".into())).await;
    until(&mut events, |e| matches!(e, Event::Stats(_))).await;

    manager.power(uuid, PowerAction::Stop).await.unwrap();
    assert_eq!(server.state(), ServerState::Offline);
    assert!(server.console.history(10).contains(&"bye".to_string()));

    manager.power(uuid, PowerAction::Restart).await.unwrap();
    assert_eq!(server.state(), ServerState::Running);
    manager.power(uuid, PowerAction::Kill).await.unwrap();
    assert_eq!(server.state(), ServerState::Offline);

    manager.delete(uuid).await.unwrap();
    assert!(!manager.store.volume(uuid).exists());
}

#[tokio::test]
async fn a_server_that_exits_by_itself_has_crashed() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec("echo going; exit 3");
    spec.install = None;
    spec.crash.restart = false;
    let uuid = spec.uuid;
    let server = manager.create(spec).await.unwrap();
    let mut state = server.watch_state();

    manager.power(uuid, PowerAction::Start).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        state.wait_for(|s| *s == ServerState::Crashed),
    )
    .await
    .unwrap()
    .unwrap();
    let crashes = manager.store.crashes(uuid).list();
    assert_eq!(crashes.len(), 1);
    assert_eq!(crashes[0].exit_code, Some(3));
    assert_eq!(crashes[0].console, vec!["going".to_string()]);
    assert!(!crashes[0].restarting);
    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn a_crash_is_restarted_once_then_left_alone() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec("echo going; sleep 1; exit 4");
    spec.install = None;
    let uuid = spec.uuid;
    manager.create(spec).await.unwrap();

    manager.power(uuid, PowerAction::Start).await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        while manager.store.crashes(uuid).list().len() < 2 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the server should crash twice");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let crashes = manager.store.crashes(uuid).list();
    assert_eq!(crashes.len(), 2);
    assert!(crashes[0].restarting);
    assert!(!crashes[1].restarting);
    assert_eq!(manager.get(uuid).unwrap().state(), ServerState::Crashed);
    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn a_daemon_restart_picks_running_servers_back_up() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let first = manager(dir.path()).await;
    let mut spec = spec(ECHO);
    spec.install = None;
    let uuid = spec.uuid;
    first.create(spec).await.unwrap();
    first.power(uuid, PowerAction::Start).await.unwrap();
    first.shutdown().await;

    let second = manager(dir.path()).await;
    assert_eq!(second.load().await.unwrap(), 1);
    let server = second.get(uuid).unwrap();
    assert_eq!(server.state(), ServerState::Running);
    let mut events = server.console.subscribe();
    second.send_command(uuid, "again").await.unwrap();
    until(&mut events, |e| e == &Event::Console("got again".into())).await;

    second.power(uuid, PowerAction::Stop).await.unwrap();
    second.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn typing_the_stop_command_stops_and_a_clean_exit_crashes() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec(ECHO);
    spec.install = None;
    spec.crash.restart = false;
    let uuid = spec.uuid;
    let server = manager.create(spec).await.unwrap();

    let mut events = server.console.subscribe();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    until(&mut events, |e| e == &Event::Console("ready".into())).await;
    manager.send_command(uuid, "stop").await.unwrap();
    let mut state = server.watch_state();
    tokio::time::timeout(
        Duration::from_secs(30),
        state.wait_for(|s| *s == ServerState::Offline),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(manager.store.crashes(uuid).list().is_empty());

    let mut spec = server.spec();
    spec.startup = "echo ready; sleep 1; exit 0".into();
    manager.update(spec).await.unwrap();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        state.wait_for(|s| *s == ServerState::Crashed),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(manager.store.crashes(uuid).list()[0].exit_code, Some(0));

    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn a_slow_install_can_be_stopped() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec(ECHO);
    if let Some(install) = spec.install.as_mut() {
        install.script = "echo starting; sleep 300".into();
    }
    let uuid = spec.uuid;
    let server = manager.create(spec).await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        while !server.console.history(10).contains(&"starting".to_string()) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the install should start");
    manager.abort_install(uuid).await.unwrap();
    let mut state = server.watch_state();
    tokio::time::timeout(
        Duration::from_secs(30),
        state.wait_for(|s| *s == ServerState::Offline),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        server.install_error().as_deref(),
        Some("the install was stopped")
    );
    assert!(manager.abort_install(uuid).await.is_err());
    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn a_schedule_runs_its_tasks_in_order() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec(ECHO);
    spec.install = None;
    let uuid = spec.uuid;
    let server = manager.create(spec).await.unwrap();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    let mut events = server.console.subscribe();

    let runner = Arc::new(daemon_games::schedule::Runner {
        schedules: Arc::new(daemon_games::schedule::Schedules::new(
            dir.path().join("schedules"),
        )),
        manager: Arc::clone(&manager),
        backups: daemon_games::backup::Backups::new(dir.path().join("backups"), 3).unwrap(),
        activity: Some(Arc::new(daemon_games::activity::Activity::new(
            dir.path().join("activity"),
        ))),
    });
    let schedule: daemon_games::schedule::Schedule = serde_json::from_value(serde_json::json!({
        "name": "say then back up",
        "cron": "0 4 * * *",
        "only_when_online": true,
        "tasks": [
            {"action": "command", "command": "first"},
            {"action": "command", "command": "second", "delay_secs": 1},
            {"action": "backup"}
        ]
    }))
    .unwrap();
    let saved = runner.schedules.put(uuid, schedule).unwrap();
    let run = runner.run(uuid, saved.id).await.unwrap();
    assert!(run.ok, "{run:?}");
    until(&mut events, |e| e == &Event::Console("got first".into())).await;
    until(&mut events, |e| e == &Event::Console("got second".into())).await;
    assert_eq!(runner.backups.remote.list(uuid).len(), 1);
    assert_eq!(runner.schedules.list(uuid)[0].last_run, Some(run));
    let noted = runner.activity.as_ref().unwrap().list(uuid, 5, None);
    assert_eq!(noted[0].event, "server:schedule.ran");
    assert_eq!(noted[0].user.as_deref(), Some("schedule:say then back up"));

    manager.power(uuid, PowerAction::Kill).await.unwrap();
    let skipped = runner.run(uuid, saved.id).await.unwrap();
    assert!(!skipped.ok);
    manager.delete(uuid).await.unwrap();
}
