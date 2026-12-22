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
async fn a_start_goes_on_when_the_caller_leaves() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec(ECHO);
    spec.install = None;
    let uuid = spec.uuid;
    let server = manager.create(spec).await.unwrap();
    let left = tokio::time::timeout(
        Duration::from_millis(1),
        manager.power(uuid, PowerAction::Start),
    )
    .await;
    assert!(left.is_err());
    let mut state = server.watch_state();
    tokio::time::timeout(
        Duration::from_secs(60),
        state.wait_for(|s| *s == ServerState::Running),
    )
    .await
    .unwrap()
    .unwrap();
    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn a_kill_cuts_a_slow_stop_short() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec("while true; do sleep 1; done");
    spec.install = None;
    spec.stop.timeout_secs = 300;
    let uuid = spec.uuid;
    let server = manager.create(spec).await.unwrap();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    let going = manager.power_soon(uuid, PowerAction::Restart).await;
    assert_eq!(going.unwrap(), ServerState::Stopping);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let began = std::time::Instant::now();
    manager.power(uuid, PowerAction::Kill).await.unwrap();
    assert!(began.elapsed() < Duration::from_secs(20));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(server.state(), ServerState::Offline);
    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn a_server_that_was_running_comes_back_and_a_stopped_one_does_not() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let first = manager(dir.path()).await;
    let mut uuids = Vec::new();
    for _ in 0..2 {
        let mut spec = spec(ECHO);
        spec.install = None;
        uuids.push(spec.uuid);
        first.create(spec).await.unwrap();
    }
    let (running, stopped) = (uuids[0], uuids[1]);
    for uuid in &uuids {
        first.power(*uuid, PowerAction::Start).await.unwrap();
    }
    first.power(stopped, PowerAction::Stop).await.unwrap();
    first.shutdown().await;
    let saved = std::fs::read(dir.path().join(format!("states/{running}.json"))).unwrap();
    first.power(running, PowerAction::Kill).await.unwrap();
    std::fs::write(dir.path().join(format!("states/{running}.json")), saved).unwrap();

    let second = manager(dir.path()).await;
    second.load().await.unwrap();
    let mut state = second.get(running).unwrap().watch_state();
    tokio::time::timeout(
        Duration::from_secs(60),
        state.wait_for(|s| *s == ServerState::Running),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(second.get(stopped).unwrap().state(), ServerState::Offline);
    for uuid in uuids {
        second.delete(uuid).await.unwrap();
    }
}

#[tokio::test]
async fn limits_change_while_the_server_runs() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec(ECHO);
    spec.install = None;
    spec.limits.memory_mb = 256;
    let uuid = spec.uuid;
    let server = manager.create(spec.clone()).await.unwrap();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    spec.limits.memory_mb = 512;
    spec.limits.cpu_percent = 50;
    spec.startup = "sleep 1".into();
    manager.update(spec).await.unwrap();
    let shown = server.summary();
    assert_eq!(shown.pending_restart, ["startup"], "{:?}", shown.unmet);
    manager.power(uuid, PowerAction::Kill).await.unwrap();
    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn suspending_stops_the_server_and_keeps_it_off() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec(ECHO);
    spec.install = None;
    let uuid = spec.uuid;
    let server = manager.create(spec.clone()).await.unwrap();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    spec.suspended = true;
    manager.update(spec).await.unwrap();
    let mut state = server.watch_state();
    tokio::time::timeout(Duration::from_secs(30), state.wait_for(|s| !s.is_up()))
        .await
        .unwrap()
        .unwrap();
    assert!(manager.power(uuid, PowerAction::Start).await.is_err());
    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn a_game_server_can_write_its_own_files() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec("true");
    spec.egg = Some(Default::default());
    spec.image = std::env::var("IMPERIUM_LIVE_YOLK")
        .unwrap_or_else(|_| "ghcr.io/pterodactyl/yolks:debian".into());
    spec.install.as_mut().unwrap().script = [
        "echo hello > /mnt/server/installed.txt",
        "printf 'echo more >> installed.txt || exit 1\\ntouch made || exit 1\\necho written\\nsleep 30\\n' > /mnt/server/run.sh",
    ]
    .join("\n");
    spec.startup = "bash run.sh".into();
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
    let mut events = server.console.subscribe();
    manager.power(uuid, PowerAction::Start).await.unwrap();
    until(
        &mut events,
        |e| matches!(e, Event::Console(line) if line.trim() == "written"),
    )
    .await;
    assert!(manager.store.volume(uuid).join("made").exists());
    manager.power(uuid, PowerAction::Kill).await.unwrap();
    manager.delete(uuid).await.unwrap();
}

#[tokio::test]
async fn a_missing_image_says_so_and_leaves_the_server_off() {
    if socket().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let manager = manager(dir.path()).await;
    let mut spec = spec(ECHO);
    spec.install = None;
    spec.image = "ghcr.io/imperiumhq/there-is-no-such-image:1".into();
    let uuid = spec.uuid;
    let server = manager.create(spec).await.unwrap();
    let e = manager.power(uuid, PowerAction::Start).await.unwrap_err();
    assert!(e.to_string().contains("could not download"), "{e}");
    assert_eq!(server.state(), ServerState::Offline);
    manager.delete(uuid).await.unwrap();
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
