use std::path::Path;

use daemon_games::remote::{Adapter, Remote};
use uuid::Uuid;

fn volume(root: &Path) -> std::path::PathBuf {
    let volume = root.join("vol");
    std::fs::create_dir_all(volume.join("world/region")).unwrap();
    std::fs::create_dir_all(volume.join("logs")).unwrap();
    std::fs::write(volume.join("world/region/r.0.0.mca"), vec![9u8; 50_000]).unwrap();
    std::fs::write(volume.join("server.properties"), b"motd=live").unwrap();
    std::fs::write(volume.join("logs/latest.log"), b"noise").unwrap();
    volume
}

async fn round_trip(remote: &Remote, volume: &Path, adapter: Adapter) {
    let uuid = Uuid::new_v4();
    let entry = remote.take(uuid, volume, adapter, "logs/").await.unwrap();
    assert!(entry.bytes > 0);
    assert_eq!(remote.list(uuid).len(), 1);

    std::fs::write(volume.join("server.properties"), b"motd=griefed").unwrap();
    std::fs::remove_dir_all(volume.join("world")).unwrap();
    remote
        .restore(uuid, volume, &entry.id, false)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(volume.join("server.properties")).unwrap(),
        b"motd=live"
    );
    assert_eq!(
        std::fs::read(volume.join("world/region/r.0.0.mca")).unwrap(),
        vec![9u8; 50_000]
    );

    remote.delete(uuid, &entry.id).await.unwrap();
    assert!(remote.list(uuid).is_empty());
}

#[tokio::test]
async fn s3_backups_go_up_and_come_back() {
    let Ok(targets) = std::env::var("IMPERIUM_LIVE_S3") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("backups");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("targets.json"), format!("{{\"s3\": {targets}}}")).unwrap();
    let remote = Remote::new(&root);
    let volume = volume(dir.path());
    round_trip(&remote, &volume, Adapter::S3).await;
}

#[tokio::test]
async fn restic_backups_snapshot_and_restore() {
    let Ok(targets) = std::env::var("IMPERIUM_LIVE_RESTIC") else {
        return;
    };
    let base = std::env::var("IMPERIUM_LIVE_RESTIC_DIR").unwrap();
    let dir = tempfile::tempdir_in(base).unwrap();
    let root = dir.path().join("backups");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("targets.json"),
        format!("{{\"restic\": {targets}}}"),
    )
    .unwrap();
    let remote = Remote::new(&root);
    let volume = volume(dir.path());
    round_trip(&remote, &volume, Adapter::Restic).await;
}
