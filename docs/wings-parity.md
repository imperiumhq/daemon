# Wings parity

What the old node daemon did, and where `imperiumd` stands. The old daemon was
the ArticNodes fork of Calagopus wings-rs (MIT). Ported code keeps its
copyright in [THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES).

Status: **done**, **partial** (works, not everything), **todo**, or **n/a**
(won't port, with the reason).

## Pterodactyl eggs

| Feature | wings-rs path | Status |
| --- | --- | --- |
| Import PTDL_v1 and PTDL_v2 egg JSON | `server/configuration` | done |
| `docker_images` map, image choice | `server/configuration` | done |
| Startup with `{{VAR}}` substitution | `server/configuration` | done |
| Variables: env name, default, viewable, editable | `server/configuration` | done |
| Variable rules (required, string, integer, in, regex, max, between…) | panel side in Wings | done |
| `config.files` parsers: properties, yaml, json, ini, xml, toml, file | `server/configuration/process/*` | done (ported) |
| `*`, dotted and array keys in `config.files` | `server/configuration/process/mod.rs` | done (ported) |
| Placeholders `{{server.build.*}}`, `{{env.X}}`, `{{config.docker.interface}}` | `server/configuration/process/mod.rs` | done (ported) |
| `config.startup.done` (string or array) | `server/mod.rs` | done |
| `config.stop`: `^C`, `^^C`, `^X` signals or a command | `server/executor/docker` | done |
| `config.logs`, `file_denylist` | `server/filesystem` | done (denylisted paths are locked in the files API and SFTP) |
| `features` (eula, java_version, pid_limit…) passed to the panel | `server/configuration` | done (in `/api/eggs/parse` and the spec) |
| `scripts.installation` with `/mnt/server` | `server/installation.rs` | done |
| `/home/container`, uid 988, `STARTUP`, `SERVER_*`, `P_SERVER_*`, `TZ` | `server/executor/docker` | done (the volume goes to the egg's numeric user before each start, when running as root) |
| Egg import endpoint and CLI | new | done (`POST /api/servers/from-egg`, `imperiumd games egg`) |
| End to end: Paper, Rust, FiveM (txAdmin), Garry's Mod | new | done (`tests/eggs_live.rs`) |

## Servers

| Feature | wings-rs path | Status |
| --- | --- | --- |
| Create, list, delete servers | `routes/api/servers` | done |
| Power: start, stop, restart, kill | `routes/api/servers/_server_/power.rs` | done |
| Commands | `.../commands.rs` | done |
| Reinstall, install abort, install logs | `.../reinstall.rs`, `install/`, `logs/` | done (`POST /{uuid}/install/abort`) |
| Sync from the panel | `.../sync.rs` | todo |
| Utilization, version | `.../utilization.rs`, `version.rs` | partial (stats only) |
| Logs | `.../logs` | done |
| Script run | `.../script.rs`, `server/script.rs` | todo |
| Game queries: Minecraft Java and Bedrock, A2S, FiveM/RedM, TCP | `server/query.rs` (ArticNodes) | done (ported, `POST /{uuid}/query`) |
| Crash reports: last 40 lines without colours, auto-restart flag | `server/mod.rs` (ArticNodes) | done (restarts unless it crashed again within 60s) |
| Crash history database | `server/state.rs` | done (last 20 per server, `GET /{uuid}/crashes`) |
| Clean exit counts as a crash | `server/mod.rs` | done (unless the stop command was sent; `crash.clean_exit_is_crash`) |
| Activity log | `server/activity.rs` | done (API changes, SFTP logins and changes, schedule runs; last 1000 per server) |
| Permissions | `server/permissions.rs`, `routes/api/permissions` | todo |
| Schedules in the daemon | `server/schedule/*` | partial (cron, command, power and backup tasks with delays; no conditions or event triggers yet) |
| Transfers between nodes | `server/transfer.rs`, `routes/api/transfers` | done (one-time token from the receiver, sha256 checked, sender cleaned up) |
| Env overrides | `config.rs` | done (`IMPERIUM_GAMES_*` over `games.toml`) |

## Console

| Feature | wings-rs path | Status |
| --- | --- | --- |
| Websocket console, status, stats | `server/websocket` | done |
| Websocket msgpack mode | `server/websocket` | todo |
| Websocket permissions, deny, broadcast | `routes/api/servers/_server_/ws/*` | done (signed tokens, deny by token or user, pushed permissions, broadcast to users or permissions) |
| Trash size in resource stats | `server/resources.rs` | done (`trash_bytes`) |

## Files

| Feature | wings-rs path | Status |
| --- | --- | --- |
| List, read, write, delete, mkdir, jailed | `routes/api/servers/_server_/files/*` | done |
| Rename, copy, copy many, symlink, stat, chmod | same | partial (rename, copy, chmod, recursive delete) |
| Compress and extract (zip, tar, gz, xz, zstd, 7z, rar) | `server/filesystem/archive` | partial (zip, tar, tar.gz, tar.zst, tar.xz, tar.bz2; 7z opens only; rar n/a: unrar's licence forbids it in AGPL code) |
| Pull from URL | `server/filesystem/pull` | done (private addresses refused, redirects checked, sha256 and sha512 verified) |
| Trash | `server/filesystem/trash.rs` | done (list, restore, delete, empty) |
| Diff and revisions | `server/diff`, `files/revisions` | todo |
| Search, match counting, ignore matches | `files/search.rs`, `ignore_matches.rs` | partial (names and contents with match counts) |
| Directory sizes, largest directories, fingerprints, lines | `files/*` | partial (directory sizes) |
| SQLite query on server files | `server/filesystem/sqlite` | todo |
| Upload and download tokens | `routes/upload`, `routes/download` | done (one-time signed links for files, uploads and backups) |
| Msgpack transmission mode | `routes` | todo |
| Disk limiters: btrfs, xfs, zfs, fuse quota | `server/filesystem/limiter` | todo |
| Disk limiter migration command | `commands/migrate_disk_limiter.rs` | todo |

## Backups

| Feature | wings-rs path | Status |
| --- | --- | --- |
| Local (wings) adapter | `server/backup/adapters/wings.rs` | done (`.tar.zst` with sha256, honours `.pteroignore`) |
| S3 | `.../s3.rs` | done (SigV4, path style or virtual host, any S3 compatible store) |
| restic | `.../restic.rs` | done (tagged per server, restore, forget and prune on delete) |
| kopia, ddup-bak, pbs | `kopia.rs`, `ddup_bak.rs`, `pbs.rs` | todo |
| btrfs, zfs snapshots | `.../btrfs.rs`, `zfs.rs` | todo |
| Database backups | `routes/api/servers/_server_/database_backup` | todo |
| Backup transfer, restic prune, stats, unlock | `routes/api/system/restic` | todo |

## Network

| Feature | wings-rs path | Status |
| --- | --- | --- |
| Per-server bandwidth limits (tbf over netlink) | `server/bandwidth/linux` | todo |
| Per-server firewall: nftables, iptables, sets | `server/firewall` | todo |
| Tunnels: tcp, udp, unix | `server/tunnel` | todo |
| Tundra | `tundra` | todo |
| Allocated IPs and ports | `routes/api/system/ips.rs`, `routes/api/ports` | todo |

## SSH

| Feature | wings-rs path | Status |
| --- | --- | --- |
| SFTP | `ssh/sftp` | done (argon2 passwords and keys, jailed per server, read-only users) |
| Shell, exec | `ssh/shell.rs`, `ssh/exec.rs` | todo |
| Connection limiter | `ssh/limiter.rs` | done (address cooldown after 10 bad logins, 6 sessions a user, 256 connections) |
| `.wings` CLI over SSH | `ssh/cli` | todo |

## Node

| Feature | wings-rs path | Status |
| --- | --- | --- |
| System overview, stats websocket, logs | `routes/api/system` | partial (`/api/system`) |
| Collaborative editing | `server/collab` | todo |
| Self-upgrade | `routes/api/system/upgrade` | done (daemon-selfupdate, signed) |
| Diagnostics | `commands/diagnostics.rs` | partial (`imperiumd doctor`) |
| Service install | `commands/service_install.rs` | done (`imperiumd enrol` writes the unit) |
| Configure command | `commands/configure.rs` | done (`imperiumd games init`) |
| Shell completions | `commands/completions.rs` | todo |
