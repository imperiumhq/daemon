# Wings parity

What the old node daemon did, and where `imperiumd` stands. The old daemon was
the ArticNodes fork of Calagopus wings-rs (MIT). Ported code keeps its
copyright in [THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES).

Status: **done**, **partial** (works, not everything), **todo**, or **n/a**
(won't port, with the reason). "Done" means the whole way works, from the
panel to the node and back. A row says so when only the node does its part.
Rows marked with * are written and have tests, but have not run on a real
machine with a real panel yet.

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
| Placeholders `{{server.build.*}}`, `{{env.X}}`, `{{config.docker.interface}}` | `server/configuration/process/mod.rs` | done* (ported, the interface is the real gateway of the servers' network) |
| `config.startup.done` (string or array) | `server/mod.rs` | done |
| `config.stop`: `^C`, `^^C`, `^X` signals or a command | `server/executor/docker` | done |
| `config.logs`, `file_denylist` | `server/filesystem` | partial (denylisted paths are locked in the files API and SFTP. `config.logs` is read and not used, the console comes from the container) |
| `features` (eula, java_version, pid_limit…) passed to the panel | `server/configuration` | done (in `/api/eggs/parse` and the spec) |
| `scripts.installation` with `/mnt/server` | `server/installation.rs` | done |
| `/home/container`, uid 988, `STARTUP`, `SERVER_*`, `P_SERVER_*`, `TZ` | `server/executor/docker` | done* (the node picks the user, an admin can set one per template. Files are handed over after installs, uploads, unpacking, restores and moves) |
| Egg import endpoint and CLI | new | done (`POST /api/servers/from-egg`, `imperiumd games egg`) |
| End to end: Paper, Rust, FiveM (txAdmin), Garry's Mod | new | done (`tests/eggs_live.rs`) |

## Servers

| Feature | wings-rs path | Status |
| --- | --- | --- |
| Create, list, delete servers | `routes/api/servers` | done |
| Power: start, stop, restart, kill | `routes/api/servers/_server_/power.rs` | done |
| Commands | `.../commands.rs` | done |
| Reinstall, install abort, install logs | `.../reinstall.rs`, `install/`, `logs/` | done* (`POST /{uuid}/install/abort`, how it went survives a restart and is told to the panel) |
| Start again after a reboot, wait for Docker | `server/state.rs` | done* |
| Suspended servers | `server/mod.rs` | done* (no starts, commands, schedules, SFTP or uploads) |
| Sync from the panel | `.../sync.rs` | n/a (the panel pushes every change and sends again what a node missed) |
| Utilization, version | `.../utilization.rs`, `version.rs` | done* (live numbers on the console socket, one sample a minute to the panel) |
| Reports to the panel: usage, states, crashes, activity, installs, moves, schedule runs | `remote/*` | done* (kept in a queue on disk while the panel is away, 32 MiB at most) |
| Logs | `.../logs` | done |
| Script run | `.../script.rs`, `server/script.rs` | todo |
| Game queries: Minecraft Java and Bedrock, A2S, FiveM/RedM, TCP | `server/query.rs` (ArticNodes) | done* (ported, `POST /{uuid}/query`. Players and slots go to the panel every minute, unknown when the game does not answer) |
| Crash reports: last 40 lines without colours, auto-restart flag | `server/mod.rs` (ArticNodes) | done (restarts unless it crashed again within 60s) |
| Crash history database | `server/state.rs` | done* (last 20 per server, `GET /{uuid}/crashes`, each one told to the panel) |
| Clean exit counts as a crash | `server/mod.rs` | done (unless the stop command was sent; `crash.clean_exit_is_crash`) |
| Activity log | `server/activity.rs` | done* (last 1000 per server on the node. SFTP changes, crash restarts and full disks go to the panel, which writes down its own actions itself) |
| Permissions | `server/permissions.rs`, `routes/api/permissions` | partial (the panel checks them for the API. The node checks them for the console and SFTP) |
| Schedules in the daemon | `server/schedule/*` | partial* (cron in any time zone, commands, power, backups and deleting files with delays. No conditions or event triggers) |
| Transfers between nodes | `server/transfer.rs`, `routes/api/transfers` | done* (one-time token, sha256 checked, the old copy goes only after the new node confirmed it. Files are unpacked while they arrive, so no node needs room for a second copy) |
| Env overrides | `config.rs` | done (`IMPERIUM_GAMES_*` over `games.toml`) |
| Import files from another host over SFTP, FTP and FTPS | new | done* (public addresses only, an SSH host key has to be accepted once and a changed one is refused, FTPS needs a valid certificate) |

## Containers

| Feature | wings-rs path | Status |
| --- | --- | --- |
| Memory with overhead, CPU, swap, IO weight, threads, OOM switch, process limit | `server/executor/docker` | done* (memory and CPU change on a running server. What a machine can not do is listed in `unmet`) |
| Mounts with an allow list | `server/configuration` | done* (`allowed_mounts` in `games.toml`) |
| Dropped capabilities, no new privileges, read-only root, small `/tmp` | `server/executor/docker` | done* |
| Own network, forced outgoing address, servers kept apart | `server/executor/docker` | done* |
| Capped container logs | `server/executor/docker` | done* |
| Image refresh and registry logins | `server/executor/docker` | done* |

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
| Rename, copy, copy many, symlink, stat, chmod | same | partial (rename, copy of files and folders, chmod, recursive delete) |
| Compress and extract (zip, tar, gz, xz, zstd, 7z, rar) | `server/filesystem/archive` | partial (zip, tar, tar.gz, tar.zst, tar.xz, tar.bz2; 7z and single gz files open only; rar n/a: unrar's licence forbids it in AGPL code) |
| Pull from URL | `server/filesystem/pull` | done (private addresses refused, redirects checked, sha256 and sha512 verified) |
| Trash | `server/filesystem/trash.rs` | done (list, restore, delete, empty, emptied after a set number of days) |
| Diff and revisions | `server/diff`, `files/revisions` | todo |
| Search, match counting, ignore matches | `files/search.rs`, `ignore_matches.rs` | partial (names and contents with match counts) |
| Directory sizes, largest directories, fingerprints, lines | `files/*` | partial (directory sizes) |
| SQLite query on server files | `server/filesystem/sqlite` | todo |
| Upload and download tokens | `routes/upload`, `routes/download` | done (one-time signed links for files, uploads and backups) |
| Msgpack transmission mode | `routes` | todo |
| Disk limiters: btrfs, xfs, zfs, fuse quota | `server/filesystem/limiter` | partial* (the node measures and refuses writes over the limit, and stops a server that stays over. No filesystem quotas, so a game can go over for a moment) |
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
| SFTP | `ssh/sftp` | done* (the panel decides about every login with a password or key, rights per person, revoked within seconds, closed after 5 minutes without the panel. A node without a panel uses its own list of users) |
| Shell, exec | `ssh/shell.rs`, `ssh/exec.rs` | todo |
| Connection limiter | `ssh/limiter.rs` | done (address cooldown after 10 bad logins, 120 offered keys a minute, 6 sessions a user, 256 connections) |
| `.wings` CLI over SSH | `ssh/cli` | todo |

## Node

| Feature | wings-rs path | Status |
| --- | --- | --- |
| System overview, stats websocket, logs | `routes/api/system` | partial* (`/api/system` with the machine's real numbers, `/api/system/logs` with the daemon's own log. No stats websocket) |
| Collaborative editing | `server/collab` | todo |
| Self-upgrade | `routes/api/system/upgrade` | done (daemon-selfupdate, signed) |
| Diagnostics | `commands/diagnostics.rs` | partial (`imperiumd doctor`) |
| Service install | `commands/service_install.rs` | done (the rcon.sh installer writes the unit for `imperiumd games serve`. `imperiumd enrol` writes one for `imperiumd run`, which is something else) |
| Configure command | `commands/configure.rs` | done (`imperiumd games init`, pairing with a panel is done by the installer) |
| Take over a machine that runs Wings | new | partial (`imperiumd wings`, see `scripts/wings.sh`) |
| TLS for the node's API | `secure/` | done, with the node's own certificate that the panel pins, see [node connections](node-connections.md). Not run end to end yet |
| Shell completions | `commands/completions.rs` | todo |
