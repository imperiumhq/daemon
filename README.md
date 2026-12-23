# Imperium daemon

The agent that runs on each of your machines and hosts game servers for the
Imperium Panel.

Imperium's daemon is a fork of the ServerOS daemon
([serveroshq/daemon](https://github.com/serveroshq/daemon)), licensed under
the AGPL-3.0. Imperium is not affiliated with or endorsed by ServerOS
Cloud Ltd.

`imperiumd` is the one thing Imperium installs on a machine: a single
static binary that connects out to the panel, runs game servers in
containers, and does the backing up and watching on the panel's behalf.

It runs as root, because driving systemd, the firewall and the container
runtime need root. It is not a remote shell: everything it can do is a
fixed, reviewed list in `crates/daemon-capability`, every privileged action
is written to `/var/log/imperium/actions.log` in plain English before it
happens, and the things it will never do (read `/etc/shadow`, read SSH
private keys, leave permitted directories, phone anywhere but the panel and
configured storage) are tests, not prose.

## Install

The installer sets up the daemon, Docker and the `imperiumd` service, and
pairs the machine with your panel. Copy the command from the panel under
Admin, Nodes, Add node:

```
curl -fsSL https://rcon.sh | sudo sh -s -- --token=TOKEN --panel=https://panel.example.com
```

It downloads the static binary for the machine from the GitHub release,
checks it against `SHA256SUMS`, and runs `imperiumd games serve` on port
8080 with SFTP on 2022. See
[the install docs](https://imperiumpanel.com/docs/install).

### By hand

Build it (see [Building](#building)), copy `imperiumd` to
`/usr/local/bin/`, then enrol the machine with a token from the panel:

```
sudo imperiumd enrol --token=ENROL_TOKEN --panel=https://panel.example.com
```

Enrolment prints every step. There is no inbound port for the panel link:
the daemon dials the panel over TLS 1.3 on 443 with a certificate issued at
enrolment, and reconnects on its own. A panel on its own certificate (a
home network with no public domain) is trusted with `--panel-ca`, which
keeps that CA in `/etc/imperium/panel-ca.crt` and trusts only it.

```
imperiumd status        what the daemon is doing
imperiumd inventory     a read-only scan of what is running here
imperiumd doctor        checks, each with a fix
imperiumd update        check for a release, or --to X to install one
imperiumd disconnect    stop management; leave every server running
imperiumd uninstall     remove the daemon and print what went and what stayed
```

## Layout

One Cargo workspace, one crate per concern. Each crate's `lib.rs` says what
it is for; parsers are pure functions tested against fixtures so the suite
runs on any platform, and only the thin readers touch `/proc`, systemd, or
the container runtime.

| Crate | What it owns |
| --- | --- |
| `daemon-core` | Paths, `imperium.toml`, build info, secret redaction, error reports |
| `daemon-protocol` | The versioned wire protocol; one driver per major |
| `daemon-audit` | `actions.log` |
| `daemon-capability` | The privileged operation set and the broker that gates it |
| `daemon-http` | The small HTTPS client for enrolment and release downloads |
| `daemon-state` | `state.db`: job ledger, telemetry ring buffer, outbox |
| `daemon-identity` | Keypair, CSR, client certificate, enrolment |
| `daemon-transport` | The outbound mTLS control channel, heartbeat, reconnect |
| `daemon-telemetry` | Machine facts, procfs samples, derived signals |
| `daemon-inventory` | Discovery: listeners, systemd, Docker, web servers, cron, TLS |
| `daemon-import` | Enrichment, honest previews, adoption, un-adoption |
| `daemon-services` | The adoption ledger and the systemd and Docker adapters |
| `daemon-jobs` | Durable, idempotent jobs with timeouts and streamed output |
| `daemon-files` | Symlink-safe file operations inside permitted roots |
| `daemon-streams` | Log tails and PTY sessions |
| `daemon-deploy` | Web app deploys: fetch, build, health, proxy swap, rollback |
| `daemon-backup` | Native dumps and tar, retention, pre-restore snapshots, S3 |
| `daemon-supervisor` | Self-health and the resource budget |
| `daemon-selfupdate` | Signed, policy-gated updates with automatic rollback |
| `daemon-stack` | `imperium-updater`: updates the panel and API containers on the host |
| `daemon-uninstall` | The manifest of what the daemon created, and its removal |
| `daemon-network` | Project networks: WireGuard interfaces, their firewall rules, forwarders |
| `daemon-games` | Game servers in containers: power, console, stats, installs, files, backups |
| `imperiumd` | The binary: CLI, control loop, job handler, workers |
| `release-tool` | Key generation, signing, and manifests for CI |

## Game servers

`imperiumd games serve` runs the game server API on its own, next to (or
instead of) the panel connection. It talks to Docker or Podman over the
socket you give it and keeps each server's files in a volume under
`/var/lib/imperium/games`. The daemon closes that folder to every other user
when it starts, so give it a folder of its own when you change `DATA_DIR`. When
the containers run under a user that isn't root, that user's group can pass
through it but not list it.

```sh
imperiumd games init --listen 127.0.0.1:8090 --sftp-listen 0.0.0.0:2022
imperiumd games serve
```

`init` writes `/etc/imperium/games.toml` and a token file (both `0600`) and
prints the API token once. Flags win over `IMPERIUM_GAMES_*` variables
(`LISTEN`, `DATA_DIR`, `SOCKET`, `TOKEN_FILE`, `BACKUPS_KEPT`, `SFTP_LISTEN`),
which win over the file.

Every request carries `Authorization: Bearer $IMPERIUM_GAMES_TOKEN` (the
websocket also takes `?token=`). The routes follow the Wings shape:

| Route | What it does |
| --- | --- |
| `GET /api/system` | Version, whether the container runtime answers, and what this daemon supports |
| `GET, POST /api/system/update` | How the last update went, or update to a signed, newer version |
| `GET, POST /api/servers` | List servers, create one from a spec |
| `GET, PUT, DELETE /api/servers/{uuid}` | Read, change or remove a server |
| `POST /api/servers/{uuid}/power` | `{"action": "start" \| "stop" \| "restart" \| "kill"}` |
| `POST /api/servers/{uuid}/commands` | `{"commands": ["say hi"]}` |
| `GET /api/servers/{uuid}/logs?size=100` | The last console lines |
| `POST /api/servers/{uuid}/reinstall` | Run the install script again |
| `GET /api/servers/{uuid}/ws` | Console, status and stats as they happen |
| `/api/servers/{uuid}/files/...` | `list-directory`, `contents`, `write`, `delete`, `create-directory`, `rename`, `copy` (files and folders), `chmod`, `compress`, `decompress` (zip, tar, 7z and single gz files), `pull`, `search`, `directory-sizes`, `trash`. `decompress` and `pull` leave files alone that are there with `"overwrite": false`. `pull` takes `sha256` and `sha512` and deletes a file that does not match; `bytes` reads part of a file as base64 |
| `GET /api/servers/{uuid}/tasks/{id}?wait=20` | How a job is going. `?background=true` on `files/pull`, `files/copy`, `files/compress`, `files/decompress`, `backup` and `backups/{id}/restore` answers at once with a job |
| `/api/servers/{uuid}/uploads` | Big uploads in parts: `POST {"path", "size"}` starts one, `POST .../{id}?offset=` adds up to 32 MiB, `GET` says where it is, `DELETE` stops it. Unfinished ones go after a day |
| `POST /api/servers/{uuid}/remote/list`, `/remote/import` | Look at and copy a folder from another host over SFTP, FTP or FTPS |
| `POST /api/servers/{uuid}/query` | Ask the game itself: `{"protocol": "minecraft", "port": 25565}` |
| `GET /api/servers/{uuid}/crashes` | The last crash reports, with the console lines before each |
| `/api/servers/{uuid}/backup(s)` | Take, list, restore and delete backups |
| `POST /api/servers/{uuid}/install/abort` | Stop an install that's still running |
| `/api/servers/{uuid}/sftp/users` | Add, change and remove SFTP users |
| `POST /api/servers/{uuid}/tokens` | Sign a one-time download, upload or console link |
| `/api/servers/{uuid}/schedules` | Cron schedules that send commands, change power, back up or delete files |
| `GET /api/servers/{uuid}/activity` | Who changed what, newest first (`x-imperium-user` names the user) |
| `POST /api/servers/{uuid}/ws/deny`, `/ws/permissions`, `/ws/broadcast` | Revoke console tokens, change a user's permissions live, message open consoles |
| `POST /api/transfers/token`, `POST /api/servers/{uuid}/transfer` | Move a server and its files to another node |

### Copying from another host

`POST /api/servers/{uuid}/remote/list` takes a `source` with `protocol` (`sftp`,
`ftp` or `ftps`), `host`, `port`, `username`, `password` or `private_key`, and
`path`. An SFTP host has to be known first: without `host_key`, or when it
differs, the answer is `{"files": [], "stranger": {"fingerprint", "kind"}}` and
nothing was sent to the host. Send the fingerprint back as `host_key` to go on.
`remote/import` with the same `source`, a `root` and `overwrite` answers with a
job that has `progress`. `DELETE` on the job stops it. Only public addresses work.

### Settings of a node

`[servers]` in `games.toml` changes how servers run. Everything has a default:

| Name | Default | What it does |
| --- | --- | --- |
| `user` | none | Run servers as this `uid:gid` when their files have no owner yet. Otherwise 988 |
| `network` | the daemon's own | The Docker network of the servers |
| `servers_can_reach_each_other` | `false` | Let servers on this machine talk to each other directly |
| `dns` | Docker's | DNS servers for the containers |
| `pids_limit` | `2048` | Processes and threads of a server without a limit of its own |
| `memory_overhead_percent` | 15, 10 or 5 | Extra memory on top of the limit, less for bigger servers |
| `read_only_root` | `true` | Only the server's files and `/tmp` can be written |
| `tmp_mb` | `100` | Size of `/tmp` |
| `log_mb` | `5` | Size of the container log |
| `refresh_images_hours` | `6` | How often a start looks for a newer image |
| `allowed_mounts` | none | Folders that servers may get as a mount. `/api/system` lists them |
| `over_disk` | `"stop"` | Stop a server that stays over its disk limit for a minute, or only `"warn"` |
| `disk_check_secs` | `150` | How often the files of a running server are measured |
| `trash_days` | `7` | Days that deleted files are kept, `0` for no end |
| `upload_limit_mb` | `4096` | Most bytes of an upload in one go |
| `start_on_boot`, `start_at_once` | `true`, `3` | Start servers again after a reboot, and how many at a time |
| `install_memory_mb`, `install_cpu_percent` | `2048`, `200` | Limits of an install script |
| `[servers.registries."host"]` | none | `username` and `password` for private images |

### Pterodactyl eggs

Eggs (`PTDL_v1` and `PTDL_v2`) run as they are: the image list, startup,
variables and their rules, `config.files` (properties, yaml, json, ini, xml,
toml and plain files), the startup done line, the stop command or signal and
the install script, which runs in its own container with the server's files
at `/mnt/server`.

```sh
imperiumd games egg egg-paper.json --var MINECRAFT_VERSION=1.21.4
curl -H "Authorization: Bearer $IMPERIUM_GAMES_TOKEN" -H 'content-type: application/json' \
  -d '{"egg": '"$(cat egg-paper.json)"', "image": "Java 21", "ports": [{"port": 25565}]}' \
  http://127.0.0.1:8090/api/servers/from-egg
```

`POST /api/eggs/parse` returns what an egg holds, for a panel to show its
variables. Paper, Rust, FiveM (with txAdmin) and Garry's Mod are tested end
to end against Podman.

Stopping sends the server's stop command (or signal), waits, then kills it.
A server that exits on its own is marked crashed, and started again unless it
crashed less than a minute before. Typing the stop command in the console
counts as a stop. Set `crash.clean_exit_is_crash` to `false` if exit code 0
should just mean offline.

Paths in the egg's `file_denylist` can't be read or changed through the files
API or SFTP. When the daemon runs as root and the egg names a numeric user,
the volume is handed to that user before each start.

### Backups

`POST /api/servers/{uuid}/backup` takes an optional
`{"adapter": "archive" | "s3" | "restic" | "snapshot", "ignore": "logs/"}`.
`archive` (the default) packs the files into a `.tar.zst`, skipping what
`.pteroignore` lists. S3 and restic read their settings from
`/var/lib/imperium/games/backups/targets.json`:

```json
{
  "s3": {"endpoint": "https://s3.eu-central-003.backblazeb2.com", "region": "eu-central-003",
         "bucket": "my-backups", "access_key": "…", "secret_key": "…"},
  "restic": {"repository": "s3:https://…/restic", "password": "…"}
}
```

The daemon reads the files itself and hands them to restic on its standard
input as one tar, so restic never opens anything in a server's folder. If you
set your own command in `"binary"`, it has to pass its input on
(`docker run -i`). An entry has `left_out` when something wasn't packed, like
a socket or a file that was gone before it was read. A file or folder that
can't be read makes the backup fail.

With a panel, nodes don't need any of these keys. The panel packs a backup
here with the `archive` adapter, then signs a link for each part of an S3
multipart upload:

- `POST /api/servers/{uuid}/backups/{id}/upload` with
  `{"part_size": 67108864, "parts": [{"number": 1, "url": "…"}]}` starts the
  upload. The archive is checked against its sha256 first, and each part is
  sent with its MD5. Send only the missing parts to carry on after a failure.
  `{"own": true}` sends it to the bucket in `targets.json` instead.
- `GET` on the same path gives the bytes sent so far, then each part's ETag and
  MD5, or the fault that stopped it.
- `POST /api/servers/{uuid}/backups/{id}/restore` with
  `{"source": {"url": "…", "sha256": "…", "bytes": 123}}` restores a backup
  this node has never seen.
- `POST /api/backups/test` with `put`, `get` and `delete` links writes, reads
  and deletes a small object.
- `GET /api/backups/scheduled` lists backups that schedules made.

The daemon keeps its copy until the panel deletes it, whatever the upload does.

### SFTP

```sh
imperiumd games serve --listen 127.0.0.1:8090 --sftp-listen 0.0.0.0:2022
curl -X PUT -H "Authorization: Bearer $IMPERIUM_GAMES_TOKEN" -H 'content-type: application/json' \
  -d '{"password": "a long password", "keys": [], "read_only": false}' \
  http://127.0.0.1:8090/api/servers/$UUID/sftp/users/steve
sftp -P 2022 steve.${UUID:0:8}@node.example.com
```

Each user only sees their server's files. Passwords are stored as argon2
hashes, and OpenSSH public keys work too. This list is for nodes without a
panel. A paired node asks the panel about every sign-in instead, with the user
name `<panel user>.<server id>`.

### Links and schedules

`POST /api/servers/{uuid}/tokens` with `{"kind": "download", "file": "/world.zip"}`
returns a path like `/download/file?token=…` that works once, without the API
token, so a browser can fetch it. `upload`, `backup_download` and `websocket`
work the same way; a websocket token carries the permissions the user has
(`control.console`, `control.start`, …).

To move a server, ask the receiving node for a token with
`POST /api/transfers/token {"server": "<uuid>"}`, then tell the sending node
`POST /api/servers/{uuid}/transfer {"url": "https://node-b:8090", "token": "…"}`.
It stops the server, sends its files while they are packed and unpacks them
while they arrive, so neither node needs room for a packed copy. The receiver
adds the server only when the sha256 fits, and the sender removes its own after
that. A receiver from before beta.2 gets one packed file instead.
`GET /api/servers/{uuid}/transfer` shows how far it got.

Schedules use five field cron (`*/15 * * * *`, `@daily`), in the time zone of
their `timezone`, such as `Europe/Berlin`, or in UTC without one:

```json
{"name": "nightly restart", "cron": "0 4 * * *", "only_when_online": true,
 "tasks": [{"action": "command", "command": "say restarting in 5 minutes"},
           {"action": "power", "power": "restart", "delay_secs": 300},
           {"action": "backup", "adapter": "archive"}]}
```

## Building

```
make build          # debug build
make test           # the whole suite
make clippy         # lints, warnings denied
make linux-check    # type-check for Linux from macOS via Docker
make release        # static musl binaries in dist/ (needs cargo-zigbuild on macOS)
```

Release builds stamp the version, commit and channel through environment
variables (`IMPERIUM_VERSION`, `IMPERIUM_COMMIT`, `IMPERIUM_CHANNEL`). The
release keys a binary trusts are in the source, in
`crates/daemon-selfupdate/src/keys.rs`, and nothing outside it can change
them. The default
panel (`IMPERIUM_PANEL_URL`) and the docs base (`IMPERIUM_DOCS_URL`) are
build-time variables too; without a panel, `enrol` needs `--panel`.

## Error reports

A build only sends error reports when it's given a Sentry address, at build
time (`IMPERIUM_SENTRY_DSN`), in `[error_reports] dsn` in
`/etc/imperium/imperium.toml`, or in the `IMPERIUM_SENTRY_DSN` environment
variable. Reports are scrubbed on the machine before they go: no hostname,
IP addresses, users or request data, and anything that looks like a token,
key, password or env value is replaced with `[redacted]`.
`IMPERIUM_ERROR_REPORTS=0` turns them off for good, and
`imperiumd debug sentry-test` sends one test report.

## Updates

Automatic updates follow `imperium.toml`: they can be turned off, pinned to
a version, restricted to a channel, or limited to a maintenance window. A
major version change always waits for a person to approve it. The old
binary stays beside the new one, and a new binary that fails to reconnect
three times is rolled back automatically.

Panels that the installer set up can also update themselves and their nodes
from Admin, Updates. [docs/updates.md](docs/updates.md) has the design, the
threat model and how a version gets published.

## Protocol

Every message is an envelope with a protocol major, a monotonic sequence
number, an id, and a typed payload. Changes within a major are additive;
a breaking change is a new driver in `daemon-protocol`. The panel side needs:

- `POST /api/daemon/enrol` - token + CSR → machine id, certificate, CA
- `wss://<host>/daemon/control` - the mTLS control channel
- `GET /api/daemon/releases/latest?channel=&arch=` - the release manifest

## Contributing

Bug reports, fixes and ideas are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first: the daemon runs as root, so changes to what it's allowed to do get an
issue and agreement before any code. Report security problems privately
through the repository's Security tab, never in a public issue.

## Licence

[GNU Affero General Public License v3.0](LICENSE). Copyright © 2026 ServerOS
Cloud Ltd, and Copyright © 2026 Imperium for the changes made in this
fork. You can run it, read it, change it and share it. If you run a changed
version for other people over a network, you have to offer them the source
of your changes under the AGPL too. See [LICENSING.md](LICENSING.md).

Imperium's daemon is a fork of the ServerOS daemon
([serveroshq/daemon](https://github.com/serveroshq/daemon)), licensed under
the AGPL-3.0. Names and logos aren't covered by the licence; see
[TRADEMARKS.md](.github/TRADEMARKS.md).
