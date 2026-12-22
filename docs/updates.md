# Updates from the panel

Admins can update the panel, the API and every node's daemon from
Admin, Updates. This page says how that works, what it trusts, and what a
stolen panel can and can not do with it.

## Who does what

| Part | Runs as | Can do |
| --- | --- | --- |
| API container | user 10001, no Docker socket | write one small request file, read a status file |
| `imperium-updater` | root on the host, started by systemd for each request | download a signed release, back up the database, swap the containers, go back |
| `imperiumd` on each node | root on the node | replace its own binary with a signed, newer one |
| the installer | root, run by a person | everything, after checking the same signed list |

The API faces the internet and holds the secrets, so it never gets the Docker
socket. The updater has no port and no socket of its own: systemd starts it
when a request file shows up and it exits when it is done.

### What was compared

- **The local daemon does it.** No extra unit, but not every panel machine has
  a daemon, and the daemon listens on the network. A hole in it would also own
  the panel's containers and database.
- **A container that holds the Docker socket.** Easy to ship, but it is a
  root shell that is always running, and it has to replace itself.
- **A small host helper, started on demand.** Nothing listens, it reads one file
  with two fields, and systemd limits what it can write. This is the one used.

The helper is the same static binary as the daemon, installed on its own as
`/usr/local/sbin/imperium-updater`, so a daemon update never changes it.

## The release keys

The public keys that releases are checked with are in the source:

| Where | Used by |
| --- | --- |
| `crates/daemon-selfupdate/src/keys.rs` | the updater, the daemon and the release tool |
| `src/lib/releases.ts` in the API | the API, to show what is new |
| `RELEASE_KEYS` in `installer/install.sh` of rcon.sh | the installer |

No environment variable, repository variable or setting changes them in a
release. The `test-keys` feature swaps them for a test key, and a release build
with that feature on does not compile. The API reads other keys from its
environment only when `NODE_ENV` is not `production`, which the image sets.

Before anything is signed, the approved job reads both binaries and stops unless
each one is a program for the right machine and holds exactly the keys in the
source. The release tool also refuses to sign with a key the source does not
have.

### Changing the key

1. Make a new key with `imperium-release keygen` and add its public half as a
   second key in all three places. Keep signing with the old one.
2. Release that, and wait until panels and nodes have it.
3. Put the new private key in the `release` environment.
4. Remove the old public key in a later release. Panels older than step 1 have
   to run the installer once.

If the key was stolen, there is no time for step 2: publish a release with only
the new key, and tell people to run the installer.

## The signed release list

Every published version is listed in one file:

```
https://github.com/imperiumhq/daemon/releases/download/release-index/index.json
```

It holds the list twice, each with an Ed25519 signature of its own: `payload` as
JSON for the programs, and `list` as plain lines for the installer. Each kind of
thing that gets signed starts with its own words (`imperium-release-index-v1`,
`imperium-install-list-v1`, `imperium-binary-v1`), so a signature over one never
passes as one over another.

For each version the list has the channel (`stable`, or `beta` when the version
has a `-` in it), the notes, the oldest version that can update to it, the image
digests of the API and the panel, and the URL, checksum and signature of the
daemon for amd64 and arm64. `layout` says which installer setup it needs. A
release that needs a newer one is refused with a hint to run the installer. A
version can be marked as withdrawn, and then nothing installs it.

A reader skips an entry it does not understand and uses the rest. The release
tool is strict and signs nothing that has a bad entry.

### Setting up GitHub

`scripts/protect-releases.sh` shows what is missing for the API, the panel and
the daemon, and changes nothing. With `--apply` it sets it up:

| Setting | API | Panel | Daemon |
| --- | --- | --- | --- |
| Only organization admins make, move or delete `v*` tags | yes | yes | yes |
| `release` environment: waits for your approval, only for `v*` tags | yes | yes | yes |
| Immutable releases | yes | yes | no |

Without the environment settings the workflows still run, but nobody is asked.
The daemon's releases stay replaceable because the release list is one file that
is replaced. Everything in them has a signature that is checked.

### Publishing

1. Tag the panel, the API and the daemon with the same version and approve the
   three releases. The API and panel workflows publish a build attestation for
   their image: a statement signed through GitHub that says which workflow, tag
   and commit built that digest.
2. Run the **Release index** workflow on the daemon's tag:

   ```sh
   gh workflow run release-index.yml --repo imperiumhq/daemon --ref v0.6.0
   ```

   The very first time, add `-f first_list=true`.
3. Its first job collects the facts without any key: every digest, the commit it
   was built from, the run that built it, and the list as it is now. It stops
   when an image was not built by that repository's `release.yml` at the tagged
   commit, or when the registry, the release and the attestation disagree. The
   facts are on the run's summary page.
4. Check them and approve. The second job collects everything again, stops if
   anything changed since, and only then signs.

A published version never changes its files. Publishing it again can only change
the notes, `min_from` and `layout`. Nobody is offered a version before this has
run, and the installer does not install it either.

To take a bad version back, run it on any `v*` tag:

```sh
gh workflow run release-index.yml --repo imperiumhq/daemon --ref v0.6.0 \
  -f action=withdraw -f withdraw_version=0.6.0 -f why="It loses backups."
```

### Trying it without touching the real list

Make a key with `imperium-release keygen`, publish an index to a throwaway GitHub
repository, and make a debug build that trusts them:

```sh
IMPERIUM_TEST_RELEASE_KEY=<public key> IMPERIUM_TEST_INDEX_URL=https://... \
  cargo build -p imperiumd --features daemon-selfupdate/test-keys
```

Build the release tool the same way to sign with that key. For the API, set
`NODE_ENV=development`, `IMPERIUM_RELEASE_PUBKEY` and `IMPERIUM_INDEX_URL`.

## Updating the panel and the API

The request file is `{"id": "<uuid>", "version": "0.6.0"}`. The helper moves it
out of the API's reach before it opens it. Anything else in it, a link, a folder,
a pipe or a file over 1 KB is thrown away. Then the helper:

1. **Checks.** Downloads the list itself and verifies it. The version has to be
   in it, not withdrawn, newer than the installed one and allowed from it. 3 GB
   has to be free for images, and enough for the database backup.
2. **Downloads** both images by digest. The registry comes from
   `/opt/imperium/.env`, which only root can write.
3. **Backs up.** Checks the disk again, stops the API so nothing is written any
   more, then saves the database with `pg_dump` to
   `/var/lib/imperium-updater/backups` (root only).
4. **Installs.** Sets `IMPERIUM_VERSION` and starts the containers. The API
   migrates the database as it starts.
5. **Waits** until the containers run the exact image that was verified and are
   healthy.
6. **Goes back** to the previous images if they are not, up to three times.

Every step is written to a status file the API can only read, so the page shows
the true state after the API restarts.

### When something breaks halfway

- Once the API is stopped, a step that can not be written down does not stop the
  helper. It goes on until a version runs.
- If the helper crashes, is killed or fails, systemd starts it again after a
  minute, and it also runs at boot. It then finishes the update or goes back.
- If the previous version does not start either, the page and
  `sudo imperium-updater status` say so. Fix the cause, for example a full disk,
  and run `sudo imperium-updater repair`.
- A version that failed twice on a machine is not tried again, and after three
  failures in a day nothing is. `sudo imperium-updater retry` allows it again.

### Backups

The newest three are kept, and also the first untouched one of the last two
versions, however many came after it. Untouched means that it holds no database
changes the version it belongs to does not know. A backup is made before each
update and before each restore. The installer makes its own before an upgrade, in
`/opt/imperium/backups`, and keeps three.

### What going back can not undo

Going back swaps the images. It does not undo database changes that already ran:
the status lists them. The previous version usually runs fine on a newer
database. When it does not, or when you want the database as it was, a person has
to do it on the machine:

```sh
sudo imperium-updater status
sudo imperium-updater restore
```

This puts back the newest untouched backup, and says so when there is none.
Everything that changed in the panel since then is lost. The current database is
saved first, and put back if the backup does not load. Plugins keep their own
tables and users. Game servers and their files are not touched.

It asks for confirmation in a terminal and the API has no way to ask for it. The
work runs in the systemd service, so closing the terminal or losing power does
not leave it half done.

## Updating a node

`POST /api/system/update` with `{"version": "0.6.0"}` on the node API. The daemon
downloads the same list, verifies it and picks its own build from it. The URL,
checksum and signature all come from the list, never from the request. It then:

- refuses while a server is installing, moving or being restored. Before it
  restarts it waits up to 15 minutes for those, and gives up if they still run;
- waits up to 5 minutes for everything else, like a schedule, a backup, a file job
  or a server that is stopping, and then goes ahead. One server can't hold off an
  update that way;
- with `"anyway": true` it waits 5 minutes at most, whatever is running. Nodes that
  know this have `update-anyway` in their features;
- runs the new binary to see that it starts here and accepts the settings and
  options this daemon was started with;
- keeps the old binary as `imperiumd.previous` and restarts;
- puts the old binary back if the new one does not stay up in three starts. This
  is counted before settings are read. A binary that can not run at all is
  caught by the check before.

Game servers run in Docker, not under the daemon. Restarting it closes consoles
for a few seconds and leaves every container running, and the daemon picks them
up again when it starts. `GET /api/system/update` says how it went.

## Taking over a machine from Wings

`scripts/wings.sh` installs the daemon the same way as the installer: it reads the
signed list, checks the signature, and takes the checksum from the list. The key in
it is the one in `keys.rs`, and `scripts/test-wings.sh` compares them. Link to the
script by a release tag, never by a branch, because it runs as root.

## Threat model

**The API is fully taken over.** The attacker can write request files and call
the node API with the panel's keys. Through updates they can only ask for a
version that is in the signed list and newer than what runs. They can not name an
image, a registry, a URL or a command, can not downgrade, and can not start a
restore. They can pick the moment and pick a beta.

They can also make updates fail on purpose, because the API's database user is
the Postgres superuser. Each failure is a few minutes of downtime and one more
backup. That is limited to two per version and three a day. What they wrote into
the database before a backup is in that backup, and enough releases later the
backups from before the break-in are gone, so keep copies somewhere else.

They can flood the inbox. Each bad request costs three seconds and can delay a
real one. The installer and `--uninstall` stop the watcher first, so they still
work.

The node API can do much more than this on its own, so a taken-over panel is
still serious.

**Someone can write to one repository.** They can not make a `v*` tag, so they
can not start a release or reach the signing key. They can change release files,
image tags and repository variables of that repository. The keys do not come from
variables, daemon files need a valid signature, and an image needs an attestation
from the release workflow at the tagged commit. They can still get code reviewed
and merged like anyone else: the person who tags and approves is the last check.

**Someone controls the registry, GitHub's downloads or the network.** Images are
pulled by a digest from the signed list and binaries need a valid signature. The
installer takes both from the same list. An old list can hide a new release or a
withdrawal. It can not cause a downgrade, and the updater, the daemon and the
installer refuse a list older than one that machine has already seen.

**Someone replaces rcon.sh.** The installer is the root of trust on a new
machine. It comes over HTTPS from rcon.sh and nothing checks it before it runs.

**The database is hostile.** The dump and the restore run inside the Postgres
container. The helper only takes a number, plain migration names, plugin user
names and a capped stream of bytes from it.

**The status file is forged.** Only root can write it; the API's mount is
read-only. Messages from Docker Compose that mention `.env` or hold a secret from
it are replaced before they get there.

**The release key is stolen.** Everything here fails. It lives only in the
`release` environment on GitHub, which needs approval and runs for `v*` tags. No
build step sees it.

**An organization admin or GitHub itself is taken over.** Out of scope, and so is
someone who is already root on the machine.

### Known limits

- A machine that never checked can be shown an old list, and the list has no
  expiry. Signing it again needs an approval, so it does not happen on a schedule.
- A beta is accepted on a machine that follows stable, because the channel is a
  choice made in the panel.
- The helper replaces itself after an update. It runs the new one first, and keeps
  the old one as `imperium-updater.previous`, but does not go back by itself.
- Postgres and Caddy are pulled by tag from Docker Hub.
- The API uses the Postgres superuser. A smaller user is planned: it has to create
  plugin users and schemas, and the updater would need to know both.

## Files

| Path | What |
| --- | --- |
| `/usr/local/sbin/imperium-updater` | the helper |
| `/etc/systemd/system/imperium-updater.path`, `.service` | start it on a request, at boot and after a crash |
| `/etc/imperium/updater.toml` | where the compose file is, and its layout |
| `/var/lib/imperium-updater/inbox` | the only place the API can write |
| `/var/lib/imperium-updater/status` | mounted read-only in the API |
| `/var/lib/imperium-updater/backups` | database backups, root only |
| `/opt/imperium/.env.before-update` | the settings from before the last update, for a full disk |
| `/var/lib/imperium/release-index.json` | on nodes: the newest list seen |
