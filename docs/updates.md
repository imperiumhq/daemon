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

## The signed release index

Every published version is listed in one file:

```
https://github.com/imperiumhq/daemon/releases/download/release-index/index.json
```

It is an envelope: `payload` is the list as base64 and `signature` is an
Ed25519 signature over `imperium-release-index-v1\n` followed by the payload.
The prefix keeps a signature over a binary from ever passing as one over a list,
and the other way round. The key is the release key; its public half is built
into every release of `imperiumd` and into the API.

For each version the list has the channel (`stable`, or `beta` when the version
has a `-` in it), the notes, the oldest version that can update to it, the image
digests of the API and the panel, and the URL, checksum and signature of the
daemon for amd64 and arm64. `layout` says which installer setup it needs. A
release that needs a newer one is refused with a hint to run the installer.

### Publishing

Tag the panel, the API and the daemon with the same version. When all three
releases are out, run the **Release index** workflow on the daemon's tag:

```sh
gh workflow run release-index.yml --repo imperiumhq/daemon --ref v0.6.0
```

It runs in the `release` environment, so it waits for approval like a release
does. It checks that the digests in the two releases are the ones the registry
serves, checks the daemon's signatures, adds the version to the list, signs it
and uploads it. Nobody is offered a version before this has run.

### Trying it without touching the real list

Both addresses are fixed when `imperiumd` is built, so nothing on a machine can
change them later. For a test, make a key with `imperium-release keygen`, publish
an index to a throwaway GitHub repository, and build with
`IMPERIUM_RELEASE_PUBKEY` and `IMPERIUM_INDEX_URL` set to those. The API reads the
same two names from its environment.

## Updating the panel and the API

The request file is `{"id": "<uuid>", "version": "0.6.0"}`. Anything else in it,
a link, a folder, a pipe or a file over 1 KB is thrown away. Then the helper:

1. **Checks.** Downloads the index itself and verifies it. The version has to be
   in it, newer than the installed one and allowed from it. 3 GB has to be free
   for images, and enough for the database backup.
2. **Downloads** both images by digest. The registry comes from
   `/opt/imperium/.env`, which only root can write.
3. **Backs up.** Stops the API so nothing is written any more, then saves the
   database with `pg_dump` to `/var/lib/imperium-updater/backups` (root only,
   the last three are kept).
4. **Installs.** Sets `IMPERIUM_VERSION` and starts the containers. The API
   migrates the database as it starts.
5. **Waits** until the containers run the exact image that was verified and are
   healthy.
6. **Goes back** to the previous images if they are not.

Every step is written to a status file the API can only read, so the page shows
the true state after the API restarts. If the machine loses power halfway, the
helper picks the update up at the next boot and either finishes it or goes back.

### What going back can not undo

Going back swaps the images. It does not undo database changes that already ran:
the status lists them. The previous version usually runs fine on a newer
database. When it does not, or when you want the database as it was, a person has
to do it on the machine:

```sh
sudo imperium-updater status
sudo imperium-updater restore
```

This puts back the backup from before the update, and everything that changed in
the panel since then is lost. The current database is saved first. Game servers
and their files are not touched. It asks for confirmation in a terminal and the
API has no way to ask for it.

## Updating a node

`POST /api/system/update` with `{"version": "0.6.0"}` on the node API. The daemon
downloads the same index, verifies it and picks its own build from it. The URL,
checksum and signature all come from the index, never from the request. It then:

- refuses while a server is installing, stopping, moving or being backed up;
- runs the new binary once to see that it works on this machine;
- keeps the old binary as `imperiumd.previous` and restarts;
- puts the old binary back if the new one fails to stay up three times.

Game servers run in Docker, not under the daemon. Restarting it closes consoles
for a few seconds and leaves every container running, and the daemon picks them
up again when it starts. `GET /api/system/update` says how it went.

## Threat model

**The API is fully taken over.** The attacker can write request files and call
the node API with the panel's keys. Through updates they can only ask for a
version that is in the signed index and newer than what runs. They can not name an
image, a registry, a URL or a command, can not downgrade, and can not restore or
delete a backup. They can pick the moment, pick a beta, and cause one restart
per newer release. The node API can do much more than this on its own, so a
taken-over panel is still serious; updates do not make it worse.

**Someone controls the registry, GitHub or the network.** Images are pulled by a
digest from the signed index and binaries need a valid signature. An old index
can hide a new release. It can not cause a downgrade, and the updater refuses an
index older than one it has already seen.

**The database is hostile.** The dump and the restore run inside the Postgres
container. The helper only takes a number, plain migration names and a capped
stream of bytes from it.

**The status file is forged.** Only root can write it; the API's mount is
read-only.

**The release key is stolen.** Everything here fails. It lives only in the
`release` environment on GitHub, which needs approval and runs for `v*` tags.

**Someone on the machine is already root.** Out of scope.

Known limits: only the newest index the helper has seen is remembered, so a
machine that never checked can be shown an old one. A beta is accepted on a
machine that follows stable, because the channel is a choice made in the panel.

## Files

| Path | What |
| --- | --- |
| `/usr/local/sbin/imperium-updater` | the helper |
| `/etc/systemd/system/imperium-updater.path`, `.service` | start it on a request and at boot |
| `/etc/imperium/updater.toml` | where the compose file is, and its layout |
| `/var/lib/imperium-updater/inbox` | the only place the API can write |
| `/var/lib/imperium-updater/status` | mounted read-only in the API |
| `/var/lib/imperium-updater/backups` | database backups, root only |
