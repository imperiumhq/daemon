# imperiumd 0.5.0-beta.2

**This is a security update for v0.5.0-beta.1 and v0.5.0-beta.1.1. Update the panel and every node now.**

On a node with v0.5.0-beta.1, somebody who could upload files to one server could take over the whole machine, with every server on it. That includes owners and people they invited with file access. v0.5.0-beta.1.1 closed the worst way in, but it is not a safe version to stay on.

If people you do not trust had file access to a server on a beta.1 node, look at that machine for accounts, SSH keys, services and scheduled jobs you did not make. If you are not sure, set the machine up again and move the servers over.

## Upgrade

Update the panel first. Then run this on every node. It keeps the pairing:

```sh
curl -fsSL https://rcon.sh | sudo sh
```

Servers that are on keep running. A server that stops in the seconds while the daemon restarts stays off, so look at your list afterwards.

## What changes for servers you already have

From their next start:

- The system folder is read-only. A game can write to its own files and to a `/tmp` of 100 MB.
- Servers run as an ordinary user, not as root (988, or the one the image brings). The node hands the files over by itself, so the first start can take longer.
- Servers have their own network and can't reach each other directly on one machine. A Velocity or BungeeCord proxy has to use the machine's own address and the port of each server.
- A server can have at most 2048 processes and threads, unless an admin sets another number.

On the node:

- The disk limit counts, and the trash counts with it. Servers that are over it already get 7 days, counted from when the panel shows how much disk they use. After that, a server that stays over it for a minute is stopped.
- Trash older than 7 days is removed. The first clean-up runs an hour after the daemon started.
- When a server moves to another node, its trash is deleted.
- When the panel has no HTTPS, the node refuses SFTP passwords. SSH keys work.
- Backups wait their turn: one at a time per server and three per node.
- A backup is refused when the server's files are larger than the free space, even if they would compress well. Servers with more than a million files can't be backed up or moved.
- The daemon closes its data folder to other users on the machine. If you pointed it at a folder other programs use, they can no longer read it.

To change these, update first, then add the setting under `[servers]` in `/etc/imperium/games.toml` and restart the daemon: `trash_days = 0` within the hour to keep old trash, `over_disk = "warn"` for a warning only, `servers_can_reach_each_other = true` for the shared network. **Never add them before the update.** The older daemon does not know them and does not start. Take them out before you go back to an older version. See https://imperiumpanel.com/docs/nodes#settings.

Going back is not simple. Once a node is encrypted, the older panel and the older daemon can't reach the other side, and the node needs a new add-node command.

## New

- The connection between the panel and a node is encrypted, without a domain or a certificate of your own.
- Swap, IO weight, CPU threads, process limits, the out-of-memory switch and mounts reach the server.
- Servers that were on start again after a reboot or a Docker restart, and suspended servers stay off.
- Usage, crashes, state and schedule runs go to the panel. SFTP signs in with the panel login.
- Files: big uploads in parts, folder copies, a trash with restore, and imports from an old host over SFTP, FTPS or FTP.
- Backups go straight to S3 storage and no longer break when a file changes while they are made.
- Moves need no room for a second packed copy, and the old copy is only removed when the new node confirmed it.
- One schedule that ran too long could stop every schedule on its node. Fixed.
- `imperiumd wings takeover` hands a Pterodactyl machine over, one server at a time, with a way back.

## Downloads

- `imperiumd-v0.5.0-beta.2-linux-amd64` and `imperiumd-v0.5.0-beta.2-linux-arm64`, static binaries for 64-bit Linux with systemd.
- `manifest-amd64.json` and `manifest-arm64.json` with the signature of each, and `SHA256SUMS`.

The installer takes both only from Imperium's signed list of releases.

## Known gaps

- Not tested on real machines yet: arm64, Rust and FiveM servers, a panel on HTTPS, and imports from Pelican.
- FTPS imports need a certificate from a public authority, and SSH keys with a password can't be used for them.
- An import is stopped when the panel restarts while it runs. The node may finish copying, but the page shows it as failed.
