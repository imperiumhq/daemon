# imperiumd 0.5.0-beta.1

The first beta of the Imperium daemon that the installer sets up. It is a beta: expect rough edges.

## Install

On the machine that should run game servers, copy the command from your panel under Admin, Nodes, Add node. It looks like this:

```sh
curl -fsSL https://rcon.sh | sudo sh -s -- --token=TOKEN --panel=https://panel.example.com
```

The installer installs Docker when it is missing, downloads the binary for the machine, checks it against `SHA256SUMS`, installs the `imperiumd` systemd service and pairs the node with the panel. See https://imperiumpanel.com/docs/install.

## Downloads

- `imperiumd-v0.5.0-beta.1-linux-amd64` and `imperiumd-v0.5.0-beta.1-linux-arm64`: static binaries that run on any 64-bit Linux with systemd.
- `SHA256SUMS`: checksums for both.
- `imperiumd --version` prints the version.

## What is in it

- The game server API (`imperiumd games serve`) on port 8080 and SFTP on port 2022, run by systemd as `imperiumd.service`.
- The daemon now agrees on a Docker API version with the Docker it finds, so it starts on older Docker releases such as the `docker.io` package in Ubuntu 22.04.

## Known gaps

- The panel reaches the game API over plain HTTP. Put the node on a private network with the panel, or behind a TLS proxy, until HTTPS on the node lands.
- `imperiumd enrol` speaks the older link protocol, which the Imperium API does not answer yet. Pair nodes with the installer.
