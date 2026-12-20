# Contributing to the ImperiumHQ daemon

Thanks for wanting to help. `imperiumd` runs as root on servers people care about, so the bar for changes here is high. This page explains how to get a change in without wasting your time.

## Before you write code

- **Small fixes** (typos, docs, an obvious bug with a clear fix, a new fixture for a parser): just open a pull request.
- **Anything bigger**: open an [issue](https://github.com/imperiumhq/daemon/issues/new/choose) first and wait for a maintainer to agree on the approach.
- **Always an issue first** for anything that changes what the daemon is allowed to do: a new or wider capability in `crates/daemon-capability`, new paths it can touch, new network destinations, new commands it runs, or changes to self-update, enrolment, certificates or the protocol.
- **Security problems**: never in public. Use [private reporting](https://github.com/imperiumhq/daemon/security/advisories/new).

## Rules the daemon keeps

These are tests, not just promises, and pull requests that weaken them won't be merged:

- Everything it can do is a fixed, reviewed list in `crates/daemon-capability`. It is not a remote shell.
- Every privileged action is written to `/var/log/imperium/actions.log` in plain English before it happens.
- It never reads `/etc/shadow` or SSH private keys, never leaves permitted directories, and never connects anywhere but the panel and configured storage.
- Secrets never end up in logs, job output, error reports or state.

## Building and testing

You need a recent stable Rust. On macOS, Linux-only code is checked through Docker.

```
make build          # debug build
make test           # the whole suite
make clippy         # lints, warnings denied
make fmt            # format
make linux-check    # type-check for Linux from macOS via Docker
make messy-check    # discovery against a deliberately messy server
make e2e-networks   # project networks end to end, in Docker
make e2e-deploys    # Docker installs and deploys end to end, in Docker
```

Before you push, `cargo fmt --all -- --check`, `make clippy` and `make test` should pass. CI also runs the tests as root and builds static musl binaries for amd64 and arm64.

Parsers are pure functions tested against fixtures in `tests/fixtures`, so add a fixture for whatever real-world output you're handling.

## Licence

Contributions are made under the [AGPL-3.0](LICENSE), like the rest of the code. You keep the copyright in your work.

## Pull requests

- One change per pull request, focused and small, ideally under 500 changed lines.
- No more than 3 open pull requests at a time, please.
- Fill in the template: what changed, why, and how you tested it.
- Add or update tests, including the "never does" tests if you touch anything near them.
- A maintainer has to start CI on your pull request. Once a maintainer has given you a role on the repository, it starts by itself.

Only maintainers merge. New pushes reset an approval, conversations have to be resolved, and we squash-merge.

## Code of Conduct

Be kind, assume good faith, and keep discussion about the work.
