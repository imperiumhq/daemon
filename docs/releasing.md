# Before a release

The daemon runs as root on other people's machines, so passing tests are not enough. Every release goes through this list, and so does a small fix.

## Every release

1. All checks pass on the exact commit that gets the tag.
2. Someone who did not write the change reads everything since the last release, looking for security problems and lost data. Write down what was read and what was not.
3. Any critical or high finding is fixed, and the fix is read again.
4. Run it on a clean machine and as an update of the version people have now, with real game servers running.
5. The release notes say what changes for existing servers.

## When the change touches one of these

Read the whole path, not only the changed lines: files in a server's folder, archives, uploads and downloads, SFTP, backups and restores, moves between nodes, pairing and keys, anything a plugin can call, anything that deletes.

- Files in a server's folder are opened through `within.rs` only. `scripts/check-file-access.py` fails when a new direct call appears.
- A new operation on files comes with tests for links, a folder that is swapped halfway, and names that already exist.

## When a problem is found in a released version

1. Look for every way in, not only the one that was reported. Check each caller against the released code, and do not call a version safe before that is done.
2. Keep the details out of commits, branches and chat until people can update.
3. Ship the smallest fix for the released version first, then continue with the next version.
4. Tell people to update, and say that it is a security fix.
