# imperiumd 0.5.0-beta.2.1

Nothing changed in the daemon. It has a new number so that it matches the panel and the API. The API of this version has a security fix, so update the panel.

## Upgrade

Update the panel first, then every node, by running the installer again on each machine:

```sh
curl -fsSL https://rcon.sh | sudo sh
```

It backs up the database before it changes anything.
