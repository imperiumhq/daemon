# Connections between the panel and a node

The panel calls each node, and each node calls the panel. This page says how
those calls are protected, against whom, and what happens with older versions.
Nobody needs a domain or a certificate of their own for it.

## In short

- Each node makes its own key and self-signed certificate on its first start.
- Pairing tells the panel which certificate belongs to the node. From then on
  the panel talks to that certificate only, whatever address the node has.
- The one-time token and the node key are never sent during pairing. Both sides
  work the node key out from the token.
- Once a panel has used the encrypted way, the node refuses everything else from
  other machines, and the panel never uses http for that node again.
- Calls from the node to the panel are signed, not sent with the key. This also
  holds for a panel that only has http.

## What was compared

| Way | Good | Bad |
| --- | --- | --- |
| A public certificate per node | any client can check it | needs a domain, port 80 or DNS access, and renewal on every node. Most nodes only have an address |
| A tunnel that both sides sign in to, such as WireGuard or mutual TLS | protects both directions | needs a second port or kernel support, address planning and a certificate for the panel as well, and the panel runs in a container |
| **The node's own certificate, pinned by the panel** | works on a bare address, on the same port, and nothing expires | only the panel can check it, so other programs can't call the node over https |

The third is used. The certificate only has to be recognised by one panel, and
pairing already gives both sides a shared secret to pass it on safely. TLS comes
from rustls in the daemon and from Bun's fetch and WebSocket in the panel. The
signatures are HMAC-SHA256 from the `hmac` crate and Node's `crypto`.

## How it works

### One port

The API port of the node (8080, or 8090 after a takeover) takes both kinds of
calls. The first byte says whether a connection starts a TLS handshake. No
firewall rule changes.

Without TLS a node that is closed to plain calls answers only:

- programs on the same machine,
- `GET /api/identity`, which holds nothing secret,
- `POST /api/wings/receive`, for a server that a Wings machine sends. Wings can
  only check public certificates. The files of that one move travel readable,
  with a token that works once and for one server.

Only the panel and other nodes have to reach this port. Open it for their addresses
only where the firewall allows that.

A connection has ten seconds to finish its handshake and its first request head.
Until then it waits in a queue with 512 places per address (per /64 for IPv6) and
4096 in all. When an address is over its share, its own oldest waiting connection
is dropped. When the queue is full, the address with the most waiting connections
loses its oldest. Calls and consoles that are under way are not in the queue. A
connection that showed no valid key is closed after one answer.

### Pairing

The add-node command holds a token that starts with `imp2_`, so the daemon knows
that the panel can do this. `T` is the token, `H` is SHA-256, and parts of a
message are joined with newlines.

1. The daemon sends `POST /api/daemon/pair` with its certificate, its address and
   a nonce `N`. The header is
   `Imperium-Pair <H(T)>.<HMAC(T, "imperium pair v1", H(body))>`.
2. The panel finds the token by its hash, checks the HMAC, spends the token,
   stores the certificate and answers with the node's id and its own nonce `M`.
   `x-imperium-mac` is `HMAC(T, "imperium paired v1", N, H(body))`.
3. Both work out the node key: `HMAC(T, "imperium node key v1", N, M)`.
4. On the first encrypted call the panel replaces that key with a random one. A
   token that is found in a shell history later opens nothing.

The panel keeps the token sealed with its `APP_KEY` until it is used, at most an
hour. A token without `imp2_` comes from an older panel and is paired the old way
by the installer. The daemon never falls back to that by itself. When the daemon is
too old for this exchange and the panel only has http, the installer stops before it
sends anything, and the panel ends an `imp2_` token that arrives readable.

Making a new command ends the older ones of that node, and so does using one. When
a node that was connected before is paired again, every admin gets a notification.

### Taking over a Wings machine

`imperiumd wings takeover` uses the same exchange. Its token also starts with
`imp2_`, works for 48 hours, and is never sent. Each call carries
`Imperium-Takeover <H(T)>.<time in ms>.<nonce>.<mac>`, with
`mac = HMAC(T, "imperium takeover v1", time, nonce, method, path, H(body))`. The path
starts at `/import/`. The answer has
`x-imperium-mac = HMAC(T, "imperium takeover answer v1", nonce, status, H(body))`.
Time and nonce are checked like in calls from a node.

To pair, the machine sends its certificate and a nonce, the panel answers with its
own nonce, and both work out the node key as above. The plan that the panel sends
holds the settings of the servers, with their variables. On an http panel others can
read those.

An older panel hands out the key itself. The daemon refuses that when the panel is on
http and not on this machine, unless `--allow-readable-key` is given. An older daemon
that shows an `imp2_` token to an http panel is refused, and that command ends.

The key of a machine that is being taken over is replaced once the takeover is done,
or a day after its last step.

### Panel to node

The panel uses `https`, trusts only the stored certificate and compares the
fingerprint as well. This covers the API, the console socket, downloads, uploads,
backups and server moves that go through the panel. The node key is sent inside
that connection, after the certificate was checked.

Another certificate is only taken by itself when the old one's private key signed it:
`imperiumd games renew-certificate` makes a new one and keeps
`ECDSA(old key, "imperium certificate v1", old fingerprint, new fingerprint)`, which
`/api/identity` shows as `vouch`. It also has to come with the usual proof made with
the node key. The node key alone is not enough. Then the node page says "Certificate
changed", the panel sends the node nothing, and a full admin has to compare the
fingerprint and confirm with their password or a passkey. After that the panel
replaces the key as well. Servers keep running all the while. When the known
certificate answers again, the other one is forgotten.

### Node to panel

A node that is closed to plain calls signs each call:

`Authorization: Imperium-1 <node>.<time in ms>.<nonce>.<mac>`, with
`mac = HMAC(key, "imperium call v1", node, time, nonce, method, path, H(body))`.
The path starts at `/daemon/`.

The panel takes a nonce once and a time that is at most 5 minutes off. Calls from
before the panel started are refused, because it no longer knows their nonces. The
answer has `x-imperium-mac = HMAC(key, "imperium answer v1", nonce, status, H(body))`.
A node ignores an answer without it, so nobody can let themselves into SFTP by
answering in the panel's place. When the clock of the node is off, the panel says
its time in a signed answer and the node tries once more.

Signing does not hide anything. When the panel only has http, others on the way
can read use, states, crash reports and activity. SFTP passwords are therefore
not sent, see below.

### Node to node

For a move the panel gives the old node the address and the fingerprint of the
new one. The old node sends files to that certificate only. A target with a
fingerprint is refused when its address is not https.

### SFTP passwords

Passwords have to be checked by the panel. The node sends them when the panel has
https, when it is on the same machine, or when an admin allowed it on the node's
page. Otherwise it refuses the sign-in and says why in its log. SSH keys always
work.

A panel counts as being on the same machine when its address is localhost, one of
the machine's own addresses, or `PANEL_LOCAL_URL` in `node.conf`. Behind NAT the
public address is not one of them. The installer writes `PANEL_LOCAL_URL` for a
panel it finds next to the node, also when it is run again.

## Older versions

| Panel | Node | What happens |
| --- | --- | --- |
| new | new | encrypted |
| new | old | http as before. The node page says "Not encrypted" and why |
| old | new | http as before on the same port |
| new again after a while | was old, now updated | moves over by itself, see below |

An existing node needs no new pairing. Before the panel sends the key, it asks
`GET /api/identity?nonce=N`. The node answers with its certificate and
`HMAC(key, "imperium identity v1", N, fingerprint)`. When that fits, the panel
tries the encrypted way, keeps the certificate and then sends a new random key,
because the old one has travelled readable. With the new key the node closes itself
to plain calls (`ENCRYPTED_ONLY=yes` in `node.conf`) and signs its own.

Once a node has given a valid proof, the panel remembers that it can encrypt. When
the encrypted connection does not work after that, the panel stops calling the node
instead of going on over http, and says that something in between blocks it. A full
admin can allow http for that node on its page, for a proxy that can't pass TLS. The
panel keeps trying, and the permission ends with the first encrypted contact. A node
that says it can encrypt but does not show its certificate stays on http, is not
called old, and after half an hour the admins hear of it.

A panel waits 15 minutes after its start before it moves nodes that it already
had, and a node does not show its certificate while an update is on trial. An
update that goes back by itself does not lock anyone out.

### Going back to an older version

After the move an older panel or an older daemon can't reach the other side. This
is on purpose: whoever could force the old way could also read the key. Update
again, or make a new add-node command for that node in the older panel and run it
on the node. That needs an admin and root on the node.

The same goes for a panel database that is restored from before the move: it holds
the old key. The node page then says that the node could not prove who it is.
Connect the node again.

## Changes to a node

| Change | What to do |
| --- | --- |
| New address | change it on the node's page. The certificate stays, so a wrong machine is noticed |
| New key | Admin, Nodes, the node, "Change key". Not while a server is moving |
| New key, when the key comes from `IMPERIUM_GAMES_TOKEN` | the panel can't replace it and says so. Write the key to `/etc/imperium/games.token`, set `token_file` in `games.toml` and restart the daemon. The panel then replaces it by itself |
| New certificate | `imperiumd games renew-certificate`, then restart the daemon. The panel takes it by itself and tells the admins |
| Lost certificate | restart the daemon, it makes a new one. A full admin compares the fingerprint and accepts it on the node's page |
| Installed again | make a new add-node command on the node's page. It replaces the key and the certificate |

`imperiumd games fingerprint` prints the fingerprint on the machine. It has to be
the one on the node's page.

A reverse proxy that speaks https itself can't stand between the panel and a
paired node. One that passes TCP through can. A node that was reached over https
through a proxy with a public certificate keeps working like that.

## Who can do what

| Attacker | Before | Now |
| --- | --- | --- |
| Listens between panel and node | reads the key and owns the node | sees addresses, sizes and times |
| Changes traffic to a paired node | owns the node | can cut the connection. The panel says that something else answered |
| Listens while a node pairs over http | reads the token and the key | sees the certificate, the address and hashes |
| Listens during a Wings takeover over http | reads the token, the key and server settings | sees the certificate, hashes and server settings |
| Changes traffic while a node pairs, with an untouched command | pairs a machine of their own | can stop the pairing. Without the token no HMAC fits |
| Sends a recorded call again | has the key from it anyway | refused, the nonce is known. A recorded pairing is refused because the token is spent |
| Answers in place of an http panel | lets themselves into SFTP | refused, the answer is not signed |
| Pretends that the other side is old, before the first valid proof | - | works for a node that never proved that it can encrypt. See below |
| Blocks TLS to a node that has proved it | reads the key over http | cuts the node off. The panel sends nothing and says why |
| Pretends that after the first encrypted contact | - | refused by both sides |
| Has the node key and changes traffic to a paired node | owns the node already | can't replace the pinned certificate. Only an admin who accepts it without comparing lets them in |
| Opens many connections and says nothing | keeps the panel out | loses their own oldest connections |
| Read the key earlier and changes traffic while the node moves over | owns the node already | can show a certificate of their own. Compare the fingerprint, or pair again |
| Changes the page with the add-node command | owns the node | owns the node. See below |
| Has the panel or its database and `APP_KEY` | owns every node | owns every node |

### What this does not solve

- **A panel that people open over http.** Whoever changes that page can change the
  add-node command, which runs as root, or take the admin's session. No pairing can
  repair that. The panel says so next to the command. Use https for the panel, or
  open it over an SSH tunnel to pair nodes.
- **The first contact with a node that was paired by an older version.** It is as
  safe as the key it had. After the move, the key is new, unless the node gets it from
  its environment. The node page says so then.
- **An older node that is held back from the start.** Whoever answers in place of
  `/api/identity` with "not found" keeps a node on http that never proved anything.
  The page and a notification say that something may be in between.
- **Someone with root on the node, or its certificate key.** They can sign a new
  certificate as well. Install the machine again and pair it with a new command.
- **What a node reports to an http panel** can be read on the way, though not
  changed. That includes the last console lines of a crash, which can hold anything a
  game printed.
