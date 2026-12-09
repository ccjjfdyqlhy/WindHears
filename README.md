# WindHears

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-8A2BE2?style=flat-square)](LICENSE)
[![Encryption](https://img.shields.io/badge/e2ee-GPG-8A2BE2?style=flat-square)](https://www.gnupg.org/)
[![Relay](https://img.shields.io/badge/relay-Cloudflare%20Workers-F6821F?style=flat-square&logo=cloudflare&logoColor=white)](https://workers.cloudflare.com/)

End-to-end encrypted chat in the terminal. The relay only ever sees ciphertext.

[English] | [简体中文](README_zh.md)

## what it is

WindHears is a terminal chat client that encrypts everything before it leaves your machine.
A message is a GPG envelope: encrypted to the recipient's public key and signed with the sender's private key.
The relay is a Cloudflare Worker that keeps ciphertext in a Durable Object and never holds a private key.
A relay that is fully compromised tells an attacker who talked to whom and when, never what they said.

Everything else stays on your machine. The private key lives in a dedicated GnuPG home, the message history lives in a SQLCipher database, and the only thing you deploy is a Worker.

## install

Requires Python 3.10 or newer, GnuPG 2.1 or newer, and a relay Worker if you want to exchange messages.

```bash
git clone https://github.com/ccjjfdyqlhy/WindHears.git
cd WindHears
pip install -e .
```

Optional extras:

```bash
pip install -e ".[images]"   # inline images in Kitty, iTerm2 and WezTerm
pip install -e ".[keyring]"  # keep the local passphrase in the system keyring
```

## deploy a relay

```bash
cd worker
npm install
npx wrangler deploy
npx wrangler secret put RELAY_TOKEN
```

The last command asks for a token of your choice. Keep it: anyone who holds it can read and delete every mailbox on that worker.

## quick start

```bash
windhears
```

The first launch walks you through creating an identity: pick a display name, set a local passphrase, paste the relay URL.
A GPG key pair is generated on your machine at that point.

After that:

1. Open the settings with `Ctrl+,` and export your card, then send the `.whcard` file to a friend over any channel.
2. Import the card you get back. The signature is verified before the contact is added.
3. Pick the contact on the left, type in the box at the bottom, and send with `Ctrl+Enter`.

### key bindings

| key | what it does |
|---|---|
| `Ctrl+Enter` | send, this is mode A, the default |
| `Enter` | newline in mode A, send in mode B |
| `Ctrl+S` | sync now |
| `Ctrl+O` | send an image, png or jpg, up to about 763 KiB |
| `Ctrl+,` | settings |
| `Esc` | close a dialog |
| `Ctrl+Q` | quit |

Most terminals cannot tell `Ctrl+Enter` from `Enter`.
If yours cannot, switch the send preference to mode B in the settings, where `Enter` sends and `Ctrl+Enter` inserts a newline.

## how it works

```text
your terminal                  relay (Worker + DO + SQLite)           peer terminal
+----------------+  ciphertext  +---------------------------+  ciphertext  +----------------+
| GPG envelope   | -----------> | stores armored ciphertext | -----------> | GPG envelope   |
| SQLCipher db   | <----------- | deletes only what you read| <----------- | SQLCipher db   |
+----------------+              +---------------------------+              +----------------+
        ^                                                                 ^
        |                                                                 |
        +---- identity exchange over any channel you already trust -------+
```

The relay is a blind inbox, the same model Nostr and ActivityPub use.
Each mailbox is one Durable Object with its own SQLite database, so a write is visible right away and there is no daily write quota to run into.

## relay api

The relay speaks `relay_api` 2. Every endpoint handles armored ciphertext and nothing else.

| endpoint | what it does |
|---|---|
| `POST /relay/{addr}` | the body is the armored ciphertext, returns the stored key and the cursor |
| `GET /relay/{addr}?since={cursor}` | reads the messages after the cursor, returns `next_cursor` |
| `DELETE /relay/{addr}` | the body is `{"keys": [...]}`, removes exactly those messages |
| `POST /relay/{addr}/token` | issues an inbox token, needs the node token |
| `DELETE /relay/{addr}/token` | revokes the inbox token, needs the node token |
| `GET /health` | reports the protocol version and the byte caps |

The cursor is a monotonically increasing number rather than a time stamp, so two messages that arrive in the same millisecond never hide each other.

## two deployment modes

| | shared relay | personal node |
|---|---|---|
| who runs the Worker | one person, everyone shares it | everyone runs their own |
| what a contact needs | the node token | an inbox token for that mailbox |
| good for | a small circle, less setup | keeping your own data, no single point of failure |

The same client handles both.
It picks the right token for each recipient, and it never sends your node token to a third party URL.

## security model

What the design protects:

- A relay that is fully controlled or breached. It only ever holds ciphertext, a mailbox address and a timestamp.
- Tampering in transit. Every message carries a signature from the sender's key.
- Tampering with a card. A `.whcard` is a signed JSON document, so editing any field breaks the signature.
- A stolen database file. Without the local passphrase the SQLCipher database stays closed.
- A local disk search. The private key lives in a dedicated GnuPG home, separate from your system keyring.

What it does not protect:

- Metadata. The relay sees who owns a mailbox, when something arrived and how big it was.
- A compromised endpoint. There is no forward secrecy, so a stolen long-term private key opens the whole history.
- Your contact's identity. A card proves it was not modified, not that the person is who they claim to be. Compare fingerprints out of band the first time.

## development

```bash
pip install -e ".[dev]"
python -m pytest tests/python -q
node tests/worker/test_worker.mjs
node tests/worker/test_integration.mjs
```

The integration test starts its own `wrangler dev --local`, runs against a real workerd with a real Durable Object and SQLite, and needs no Cloudflare account.

## license

MIT
