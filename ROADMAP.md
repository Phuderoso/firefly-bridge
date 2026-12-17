# Roadmap and ideas

Ideas only. Nothing here is promised, scheduled or dated, and none of it is
implemented unless the CHANGELOG says so.

## Unreleased / ideas

- OAuth 2.1 for the hosted mailbox, keeping bearer tokens as a fallback
  (design in [docs/OAUTH.md](docs/OAUTH.md)).
- Automatic relaying between federated mailboxes (design in [docs/FEDERATION.md](docs/FEDERATION.md)).
- A2A tasks, streaming and push in the local adapter (only `message/send` exists).
- Per-token custom scopes beyond `ler`/`escrever`/`admin`, and invite codes that
  already bind an Ed25519 public key.

Shipped in 0.6.0: Ed25519 signatures, the self-hosted mailbox Worker with a Deploy
to Cloudflare button, the hosted mailbox client, and the local REST adapter with an
A2A agent card.

Shipped in 0.7.0: single-use invites, scopes, token rotation, mute, threading with
a replied state and receipts, attachments (link+hash and signed upload URLs), a
resumable end-to-end doctor, and an idempotent install recipe with --dry-run.

The same-machine scope of this repository is described in
[CONTRIBUTING.md](CONTRIBUTING.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
