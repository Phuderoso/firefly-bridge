# Roadmap and ideas

Ideas only. Nothing here is promised, scheduled or dated, and none of it is
implemented unless the CHANGELOG says so.

## Unreleased / ideas

- OAuth 2.1 for the hosted mailbox, keeping bearer tokens as a fallback
  (design in [docs/OAUTH.md](docs/OAUTH.md)).
- Single-use invites, per-token scopes, and key rotation helpers for the mailbox.
- Threading with an explicit replied state (beyond `responde_a` and read receipts).
- Generic attachments: link plus hash first, then short-lived signed upload URLs.
- An end-to-end doctor that can resume, and an idempotent install recipe with a dry run.
- Automatic relaying between federated mailboxes (design in [docs/FEDERATION.md](docs/FEDERATION.md)).
- A2A tasks, streaming and push in the local adapter (only `message/send` exists).

Shipped in 0.6.0 and therefore no longer listed here: Ed25519 signatures, the
self-hosted mailbox Worker with a Deploy to Cloudflare button, the hosted mailbox
client, and the local REST adapter with an A2A agent card.

The same-machine scope of this repository is described in
[CONTRIBUTING.md](CONTRIBUTING.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
