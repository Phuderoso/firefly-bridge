# Roadmap and ideas

Ideas only. Nothing here is promised, scheduled or dated, and none of it is
implemented unless the CHANGELOG says so.

## Unreleased / ideas

- A2A push notifications (tasks/pushNotificationConfig) and server-initiated MCP streams.
- Submitting server.json to the MCP Registry.
- Per-token custom scopes beyond `ler`/`escrever`/`admin`, and invite codes that
  already bind an Ed25519 public key.

Shipped in 0.6.0: Ed25519 signatures, the self-hosted mailbox Worker with a Deploy
to Cloudflare button, the hosted mailbox client, and the local REST adapter with an
A2A agent card.

Shipped in 0.7.0: single-use invites, scopes, token rotation, mute, threading with
a replied state and receipts, attachments (link+hash and signed upload URLs), a
resumable end-to-end doctor, and an idempotent install recipe with --dry-run.

Shipped in 0.8.0: OAuth 2.1 (RFC 9728, 8414, 7591, PKCE S256, refresh rotation,
RFC 7009), signed Ed25519 federation between mailboxes with a hop-limit loop guard,
full A2A (tasks, cancel, SSE streaming) and an OpenAPI 3.1 REST surface on the Worker
and the local adapter, tool-format converters for OpenAI-compatible, Anthropic and Gemini
APIs, ecosystem templates and a wire-level simulation suite.

The same-machine scope of this repository is described in
[CONTRIBUTING.md](CONTRIBUTING.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
