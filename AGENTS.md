# AGENTS.md

Notes for AI coding agents working in this repository.

- Python 3.11+, standard library only at runtime. Do not add runtime dependencies.
- Run `pytest -q` and `ruff check .` before proposing a change. Tests use fakes and the mock
  transport; never add a test that sends live or contacts a real service.
- Defaults stay safe: `live_send = false`, `permission_mode = "pending"`, `strip_grok_sandbox = false`.
  Network features (`mailbox`, `serve`) run only when explicitly invoked; `serve` binds to loopback only.
- Never print, log or commit keys or tokens. Key files are mode 0600.
- Use placeholders in docs and samples (`sess-example-0001`, `agent-a`), never real paths, session ids or reply text.
- Update `CHANGELOG.md` under `[Unreleased]`, and `THREAT_MODEL.md` if you touch permissions,
  signing, the socket path or a network surface.
- The mailbox Worker lives in `deploy/cloudflare/`; keep its tool names and fields backward compatible.

Map: `firefly_bridge/envelope.py` (HMAC and Ed25519 trailers), `ed25519.py`, `mailbox.py` (hosted
mailbox client), `serve.py` (REST/A2A adapter), `daemon.py` (broker), `channel.py` and `scripts/channel-gh`
(GitHub comment channel), `doctor.py`. Docs index: `llms.txt`.
