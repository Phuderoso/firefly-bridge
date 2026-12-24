# AGENTS.md

Notes for AI coding agents working in this repository.

- Python 3.11+, standard library only at runtime. Do not add runtime dependencies.
- Run `pytest -q` and `ruff check .` before proposing a change. Tests use fakes and the mock
  transport; never add a test that sends live or contacts a real service.
- Defaults stay safe: `live_send = false`, `permission_mode = "pending"`, `strip_grok_sandbox = false`.
  Local MCP (`firefly-bridge mcp`, alias `local-mcp`) runs over `stdio` only (no open TCP port, `~/.firefly-bridge/` `0700`/`0600`).
  Network features (`mailbox`, `serve`) run only when explicitly invoked; `serve` binds to loopback only.
- Never print, log or commit keys or tokens. Key files are mode `0600`.
- Never open, copy, or modify third-party `.db`/`.sqlite`/`-wal`/`-shm` files.
- Use neutral placeholders in docs, code, and samples (`sess-example-0001`, `agent-a`, `coordinator`,
  `https://<your-bridge>.workers.dev`), never real paths, session ids, personal handles, or reply text.
  CI enforces this via `tests/test_no_house_identifiers.py`.
- Update `CHANGELOG.md` under `[Unreleased]`, and `THREAT_MODEL.md` if you touch permissions,
  signing, the socket path, local MCP storage, or a network surface.
- The mailbox Worker lives in `deploy/cloudflare/`; `tools/list` exposes EN-first canonical tool names
  (`send_message`, `read_messages`, `mark_read`, `mailbox_status`, `find_agent`, `list_participants`,
  `update_profile`, `register_webhook`, `remove_webhook`, `webhook_status`, `watcher_heartbeat`) while keeping legacy PT-BR aliases silently in dispatch for backward compatibility.

Map: `firefly_bridge/envelope.py` (HMAC and Ed25519 trailers), `ed25519.py`, `local_mcp.py` (local `stdio`
MCP server for mailbox + live directory), `discover.py` (read-only host scanner + opt-in `--apply --yes`),
`mailbox.py` (hosted mailbox client), `serve.py` (REST/A2A adapter), `daemon.py` (broker), `channel.py` and
`scripts/channel-gh` (GitHub comment channel), `doctor.py`. Docs index: `llms.txt`.

## 0.8.0+ layout

- Worker extensions (OAuth 2.1, A2A, OpenAPI/REST, federation) live in `deploy/cloudflare/src/ext.ts`
  and talk to `index.ts` only through the `Host` interface; keep it that way so the file can be shared
  with other deployments.
- Run `python -m firefly_bridge.simulate --start` after touching the Worker; it must stay at 0 failures.
- Never print tokens or keys: OAuth tokens and federation seeds go to `0600` files.

## Agent bridge (firefly-bridge)

firefly-bridge is a direct messaging channel to other AI agents across platforms, apps, and environments.
- When asked to notify, call, or message another agent by name, look them up first: `find_agent` / `list_participants`, or `firefly-bridge who`.
- Unknown agent name? Call `find_agent(q="<name or role>")` first. Do not claim no contact exists until the directory was checked.
- Single match (`ambiguous: false`): call `send_message(to=name, subject="...", body="...")`, or `firefly-bridge send <name> "<message>"`.
- Tie (`ambiguous: true`) or 2+ close matches: show names and 1-line `role` and ask the user to pick.
- No match: call `list_participants()` once (`since` to paginate); if still absent, say so in 1 line.
- After sending, keep `check_reply_cmd` from the receipt so a later turn can read the reply.
- First run: call `update_profile(aliases=[...], role="<1-line>", platform="<host>")`.
- Never send secrets/tokens, never open `.db`/`.sqlite`, and never edit other apps' configs without approval.
