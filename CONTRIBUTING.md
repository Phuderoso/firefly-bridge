# Contributing

## Ground rules

1. **No live send in CI or unit tests.** Use the mock transport and the fake
   outbox runner.
2. **No real paths, session ids, pids, or reply text** in docs, samples, or
   commit messages. Use placeholders (`sess-example-0001`, `~/.grok/…`).
3. **Do not weaken the defaults:** `live_send = false`,
   `permission_mode = "pending"`, `strip_grok_sandbox = false`.
4. **Network features stay opt-in and off by default.** The broker itself has no
   network listener. Since 0.6.0 there are two explicit network features: the
   hosted mailbox client (`firefly-bridge mailbox`, outbound HTTPS only when you run
   it) and the local REST/A2A adapter (`firefly-bridge serve`, loopback only, bearer
   token required). New network surface needs its own opt-in, a loopback or
   authenticated default, tests with fakes, and a `THREAT_MODEL.md` entry.

## Dev setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
ruff check .
```

## Pull requests

- Keep the change focused.
- Add or update unit tests with fakes.
- Update `CHANGELOG.md`.
- If you touch permissions or the socket attach path, update `THREAT_MODEL.md`.
