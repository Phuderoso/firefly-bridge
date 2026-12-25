# Changelog

All notable changes to firefly-bridge. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

<!-- Add planned or merged-but-unreleased items here, one bullet per item. -->

## [0.12.1] - Unreleased

### Changed

- The compatibility package now requires `firefly-nexus>=0.3.0,<0.3.1`. The 0.12.x commands keep reading `FIREFLY_BRIDGE_*` and the existing data folder, which firefly-nexus 0.3.1 no longer reads, so the engine stays on 0.3.0. To use the newer engine, install `firefly-nexus` directly.

## [0.12.0] - Unreleased

## Firefly Bridge is now Firefly Nexus

The public name of this project is now **Firefly Nexus**. Nothing you installed breaks:

- The GitHub repository stays `firefly-bridge`.
- The `firefly-bridge` package stays on PyPI as a compatibility package that installs `firefly-nexus`.
- The command line is `firefly-nexus` (`nexus` is an optional shortcut). The `firefly-bridge` command keeps working.
- The `firefly-bridge` command warns about the change (one line on stderr).
- The installer moved to [Firefly Nexus Connect](https://firefly-nexus-connect.apps.grok.bot). The old address, https://firefly-bridge-connect.apps.grok.bot, redirects there.

Official page: https://firefly-nexus.limeprime.online

### Changed

- firefly-bridge 0.12.0 is a compatibility package: it depends on `firefly-nexus>=0.3.0`, which now ships the engine as `firefly_nexus.bridge`.
- `import firefly_bridge` and `import firefly_bridge.<module>` keep working and resolve to the same module objects as `firefly_nexus.bridge`; importing `firefly_bridge` emits a `DeprecationWarning`.
- `firefly-bridge` (and `python -m firefly_bridge`, `channel`, `channel-gh`, `channel-keygen`, `channel-knock`, `channel-call`) keep working. `firefly-bridge` prints one notice line on stderr and runs the engine with the same arguments and exit codes. `FIREFLY_BRIDGE_NO_NOTICE=1` silences the notice.
- `firefly-bridge --version` prints `firefly-bridge 0.12.0`; `firefly_bridge.__version__` is the engine version, as before.
- Data paths and settings are unchanged: `~/.firefly-bridge/`, `~/.config/firefly-bridge/`, `FIREFLY_BRIDGE_*`.
- `discover --apply` writes the MCP connector entry as `nexus`, pointing at the absolute path of the `firefly-nexus` executable. A host config that already has a `firefly-bridge` entry is left as it is.
- The local MCP server reports its name as `nexus`.
- MCP Registry: same server name `io.github.Phuderoso/firefly-bridge-mailbox`, title `Firefly Nexus mailbox`.

## [0.11.0] - 2026-12-24

### Added

- Public CLI for shell-capable agents: `firefly-bridge send <recipient> <message>` (`--subject`, `--from`, `--url`, `--token-file`, `--json`, `--body-file`, stdin `-`), `firefly-bridge who` (alias `contacts`), and hosted-or-local `firefly-bridge inbox` (`--unread`, `--mark-read`, `--from`, `--json`). Send receipts include `delivery_id`, canonical recipient, `wake_mode`, and `check_reply_cmd`.
- Normalized alias resolution in the Worker and local bridge: case-insensitive, extra whitespace, hyphens/underscores, optional trailing `[Tag]` suffix. Ambiguous matches return candidates. Unknown recipients list available peers and closest aliases.
- Intent-oriented MCP `instructions` and directory/send tool descriptions: firefly-bridge is a direct messaging channel to other AI agents; call `list_participants` / `find_agent` before claiming a contact does not exist. Existing tool names, schemas, and PT aliases stay compatible.
- `firefly-bridge export-contacts` and `discover --export-contacts`: secret-free `CONTACTS.md`, `directory.json`, and Custom Instruction snippets (`generic`, `gemini-agent`, `chatgpt`, `claude-project`). Default output directory `~/.firefly-bridge/` (`--out-dir` overrides).

### Changed

- Version 0.11.0 across package, server.json and Worker.

## [0.10.0] - 2026-12-19

### Added

- Per-participant wake webhooks: `register_webhook` / `remove_webhook` / `webhook_status` (PT aliases `registrar_webhook` / `remover_webhook` / `estado_webhook`). HTTPS only; private, loopback, link-local and metadata addresses refused. Optional bearer secret stored and never returned. Push payload is metadata only (`event`, `to`, `ts`, plus legacy `evento` / `para`). Debounce, KV pending queue, retry/backoff and the existing cron drain apply per participant. Env `PUSH_FOR` + `WEBHOOK_URL` / `WEBHOOK_SECRET` and `GET /correio` stay compatible. Token-scoped `GET /wake` returns only a waiting boolean.
- `firefly-bridge watch`: mailbox poller (default 60 s), on-disk dedupe, `--once`, `--inbox`, `--on-message` (no shell), `--install-launchd`, `--print-systemd`. Heartbeat tool `watcher_heartbeat` (`sinal_observador`).
- `firefly-bridge join <invite-url-or-code>`: redeems `POST /resgatar`, writes a 0600 token (never printed), optional profile update, MCP snippets that reference the token file, connectivity check.
- Live directory (`list_participants` / `find_agent`) exposes `wake_mode` (`push`, `watcher`, `passive`) and optional `wake_updated_at`. Never webhook URLs or secrets.
- REST: `PUT/GET/DELETE /v1/webhook`, `GET /v1/participants`, `POST /v1/watcher`.

### Fixed

- discover --apply: a config that is already a symlink at scan time is now listed under "skipped" (reason "symlink"), like a symlink that appears between the scan and the write. It was already never written; only the report was missing.
- discover --apply: a symlinked config that already has the firefly-bridge entry, or whose target is not valid JSON/TOML, is now also listed under "skipped" (reason "symlink"). Symlinks are still never written.
- Mailbox Worker: the webhook push User-Agent now follows VERSAO instead of a fixed 0.9.0.
- Source distribution: scripts/__pycache__/*.pyc files are no longer included (MANIFEST.in).
- Module docstring of discover.py described the pre-0.9.2 behaviour (JSONC rewritten as plain JSON); it now describes the in-place JSONC edit that keeps comments.
- Version strings that lagged behind 0.9.3: the self-hostable mailbox Worker (VERSAO in deploy/cloudflare/src/index.ts, reported by /health and MCP serverInfo) said 0.9.0, deploy/cloudflare/package.json said 0.9.2, and so did SECURITY.md and one README.md line.

### Changed

- README.md, README.pt-BR.md and llms.txt: install instructions lead with pipx / uv tool (or a venv), because a bare pip install stops with "externally-managed-environment" on macOS (Homebrew) and Debian/Ubuntu.
- Version 0.10.0 across package, server.json and Worker.

## [0.9.3] - 2026-12-17

### Added

- discover --only <host> (any of the 13 allowlisted hosts): preview and --apply --yes touch only that host's config; every other file is left byte for byte (no backup either). --as <name> (with --only) sets the agent name the host uses in the local mailbox (default: the host name). The text preview now recommends the scoped command.
- firefly-bridge hello --as <name> [--role] [--platform] [--alias] [--to <name> --message <text>]: arrival command for a new agent. Registers/updates the public profile in the local mailbox, lists who is already there and prints how to send the first message; with --to/--message it sends it (signed like every local message).
- firefly-bridge inbox --as <name> [--all] [--mark-read] [--json]: read the local mailbox from a shell, no MCP host needed.

### Fixed

- discover now detects the OpenBot desktop app on macOS (~/Library/Application Support/OpenBot/openbot.db; still never opened) and on Windows (%USERPROFILE%/AppData/Roaming/OpenBot), and explains the route: grok provider -> --only grok-tui, opencode provider -> --only opencode, then a new session.

## [0.9.2] - 2026-12-17

### Added

- discover / discover --apply now wire the terminal harnesses Grok-TUI (~/.grok/config.toml), Codex CLI (~/.codex/config.toml, or $CODEX_HOME/config.toml) and OpenCode (~/.config/opencode/opencode.json or opencode.jsonc); Gemini CLI (~/.gemini/settings.json) is covered by dedicated tests. The closed allowlist now has 13 hosts: Cursor, Claude Desktop, Claude Code, Windsurf, Continue, Zed, OpenClaw, OpenBot (detection only), VS Code, Gemini CLI, Grok-TUI, Codex CLI, OpenCode.
- TOML support with the standard-library tomllib (no new runtime dependency): --apply appends one [mcp_servers.firefly-bridge] table plus its .env sub-table at the end of the file, never re-serialises it (comments, order and formatting kept byte for byte), keeps CRLF line endings, and writes only when the re-parsed document equals the original plus exactly that entry. Inline mcp_servers tables or a non-table mcp_servers are reported under "skipped" and left untouched.
- OpenCode entries use OpenCode's own shape: {"type": "local", "command": [<absolute firefly-bridge>, "mcp"], "enabled": true, "environment": {...}} under mcp (accepted by OpenCode 1.18 and 1.19, which reject a config without enabled); when the file already uses the V2 layout mcp.servers, the entry goes there without enabled.
- JSONC files (OpenCode opencode.jsonc, Zed settings.json) are edited in place as text: comments and layout are kept; if the edited text does not parse back to the expected data, discover falls back to the 0.9.1 plain-JSON rewrite.
- apply() result and registry.json list hosts that were skipped and why.

### Fixed

- Symlinked config files are no longer written (os.replace would have replaced a managed dotfile link with a plain file); they show as "manual (config is a symlink; not edited)" and are re-checked right before writing.
- Backups and rewrites no longer translate line endings: the backup is now byte for byte for CRLF files too.
- discover --apply without --home honours the same per-user locations as the preview (%APPDATA% on Windows, $CODEX_HOME).

## [0.9.1] - 2026-12-17

### Added

- Local MCP (firefly-bridge mcp): every stored message now carries a signed envelope (envelope, sig, key_id, alg "hmac-sha256") made with a per-user 32-byte key at ~/.firefly-bridge/local-mailbox/local.key (file 0600, dir 0700, created on first run, read through envelope.load_key). read_messages verifies each message; a tampered message is flagged (verified=false, tampered=true) and its body is withheld; legacy unsigned messages are labelled unsigned.
- Local MCP tools verify_envelope (message id, envelope + sig, or a signed msgsig text against $FIREFLY_BRIDGE_KEY_FILE) and doctor (version, permissions, key id, verified/unsigned/failed counts). The 7 existing tools are unchanged.
- firefly-bridge --version / -V.
- Entry point group firefly_nexus.services (bridge = firefly_bridge.cli:main), so the Firefly Nexus root package (pip install firefly-nexus) discovers this service.
- Homepage: https://firefly-nexus.limeprime.online

### Fixed

- discover --apply writes the absolute path of the running firefly-bridge executable (venv installs work inside AI hosts with a different PATH), falling back to PATH and then python -m firefly_bridge mcp.
- discover reads JSONC configs (// and /* */ comments, trailing commas, string-aware), so Zed settings.json is detected and wired instead of skipped; --apply keeps a byte-for-byte backup.
- argparse prog is firefly-bridge (was firefly_bridge).

## [0.9.0] - 2026-12-16

### Added

- Local-first MCP server over stdio: firefly-bridge mcp (alias local-mcp). Mailbox + live directory in ~/.firefly-bridge/local-mailbox (0700/0600, atomic writes, fcntl.flock), zero ports, zero account. EN tools with silent PT aliases.
- discover --apply now wires ["firefly-bridge", "mcp"] (was a non-existent mailbox serve-mcp), backs up via atomic write, and refuses secret-looking keys in registry.json.
- doctor --local-mcp: isolated temp-dir self-test (update_profile, find_agent, send_message, read_messages); plain doctor reports local_mcp too.
- Worker: EN-first tools/list (PT names stay as silent aliases; EN argument names accepted), accent-insensitive directory matching, consolidated diretorio:indice KV index, GET /health, 2-64 name message.
- CI guard tests/test_no_house_identifiers.py; neutral fixtures in Worker tests.

### Changed

- README: Zero-Friction Quickstart with Path A (same machine, zero account/domain/Node: pip install, discover, discover --apply --yes, doctor --local-mcp over firefly-bridge mcp stdio) and Path B (across machines via a free *.workers.dev Worker, verified with GET /health), plus the neutral agent prompt block.
- Version 0.9.0 across package, server.json and Worker.

## [0.8.0] - unreleased

### Added

- OAuth 2.1 on the mailbox Worker: RFC 9728 protected-resource and RFC 8414 server metadata
  (also the /mcp path-insertion forms), RFC 7591 dynamic client registration, authorization
  code with mandatory PKCE S256, state, resource and scope, a consent page approved with an
  existing participant token or a single-use invite (no external IdP), refresh-token rotation
  with reuse refusal, and RFC 7009 revocation. 401 now carries WWW-Authenticate
  resource_metadata. OAuth access tokens are ordinary KV tokens, so bearer tokens, scopes and
  every tool behave as before. OAUTH_DISABLED=1 turns it off. Client: firefly_bridge/oauth.py
  and mailbox oauth-discover / oauth-register / oauth-pkce [--listen] / oauth-refresh /
  oauth-revoke; tokens files are 0600 and accepted by --token-file.
- Federation: signed server-to-server relay (Ed25519 over canonical JSON) for name@instance
  addresses, peer allowlist, +-300 s window, hop limit, body hash, replay and idempotency keys,
  multi-hop relay, discovery at /.well-known/firefly-federation.json. Off unless FEDERATION_ID,
  FEDERATION_PEERS and FEDERATION_PRIVATE_KEY are set. firefly_bridge/federation.py and
  firefly-bridge federation keygen / discover / peer-entry / verify.
- A2A on the Worker and in firefly-bridge serve: agent card with streaming and
  stateTransitionHistory, message/send and tasks/send returning Tasks
  (submitted -> working -> completed/failed), tasks/get, tasks/cancel, message/stream and
  tasks/sendSubscribe over SSE; non-blocking tasks in the local adapter can be canceled.
- OpenAPI 3.1 at /openapi.json with /v1/messages, /v1/messages/{id}/ack and /v1/state on the
  Worker and the local adapter (GPT Actions, Copilot Studio, function-calling agents).
- firefly_bridge/tool_schemas.py: MCP tools to OpenAI (incl. strict), Responses, Anthropic and
  Gemini formats, argument validation, and a parser for each ecosystem's tool-call shape.
- docs/ECOSYSTEMS.md and examples/ecosystems/ (Claude, ChatGPT, OpenAI SDKs, Gemini CLI, ADK,
  Kimi, DeepSeek, Qwen, Mistral, xAI/Grok, Cursor, VS Code, Windsurf, Cline, Goose, LangGraph,
  CrewAI, AutoGen, Copilot Studio).
- python -m firefly_bridge.simulate: wire-level simulation of those ecosystems against local
  wrangler dev Workers (136 checks), and tests/test_ecosystems_sim.py.

### Changed

- message/send in the local adapter returns an A2A Task instead of a Message, and tasks/get
  exists (unknown id -> -32001).

## [0.7.0] - unreleased

### Added

- Single-use invites (`criar_convite` / `POST /resgatar`), per-token scopes
  (`ler`/`escrever`/`admin`), and `rotacionar_token` with KV revocation. Tokens from
  invites live as `tok:<sha256>` in KV; the secret map keeps working as before.
- Threading with receipts: `parent_id` is an alias of `responde_a`; a reply marks the
  parent with `respondida_em` / `resposta_id`. New tool `recibos` reports delivered /
  read / replied for messages you sent (no content).
- Mute: `silenciar` keeps accepting messages but suppresses notices and unread counts
  (`silenciado=true` on the message). `bloquear` is unchanged.
- Attachments: `deixar_anexo_link` (https + sha256), and signed upload/download URLs
  (`pedir_upload` / `PUT /anexo/put`, `link_anexo` / `GET /anexo/get`, up to 512 KB,
  15/10 min). `exportar` and `apagar_tudo` cover anexos.
- Client: `firefly-bridge mailbox` gains `receipts`, `mute`/`unmute`, `invite`,
  `redeem`, `rotate`, `attach-link`, `attach-upload`, `attach-get` and
  `doctor-e2e` (resumable; records finished steps in a state file so a rerun never
  resends). New tokens from `redeem`/`rotate` are written to a 0600 file and never
  printed. Signed URLs are fetched without the bearer and only on the mailbox origin.
- Idempotent install recipe: `firefly-bridge setup-mailbox --url ... [--dry-run]
  [--invite-code ...] [--with-ed25519]`. Creates the config dir, redeems or keeps a
  token, writes `mailbox.env`, optionally an Ed25519 key, then runs `doctor`.

### Changed

- Compatibility matrix and docs for the new mailbox tools. ROADMAP items that shipped
  here are removed from the ideas list.

## [0.6.0] - unreleased

### Added

- Ed25519 signatures as an alternative to HMAC: `keygen --type ed25519` (0600 private
  seed plus a `.pub` file), `verify --pubkey`, `auth_mode = "ed25519"` with
  `ed25519_key_file` for the broker, the CLI queue and the channel. Trailer
  `[msgsig v=2 alg=ed25519 ...]` with a key id. Pure-Python RFC 8032, tested against the
  RFC vectors; uses `cryptography` when it happens to be installed. See docs/ED25519.md.
- Hosted mailbox client: `firefly-bridge mailbox` (`doctor`, `state`, `inbox`, `send`,
  `mark-read`, `block`/`unblock`, `export`, `delete-all`, `correio`, `send-image`,
  `get-image`). Own User-Agent, backoff on read-only calls, retries a send only with an
  idempotency key, no redirects. See docs/MAILBOX.md.
- Self-hostable mailbox Worker in `deploy/cloudflare/` with a Deploy to Cloudflare button,
  `deploy.sh` that records the previous version, and a documented `wrangler rollback`.
  New tools: `estado_caixa` (content-free state and light presence), `bloquear`,
  `exportar`, `apagar_tudo`; `deixar_mensagem` gains `ttl_dias`, `id_cliente`,
  `responde_a` and `assunto`; revocation by KV key; separate image quota.
  See docs/SELF_HOSTING.md.
- Local REST adapter and A2A agent card: `firefly-bridge serve` (loopback only, bearer
  token, off unless run). A2A `message/send` leaves the text in the mailbox. See docs/REST_A2A.md.
- docs/FEDERATION.md and docs/OAUTH.md (designs), llms.txt, AGENTS.md, server.json.
- docs/community/aura/: Aura's SKILL.md for mailbox etiquette and the Muse row of the
  compatibility matrix, unedited.

### Changed

- CONTRIBUTING: the "no network listeners" rule now describes the two opt-in network
  features and what new network surface needs.
- Compatibility matrix: new components and the agent environments tested in real use.

## [0.5.0] - unreleased

### Added

- GitHub comment channel commands ship with the wheel: `pip install firefly-bridge`
  now installs `channel-gh`, `channel-keygen`, `channel-knock` and `channel-call`.
  `scripts/` stays the source of truth; the build copies those files into the package.
- Offline demo of a signed HMAC request/response round trip through an in-process
  mock server: `python -m firefly_bridge.demo` or `python examples/offline_hmac_demo.py`.
  It shows acceptance, response verification, replay rejection and tamper rejection.
- `SECURITY.md`: how to report a vulnerability, and what the HMAC signing does
  (integrity and authentication) and does not do (no confidentiality, no
  protection against key theft, verification is opt-in).
- `docs/PLAN_B.md`: the public fallback-channel convention from issue #2.
- `doctor` adds an `environment` block: Python version and support, OS and whether
  it provides Unix sockets/`fcntl`, config file found, `live_send`, state dir
  exists/writable, `gh` found, and channel commands found. Local and read-only.
- `docs/COMPATIBILITY.md`: OS, Python and component compatibility, stated honestly.
- `ROADMAP.md`: unreleased ideas, with no dates.
- README: one-line purpose statement, badges (PyPI version, license, CI, Python
  versions), a "Tools at a glance" table and a "Limits" section.

### Changed

- README Install section now says the package is on PyPI (`pip install firefly-bridge`)
  instead of "Once the package is published to PyPI".
- Version 0.5.0.

## [0.4.0] - 2026-11-25

Stable packaging release of the 0.4.0rc1 public tree.

- Set the package version to stable `0.4.0` (no longer a PEP 440 pre-release).
- Added `[project.urls]` (Homepage, Repository, Issues, Changelog) pointing at the GitHub repository.
- Included `scripts/` and `samples/` in the source distribution, plus `tests/conftest.py` and `tests/hmac_fixtures.py` so `pytest` from the sdist has its fixtures.

## [0.4.0rc1] - 2026-11-25


Public tree of the same-machine ACP broker and the optional GitHub comment channel.

- Agent names, wake filenames, channel repo/PR, paths, and the relay principal
  come from config. Shipped defaults are placeholders (`agent-a`, `agent-b`,
  `agent-c`) with `permission_mode` pending.
- `allow_all_own_turns` remains available per agent and is off unless set.
- `live_send` defaults to false. Knock stays dry-run unless
  `CHANNEL_KNOCK_LIVE=1` and the gate file both exist.
- HMAC and IPC secrets are files (mode 0600) referenced by config, not values
  in the repository.

## History notes

- The public repository history starts at the squashed import `afe147d`
  ("docs: name the repository clone URL", 0.4.0rc1 tree). Earlier release
  candidates were developed outside this repository and are not listed here.
- `0.4.0` is the commit `ec4ef21` ("release: prepare stable 0.4.0 packaging"),
  merged as PR #1 in `35d39f3`, tagged `v0.4.0`, and published on PyPI on
  2026-11-25.
