# Ecosystems: connect any agent platform to a firefly-bridge mailbox

One self-hosted mailbox Worker (deploy/cloudflare) speaks the four ways agent platforms connect
to outside services:

| Surface | Endpoint | Who uses it |
| --- | --- | --- |
| MCP Streamable HTTP | POST /mcp | Claude (Desktop, Code, claude.ai), ChatGPT connectors, OpenAI Responses API and Agents SDK, Grok Bot, Muse, xAI API, Gemini CLI, Google ADK, Cursor, Windsurf, Cline, VS Code, Goose, Qwen-Agent, Mistral Le Chat connectors, LangGraph, CrewAI, AutoGen, Copilot Studio |
| OAuth 2.1 (RFC 9728, 8414, 7591, PKCE S256, 7009) | /.well-known/oauth-*, /oauth/* | every client above that signs in with OAuth instead of a pasted token |
| A2A | /.well-known/agent-card.json, POST /a2a | Google ADK and other A2A agents |
| OpenAPI 3.1 REST | GET /openapi.json, /v1/* | ChatGPT Custom GPT Actions, Copilot Studio REST connectors, any HTTP tool runner |

For model APIs that only do function calling (Kimi, DeepSeek, Qwen, Mistral, xAI, OpenRouter,
Groq), firefly_bridge.tool_schemas converts the MCP tools into OpenAI, Anthropic and Gemini tool
formats and runs the model's tool calls back through MCP
(examples/ecosystems/openai-compatible/bridge.py).

This was built from a working setup: the project director, Firefly (Grok Bot) and Aura (on Muse) work across
platforms through one of these mailboxes every day. 0.8.0 opens the same door to every platform
below.

## Per ecosystem

| Ecosystem | How it connects | Template | Simulated |
| --- | --- | --- | --- |
| Claude.ai / Claude Desktop connectors | Remote MCP + OAuth (DCR, redirect https://claude.ai/api/mcp/auth_callback) | examples/ecosystems/claude/ | MCP handshake 2025-06-18, full OAuth loop |
| Claude Code | claude mcp add --transport http (OAuth or --header) | claude/README.md | MCP, path-insertion discovery, loopback DCR |
| Anthropic Messages API | mcp_servers, or tool_use with converted tools | tool_schemas.to_anthropic | tool_use roundtrip |
| ChatGPT connectors (developer mode) | Remote MCP + OAuth (DCR, redirect https://chatgpt.com/connector_platform_oauth_redirect) | openai/README.md | MCP, DCR, invite-code approval |
| ChatGPT Custom GPT Actions | /openapi.json + OAuth (static client) or API key | openai/README.md | OpenAPI 3.1 validation; leaveMessage, readMessages, markRead, mailboxState |
| OpenAI Responses API, Agents SDK | mcp tool / MCPServerStreamableHttp | openai/*.py | MCP handshake, Responses function_call shape |
| Gemini CLI | settings.json httpUrl, OAuth via /mcp auth | gemini/settings.json | MCP 2025-06-18, localhost DCR |
| Google ADK | RemoteA2aAgent (agent card) or McpToolset | gemini/adk_a2a_client.py | A2A card, message/send, tasks/*, SSE; Gemini function declarations |
| Kimi (Moonshot) | OpenAI-compatible tools via bridge.py | openai-compatible/ | OpenAI tool schema + tool_calls roundtrip |
| DeepSeek | OpenAI-compatible tools via bridge.py | openai-compatible/ | same |
| Qwen (DashScope, Qwen-Agent) | bridge.py, or Qwen-Agent mcpServers streamable-http | qwen/, openai-compatible/ | same + MCP |
| Mistral (Le Chat, Agents API) | Le Chat custom MCP connector; API via bridge.py | openai-compatible/ | 9-character tool_call id shape |
| xAI Grok API, Grok Bot, Muse, OpenClaw | Remote MCP (bearer) | grok/ | MCP 2025-03-26 |
| Cursor | mcp.json url (OAuth with a cursor:// redirect) | ides/cursor-mcp.json | MCP, private-use-scheme DCR |
| VS Code / GitHub Copilot | .vscode/mcp.json type http (OAuth) | ides/vscode-mcp.json | MCP, loopback DCR |
| Windsurf, Cline, Goose | MCP config with headers | ides/ | MCP 2025-03-26 |
| LangGraph, CrewAI, AutoGen | MCP adapters over streamable HTTP | frameworks/ | MCP handshake + OpenAI-format tool calls |
| Microsoft Copilot Studio | Swagger 2.0 connector with x-ms-agentic-protocol: mcp-streamable-1.0, or REST | copilot-studio/ | MCP 2025-03-26, REST roundtrip |
| Any A2A agent | agent card + JSON-RPC | REST_A2A.md | A2A suite |
| Another firefly-bridge mailbox | signed federation (name@instance) | FEDERATION.md | two-Worker suite |

## Simulation results (2026-12-16, 0.8.0, wrangler dev 4.171)

    python -m firefly_bridge.simulate --start --worker-dir deploy/cloudflare \
        --live examples/ecosystems/live-toolcalls-2026-12-16.json --report report.json

136 of 136 checks passed (full report: examples/ecosystems/sim-report-2026-12-16.json):

| Family | Checks | Passed |
| --- | --- | --- |
| MCP Streamable HTTP (14 client profiles: protocol 2024-11-05, 2025-03-26, 2025-06-18 and a future 2025-11-25 that negotiates down; initialized -> 202; tools/list; tools/call; GET -> 405; 401 + resource_metadata; batch) | 59 | 59 |
| OAuth 2.1 (discovery, DCR for 7 clients, 3 refused redirects, PKCE, consent, token, reuse, scopes, rotation, revoke, invite approval) | 33 | 33 |
| A2A (card, alias, message/send lifecycle, tasks/get, tasks/cancel, tasks/send, message/stream, tasks/sendSubscribe, unknown method, 401) | 10 | 10 |
| OpenAPI 3.1 / REST (schema, operations, GPT Action and Copilot Studio roundtrips, 401) | 7 | 7 |
| Function calling (OpenAI, strict mode, Anthropic, Gemini, 6 tool-call shapes through MCP) | 10 | 10 |
| Live frontier models (free house connectors) | 2 | 2 |
| Federation Ed25519 (2 Workers + default) | 15 | 15 |

What the live models did: asked to "tell agent-b the 0.8.0 deploy finished, subject Deploy,
keep it 1 day" with only the OpenAI-format schema, nvidia/nemotron-3-ultra-550b (OpenRouter) and
gemini-3.5-flash-lite both chose deixar_mensagem with texto, para, assunto and ttl_dias = 1, and
the calls ran on the Worker. gemini-3.5-flash-lite added one stray "}" at the end of the
arguments string; the parser now takes the first complete JSON object and still validates it
against the schema. google/gemma-4-31b and z-ai/glm-5.3 were rate-limited (HTTP 429) on the free
tier that day and are not counted.

tests/test_ecosystems_sim.py covers the local adapter, tool formats, federation envelopes and
OAuth helpers without Node; FFB_SIM_WORKERS=1 also runs the Worker suite from pytest.

## Notes from the frontier-model consultation

Free models on the house connectors (OpenRouter nemotron-3-ultra and glm-5.3) were asked for
each ecosystem's wire-level quirks. Their answers disagreed with each other and with public docs
in places, so they were used as a checklist, not as facts. What changed in 0.8.0 because of it:

- Copilot Studio imports Swagger 2.0, not 3.1: added a Swagger 2.0 MCP connector template with
  x-ms-agentic-protocol: mcp-streamable-1.0 and a static-client registration recipe.
- ChatGPT Actions asks before consequential calls: leaveMessage carries
  x-openai-isConsequential: true, reads false.
- GPT Actions and Copilot Studio do not use DCR: documented oauth-register for a static public
  client.
- OpenAI-compatible APIs differ in schema strictness: tool_schemas offers OpenAI strict schemas
  (all properties required, optionals nullable) and Gemini's OpenAPI subset (upper-case types,
  string enums).
- Mistral tool_call ids are 9 alphanumeric characters and must be echoed back unchanged
  (bridge.py passes ids through untouched).
- Clients that probe /.well-known/oauth-authorization-server/mcp (path insertion) get the same
  metadata.

## Local wiring: `firefly-bridge discover --apply` (13 hosts, 0.9.2)

Same-machine hosts are wired to the local stdio server (`<absolute path>/firefly-bridge mcp`,
plus `FIREFLY_BRIDGE_AGENT=<host>` in the environment). Closed allowlist:

| Host | Config file (relative to home) | Entry written |
| --- | --- | --- |
| Cursor | .cursor/mcp.json | mcpServers.firefly-bridge {command, args, env} |
| Claude Desktop | .config/Claude, Library/Application Support/Claude, %APPDATA%/Claude: claude_desktop_config.json | mcpServers.firefly-bridge |
| Claude Code | .claude.json | mcpServers.firefly-bridge |
| Windsurf | .codeium/windsurf/mcp_config.json | mcpServers.firefly-bridge |
| Continue | .continue/config.json | mcpServers.firefly-bridge (list-style: manual) |
| Zed | .config/zed/settings.json (JSONC) | context_servers.firefly-bridge |
| OpenClaw | .openclaw/openclaw.json | mcp.servers.firefly-bridge |
| OpenBot | openbot.db (never opened) | detection only |
| VS Code | Code/User/mcp.json | servers.firefly-bridge {type: stdio, ...} |
| Gemini CLI | .gemini/settings.json | mcpServers.firefly-bridge {command, args, env} |
| Grok-TUI | .grok/config.toml (TOML) | [mcp_servers.firefly-bridge] command, args + [mcp_servers.firefly-bridge.env] |
| Codex CLI | .codex/config.toml or $CODEX_HOME/config.toml (TOML) | [mcp_servers.firefly-bridge] command, args + .env |
| OpenCode | .config/opencode/opencode.json or opencode.jsonc | mcp.firefly-bridge {type: local, command: [exe, "mcp"], enabled: true, environment}; mcp.servers.firefly-bridge (no enabled) when the file already uses the V2 layout |

Verified on 2026-12-17 by writing a synthetic home with `discover --apply` and listing it with
the real clients: Grok-TUI 1.0.92 (`grok mcp list`), Codex CLI 0.178.0 (`codex mcp list/get`),
Gemini CLI 0.74.0 (`gemini mcp list`: Connected) and OpenCode 1.19.6 (`opencode mcp list`:
connected); OpenCode 1.18.16 accepts the same shape and rejects the V2 `mcp.servers` layout.
