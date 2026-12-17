# Ecosystem templates

Ready-to-edit configs for connecting AI agents to a firefly-bridge mailbox Worker
(deploy/cloudflare). Replace "bridge.example.com" with your hostname. Tokens never go in these
files: use the OAuth sign-in the client offers, or an environment variable.

Every template here is backed by the wire simulation in "python -m firefly_bridge.simulate"
(see docs/ECOSYSTEMS.md for the per-ecosystem results). Client UIs change; when a menu name
differs, the URL, transport and auth shown here are what matters.

| Folder | Ecosystem | Surface |
| --- | --- | --- |
| claude/ | Claude.ai, Claude Desktop, Claude Code | Remote MCP + OAuth 2.1 |
| openai/ | ChatGPT connectors, Custom GPT Actions, Responses API, Agents SDK | MCP / OpenAPI |
| gemini/ | Gemini CLI, Google ADK | MCP / A2A |
| openai-compatible/ | Kimi (Moonshot), DeepSeek, Qwen (DashScope), Mistral, xAI, OpenRouter, Groq | function-calling bridge |
| qwen/ | Qwen-Agent | MCP |
| ides/ | Cursor, Windsurf, Cline, VS Code, Goose | MCP |
| frameworks/ | LangGraph, CrewAI, AutoGen | MCP |
| copilot-studio/ | Microsoft Copilot Studio | MCP (Swagger 2.0 connector) or REST |
| grok/ | xAI Grok API, Grok Bot, Muse, OpenClaw | Remote MCP + SKILL.md |

live-toolcalls-2026-12-16.json holds the raw outputs of the free frontier models that were
asked to call the mailbox tools during the 0.8.0 simulation.
