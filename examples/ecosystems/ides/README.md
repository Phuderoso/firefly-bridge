# IDEs and desktop agents

| Client | File | Auth |
| --- | --- | --- |
| Cursor | ~/.cursor/mcp.json (cursor-mcp.json) | OAuth (Cursor registers a cursor:// redirect, accepted as an RFC 8252 private-use scheme) or "headers" |
| VS Code / GitHub Copilot | .vscode/mcp.json (vscode-mcp.json) | OAuth (loopback redirect) |
| Windsurf | ~/.codeium/windsurf/mcp_config.json | headers with ${env:VAR} |
| Cline | cline_mcp_settings.json | headers |
| Goose | ~/.config/goose/config.yaml | headers |

All of them speak MCP Streamable HTTP to /mcp; the Worker answers JSON (no SSE needed) and
returns 405 on GET /mcp, which the spec allows for servers without a server-initiated stream.
