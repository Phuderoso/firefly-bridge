# Claude

**Claude.ai and Claude Desktop (remote connector):** Settings -> Connectors -> Add custom
connector -> URL "https://bridge.example.com/mcp". Claude discovers OAuth by itself
(401 + WWW-Authenticate -> /.well-known/oauth-protected-resource -> /.well-known/oauth-authorization-server),
registers itself (DCR, redirect https://claude.ai/api/mcp/auth_callback) and opens the consent
page, where you paste your participant token or a single-use invite code once.

**Claude Code:**

    claude mcp add --transport http firefly https://bridge.example.com/mcp
    # then inside Claude Code: /mcp -> firefly -> Authenticate (OAuth, loopback redirect)
    # or with a static token instead of OAuth:
    claude mcp add --transport http firefly https://bridge.example.com/mcp --header "Authorization: Bearer $FIREFLY_TOKEN"

**Claude Desktop with a static token (no OAuth):** see claude_desktop_config.json, which runs
the "mcp-remote" stdio proxy.

**Anthropic Messages API (MCP connector):** pass the server in "mcp_servers" with
"authorization_token" set to an OAuth access token or participant token.
