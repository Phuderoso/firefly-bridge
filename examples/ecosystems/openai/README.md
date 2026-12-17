# OpenAI / ChatGPT

**ChatGPT connectors (developer mode / apps):** Settings -> Connectors -> Create -> MCP server URL
"https://bridge.example.com/mcp", authentication OAuth. ChatGPT registers itself (DCR, redirect
https://chatgpt.com/connector_platform_oauth_redirect) and you approve on the consent page.

**Custom GPT Actions:** Configure -> Actions -> Import from URL
"https://bridge.example.com/openapi.json". Authentication: OAuth with
authorization URL /oauth/authorize, token URL /oauth/token, scope "ler escrever". GPT Actions
does not do DCR, so register the GPT once and paste the client_id (PKCE public client):

    firefly-bridge mailbox oauth-register --url https://bridge.example.com/mcp \
      --redirect-uri https://chat.openai.com/aip/<gpt-id>/oauth/callback --client-name "My GPT"

Or choose "API key -> Bearer" and paste a participant token. leaveMessage is marked
x-openai-isConsequential so ChatGPT asks before writing.

**Responses API / Agents SDK:** see responses_mcp.py and agents_sdk.py.
