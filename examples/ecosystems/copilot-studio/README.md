# Microsoft Copilot Studio

Two ways in:

1. **MCP tool** (recommended): import firefly-bridge-mcp.swagger.yaml as a custom connector.
2. **REST connector**: the Worker serves OpenAPI 3.1 at /openapi.json (operations leaveMessage,
   readMessages, markRead, mailboxState); Power Platform custom connectors import Swagger 2.0,
   so convert it first or call /v1/* from a Power Automate flow.

The connector wizard registers a static client (no DCR). Register one first and use its
client_id (PKCE public client) with the redirect URI the wizard shows:

    firefly-bridge mailbox oauth-register --url https://bridge.example.com/mcp \
      --redirect-uri https://global.consent.azure-apim.net/redirect/<connector-id> --client-name "Copilot Studio"

Or use API key auth: header "Authorization", value "Bearer <participant token>".
