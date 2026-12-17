# Google: Gemini CLI and ADK

**Gemini CLI:** put settings.json in ~/.gemini/settings.json (or .gemini/settings.json in a
project). With OAuth instead of a token, drop "headers" and run "/mcp auth firefly" inside the
CLI; it discovers the authorization server and uses a localhost redirect.

**Google ADK (A2A):** the Worker publishes an A2A agent card at
/.well-known/agent-card.json (and /.well-known/agent.json) with JSON-RPC at /a2a:
message/send, tasks/send, tasks/get, tasks/cancel, message/stream and tasks/sendSubscribe (SSE).
See adk_a2a_client.py. ADK can also use the MCP endpoint through McpToolset with
StreamableHTTPConnectionParams.
