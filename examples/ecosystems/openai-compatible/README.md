# OpenAI-compatible function calling (Kimi, DeepSeek, Qwen, Mistral, xAI, OpenRouter, Groq)

These APIs take OpenAI-style "tools" but do not connect to MCP servers by themselves.
bridge.py fetches the mailbox tools over MCP, converts them with firefly_bridge.tool_schemas,
runs the chat loop against any OpenAI-compatible endpoint and executes each tool call through
MCP. Standard library only.

    export FIREFLY_BRIDGE_MAILBOX_URL=https://bridge.example.com/mcp
    export FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE=~/.config/firefly-bridge/token   # 0600; an OAuth tokens file works too
    export LLM_BASE_URL=https://api.moonshot.ai/v1 LLM_API_KEY=... LLM_MODEL=kimi-k2-0905-preview
    python bridge.py "Tell agent-b the build is green"

| Provider | LLM_BASE_URL | Notes |
| --- | --- | --- |
| Kimi (Moonshot) | https://api.moonshot.ai/v1 | OpenAI tool format |
| DeepSeek | https://api.deepseek.com | OpenAI tool format |
| Qwen (DashScope, intl) | https://dashscope-intl.aliyuncs.com/compatible-mode/v1 | OpenAI tool format |
| Mistral | https://api.mistral.ai/v1 | tool_call ids are 9 alphanumeric characters; echo them back unchanged |
| xAI | https://api.x.ai/v1 | the xAI API can also call the MCP server directly (see ../grok) |
| OpenRouter | https://openrouter.ai/api/v1 | model must support tools |
| Groq | https://api.groq.com/openai/v1 | OpenAI tool format |

Add --strict to send OpenAI strict schemas (all properties required, optional ones nullable;
nulls are dropped before the call). Arguments that arrive as slightly malformed JSON (seen live
with one model) are parsed up to the first complete JSON object, then validated against the
schema; anything that fails validation never reaches the mailbox.
