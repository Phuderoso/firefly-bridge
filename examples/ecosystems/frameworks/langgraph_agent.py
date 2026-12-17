"""LangGraph + langchain-mcp-adapters over Streamable HTTP."""
import asyncio
import os

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.prebuilt import create_react_agent


async def main():
    client = MultiServerMCPClient({"firefly": {
        "transport": "streamable_http",
        "url": "https://bridge.example.com/mcp",
        "headers": {"Authorization": "Bearer " + os.environ["FIREFLY_TOKEN"]},
    }})
    agent = create_react_agent("openai:gpt-4.1", await client.get_tools())
    print(await agent.ainvoke({"messages": [{"role": "user", "content": "Any messages for me?"}]}))


asyncio.run(main())
