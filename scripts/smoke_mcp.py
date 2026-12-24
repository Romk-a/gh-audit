"""Start a packaged server and verify the default stdio surface from an empty directory."""
import asyncio
import os
from pathlib import Path
import sys
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def run(command):
    with tempfile.TemporaryDirectory() as work:
        env = dict(os.environ, GH_AUDIT_CONFIG=str(Path(work)/"projects.json"))
        params = StdioServerParameters(command=command[0], args=command[1:], env=env, cwd=work)
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            names = {tool.name for tool in (await session.list_tools()).tools}
            assert {"get_capabilities", "get_external_review", "get_diffs"} <= names
            assert not names.intersection({"approve_project", "trust_authors", "add_project"})
            result = await session.call_tool("get_capabilities", {})
            assert not result.isError and result.structuredContent["api_version"] == 3
            assert set(result.structuredContent["tools"]) == names
            print(f"MCP stdio OK, {len(names)} tools")


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(run(sys.argv[1:]), timeout=90))
