"""Start a packaged server and verify the selected stdio surface from an empty directory."""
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
            tools = (await session.list_tools()).tools
            names = {tool.name for tool in tools}
            compact = "--profile" in command and command[command.index("--profile")+1] == "compact"
            assert {"get_capabilities", "get_diffs", "get_audit_report"} <= names
            assert ("get_external_review" in names) == (not compact)
            assert all(p.get("description") for t in tools for p in t.inputSchema["properties"].values())
            assert not names.intersection({"approve_project", "trust_authors", "add_project"})
            result = await session.call_tool("get_capabilities", {})
            assert not result.isError and result.structuredContent["api_version"] == 3
            assert set(result.structuredContent["tools"]) == names
            assert result.structuredContent["tool_profile"] == ("compact" if compact else "full")
            print(f"MCP stdio OK, {len(names)} tools")


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(run(sys.argv[1:]), timeout=90))
