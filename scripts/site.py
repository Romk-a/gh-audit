"""Generate a static site from public docs and the registered tool signatures only."""
from html import escape
import inspect
import json
from pathlib import Path
import re
import shutil
import sys
import xml.etree.ElementTree as ET
from urllib.parse import urljoin

import markdown

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import gh_agent
import gh_tools

OUT = ROOT / "_site"
DOCS = ROOT / "docs"
URL = "https://romk-a.github.io/gh-audit/"
REPO = "https://github.com/Romk-a/gh-audit"
VERSION = json.loads((ROOT/"server.json").read_text())["version"]
NAV = {"":"Overview", "quickstart":"Quick start", "installation":"Install", "mcp":"MCP clients",
       "skills":"Skills", "examples":"Examples", "api":"API", "comparisons":"Compare",
       "security-model":"Security", "ru":"Русский"}
CLIENTS = {
    "codex": ("Codex", "https://developers.openai.com/codex/mcp/", "codex mcp add gh-audit -- gh-audit-mcp mcp"),
    "claude-code": ("Claude Code", "https://code.claude.com/docs/en/mcp", "claude mcp add --transport stdio gh-audit -- gh-audit-mcp mcp"),
    "cursor": ("Cursor", "https://cursor.com/docs/context/mcp", ".cursor/mcp.json"),
    "vscode": ("VS Code", "https://code.visualstudio.com/docs/copilot/customization/mcp-servers", ".vscode/mcp.json"),
    "claude-desktop": ("Claude Desktop", "https://modelcontextprotocol.io/docs/develop/connect-local-servers", "claude_desktop_config.json"),
    "gemini-cli": ("Gemini CLI", "https://geminicli.com/docs/tools/mcp-server/", "~/.gemini/settings.json"),
    "opencode": ("OpenCode", "https://opencode.ai/docs/mcp-servers/", "opencode.json"),
}


def client_doc(slug, name, url, method):
    if " -- " in method:
        body = f"```bash\n{method}\n```"
    else:
        cmd = {"command":"gh-audit-mcp", "args":["mcp"]}
        if slug == "opencode":
            config = {"mcp":{"gh-audit":{"type":"local","command":["gh-audit-mcp","mcp"]}}}
        elif slug == "vscode":
            config = {"servers":{"gh-audit":dict(type="stdio", **cmd)}}
        else:
            config = {"mcpServers":{"gh-audit":cmd}}
        body = f"Merge this entry into `{method}`. Preserve any existing servers.\n\n```json\n{json.dumps(config,indent=2)}\n```"
    return f"""# Review GitHub updates with {name}

[Install gh-audit](../../installation/) and run `gh-audit-mcp add pallets/click` once. Use a trusted workspace.

{body}

Restart {name}. Ask it to call get_capabilities, list_projects and audit_project for pallets/click. Request coverage and evidence before deciding whether to update. Leave approvals disabled. If the executable cannot be found, use its absolute path.

[Client documentation]({url}) · [MCP configuration](../../mcp/)
"""


def build():
    OUT.mkdir(exist_ok=True)
    for name in ("demo.gif", "demo.png", "example.json", "site.css"):
        shutil.copyfile(DOCS/name, OUT/name)
    pages = {"":"""# Before you update, know what changed.

Compare a GitHub release with the commit you reviewed. Inspect a removed guard, a new network destination or a replaced download before you install.

[Try it locally](quickstart/) · [Connect an AI agent](mcp/)

## Try it with uv

```bash
uvx gh-audit-mcp demo
```

The first run downloads [gh-audit-mcp from PyPI](https://pypi.org/project/gh-audit-mcp/). The demo uses synthetic inputs and runs offline. [Read the evidence](examples/) or [download the release](https://github.com/Romk-a/gh-audit/releases/latest).
"""}
    for key in NAV:
        if key and key != "api":
            source = (DOCS/f"{key}.md").read_text()
            # Keep source links navigable in GitHub as well as on Pages.
            source = re.sub(r"\]\(([a-z-]+)\.md\)", r"](../\1/)", source)
            pages[key] = re.sub(r"\]\((demo\.png|example\.json)\)", r"](../\1)", source)
    for slug,(name,url,method) in CLIENTS.items():
        pages["integrations/"+slug] = client_doc(slug, name, url, method)
        pages["mcp"] += f"\n- [{name}](../integrations/{slug}/)"
    pages["mcp"] = pages["mcp"].replace("<!-- compact-tools -->",
                                        f"**{len(gh_tools.COMPACT)} of {len(gh_agent.TOOLS)} default tools**\n\n"
                                        + ", ".join(f"`{name}`" for name in gh_tools.COMPACT))
    tools = {}
    api = "# MCP and JSON tool reference\n\nGenerated from the default tools. Management and approval are opt-in. [Machine-readable index](../tools.json).\n"
    for name in sorted(gh_agent.TOOLS):
        fn = getattr(gh_agent.Agent, name)
        sig = inspect.signature(fn)
        usage = name + str(sig.replace(parameters=list(sig.parameters.values())[1:]))
        parameters = gh_tools.describe(name, list(sig.parameters)[1:], strict=True)
        compact = name in gh_tools.COMPACT
        tools[name] = dict(usage=usage, description=inspect.getdoc(fn), parameters=parameters, compact=compact)
        profiles = "Full and compact" if compact else "Full only"
        api += f"\n## {name}\n\n**{profiles}** · {inspect.getdoc(fn)}\n\n```text\n{usage}\n```\n\n"
        for key, text in parameters.items():
            api += f"- `{key}` — {text}\n"
    pages["api"] = api
    (OUT/"tools.json").write_text(json.dumps(tools, ensure_ascii=False, indent=2))
    index = "# gh-audit\n\n> Local GitHub release review CLI and MCP server.\n\n## Documentation\n\n"
    full = []
    sitemap = ET.Element("urlset", xmlns="http://www.sitemaps.org/schemas/sitemap/0.9")
    for route, raw in pages.items():
        folder = OUT/route
        folder.mkdir(parents=True,exist_ok=True)
        prefix = "../"*len(Path(route).parts) or "./"
        absolute = URL + (route+"/" if route else "")
        title = raw.splitlines()[0][2:]
        index += f"- [{title}]({absolute})\n"
        # Combined Markdown has no per-page base URL.
        expanded = re.sub(r"\]\(([^)\s]+)\)", lambda m: "]("+urljoin(absolute, m[1])+")", raw)
        full.append(absolute+"\n\n"+expanded)
        ET.SubElement(ET.SubElement(sitemap,"url"), "loc").text = absolute
        language = "ru" if route == "ru" else "en"
        nav = "".join(f'<a href="{prefix}{k + "/" if k else ""}" class="{"active" if k==route else ""}">{v}</a>'
                      for k,v in NAV.items())
        content = markdown.markdown(raw, extensions=["fenced_code", "tables", "toc"])
        summary = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", raw.split("\n\n")[1])
        desc = escape(re.sub(r"[#`*]", "", summary)[:150])
        schema = json.dumps({"@context":"https://schema.org","@type":["SoftwareSourceCode","SoftwareApplication"],
                             "name":"gh-audit","programmingLanguage":"Python","applicationCategory":"DeveloperApplication",
                             "softwareVersion":VERSION, "codeRepository":REPO,"url":URL,"license":REPO+"/blob/main/LICENSE"})
        if not route:
            content = f'<div class="hero"><section>{content}</section><a href="examples/"><img src="demo.png" alt="Offline check showing a removed guard and a changed release hash"></a></div>'
            content += '<div class="cards">' + "".join(f'<a href="{k}/"><small>0{i}</small><h2>{label}</h2>{detail} →</a>'
                for i,(k,label,detail) in enumerate([("examples","Inspect a diff","See a real false positive"),("mcp","Connect a client","Find your configuration"),("security-model","Check coverage","Understand the limits")],1)) + '</div>'
        (folder/"index.html").write_text(f"""<!doctype html><html lang="{language}"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} | gh-audit</title><link rel="canonical" href="{absolute}">
<meta name="description" content="{desc}"><meta property="og:title" content="{escape(title)} | gh-audit">
<meta property="og:description" content="{desc}"><meta property="og:type" content="website">
<meta property="og:url" content="{absolute}"><meta property="og:image" content="{URL}demo.png">
<meta name="twitter:card" content="summary_large_image"><link rel="stylesheet" href="{prefix}site.css">
<script type="application/ld+json">{schema}</script></head><body>
<header><a class="brand" href="{prefix}"><b>−</b>+ gh-audit</a><a href="{REPO}">GitHub ↗</a></header>
<nav>{nav}</nav><main class="{'home' if not route else 'article'}">{content}</main>
<footer>gh-audit v{VERSION} · MIT · <a href="{prefix}llms.txt">llms.txt</a> · <a href="{prefix}tools.json">tools.json</a> · <a href="{REPO}/releases">Releases</a></footer>
</body></html>""")
    ET.ElementTree(sitemap).write(OUT/"sitemap.xml",encoding="utf-8",xml_declaration=True)
    (OUT/"robots.txt").write_text("User-agent: *\nAllow: /\nSitemap: "+URL+"sitemap.xml\n")
    (OUT/"llms.txt").write_text(index+f"\n## Reference\n\n- [Full docs]({URL}llms-full.txt)\n- [Tools]({URL}tools.json)\n")
    (OUT/"llms-full.txt").write_text("\n\n".join(full))
    print(f"Generated {len(pages)} pages and {len(tools)} tool descriptions")


if __name__ == "__main__":
    build()
