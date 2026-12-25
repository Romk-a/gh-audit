"""Check generated site routes, embedded JSON and the publishing allowlist."""
from html.parser import HTMLParser
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree

repo = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(repo))
import gh_agent
import gh_tools

root = repo/"_site"


class Links(HTMLParser):
    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        for key in ("href", "src"):
            link = urlsplit(values.get(key, ""))
            if not link.path or link.scheme:
                continue
            target = (path.parent/link.path).resolve()
            assert target.is_relative_to(root)
            if target.is_dir():
                target /= "index.html"
            assert target.is_file(), (path, target)
            if link.fragment:
                assert f'id="{link.fragment}"' in target.read_text(), (path, target, link.fragment)


paths = list(root.rglob("index.html"))
assert len(paths) == len(ElementTree.parse(root/"sitemap.xml").getroot()) >= 17
for path in paths:
    Links().feed(path.read_text())
home = (root/"index.html").read_text()
schema = json.loads(home.split('<script type="application/ld+json">', 1)[1].split("</script>", 1)[0])
assert schema["softwareVersion"] == json.loads((repo/"server.json").read_text())["version"]
assert all(f"<h2>{name}</h2>" in home for name in schema["featureList"])
index = (root/"llms.txt").read_text()
assert schema["description"] in index and "/android/" in index
assert (root/"android"/"index.html").is_file()
tools = json.loads((root/"tools.json").read_text())
assert set(tools) == set(gh_agent.TOOLS)
assert {name for name, tool in tools.items() if tool["compact"]} == set(gh_tools.COMPACT)
assert tools["get_capabilities"]["compact"]
assert "cursor" in tools["get_diffs"]["parameters"]
for path in root.rglob("*"):
    if path.is_file():
        assert path.name in {"index.html", "tools.json", "example.json", "demo.png", "demo.gif", "site.css",
                             "robots.txt", "llms.txt", "llms-full.txt", "sitemap.xml"}, path

full = (root/"llms-full.txt").read_text()
for url in re.findall(r"\]\(([^)\s]+)\)", full):
    assert urlsplit(url).scheme == "https", url
