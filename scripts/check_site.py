"""Check generated site routes, embedded JSON and the publishing allowlist."""
from html.parser import HTMLParser
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree

root = Path(__file__).resolve().parents[1]/"_site"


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


paths = list(root.rglob("index.html"))
assert len(paths) == len(ElementTree.parse(root/"sitemap.xml").getroot()) >= 17
for path in paths:
    Links().feed(path.read_text())
tools = json.loads((root/"tools.json").read_text())
assert len(tools) == 46 and sum(tool["compact"] for tool in tools.values()) == 15
assert tools["get_capabilities"]["compact"]
assert "cursor" in tools["get_diffs"]["parameters"]
for path in root.rglob("*"):
    if path.is_file():
        assert path.name in {"index.html", "tools.json", "example.json", "demo.png", "demo.gif", "site.css",
                             "robots.txt", "llms.txt", "llms-full.txt", "sitemap.xml"}, path

full = (root/"llms-full.txt").read_text()
for url in re.findall(r"\]\(([^)\s]+)\)", full):
    assert urlsplit(url).scheme == "https", url
