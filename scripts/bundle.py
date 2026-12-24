"""Build a reproducible MCPB from an explicit allowlist, plus a Registry entry for GitHub Releases."""
import hashlib
import json
from pathlib import Path
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def build(out):
    config = tomllib.loads((ROOT/"pyproject.toml").read_text())
    server = json.loads((ROOT/"server.json").read_text())
    version = config["project"]["version"]
    package, = server["packages"]
    if version != server["version"] or package["version"] != version or package["identifier"] != config["project"]["name"]:
        raise ValueError("Mismatched server and project metadata")
    manifest = dict(manifest_version="0.4", name="gh-audit", display_name="gh-audit", version=version,
                    description=server["description"], author={"name":"Romk-a"}, license="MIT",
                    homepage=server["websiteUrl"], server=dict(type="uv", entry_point="server.py",
                    mcp_config=dict(command="uv", args=["run","--directory","${__dirname}","server.py"])))
    out.mkdir(exist_ok=True, parents=True)
    target = out/"gh-audit.mcpb"
    files = {"manifest.json":json.dumps(manifest, indent=2).encode(),
             "server.py":b'import sys\nfrom gh_launch import main\nraise SystemExit(main(["mcp", *sys.argv[1:]]))\n'}
    for module in config["tool"]["setuptools"]["py-modules"]:
        files[module+".py"] = (ROOT/(module+".py")).read_bytes()
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        files[name] = (ROOT/name).read_bytes()
    with zipfile.ZipFile(target, "w") as archive:
        for name, raw in sorted(files.items()):
            archive.writestr(zipfile.ZipInfo(name), raw)
    base = server["repository"]["url"]
    server["packages"] = [dict(registryType="mcpb", transport={"type":"stdio"},
                               identifier=f"{base}/releases/download/v{version}/{target.name}",
                               fileSha256=hashlib.sha256(target.read_bytes()).hexdigest())]
    (out/"server.json").write_text(json.dumps(server, indent=2)+"\n")
    return target


if __name__ == "__main__":
    print(build(ROOT/"dist"))
