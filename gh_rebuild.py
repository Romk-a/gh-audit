"""Explicit, CLI-only Linux rebuilds. Never accept build commands from MCP or repository metadata."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

import gh_agent
import gh_audit as core


def build(archive, command, output, epoch, timeout):
    if not shutil.which("bwrap"):
        raise RuntimeError("Linux bubblewrap required")
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./+-]*", output) or ".." in PurePosixPath(output).parts:
        raise ValueError("Expected a relative build output path")
    if not command or not 1 <= timeout <= 3600:
        raise ValueError("Expected an explicit build command and timeout in 1..3600")
    args = ["prlimit", "--fsize=268435456", "--as=4294967296", "--",
            "bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp",
            "--setenv", "SOURCE_DATE_EPOCH", str(epoch), "--setenv", "TZ", "UTC",
            "--setenv", "LC_ALL", "C", "--ro-bind", "/usr", "/usr"]
    for folder in ("/bin","/lib","/lib64"):
        if Path(folder).exists():
            args.extend(["--ro-bind", folder, folder])
    args.extend(["--proc", "/proc", "--dev", "/dev", "--size", "268435456", "--tmpfs", "/tmp",
                 "--size", "1073741824", "--tmpfs", "/work", "--chdir", "/work",
                 "--ro-bind", str(archive.resolve()), "/input.tar",
                 "--", "/usr/bin/prlimit", "--nproc=2048", "--", "/bin/sh", "-ec", """
                 tar -xf /input.tar
                 artifact=$1
                 shift
                 "$@" >&2
                 test -f "$artifact" && test ! -L "$artifact" || exit 3
                 cat -- "$artifact"
                 """, "rebuild", output, *command])
    with tempfile.TemporaryFile() as result:
        subprocess.run(args, stdin=subprocess.DEVNULL, stdout=result, stderr=subprocess.DEVNULL,
                       check=True, timeout=timeout)
        if not 0 < result.tell() < 268435456:
            raise ValueError("Missing or oversized artifact")
        result.seek(0)
        digest = hashlib.sha256()
        for block in iter(lambda: result.read(1024**2), b""):
            digest.update(block)
    return digest.hexdigest()


def rebuild(agent, key, asset, output, command, timeout):
    report = agent._report(key)
    expected = next((a.get("digest") or a.get("local_sha256") for a in report["assets"] if a["name"] == asset), None)
    if not re.fullmatch("sha256:[a-f0-9]{64}", expected or ""):
        raise ValueError("Select an audited asset with a recorded SHA-256")
    sha = report["latest_sha"]
    if not re.fullmatch("[a-f0-9]{40}", sha or ""):
        raise ValueError("Expected a pinned Git SHA")
    git = ["git", "-C", str(agent.cache.repo_dir(report["repo"]))]
    epoch = int(subprocess.check_output([*git, "show", "-s", "--format=%ct", sha]))
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp)/"source.tar"
        subprocess.run([*git, "archive", "--format=tar", "-o", str(archive), sha], check=True)
        hashes = [build(archive, command, output, epoch, timeout) for _ in range(2)]
    result = dict(asset=asset, sha=sha, builds=hashes, repeatable=hashes[0]==hashes[1],
                  both_match_release=all("sha256:"+h == expected for h in hashes))
    result.update(expected=expected, epoch=epoch, output=output,
                  recipe_sha256=hashlib.sha256(json.dumps([command, output, timeout]).encode()).hexdigest(),
                  outcome="match" if result["both_match_release"] else
                          "release-mismatch" if result["repeatable"] else "non-repeatable")
    agent._save_checks(key, "rebuild", {asset: result})
    return result


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-c", "--config", type=Path, default=Path("projects.json"))
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("audit_id")
    parser.add_argument("asset")
    parser.add_argument("output")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.command[:1] == ["--"]:
        args.command = args.command[1:]
    if not args.command:
        parser.error("Expected a build command after output")
    return args


if __name__ == "__main__":
    args = parse_args()
    agent = gh_agent.Agent(args.config, core.GitHubClient(None))
    print(json.dumps(rebuild(agent, args.audit_id, args.asset, args.output, args.command, args.timeout)))
