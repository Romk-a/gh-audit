"""Bounded package inspection. No installer is launched, no archive paths are extracted by external tools."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from collections import defaultdict
from contextlib import closing
from functools import partial
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

import gh_audit as core

MIB = 1024**2
MAX = 100 * MIB
PACKAGES = (".zip", ".tar.gz", ".tgz", ".tar", ".deb", ".rpm", ".appimage", ".exe", ".msi")


def check_signature(public, signature, data, name):
    """Minisign Ed25519 packet and authenticated comment, with Tauri filename binding when present."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    def unpack(value):
        return (value if value.startswith("untrusted comment:") else base64.b64decode(value).decode()).splitlines()
    try:
        key = base64.b64decode(unpack(public)[1], validate=True)
        _, packet, comment, global_sig = unpack(signature)
        sig = base64.b64decode(packet, validate=True)
        if (len(key) != 42 or len(sig) != 74 or key[:2] != b"Ed" or key[2:10] != sig[2:10]
                or sig[:2] not in (b"Ed", b"ED") or not comment.startswith("trusted comment: ")):
            return "invalid"
        vk = Ed25519PublicKey.from_public_bytes(key[10:])
        vk.verify(sig[10:], hashlib.blake2b(data).digest() if sig[:2] == b"ED" else data)
        meta = comment.removeprefix("trusted comment: ")
        vk.verify(base64.b64decode(global_sig, validate=True), sig[10:] + meta.encode())
        filename = re.search(r"(?:^|\s)file:([^\t]+)", meta)
        if filename and filename[1] != name:
            return "filename-mismatch"
        return "verified" if filename else "verified-content-only"
    except (ValueError, IndexError, TypeError, AttributeError, InvalidSignature):
        return "invalid"


def run_check(args):
    if not shutil.which(args[0]):
        return "tool-unavailable"
    try:
        result = subprocess.run(args, timeout=40, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, check=False)
        return "verified" if not result.returncode else "not-verified"
    except (OSError, subprocess.SubprocessError):
        return "error"


def bounded(args, limit):
    """Cap external parser output without accumulating unbounded stdout."""
    import threading
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdout=subprocess.PIPE) as proc:
        timer = threading.Timer(30, proc.kill)
        timer.start()
        try:
            data = proc.stdout.read(limit+1)
            if len(data) > limit:
                proc.kill()
                raise ValueError("expanded size limit")
            if proc.wait():
                raise ValueError("package parser failed")
            return data
        finally:
            timer.cancel()


def members(path):
    """Call each loader before advancing. Streaming TAR readers cannot seek backwards."""
    name = path.name.lower()
    if name.endswith(".deb"):
        for flag, prefix in [("--ctrl-tarfile", "control/"), ("--fsys-tarfile", "")]:
            data = bounded(["dpkg-deb", flag, str(path)], 200*MIB)
            import io
            with tarfile.open(fileobj=io.BytesIO(data), mode="r|") as t:
                for f in t:
                    if f.isfile():
                        yield prefix+f.name.removeprefix("./"), f.size, lambda t=t, f=f: t.extractfile(f).read(f.size+1)
    elif name.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for f in z.infolist():
                if not f.is_dir():
                    if f.external_attr >> 28 == 10:
                        raise ValueError("symlink")
                    yield f.filename, f.file_size, partial(z.read, f)
    elif name.endswith((".tar.gz", ".tar", ".tgz")):
        with tarfile.open(path, "r|*") as t:
            for f in t:
                if f.isfile():
                    yield f.name, f.size, lambda t=t, f=f: t.extractfile(f).read(f.size+1)
                elif not f.isdir():
                    raise ValueError("nonregular archive member")
    elif name.endswith((".rpm", ".appimage")):
        with tempfile.TemporaryDirectory() as tmp:
            if name.endswith(".rpm"):
                payload = Path(tmp)/"payload.cpio"
                payload.write_bytes(bounded(["7z", "x", "-so", str(path)], 200*MIB))
            else:
                raw = path.read_bytes()
                start = raw.find(b"hsqs", 16)
                if start < 0:
                    raise ValueError("missing SquashFS")
                payload = Path(tmp)/"payload.squashfs"
                payload.write_bytes(raw[start:])
            yield from seven_zip(payload)
    else:
        yield from seven_zip(path)


def seven_zip(path):
    listing = bounded(["7z","l","-slt","-ba",str(path)], 2*MIB).decode()
    for block in listing.strip().split("\n\n"):
        fields = dict(line.split(" = ", 1) for line in block.splitlines() if " = " in line)
        name = fields.get("Path", "")
        if not name or fields.get("Folder") == "+":
            continue
        if not fields.get("Size") or not fields["Size"].isdigit():
            continue
        size = int(fields["Size"])
        yield name, size, partial(bounded, ["7z", "x", "-so", "-spd", str(path), "--", name], size)


def executable_format(data):
    if data.startswith(b"\x7fELF") and len(data) >= 20:
        return "elf-" + data[4:6].hex() + "-" + data[18:20].hex()
    if data.startswith(b"MZ") and len(data) >= 64:
        offset = int.from_bytes(data[60:64], "little")
        if data[offset:offset+4] == b"PE\0\0":
            return "pe-" + data[offset+4:offset+6].hex()
    if data[:4].hex() in ("cffaedfe", "feedfacf", "cefaedfe", "feedface", "cafebabe"):
        return "macho-" + data[4:8].hex()
    if data.startswith(b"#!"):
        return "script"
    return None


def inspect(path, verify_native):
    files, scripts = {}, []
    total = 0
    external = path.name.lower().endswith((".rpm",".appimage",".exe",".msi"))
    app = None
    with tempfile.TemporaryDirectory() as tmp, closing(members(path)) as entries:
        for name, size, load in entries:
            p = PurePosixPath(name.replace("\\","/"))
            if (not p.name or p.is_absolute() or ".." in p.parts or ":" in str(p) or str(p) in files
                    or any(ord(c)<32 for c in name) or len(name)>1024):
                raise ValueError("unsafe or duplicate path")
            total += size
            if len(files) >= (100 if external else 5000) or total > 250*MIB or size > MAX or size < 0:
                raise ValueError("package limits")
            data = load()
            if len(data) != size:
                raise ValueError("inconsistent member size")
            files[str(p)] = (executable_format(data), hashlib.sha256(data).hexdigest())
            if str(p) in ("control/preinst","control/postinst","control/prerm","control/postrm"):
                scripts.append(str(p))
            if verify_native and p.parts[0].endswith(".app") and shutil.which("codesign"):
                app = Path(tmp)/p.parts[0]
                out = Path(tmp)/str(p)
                out.parent.mkdir(parents=True, exist_ok=True)
                with out.open("xb") as dest:
                    dest.write(data)
        result = dict(entries=len(files), scripts=scripts, inspection="partial" if external else "regular-files")
        if verify_native and any(".app/" in f for f in files):
            result["codesign"] = run_check(["codesign","--verify","--deep","--strict",str(app)]) if app else "tool-unavailable"
        if not files:
            raise ValueError("no regular files")
        return result, files


def signing_key(agent, report, offline=False):
    import gh_dependencies as deps
    sha = report["latest_sha"]
    if offline:
        for path, text in agent._stored(report["audit_id"]):
            if path in ("src-tauri/tauri.conf.json", "tauri.conf.json") and report["status"] == "UNAUDITED":
                return json.loads(text).get("plugins", {}).get("updater", {}).get("pubkey")
            if path == "minisign.pub" and report["status"] == "UNAUDITED":
                return text
        return None
    tree = deps.files(agent, report, sha)
    for p in ("src-tauri/tauri.conf.json", "tauri.conf.json", "minisign.pub"):
        if p in tree:
            text = deps.read(agent, report, sha, p, tree[p])
            if p.endswith(".pub"):
                return text
            conf = json.loads(text)
            key = conf.get("plugins", {}).get("updater", {}).get("pubkey")
            if key:
                return key
    return None


def needs_attestation(name):
    return not name.lower().endswith((".json", ".sig", ".minisig", ".txt"))


def needs_authenticode(name):
    return name.lower().endswith((".exe", ".msi"))


def incomplete_checks(release):
    missing = set()
    for name, row in release.get("assets", {}).items():
        required = {
            "attestation": release.get("attestations_requested") and needs_attestation(name),
            "authenticode": release.get("signatures_requested") and needs_authenticode(name),
            "codesign": False,  # Only available when inspection discovers an app bundle.
        }
        for kind, requested in required.items():
            if (requested or kind in row) and row.get(kind) != "verified":
                missing.add(kind)
        if "signature" in row and row["signature"] not in ("verified", "verified-content-only"):
            missing.add("signature")
    return sorted(missing)


def verify(agent, report, assets, signatures, attestations, compare, inspect_installers, local=None):
    if not assets:
        raise ValueError("No assets on release")
    if len(assets) > 64 or sum(a["size"] for a in assets) > 512*MIB:
        raise ValueError("Bundle exceeds 64 assets or 512 MiB")
    results, binaries, comparisons = {}, defaultdict(list), []
    repo, sha = report["repo"], report["latest_sha"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for a in assets:
            name = a["name"]
            if (not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+ -]{0,239}", name)
                    or name in results or type(a.get("id")) is not int or not 0 <= a["size"] <= MAX):
                raise ValueError("Unsafe, duplicate or oversized asset")
            item = results[name] = {}
            try:
                url = f"{agent.client.api_base}/repos/{repo}/releases/assets/{a['id']}"
                if local is None:
                    data = core.download_checked_asset(agent.client, dict(a, url=url), repo=repo)
                else:
                    source = local/name
                    if source.is_symlink() or not source.is_file() or source.stat().st_size != a["size"]:
                        raise core.GitHubError("Local file missing or size mismatch")
                    with source.open("rb") as stream:
                        data = stream.read(MAX+1)
                    if len(data) != a["size"]:
                        raise core.GitHubError("Local file size mismatch")
                    core.check_digest(data, a.get("digest") or a.get("local_sha256"))
                digest = hashlib.sha256(data).hexdigest()
                if report.get("audit_id"):
                    agent._record_hash(report["audit_id"], "target", name, digest)
                origin = "publisher" if a.get("digest") else "local" if a.get("local_sha256") else "first-observation"
                item.update(sha256=digest, digest_source=origin,
                            digest="verified" if origin != "first-observation" else "missing")
                with (root/name).open("xb") as f:
                    f.write(data)
            except (core.GitHubError, OSError) as exc:
                item.update(digest="failed", failure="mismatch" if isinstance(exc, core.AssetDigestMismatch)
                            else "unavailable", error=str(exc)[:160])
        key, sigs, manifest = None, {}, {}
        warnings = []
        if signatures:
            try:
                key = signing_key(agent, report, local is not None)
                if (root/"latest.json").is_file():
                    latest = json.loads((root/"latest.json").read_bytes())
                    for platform in latest["platforms"].values():
                        filename = Path(urlsplit(platform["url"]).path).name
                        if filename not in results:
                            warnings.append("updater references missing asset")
                        if filename in sigs and sigs[filename] != platform["signature"]:
                            warnings.append("conflicting updater signatures")
                        sigs[filename] = platform["signature"]
            except (ValueError, KeyError, TypeError, core.GitHubError, AttributeError):
                warnings.append("cannot read pinned key or updater metadata")
        if (root/"release-manifest.json").exists():
            try:
                info = json.loads((root/"release-manifest.json").read_bytes())
                if (info["source_commit"], info["tag"], info["repository"]) != (sha, report["latest_tag"], repo):
                    warnings.append("manifest source mismatch")
                manifest = {f["name"]: f["sha256"] for f in info["files"]}
                if len(manifest) != len(info["files"]):
                    warnings.append("duplicate manifest asset")
                if set(manifest) != set(results)-{"release-manifest.json"}:
                    warnings.append("manifest asset set mismatch")
            except (ValueError, KeyError, TypeError):
                warnings.append("invalid release manifest")
        for name,item in results.items():
            path = root/name
            if not path.exists():
                continue
            if name in manifest:
                item["manifest"] = "verified" if manifest[name] == item["sha256"] else "mismatch"
            lower = name.lower()
            if signatures:
                packets = {}
                if name in sigs:
                    packets["updater"] = sigs[name]
                for suffix in (".minisig", ".sig"):
                    packet = root/(name+suffix)
                    if packet.is_file():
                        packets[suffix] = packet.read_text(errors="replace")
                if packets:
                    checks = {}
                    for source, sig in packets.items():
                        try:
                            checks[source] = check_signature(key, sig, path.read_bytes(), name) if key else "key-missing"
                        except ImportError:
                            checks[source] = "cryptography-unavailable"
                    item["signature_checks"] = checks
                    statuses = set(checks.values())
                    item["signature"] = (next(iter(statuses)) if len(statuses) == 1 else
                                         "verified-content-only" if all(x.startswith("verified") for x in statuses)
                                         else "mixed-results")
                if needs_authenticode(name):
                    item["authenticode"] = run_check(["osslsigncode","verify","-in",str(path)])
            if attestations and needs_attestation(name):
                item["attestation"] = run_check(["gh","attestation","verify",str(path),"-R",repo,
                                                  "--source-digest",sha,"--format","json"])
            if not lower.endswith(PACKAGES) or not (inspect_installers or compare):
                continue
            try:
                inspection, files = inspect(path, signatures)
                item.update(inspection)
                if compare:
                    for member, (fmt, digest) in files.items():
                        basename = PurePosixPath(member).name
                        if fmt:
                            binaries[fmt, basename].append((name, digest))
            except (ValueError, OSError, EOFError, tarfile.TarError, zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
                item.update(inspection="incomplete", reason=str(exc)[:100])
        for (fmt, binary), entries in binaries.items():
            if len({n for n,_ in entries}) >= 2:
                comparisons.append(dict(binary=binary, format=fmt, assets=[n for n,_ in entries],
                                        identical=len({h for _,h in entries}) == 1))
    return dict(checked_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                tag_rechecked=local is None, attestations_requested=attestations,
                signatures_requested=signatures, assets=results, comparisons=comparisons[:100], warnings=warnings,
                comparison_count=len(comparisons), coverage=dict(
                    digest_checked=sum(r.get("digest")=="verified" for r in results.values()),
                    signatures_verified=sum(r.get("signature","").startswith("verified") for r in results.values()),
                    attestations_verified=sum(r.get("attestation")=="verified" for r in results.values()),
                    packages_inspected=sum(bool(r.get("entries")) for r in results.values())))


def offline(agent, key, directory):
    """CLI only. Never let a remote tool select local filesystem paths."""
    report = dict(agent._report(key), audit_id=key)
    if not report["assets"]:
        raise ValueError("No recorded assets")
    result = verify(agent, report, report["assets"], True, False, True, True, local=directory)
    agent._save_checks(key, "bundle", {"latest": result})
    return result
