"""Opt-in monitor for signed schema-1 Android OTA manifests, independent of Git tags."""
from __future__ import annotations

import base64
from contextlib import closing
import datetime as dt
import hashlib
import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import zlib

LIMIT = 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def fetch(url):
    request = urllib.request.Request(url, headers={"Accept":"application/json", "User-Agent":"gh-audit/1.3 (OTA monitor)"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=20) as response:
        return response.read(LIMIT + 1)


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def decode(raw):
    if len(raw) > LIMIT:
        raise ValueError("Manifest exceeds 1 MiB")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError("Expected an object")
    return obj


def number(value):
    return type(value) is int and 0 < value < 2**63


def configuration(path, agent):
    with path.open("rb") as stream:
        raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("OTA policy exceeds 64 KiB")
        cfg = decode(raw)
    if set(cfg) != {"audit_id", "url", "keys", "app", "version_code"}:
        raise ValueError("Expected audit_id, url, keys, app and version_code")
    if not all(isinstance(cfg[k], str) and cfg[k] for k in ("url", "audit_id", "app")):
        raise ValueError("Expected text for URL, audit ID and package")
    url = urllib.parse.urlsplit(cfg["url"])
    if url.scheme != "https" or not url.hostname or url.username is not None or url.fragment:
        raise ValueError("Expected an HTTPS OTA endpoint without credentials")
    if not number(cfg["version_code"]) or not isinstance(cfg["keys"], list) or not 1 <= len(cfg["keys"]) <= 8:
        raise ValueError("Expected version_code and 1..8 pinned public keys")
    if any(not isinstance(key, str) or not key for key in cfg["keys"]):
        raise ValueError("Expected text public keys")
    key = cfg["audit_id"]
    report = agent._report(key, summary=True)
    assets = agent._checks(key, "bundle").get("latest", {}).get("assets", {})
    if not isinstance(cfg["app"], str) or not cfg["app"] or not any(
            row.get("package") == cfg["app"] and row.get("apk_signature") == "verified"
            and row.get("android_manifest", {}).get("version_code", cfg["version_code"]) == cfg["version_code"]
            for row in assets.values()):
        raise ValueError("OTA policy must match a signature-verified APK in the saved audit")
    return dict(cfg, repo=report["repo"])


def verify(raw, cfg):
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    envelope = decode(raw)
    payload = base64.b64decode(envelope["manifest"], validate=True)
    signature = base64.b64decode(envelope["sig"], validate=True)
    for encoded in cfg["keys"]:
        der = base64.b64decode(encoded, validate=True)
        try:
            public = serialization.load_der_public_key(der)
        except UnsupportedAlgorithm as exc:
            raise ValueError("Unsupported OTA key") from exc
        if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
            raise ValueError("Expected a P-256 public key")
        try:
            public.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
            break
        except InvalidSignature:
            continue
    else:
        return dict(status="INVALID_SIGNATURE")
    doc = decode(payload)
    if (type(doc.get("schema")) is not int or doc["schema"] != 1
            or doc.get("app") != cfg["app"] or not number(doc.get("serial"))):
        raise ValueError("Unexpected OTA identity or schema")
    rows, blocked = doc["updates"], doc.get("blocked", [])
    if not all(isinstance(v, list) and len(v) <= 512 for v in (rows, blocked)) or not all(map(number, blocked)):
        raise ValueError("Invalid OTA list")
    builds = {}
    for row in rows:
        if (not isinstance(row, dict) or not number(row.get("build")) or not number(row.get("size"))
                or not re.fullmatch("[0-9a-f]{64}", row.get("sha256", "")) or str(row["build"]) in builds):
            raise ValueError("Invalid or duplicate OTA build")
        builds[str(row["build"])] = row["sha256"]
    return dict(status="VERIFIED", serial=doc["serial"], manifest_sha256=hashlib.sha256(payload).hexdigest(),
                signer_sha256=hashlib.sha256(der).hexdigest(), builds=builds, blocked=sorted(set(blocked)))


def record(agent, cfg, result):
    """Atomically keep the last valid serial even across outages and restarts."""
    channel = "repo:" + cfg["repo"].lower()
    app = cfg["app"]
    with closing(agent.db.connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT body FROM audit_checks WHERE audit_id=? AND kind='ota' AND name=?",
                         (channel, app)).fetchone()
        prior = json.loads(zlib.decompress(row[0])) if row else {}
        good = prior.get("verified", {})
        known = prior.get("known", good.get("builds", {})).copy()
        status = result["status"]
        if status == "VERIFIED" and good:
            if result["serial"] < good["serial"]:
                status = "ROLLBACK"
            elif result["serial"] == good["serial"] and result["manifest_sha256"] != good["manifest_sha256"]:
                status = "SERIAL_CONFLICT"
            elif any(known.get(n, digest) != digest for n, digest in result["builds"].items()):
                status = "BUILD_CONFLICT"
            elif len(known.keys() | result["builds"].keys()) > 8192:
                status = "HISTORY_LIMIT"
        latest = dict(status=status, app=app, audit_id=cfg["audit_id"], version_code=cfg["version_code"],
                      endpoint=urllib.parse.urlsplit(cfg["url"]).hostname,
                      observed_serial=result.get("serial"), observed_sha256=result.get("manifest_sha256"))
        if result.get("http_status"):
            latest["http_status"] = result["http_status"]
        if status == "VERIFIED":
            known.update(result["builds"])
            good = result
        if good:
            candidates = sorted(int(n) for n in good["builds"] if int(n) > cfg["version_code"] * 100_000
                                and int(n) not in good["blocked"])
            if status == "VERIFIED":
                latest["candidate_hashes"] = {str(n):good["builds"][str(n)] for n in candidates}
            latest.update(last_verified_serial=good["serial"], signer_sha256=good["signer_sha256"],
                          blocked=good["blocked"], candidates=candidates if status == "VERIFIED" else None)
        changed = latest != prior.get("latest")
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        state = dict(latest=latest, verified=good, known=known)
        event = dict(latest, checked_at=now)
        for key, kind, name, data in [(channel, "ota", app, state),
                                      (cfg["audit_id"], "ota", "latest", event)]:
            db.execute("INSERT OR REPLACE INTO audit_checks VALUES(?,?,?,?)",
                       (key, kind, name, zlib.compress(json.dumps(data).encode())))
    return dict(event, repo=cfg["repo"], changed=changed)


def check(agent, cfg):
    try:
        result = verify(fetch(cfg["url"]), cfg)
    except ImportError:
        result = dict(status="VERIFIER_UNAVAILABLE")
    except urllib.error.HTTPError as exc:
        result = dict(status="FETCH_ERROR", http_status=exc.code)
    except (OSError, http.client.HTTPException):
        result = dict(status="FETCH_ERROR")
    except (ValueError, KeyError, TypeError, RecursionError):
        result = dict(status="INVALID_MANIFEST")
    return record(agent, cfg, result)
