"""Signed server-to-server federation helpers (0.8.0).

Two firefly-bridge mailbox Workers relay messages for name@instance addresses. Each hop signs
an envelope with Ed25519 (RFC 8032) over the bytes

    "firefly-federation-v1\n" + canonical JSON (sorted keys, no spaces, UTF-8)

of {v, from, to, origin, via, id, timestamp, hop, ttl, body_sha256}. The receiver checks the
signature with the public key it holds for "via" (its peer allowlist), a +-300 s clock window,
hop <= min(ttl, max_hops) (loop guard), the body hash, and a replay key. This module builds and
checks those envelopes, creates keys, and reads a peer's discovery document. Standard library
only (uses firefly_bridge.ed25519).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
import uuid
from pathlib import Path

from firefly_bridge import ed25519

PREFIX = b"firefly-federation-v1\n"
FIELDS = ("v", "from", "to", "origin", "via", "id", "timestamp", "hop", "ttl", "body_sha256")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def deb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canonical(envelope: dict) -> bytes:
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def signing_bytes(envelope: dict) -> bytes:
    return PREFIX + canonical(envelope)


def public_from_seed(seed_b64u: str) -> str:
    return b64u(ed25519.public_key(deb64u(seed_b64u)))


def keygen(path: str | Path | None = None) -> dict:
    """New Ed25519 seed. Written to a 0600 file when path is given; never printed by the CLI."""
    seed = secrets.token_bytes(32)
    out = {"public_key": b64u(ed25519.public_key(seed)), "alg": "Ed25519"}
    if path:
        target = Path(path).expanduser()
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (b64u(seed) + "\n").encode())
        finally:
            os.close(fd)
        out["private_key_file"] = str(target)
    else:
        out["seed"] = b64u(seed)
    return out


def build_envelope(*, sender: str, to: str, origin: str, via: str | None = None, body: str,
                   hop: int = 1, ttl: int = 4, msg_id: str | None = None,
                   timestamp: int | None = None) -> dict:
    return {
        "v": 1, "from": sender, "to": to, "origin": origin, "via": via or origin,
        "id": msg_id or str(uuid.uuid4()),
        "timestamp": int(time.time()) if timestamp is None else timestamp,
        "hop": hop, "ttl": ttl, "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
    }


def sign_payload(seed_b64u: str, envelope: dict, body: str) -> dict:
    sig = ed25519.sign(deb64u(seed_b64u), signing_bytes(envelope))
    return {"envelope": envelope, "body": body, "signature": b64u(sig)}


def verify_payload(public_b64u: str, payload: dict, *, max_hops: int = 4, skew: int = 300,
                   now: int | None = None) -> tuple[bool, str]:
    e, body, sig = payload.get("envelope"), payload.get("body"), payload.get("signature")
    if not isinstance(e, dict) or not isinstance(body, str) or not isinstance(sig, str):
        return False, "malformed"
    try:
        ok = ed25519.verify(deb64u(public_b64u), signing_bytes(e), deb64u(sig))
    except (ValueError, TypeError):
        ok = False
    if not ok:
        return False, "bad_signature"
    t = int(time.time()) if now is None else now
    if not isinstance(e.get("timestamp"), int) or abs(t - e["timestamp"]) > skew:
        return False, "timestamp_outside_window"
    if not isinstance(e.get("hop"), int) or e["hop"] < 1 or e["hop"] > min(int(e.get("ttl", 0)), max_hops):
        return False, "hop_limit"
    if hashlib.sha256(body.encode()).hexdigest() != e.get("body_sha256"):
        return False, "body_hash_mismatch"
    return True, "ok"


def peer_entry(discovery: dict) -> dict:
    """Turn a peer's /.well-known/firefly-federation.json into a FEDERATION_PEERS entry."""
    if not discovery.get("enabled") or discovery.get("alg") != "Ed25519":
        raise ValueError("peer_federation_disabled")
    return {discovery["instance_id"]: {"inbox": discovery["inbox"], "public_key": discovery["public_key"]}}


def discover(base_url: str) -> dict:
    from firefly_bridge.oauth import _json

    st, doc = _json("GET", base_url.rstrip("/") + "/.well-known/firefly-federation.json")
    if st != 200 or not isinstance(doc, dict):
        raise ValueError(f"no_federation_document ({st})")
    return doc
