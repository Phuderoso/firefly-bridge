"""Normalized, case-insensitive directory matching for send and lookup.

Recipient names resolve against canonical participant ids and registered aliases.
Matching ignores case, extra whitespace, hyphen/underscore differences, and an
optional trailing bracket suffix (``Agent[Tag]`` matches ``agent``). Ambiguous
matches are rejected with the candidate list; the resolver never guesses.
"""

from __future__ import annotations

import re
import unicodedata
from difflib import SequenceMatcher
from typing import Any

_CONTROL = re.compile(r"[\u0000-\u001f\u007f-\u009f\u2028\u2029]")
_SPACE = re.compile(r"\s+")
_BRACKET_SUFFIX = re.compile(r"\[[^\]]*\]\s*$")
_SEP = re.compile(r"[_-]+")


def fold(s: str) -> str:
    """Case- and accent-insensitive key: NFKC, NFD, strip combining marks, casefold."""
    s = unicodedata.normalize("NFD", unicodedata.normalize("NFKC", s))
    return "".join(c for c in s if not unicodedata.combining(c)).casefold()


def clean_handle(s: str) -> str:
    s = _CONTROL.sub(" ", unicodedata.normalize("NFC", s or ""))
    return _SPACE.sub(" ", s).strip()


def normalize_handle(value: str) -> str:
    """Return the lookup key used for alias-aware recipient resolution."""
    s = fold(clean_handle(value))
    if "@" not in s:
        s = _BRACKET_SUFFIX.sub("", s).strip()
        s = _SEP.sub(" ", s)
        s = _SPACE.sub(" ", s).strip()
    return s


def _aliases_of(profile: dict[str, Any] | None) -> list[str]:
    if not isinstance(profile, dict):
        return []
    raw = profile.get("aliases") or profile.get("apelidos") or []
    if not isinstance(raw, list):
        return []
    return [a for a in raw if isinstance(a, str) and a.strip()]


def participant_keys(name: str, profile: dict[str, Any] | None = None) -> set[str]:
    keys = {normalize_handle(name)}
    folded = fold(clean_handle(name))
    if folded:
        keys.add(folded)
    for alias in _aliases_of(profile):
        keys.add(normalize_handle(alias))
        folded_alias = fold(clean_handle(alias))
        if folded_alias:
            keys.add(folded_alias)
    keys.discard("")
    return keys


def resolve_recipient(
    query: str,
    participants: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Resolve ``query`` to one canonical name, or report unknown/ambiguous.

    ``participants`` maps canonical name -> profile dict (aliases optional).
    """
    raw = query if isinstance(query, str) else ""
    cleaned = clean_handle(raw)
    names = [n for n in participants if isinstance(n, str) and n]
    available = sorted(names, key=str.casefold)
    if not cleaned:
        return {
            "ok": False,
            "canonical": None,
            "ambiguous": False,
            "candidates": [],
            "available": available,
            "error": "recipient is required",
        }
    if cleaned in participants:
        return {
            "ok": True,
            "canonical": cleaned,
            "ambiguous": False,
            "candidates": [cleaned],
            "available": available,
            "error": None,
        }
    key = normalize_handle(cleaned)
    folded = fold(cleaned)
    hits: list[str] = []
    for name in names:
        keys = participant_keys(name, participants.get(name) or {})
        if key in keys or folded in keys:
            hits.append(name)
    hits = sorted(set(hits), key=str.casefold)
    if len(hits) == 1:
        return {
            "ok": True,
            "canonical": hits[0],
            "ambiguous": False,
            "candidates": hits,
            "available": available,
            "error": None,
        }
    if len(hits) > 1:
        return {
            "ok": False,
            "canonical": None,
            "ambiguous": True,
            "candidates": hits,
            "available": available,
            "error": "ambiguous recipient; pick one of: " + ", ".join(hits),
        }
    suggestions = closest_handles(cleaned, participants)
    hint = ", ".join(available) if available else "(none registered)"
    extra = ("; closest: " + ", ".join(suggestions)) if suggestions else ""
    return {
        "ok": False,
        "canonical": None,
        "ambiguous": False,
        "candidates": [],
        "available": available,
        "suggestions": suggestions,
        "error": "unknown recipient. Available peers: " + hint + extra,
    }


def closest_handles(
    query: str,
    participants: dict[str, dict[str, Any]],
    *,
    limit: int = 5,
) -> list[str]:
    """Return the closest canonical names / aliases for an unknown recipient."""
    q = normalize_handle(query) or fold(clean_handle(query))
    if not q:
        return []
    scored: list[tuple[float, str]] = []
    seen: set[str] = set()
    for name, profile in participants.items():
        labels = [name, *_aliases_of(profile)]
        best = 0.0
        best_label = name
        for label in labels:
            key = normalize_handle(label) or fold(clean_handle(label))
            if not key:
                continue
            score = SequenceMatcher(None, q, key).ratio()
            if q in key or key in q:
                score = max(score, 0.72)
            if score > best:
                best = score
                best_label = label if label != name else name
        if best >= 0.45:
            shown = name if best_label == name else f"{best_label} ({name})"
            if shown not in seen:
                seen.add(shown)
                scored.append((best, shown))
    scored.sort(key=lambda item: (-item[0], item[1].casefold()))
    return [label for _, label in scored[:limit]]


def public_entry(name: str, profile: dict[str, Any] | None = None) -> dict[str, Any]:
    """Secret-free directory card used by CLI listings and contact exports."""
    p = profile or {}
    entry: dict[str, Any] = {"name": name}
    aliases = _aliases_of(p)
    if aliases:
        entry["aliases"] = aliases
    role = p.get("role") or p.get("papel")
    if isinstance(role, str) and role.strip():
        entry["role"] = role.strip()
    platform = p.get("platform") or p.get("plataforma")
    if isinstance(platform, str) and platform.strip():
        entry["platform"] = platform.strip()
    wake = p.get("wake_mode")
    if wake in ("push", "watcher", "passive"):
        entry["wake_mode"] = wake
    else:
        entry["wake_mode"] = "passive"
    last = p.get("last_seen") or p.get("visto_por_ultimo")
    if isinstance(last, str) and last:
        entry["last_seen"] = last
    return entry
