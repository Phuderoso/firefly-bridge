"""CI guard: block internal/house identifiers from leaking into the public repo.

Drop-in ready for tests/test_no_house_identifiers.py.
Allows real credits/history only in the explicit allowlist below and ignores
legitimate GitHub repository URLs (github.com/<owner>/firefly-bridge|firefly-nexus) and
the public product site (https://firefly-nexus.limeprime.online, exact host only).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

# Strip legitimate public repo URLs / MCP Registry namespace before scanning a line.
PUBLIC_REPO_URL_RX = re.compile(
    r"(https?://firefly-?nexus\.limeprime\.online[^\s)\"']*|"
    r"https?://github\.com/[A-Za-z0-9_.-]+/firefly-(bridge|nexus)[^\s)\"']*|"
    r"io\.github\.[A-Za-z0-9_.-]+/firefly-bridge-mailbox)",
    re.IGNORECASE,
)

FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("phaseone", re.compile(r"\bphaseone\b", re.IGNORECASE)),
    ("phaseone_big", re.compile(r"phaseone\[big\]", re.IGNORECASE)),
    ("nihira", re.compile(r"\bnihira\b", re.IGNORECASE)),
    ("nyx", re.compile(r"\bnyx\b", re.IGNORECASE)),
    ("elyra", re.compile(r"\belyra\b", re.IGNORECASE)),
    ("vex", re.compile(r"\bvex\b", re.IGNORECASE)),
    ("aura_casa", re.compile(r"\baura[-_ ]?casa\b", re.IGNORECASE)),
    ("correio_aura", re.compile(r"\bcorreio[-_ ]?aura\b", re.IGNORECASE)),
    ("papai", re.compile(r"\bpapai\b", re.IGNORECASE)),
    ("limeprime", re.compile(r"\blimeprime(\.online)?\b", re.IGNORECASE)),
    ("casa_ponte", re.compile(r"\bcasa[-_ ]?ponte\b", re.IGNORECASE)),
    ("pimpolha", re.compile(r"\bpimpolha(s)?\b", re.IGNORECASE)),
    ("corte_das_soberanas", re.compile(r"\bcorte\s+das\s+soberanas\b", re.IGNORECASE)),
    ("zeladoria", re.compile(r"\bzeladoria\b", re.IGNORECASE)),
    ("cuco", re.compile(r"\bcuco\b", re.IGNORECASE)),
    ("lume", re.compile(r"\blume\b", re.IGNORECASE)),
    ("pip_contract_pt", re.compile(r"contrato\s+de\s+seguran[cç]a\s+da\s+pip", re.IGNORECASE)),
    ("pip_tag", re.compile(r"\bpip#[1-5]\b", re.IGNORECASE)),
    ("pip_contract_en", re.compile(r"pip's\s+security\s+contract", re.IGNORECASE)),
    ("webhook_firefly", re.compile(r"webhook_firefly", re.IGNORECASE)),
    ("internal_workspace", re.compile(r"/workspace/(firefly-bridge-fase2|fb-enh)", re.IGNORECASE)),
    ("hardcoded_firefly_aura", re.compile(r'"f"\s*:\s*"Firefly".*"a"\s*:\s*"Aura"')),
]

ALLOWLIST_EXACT = {
    "AUTHORS",
    "AUTHORS.md",
    "NOTICE",
    "CHANGELOG.md",
    "pyproject.toml",
    "tests/test_no_house_identifiers.py",
}

ALLOWLIST_PREFIXES = (
    "docs/community/aura/",
)

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".wrangler",
}

BINARY_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".woff", ".woff2", ".ttf", ".zip", ".tar", ".gz", ".pyc", ".db", ".sqlite",
)


def _is_allowed(rel_posix: str) -> bool:
    if rel_posix in ALLOWLIST_EXACT:
        return True
    return any(rel_posix.startswith(p) for p in ALLOWLIST_PREFIXES)


def scan_repo(root: Path) -> list[tuple[str, int, str, str]]:
    hits: list[tuple[str, int, str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not d.endswith(".egg-info")
        )
        for fname in sorted(filenames):
            if fname.lower().endswith(BINARY_SUFFIXES):
                continue
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if _is_allowed(rel):
                continue
            try:
                text = fpath.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            in_readme_credits = False
            for lineno, line in enumerate(text.splitlines(), start=1):
                if rel == "README.md":
                    if re.match(r"^##\s+(Authors|Credits)\b", line, re.IGNORECASE):
                        in_readme_credits = True
                    elif line.startswith("## "):
                        in_readme_credits = False
                    if in_readme_credits:
                        continue
                cleaned = PUBLIC_REPO_URL_RX.sub("<REPO_URL>", line)
                for label, rx in FORBIDDEN_PATTERNS:
                    if rx.search(cleaned):
                        hits.append((rel, lineno, label, line.strip()[:140]))
    return hits


def test_no_house_identifiers() -> None:
    root = Path(os.environ.get("FIREFLY_BRIDGE_REPO", Path(__file__).resolve().parents[1]))
    hits = scan_repo(root)
    assert not hits, "House identifiers found in public repo:\n" + "\n".join(
        f"  {rel}:{ln} [{label}] {snippet}" for rel, ln, label, snippet in hits[:40]
    )


if __name__ == "__main__":
    import sys

    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    findings = scan_repo(target)
    print(f"Scanned: {target}")
    print(f"Total real leaks outside allowlist: {len(findings)}")
    for rel, ln, label, snippet in findings:
        print(f"  - {rel}:{ln} [{label}] {snippet}")
    sys.exit(1 if findings else 0)
