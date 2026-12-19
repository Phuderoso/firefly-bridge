"""One-command peer onboarding: redeem a hosted-mailbox invite and write a 0600 token.

The token is never printed. MCP snippets reference the token file path only.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from firefly_bridge.mailbox import (
    MailboxClient,
    MailboxConfigError,
    MailboxError,
    load_token,
    resolve_url,
)

DEFAULT_TOKEN_FILE = "~/.config/firefly-bridge/mailbox.token"


class JoinError(Exception):
    pass


def parse_invite(value: str, *, url: str | None = None) -> tuple[str, str]:
    """Return (mailbox_mcp_url, invite_code) from a code or an invite URL."""
    raw = (value or "").strip()
    if not raw:
        raise JoinError("invite URL or code is required")
    if "://" not in raw:
        if not url:
            raise JoinError("a bare invite code needs --url https://<your-bridge>.workers.dev/mcp")
        return resolve_url(url, environ={}), raw
    parsed = urlparse(raw)
    if parsed.scheme not in {"https", "http"}:
        raise JoinError("invite URL must be https:// (http:// only for localhost)")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    qs = parse_qs(parsed.query)
    code = ""
    for key in ("codigo", "code", "invite"):
        if qs.get(key) and qs[key][0].strip():
            code = qs[key][0].strip()
            break
    if not code and parsed.fragment:
        frag = parse_qs(parsed.fragment)
        for key in ("codigo", "code", "invite"):
            if frag.get(key) and frag[key][0].strip():
                code = frag[key][0].strip()
                break
        if not code and parsed.fragment and "=" not in parsed.fragment:
            code = parsed.fragment.strip()
    if not code:
        raise JoinError("invite URL is missing the code (use ?code=... or ?codigo=...)")
    mcp = origin + "/mcp"
    return resolve_url(mcp, environ={}), code


def default_token_file(path: str | None = None) -> Path:
    return Path(path or DEFAULT_TOKEN_FILE).expanduser()


def write_token_0600(path: Path, token: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (token.strip() + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise JoinError(f"token file {path} is not mode 0600")


def mcp_snippets(mcp_url: str, token_file: Path) -> dict[str, Any]:
    token_path = str(token_file)
    return {
        "note": "Put the bearer from the 0600 token file into the connector. The token itself is not printed.",
        "token_file": token_path,
        "mcp_url": mcp_url,
        "cursor": {
            "mcpServers": {
                "firefly-bridge-mailbox": {
                    "url": mcp_url,
                    "headers": {"Authorization": "Bearer <contents of token_file>"},
                }
            }
        },
        "claude_desktop": {
            "mcpServers": {
                "firefly-bridge-mailbox": {
                    "command": "firefly-bridge",
                    "args": ["mcp"],
                    "env": {
                        "FIREFLY_BRIDGE_MAILBOX_URL": mcp_url,
                        "FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE": token_path,
                    },
                }
            }
        },
        "grok_tui_toml": (
            "[mcp_servers.firefly-bridge-mailbox]\n"
            'url = "' + mcp_url + '"\n'
            "[mcp_servers.firefly-bridge-mailbox.env]\n"
            'FIREFLY_BRIDGE_MAILBOX_URL = "' + mcp_url + '"\n'
            'FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE = "' + token_path + '"\n'
        ),
        "generic_mcp_json": {
            "mcpServers": {
                "firefly-bridge-mailbox": {
                    "url": mcp_url,
                    "headersFile": token_path,
                }
            }
        },
    }


def join_bridge(
    invite: str,
    *,
    url: str | None = None,
    token_file: str | None = None,
    aliases: list[str] | None = None,
    role: str | None = None,
    platform: str | None = None,
    client_factory=None,
) -> dict[str, Any]:
    mcp_url, code = parse_invite(invite, url=url)
    target = default_token_file(token_file)
    make = client_factory or (lambda u, t: MailboxClient(u, t))
    try:
        redeemed = make(mcp_url, None).redeem_invite(code)
    except MailboxError as exc:
        raise JoinError(str(exc)) from None
    token = redeemed.get("token") if isinstance(redeemed, dict) else None
    if not token:
        reason = ""
        if isinstance(redeemed, dict):
            reason = str(redeemed.get("erro") or redeemed.get("error") or "")
        raise JoinError(reason or "invite was not accepted")
    write_token_0600(target, token)
    client = make(mcp_url, load_token(token_file=str(target)))
    profile = None
    if aliases or role or platform:
        profile = client.update_profile(aliases=aliases, role=role, platform=platform)
        if profile.get("is_error"):
            raise JoinError(profile.get("text") or "profile update failed")
    listed = client.list_participants()
    state = client.state()
    snippets = mcp_snippets(mcp_url, target)
    out = {
        "ok": not listed.get("is_error") and not state.get("is_error"),
        "participant": redeemed.get("nome"),
        "scopes": redeemed.get("escopos"),
        "token_file": str(target),
        "token_printed": False,
        "mcp_url": mcp_url,
        "profile": (profile or {}).get("json") if profile else None,
        "participants": (listed.get("json") or {}).get("participantes")
        or (listed.get("json") or {}).get("participants"),
        "mailbox_status": state.get("json"),
        "mcp": snippets,
    }
    dumped = json.dumps(out)
    if token in dumped:
        raise JoinError("refusing to return a payload that contains the token")
    return out


def cli(args) -> int:
    try:
        aliases = list(args.alias) if getattr(args, "alias", None) else None
        out = join_bridge(
            args.invite,
            url=args.url,
            token_file=args.token_file,
            aliases=aliases,
            role=args.role,
            platform=args.platform,
        )
    except (JoinError, MailboxConfigError, MailboxError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True))
        return 1
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out.get("ok") else 1
