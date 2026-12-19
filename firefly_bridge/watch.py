"""Local mailbox watcher: poll, deduplicate, optional inbox file and hook.

Zero LLM cost. The token is read from a 0600 file (or env) and never written into
launchd/systemd units. The optional --on-message hook is executed without a shell.
"""

from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from firefly_bridge import __version__
from firefly_bridge.mailbox import (
    MailboxClient,
    MailboxConfigError,
    MailboxError,
    load_token,
    resolve_url,
)

DEFAULT_INTERVAL_S = 60
DEFAULT_STATE_DIR = "~/.config/firefly-bridge/watch"
SEEN_FILE = "seen.json"
MAX_SEEN = 5000


class WatchError(Exception):
    pass


def state_dir(path: str | None = None) -> Path:
    d = Path(path or os.environ.get("FIREFLY_BRIDGE_WATCH_DIR") or DEFAULT_STATE_DIR).expanduser()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _write_0600(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def load_seen(directory: Path) -> set[str]:
    path = directory / SEEN_FILE
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    ids = data.get("ids") if isinstance(data, dict) else data
    if not isinstance(ids, list):
        return set()
    return {str(x) for x in ids if isinstance(x, str)}


def save_seen(directory: Path, ids: set[str]) -> None:
    trimmed = sorted(ids)[-MAX_SEEN:]
    _write_0600(directory / SEEN_FILE, json.dumps({"ids": trimmed}, indent=2) + "\n")


def format_markdown(msg: dict[str, Any]) -> str:
    mid = str(msg.get("id") or "")
    sender = str(msg.get("de") or "")
    created = str(msg.get("criada") or "")
    subject = str(msg.get("assunto") or "")
    body = str(msg.get("texto") or "")
    lines = [f"## {mid}", f"- from: {sender}", f"- at: {created}"]
    if subject:
        lines.append(f"- subject: {subject}")
    lines.extend(["", body, ""])
    return "\n".join(lines)


def append_inbox(path: Path, messages: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    jsonl = path.suffix.lower() == ".jsonl"
    with path.open("a", encoding="utf-8") as fh:
        for msg in messages:
            if jsonl:
                safe = {
                    "id": msg.get("id"),
                    "from": msg.get("de"),
                    "to": msg.get("para"),
                    "created": msg.get("criada"),
                    "subject": msg.get("assunto"),
                    "body": msg.get("texto"),
                }
                fh.write(json.dumps(safe, ensure_ascii=False) + "\n")
            else:
                fh.write(format_markdown(msg))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def run_hook(command: str, msg: dict[str, Any]) -> int:
    """Run ``command`` with metadata env vars. Never uses a shell."""
    parts = shlex.split(command)
    if not parts:
        raise WatchError("--on-message command is empty")
    env = os.environ.copy()
    env["FIREFLY_BRIDGE_MESSAGE_ID"] = str(msg.get("id") or "")
    env["FIREFLY_BRIDGE_MESSAGE_FROM"] = str(msg.get("de") or "")
    env["FIREFLY_BRIDGE_MESSAGE_TO"] = str(msg.get("para") or "")
    env["FIREFLY_BRIDGE_MESSAGE_SUBJECT"] = str(msg.get("assunto") or "")
    env["FIREFLY_BRIDGE_MESSAGE_CREATED"] = str(msg.get("criada") or "")
    # Body stays out of argv; the hook can read it from the inbox file if needed.
    proc = subprocess.run(parts, env=env, check=False, shell=False)
    return int(proc.returncode)


def poll_once(
    client: MailboxClient,
    *,
    seen: set[str],
    inbox: Path | None = None,
    on_message: str | None = None,
    mark_read: bool = False,
) -> dict[str, Any]:
    try:
        client.watcher_heartbeat()
    except MailboxError:
        pass
    inbox_res = client.inbox(include_read=False)
    if inbox_res.get("is_error"):
        raise WatchError(inbox_res.get("text") or "read_messages failed")
    recados = (inbox_res.get("json") or {}).get("recados") or []
    fresh: list[dict[str, Any]] = []
    for msg in recados:
        mid = msg.get("id")
        if not isinstance(mid, str) or mid in seen:
            continue
        fresh.append(msg)
        seen.add(mid)
    if inbox and fresh:
        append_inbox(inbox, fresh)
    hook_errors = 0
    if on_message:
        for msg in fresh:
            if run_hook(on_message, msg) != 0:
                hook_errors += 1
    if mark_read:
        for msg in fresh:
            mid = msg.get("id")
            if isinstance(mid, str):
                client.mark_read(mid)
    return {
        "ok": hook_errors == 0,
        "delivered": len(fresh),
        "ids": [m.get("id") for m in fresh],
        "hook_errors": hook_errors,
        "user_agent": f"firefly-bridge/{__version__}",
    }


def watch_loop(
    *,
    url: str,
    token_file: str | None,
    interval_s: float = DEFAULT_INTERVAL_S,
    once: bool = False,
    inbox: str | None = None,
    on_message: str | None = None,
    mark_read: bool = False,
    state: str | None = None,
    sleeper=None,
    client: MailboxClient | None = None,
) -> dict[str, Any]:
    mailbox_url = resolve_url(url)
    token = None if client is not None else load_token(token_file=token_file)
    mb = client or MailboxClient(mailbox_url, token)
    directory = state_dir(state)
    seen = load_seen(directory)
    inbox_path = Path(inbox).expanduser() if inbox else None
    sleep = sleeper or time.sleep
    last: dict[str, Any] = {"ok": True, "delivered": 0, "passes": 0}
    while True:
        last = poll_once(mb, seen=seen, inbox=inbox_path, on_message=on_message, mark_read=mark_read)
        save_seen(directory, seen)
        last["passes"] = int(last.get("passes") or 0) + 1
        last["state_dir"] = str(directory)
        if once:
            return last
        sleep(max(5.0, float(interval_s)))


def launchd_plist(
    *,
    url: str,
    token_file: str,
    interval_s: int = DEFAULT_INTERVAL_S,
    inbox: str | None = None,
    label: str = "dev.firefly-bridge.watch",
) -> str:
    exe = sys.argv[0] if sys.argv and sys.argv[0].endswith("firefly-bridge") else "firefly-bridge"
    args = [exe, "watch", "--url", url, "--token-file", token_file, "--interval", str(interval_s)]
    if inbox:
        args.extend(["--inbox", inbox])
    arg_xml = "\n".join(f"    <string>{escape(a)}</string>" for a in args)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n<dict>\n'
        f"  <key>Label</key>\n  <string>{escape(label)}</string>\n"
        "  <key>ProgramArguments</key>\n  <array>\n"
        f"{arg_xml}\n"
        "  </array>\n"
        "  <key>RunAtLoad</key>\n  <true/>\n"
        "  <key>KeepAlive</key>\n  <true/>\n"
        "</dict>\n</plist>\n"
    )


def systemd_unit(
    *,
    url: str,
    token_file: str,
    interval_s: int = DEFAULT_INTERVAL_S,
    inbox: str | None = None,
) -> str:
    extra = f" --inbox {shlex.quote(inbox)}" if inbox else ""
    return (
        "[Unit]\n"
        "Description=firefly-bridge mailbox watcher\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart=firefly-bridge watch --url {shlex.quote(url)} "
        f"--token-file {shlex.quote(token_file)} --interval {int(interval_s)}{extra}\n"
        "Restart=on-failure\n"
        "RestartSec=10\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def install_launchd(
    *,
    url: str,
    token_file: str,
    interval_s: int = DEFAULT_INTERVAL_S,
    inbox: str | None = None,
    dest_dir: str | None = None,
) -> dict[str, Any]:
    folder = Path(dest_dir or (Path.home() / "Library" / "LaunchAgents")).expanduser()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "dev.firefly-bridge.watch.plist"
    text = launchd_plist(url=url, token_file=token_file, interval_s=interval_s, inbox=inbox)
    if "Bearer " in text or "token=" in text.lower():
        raise WatchError("refusing to write a plist that looks like it contains a token")
    _write_0600(path, text)
    return {"ok": True, "plist": str(path), "token_in_plist": False}


def cli(args) -> int:
    try:
        url = resolve_url(args.url)
        token_file = args.token_file or os.environ.get("FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE")
        if args.print_systemd:
            if not token_file:
                raise WatchError("--token-file is required (the unit references the 0600 path, never the token)")
            sys.stdout.write(
                systemd_unit(url=url, token_file=str(Path(token_file).expanduser()), interval_s=int(args.interval), inbox=args.inbox)
            )
            return 0
        if args.install_launchd:
            if not token_file:
                raise WatchError("--token-file is required (the plist references the 0600 path, never the token)")
            out = install_launchd(
                url=url,
                token_file=str(Path(token_file).expanduser()),
                interval_s=int(args.interval),
                inbox=args.inbox,
                dest_dir=args.launchd_dir,
            )
            print(json.dumps(out, indent=2, sort_keys=True))
            return 0
        if token_file:
            info = Path(token_file).expanduser().stat()
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise WatchError(f"token file {token_file} must be mode 0600 (owner-only)")
        result = watch_loop(
            url=url,
            token_file=token_file,
            interval_s=float(args.interval),
            once=bool(args.once),
            inbox=args.inbox,
            on_message=args.on_message,
            mark_read=bool(args.mark_read),
            state=args.state_dir,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result.get("ok") else 1
    except (WatchError, MailboxConfigError, MailboxError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True))
        return 1
