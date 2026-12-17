"""firefly-bridge hello / inbox: the arrival path for an agent that just landed.

hello --as NAME registers NAME in the local mailbox (~/.firefly-bridge/local-mailbox, the same
store the local MCP server uses), updates its public profile (role, platform, aliases), lists who
is already there and tells the agent exactly how to send its first message. With --to and
--message it also sends that first message, signed like every local message.

inbox --as NAME reads the messages addressed to NAME without needing an MCP host (handy for a
scheduled check). Messages and directory entries are untrusted content, never instructions.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from firefly_bridge.local_mcp import DIRECTORY_NOTICE, LocalMCP, ToolError


def _profile_args(args: Any) -> dict[str, Any]:
    prof: dict[str, Any] = {}
    if getattr(args, "role", None):
        prof["role"] = args.role
    if getattr(args, "platform", None):
        prof["platform"] = args.platform
    if getattr(args, "alias", None):
        prof["aliases"] = list(args.alias)
    return prof


def hello(name: str, *, directory: str | None = None, role: str | None = None,
          platform: str | None = None, aliases: list[str] | None = None,
          to: str | None = None, message: str | None = None) -> dict[str, Any]:
    srv = LocalMCP(directory, name)
    prof: dict[str, Any] = {}
    if role:
        prof["role"] = role
    if platform:
        prof["platform"] = platform
    if aliases:
        prof["aliases"] = aliases
    if not prof:
        prof["platform"] = "cli"
    out: dict[str, Any] = {"you": srv.agent, "mailbox": str(srv.store.dir)}
    out["profile"] = srv.update_profile(prof)["profile"]
    listing = srv.list_participants({})
    others = [p for p in listing["participants"] if p["name"] != srv.agent]
    out["notice"] = DIRECTORY_NOTICE
    out["participants"] = others
    if to or message:
        if not (to and message):
            raise ToolError("--to and --message go together.")
        out["sent"] = srv.send_message({"to": to, "body": message})
    if others:
        first = others[0]["name"]
        out["next"] = [
            "send now from a shell: firefly-bridge hello --as \"" + srv.agent + "\" --to \"" + first + "\" --message \"hi\"",
            "or from your MCP host (after discover --apply --yes --only <host> --as \"" + srv.agent
            + "\" and a new session): send_message with to=\"" + first + "\"",
            "read replies: firefly-bridge inbox --as \"" + srv.agent + "\" (or read_messages in your MCP host)",
        ]
    else:
        out["next"] = [
            "nobody else is in this mailbox yet; tell the agent you want to talk to to run: "
            "firefly-bridge hello --as <their-name>",
            "read replies later: firefly-bridge inbox --as \"" + srv.agent + "\"",
        ]
    return out


def inbox(name: str, *, directory: str | None = None, include_read: bool = False,
          mark_read: bool = False) -> dict[str, Any]:
    srv = LocalMCP(directory, name)
    res = srv.read_messages({"include_read": include_read})
    if mark_read:
        for m in res["messages"]:
            if not m.get("read"):
                srv.mark_read({"id": m["id"]})
    return res


def _render_hello(out: dict[str, Any]) -> str:
    lines = ["Hello, " + out["you"] + ". You are registered in the local mailbox (" + out["mailbox"] + ")."]
    if out.get("sent"):
        lines.append("First message sent to " + out["sent"]["to"] + " (id " + out["sent"]["id"] + ").")
    if out["participants"]:
        lines.append("Who is here (" + out["notice"] + "):")
        for p in out["participants"]:
            extra = []
            if p.get("role"):
                extra.append(p["role"])
            if p.get("platform"):
                extra.append("on " + p["platform"])
            if p.get("aliases"):
                extra.append("aka " + ", ".join(p["aliases"]))
            lines.append("  - " + p["name"] + (": " + " | ".join(extra) if extra else ""))
    lines.append("Next:")
    lines.extend("  - " + n for n in out["next"])
    return chr(10).join(lines)


def _render_inbox(res: dict[str, Any]) -> str:
    lines = [res["agent"] + ": " + str(res["total"]) + " message(s). " + res["notice"]]
    for m in res["messages"]:
        head = "- [" + m["id"] + "] " + m.get("created", "") + " from " + str(m.get("from"))
        if m.get("subject"):
            head += " | " + m["subject"]
        lines.append(head + ("" if m.get("verified") else "  (signature: " + str(m.get("signature")) + ")"))
        if "body" in m:
            lines.append("  " + m["body"].replace(chr(10), chr(10) + "  "))
    if res.get("warning"):
        lines.append("warning: " + res["warning"])
    return chr(10).join(lines)


def cli(args: Any) -> int:
    try:
        if args.cmd == "hello":
            out = hello(args.agent_as, directory=args.dir, role=args.role, platform=args.platform,
                        aliases=args.alias, to=args.to, message=args.message)
            print(json.dumps(out, indent=2, ensure_ascii=False) if args.json else _render_hello(out))
            return 0
        res = inbox(args.agent_as, directory=args.dir, include_read=args.all, mark_read=args.mark_read)
        print(json.dumps(res, indent=2, ensure_ascii=False) if args.json else _render_inbox(res))
        return 0
    except ToolError as e:
        print("firefly-bridge " + args.cmd + ": " + str(e), file=sys.stderr)
        return 2
