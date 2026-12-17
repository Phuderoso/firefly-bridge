"""Convert the mailbox MCP tool list into the tool formats other ecosystems expect, and run a
tool call produced by any of them back through MCP.

- OpenAI Chat Completions / Responses, Kimi (Moonshot), DeepSeek, Qwen (DashScope / Qwen-Agent),
  Mistral, xAI Grok, Groq, OpenRouter, LangGraph / LangChain, CrewAI, AutoGen: "function" tools
  with a JSON Schema "parameters" object.
- Anthropic Messages API: {"name", "description", "input_schema"}.
- Gemini (google-genai / Gemini API function calling, Google ADK FunctionTool): function
  declarations restricted to the OpenAPI subset Gemini accepts.

Standard library only.
"""

from __future__ import annotations

import json
import re
from typing import Any

NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
GEMINI_KEYS = {"type", "format", "description", "nullable", "enum", "properties", "required", "items",
               "minItems", "maxItems", "minimum", "maximum", "minLength", "maxLength", "pattern",
               "anyOf", "propertyOrdering", "title", "default"}


def _schema(tool: dict) -> dict:
    s = dict(tool.get("inputSchema") or {"type": "object", "properties": {}})
    s.setdefault("type", "object")
    s.setdefault("properties", {})
    return s


def to_openai(tools: list[dict], *, strict: bool = False) -> list[dict]:
    out = []
    for t in tools:
        params = json.loads(json.dumps(_schema(t)))
        fn: dict[str, Any] = {"name": t["name"], "description": (t.get("description") or "")[:1024],
                              "parameters": params}
        if strict:
            props = params.get("properties", {})
            req = set(params.get("required", []))
            for k, v in props.items():
                v.pop("default", None)
                if k not in req:
                    ty = v.get("type")
                    if isinstance(ty, str):
                        v["type"] = [ty, "null"]
            params["required"] = list(props)
            params["additionalProperties"] = False
            fn["strict"] = True
        out.append({"type": "function", "function": fn})
    return out


def to_responses(tools: list[dict]) -> list[dict]:
    """OpenAI Responses API flat function tools."""
    return [{"type": "function", **t["function"]} for t in to_openai(tools)]


def to_anthropic(tools: list[dict]) -> list[dict]:
    return [{"name": t["name"], "description": t.get("description") or "", "input_schema": _schema(t)} for t in tools]


def _gemini_clean(s: Any) -> Any:
    if isinstance(s, dict):
        out = {}
        for k, v in s.items():
            if k not in GEMINI_KEYS:
                continue
            if k == "properties":
                out[k] = {pk: _gemini_clean(pv) for pk, pv in v.items()}
            elif k == "enum":
                out[k] = [str(x) for x in v]  # Gemini enums are strings
                if s.get("type") in ("integer", "number"):
                    out["type"] = "string"
                    out["format"] = "enum"
            elif k == "items":
                out[k] = _gemini_clean(v)
            else:
                out[k] = v
        if "type" in out and isinstance(out["type"], str):
            out["type"] = out["type"].upper()
        return out
    return s


def to_gemini(tools: list[dict]) -> list[dict]:
    decls = []
    for t in tools:
        params = _gemini_clean(_schema(t))
        if not params.get("properties"):
            params = None
        d = {"name": t["name"], "description": t.get("description") or ""}
        if params:
            d["parameters"] = params
        decls.append(d)
    return [{"functionDeclarations": decls}]


def validate_openai(tools: list[dict]) -> list[str]:
    problems = []
    seen = set()
    for t in tools:
        fn = t.get("function", {})
        name = fn.get("name", "")
        if not NAME_RE.match(name):
            problems.append(f"bad name {name!r}")
        if name in seen:
            problems.append(f"duplicate {name}")
        seen.add(name)
        p = fn.get("parameters", {})
        if p.get("type") != "object":
            problems.append(f"{name}: parameters.type must be object")
        for k in p.get("required", []):
            if k not in p.get("properties", {}):
                problems.append(f"{name}: required {k} not in properties")
    return problems


def validate_args(tool: dict, args: dict) -> list[str]:
    """Minimal JSON Schema check of tool-call arguments (type, required, enum, maxLength)."""
    s = _schema(tool)
    errs = []
    if not isinstance(args, dict):
        return ["arguments must be an object"]
    for k in s.get("required", []):
        if k not in args:
            errs.append(f"missing {k}")
    tmap = {"string": str, "integer": int, "boolean": bool, "number": (int, float), "array": list, "object": dict}
    for k, v in args.items():
        spec = s.get("properties", {}).get(k)
        if spec is None:
            errs.append(f"unknown argument {k}")
            continue
        ty = spec.get("type")
        if isinstance(ty, str) and ty in tmap and not isinstance(v, tmap[ty]):
            errs.append(f"{k}: expected {ty}")
        if "enum" in spec and v not in spec["enum"]:
            errs.append(f"{k}: not in enum")
        if isinstance(v, str) and "maxLength" in spec and len(v) > spec["maxLength"]:
            errs.append(f"{k}: too long")
    return errs


def _args(a: Any) -> dict:
    """Arguments may arrive as a JSON string. Some models append stray characters (seen live:
    an extra closing brace from gemini-3.5-flash-lite); take the first complete JSON object."""
    if isinstance(a, dict):
        return a
    a = str(a).strip()
    try:
        return json.loads(a)
    except ValueError:
        obj, _ = json.JSONDecoder().raw_decode(a)
        return obj


def parse_tool_call(obj: Any) -> tuple[str, dict]:
    """Accept the tool-call shapes the ecosystems emit and return (name, arguments)."""
    if isinstance(obj, str):
        m = re.search(r"\{.*\}", obj, re.S)
        obj = _args(m.group(0) if m else obj)
    if "tool_calls" in obj:  # OpenAI / Kimi / DeepSeek / Qwen / Mistral message
        obj = obj["tool_calls"][0]
    if "function" in obj:  # OpenAI tool_call
        fn = obj["function"]
        return fn["name"], _args(fn.get("arguments", {}))
    if "functionCall" in obj:  # Gemini
        return obj["functionCall"]["name"], obj["functionCall"].get("args", {})
    if obj.get("type") == "tool_use":  # Anthropic
        return obj["name"], obj.get("input", {})
    if "name" in obj:
        return obj["name"], _args(obj.get("arguments", obj.get("args", obj.get("input", {}))))
    raise ValueError("unrecognized tool call shape")
