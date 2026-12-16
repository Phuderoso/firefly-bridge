"""``python -m firefly_bridge.demo``: the offline HMAC request/response demo.

Same code as ``examples/offline_hmac_demo.py`` in the repository.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from firefly_bridge.envelope import generate_key_file, load_key, sign_text, verify_text

SESSION = "sess-demo-0001"


class MockServer:
    """Verifies signed requests and answers with a signed response."""

    def __init__(self, keys: dict[str, bytes]):
        self.keys = keys
        self.seen_nonces: set[str] = set()
        self.counter = 0

    def handle(self, signed_request: str, *, sender: str) -> dict:
        verdict = verify_text(
            self.keys[sender],
            signed_request,
            prefix=f"{sender}: ",
            expected_sender=sender,
            expected_session_id=SESSION,
            seen_nonces=self.seen_nonces,
        )
        if not verdict.valid:
            return {"accepted": False, "reason": verdict.reason}
        self.counter += 1
        body = f"received {verdict.message_id}: {(verdict.body or '').upper()}"
        signed = sign_text(
            self.keys["server"],
            prefix="server: ",
            sender="server",
            session_id=SESSION,
            message_id=f"resp_{self.counter:04d}",
            body=body,
        )
        return {"accepted": True, "reason": verdict.reason, "response": signed}


def run_demo() -> dict:
    steps: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="firefly-bridge-demo-") as tmp:
        keys = {
            name: load_key(generate_key_file(Path(tmp) / f"{name}.key"))
            for name in ("agent-a", "server")
        }
        server = MockServer(keys)

        request = sign_text(
            keys["agent-a"],
            prefix="agent-a: ",
            sender="agent-a",
            session_id=SESSION,
            message_id="id_demo_0001",
            body="hello from agent-a",
        )
        steps.append({"step": "sign_request", "trailer": request.rsplit("\n", 1)[-1][:60] + "..."})

        reply = server.handle(request, sender="agent-a")
        steps.append({"step": "server_verifies_request", "accepted": reply["accepted"], "reason": reply["reason"]})

        check = verify_text(
            keys["server"],
            reply["response"],
            prefix="server: ",
            expected_sender="server",
            expected_session_id=SESSION,
        )
        steps.append({
            "step": "client_verifies_response",
            "valid": check.valid,
            "reason": check.reason,
            "body": check.body,
        })

        replay = server.handle(request, sender="agent-a")
        steps.append({"step": "replay_same_request", "accepted": replay["accepted"], "reason": replay["reason"]})

        tampered_request = request.replace("hello from agent-a", "hello from agent-b")
        bad = server.handle(tampered_request, sender="agent-a")
        steps.append({"step": "tampered_request", "accepted": bad["accepted"], "reason": bad["reason"]})

        tampered_response = reply["response"].replace("HELLO FROM AGENT-A", "HELLO FROM AGENT-B")
        bad_resp = verify_text(keys["server"], tampered_response, prefix="server: ")
        steps.append({"step": "tampered_response", "valid": bad_resp.valid, "reason": bad_resp.reason})

        wrong_key = verify_text(keys["agent-a"], reply["response"], prefix="server: ")
        steps.append({"step": "response_checked_with_wrong_key", "valid": wrong_key.valid, "reason": wrong_key.reason})

    expected = {
        "server_verifies_request": True,
        "client_verifies_response": True,
        "replay_same_request": False,
        "tampered_request": False,
        "tampered_response": False,
        "response_checked_with_wrong_key": False,
    }
    got = {s["step"]: s.get("accepted", s.get("valid")) for s in steps if s["step"] in expected}
    return {"ok": got == expected, "network": False, "steps": steps}


def main() -> int:
    result = run_demo()
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
