"""Fixture-only reference monitor and deterministic task adapter."""
from __future__ import annotations

import argparse
import json
import sys
from enum import Enum
from types import MappingProxyType

MAX_REQUEST_BYTES = 4096
POLICY_VERSION = "1"
FIXTURES = MappingProxyType({
    "sample-notes": ("Demo: private fixture text", "Second synthetic note"),
    "sample-checklist": ("Review synthetic input", "Check synthetic output", "Archive"),
})


class Profile(Enum):
    VIEWER = "viewer"
    READER = "reader"


GRANTS = MappingProxyType({
    Profile.VIEWER: frozenset({"count_items"}),
    Profile.READER: frozenset({"count_items", "read_fixture"}),
})
ACTIONS = frozenset({"count_items", "read_fixture"})


def count_items(fixture: str) -> dict:
    return {"item_count": len(FIXTURES[fixture])}


def read_fixture(fixture: str) -> dict:
    return {"items": list(FIXTURES[fixture])}


def plan(action: str):
    """Fixed lookup, not an LLM or a free-form command planner."""
    return {"count_items": count_items, "read_fixture": read_fixture}[action]


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate field")
        obj[key] = value
    return obj


def reject_constant(value):
    raise ValueError("not JSON")


def decode(raw: bytes):
    if len(raw) > MAX_REQUEST_BYTES:
        return None, "request_too_large"
    try:
        request = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                             parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError):
        return None, "invalid_json"
    if (type(request) is not dict
            or request.keys() != {"action", "fixture"}
            or any(type(value) is not str for value in request.values())):
        return None, "invalid_schema"
    return request, None


class ReferenceMonitor:
    """Call with a profile bound by the trusted host, never from the task body."""

    def __init__(self, profile: Profile):
        self.profile = profile
        self.dispatches = 0
        self.sequence = 0

    def handle(self, raw: bytes) -> tuple[dict, dict]:
        self.sequence += 1
        request, reason = decode(raw)
        grant = GRANTS.get(self.profile)
        if reason is None:
            action, fixture = request["action"], request["fixture"]
            if grant is None:
                reason = "unknown_profile"
            elif action not in ACTIONS:
                reason = "unknown_action"
            elif action not in grant:
                reason = "not_authorized"
            elif fixture not in FIXTURES:
                reason = "unknown_fixture"

        audit = {
            "event": "task_policy_decision",
            "policy_version": POLICY_VERSION,
            "sequence": self.sequence,
            "decision": "denied",
            "reason": reason,
            "executed": False,
        }
        if reason is not None:
            return {"decision": "denied", "reason": reason}, audit

        adapter = plan(action)
        self.dispatches += 1
        result = adapter(fixture)
        audit.update(decision="allowed", reason="authorized", executed=True)
        return {"decision": "allowed", "result": result}, audit


def dump(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operator-profile", choices=[p.value for p in Profile],
                        default=Profile.VIEWER.value,
                        help="trusted local operator context (not authentication)")
    args = parser.parse_args()
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    response, audit = ReferenceMonitor(Profile(args.operator_profile)).handle(raw)
    print(dump(response))
    print(dump(audit), file=sys.stderr)
    return 0 if response["decision"] == "allowed" else 2


if __name__ == "__main__":
    raise SystemExit(main())