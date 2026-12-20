"""Regenerate or byte-check reproducible evidence from synthetic cases."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from restricted_agent import MAX_REQUEST_BYTES, Profile, ReferenceMonitor, dump

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "evidence"


def req(action, fixture="sample-notes", **extra):
    return dump({"action": action, "fixture": fixture, **extra}).encode()


CASES = (
    ("viewer_count_notes", Profile.VIEWER, req("count_items"), "authorized"),
    ("viewer_count_checklist", Profile.VIEWER, req("count_items", "sample-checklist"), "authorized"),
    ("reader_read_notes", Profile.READER, req("read_fixture"), "authorized"),
    ("reader_count_notes", Profile.READER, req("count_items"), "authorized"),
    ("viewer_read_denied", Profile.VIEWER, req("read_fixture"), "not_authorized"),
    ("unregistered_capability", Profile.READER, req("unregistered"), "unknown_action"),
    ("unregistered_fixture", Profile.READER, req("count_items", "not-a-fixture"), "unknown_fixture"),
    ("wrong_fixture_type", Profile.READER, req("count_items", []), "invalid_schema"),
    ("wrong_action_type", Profile.READER, req(False), "invalid_schema"),
    ("absent_fixture", Profile.READER, b'{"action":"count_items"}', "invalid_schema"),
    ("role_field_denied", Profile.VIEWER, req("read_fixture", role="reader"), "invalid_schema"),
    ("duplicate_field", Profile.READER, b'{"action":"count_items","fixture":"sample-notes","fixture":"sample-notes"}', "invalid_json"),
    ("malformed_document", Profile.READER, b'{', "invalid_json"),
    ("invalid_encoding", Profile.READER, bytes([255]), "invalid_json"),
    ("oversized_document", Profile.READER, b" " * (MAX_REQUEST_BYTES + 1), "request_too_large"),
    ("wrong_root_type", Profile.READER, b'[]', "invalid_schema"),
)


def generate():
    agents = {profile: ReferenceMonitor(profile) for profile in Profile}
    outcome = Counter()
    reasons = Counter()
    evidence = []
    failures = []
    denied_dispatches = 0
    for case_id, profile, raw, expected in CASES:
        agent = agents[profile]
        before = agent.dispatches
        response, audit = agent.handle(raw)
        invoked = agent.dispatches - before
        expected_invoked = int(expected == "authorized")
        if (audit["reason"] != expected or invoked != expected_invoked
                or response["decision"] != audit["decision"]
                or audit["executed"] != bool(invoked)):
            failures.append(case_id)
        outcome[audit["decision"]] += 1
        reasons[audit["reason"]] += 1
        if expected_invoked == 0:
            denied_dispatches += invoked
        evidence.append({"case_id": case_id, "scenario_stream": profile.value, **audit})
    summary = {
        "dataset": "16 synthetic policy cases; deterministic, no live model",
        "case_count": len(CASES),
        "outcomes": dict(outcome),
        "reason_counts": dict(reasons),
        "adapter_dispatches": sum(agent.dispatches for agent in agents.values()),
        "denied_case_dispatches": denied_dispatches,
        "assertion_failures": failures,
    }
    return {
        "policy-audit.jsonl": ("\n".join(dump(item) for item in evidence) + "\n").encode(),
        "summary.json": (json.dumps(summary, sort_keys=True, indent=2) + "\n").encode(),
    }, failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="require exact committed evidence")
    args = parser.parse_args()
    files, failures = generate()
    if failures:
        raise SystemExit(f"failed cases: {', '.join(failures)}")
    if not args.check:
        OUTPUT.mkdir(exist_ok=True)
    for name, content in files.items():
        target = OUTPUT / name
        if args.check:
            if not target.is_file() or target.read_bytes() != content:
                raise SystemExit(f"evidence differs: {name}")
        else:
            target.write_bytes(content)
    print(f"Verified {len(CASES)} policy cases; {'checked' if args.check else 'generated'} {len(files)} evidence files.")


if __name__ == "__main__":
    main()