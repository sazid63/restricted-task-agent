"""Validate the static benchmark evidence without calling the agent or generator."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

EVIDENCE = Path(__file__).resolve().parent / "evidence"
AUDIT_LIMIT = 16_384
SUMMARY_LIMIT = 4_096
ROW_LIMIT = 512
CASE_COUNT = 16
DATASET = "16 synthetic policy cases; deterministic, no live model"
STREAMS = frozenset({"viewer", "reader"})
AUDIT_FIELDS = frozenset({
    "case_id", "scenario_stream", "event", "policy_version", "sequence",
    "decision", "reason", "executed",
})
SUMMARY_FIELDS = frozenset({
    "dataset", "case_count", "outcomes", "reason_counts", "adapter_dispatches",
    "denied_case_dispatches", "assertion_failures",
})
DENIAL_REASONS = frozenset({
    "invalid_json", "invalid_schema", "not_authorized", "request_too_large",
    "unknown_action", "unknown_fixture",
})
CASE_ID = re.compile(r"[a-z][a-z0-9_]{0,63}")


class EvidenceError(ValueError):
    """Fixed reason codes; input values never appear in errors."""


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("duplicate_key")
        result[key] = value
    return result


def reject_constant(_):
    raise EvidenceError("invalid_json")


def document(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                          parse_constant=reject_constant)
    except EvidenceError:
        raise
    except (ValueError, RecursionError):
        raise EvidenceError("invalid_json") from None


def exact_fields(obj, keys):
    return type(obj) is dict and obj.keys() == keys


def exact_int(obj, expected):
    return type(obj) is int and obj == expected


def exact_counts(actual, expected):
    return (exact_fields(actual, expected.keys())
            and all(exact_int(actual[key], value) for key, value in expected.items()))


def verify(audit_raw: bytes, summary_raw: bytes) -> dict:
    if len(audit_raw) > AUDIT_LIMIT or len(summary_raw) > SUMMARY_LIMIT:
        raise EvidenceError("file_size_limit")
    rows = audit_raw.split(b"\n")
    if rows[-1] != b"" or len(rows) != CASE_COUNT + 1:
        raise EvidenceError("audit_row_count_or_terminator")

    seen = set()
    decisions = Counter()
    reasons = Counter()
    sequences = Counter()
    dispatches = 0
    for line in rows[:-1]:
        if not 1 <= len(line) <= ROW_LIMIT:
            raise EvidenceError("audit_row_size")
        row = document(line)
        if not exact_fields(row, AUDIT_FIELDS):
            raise EvidenceError("audit_fields")
        case_id = row["case_id"]
        if type(case_id) is not str or CASE_ID.fullmatch(case_id) is None or case_id in seen:
            raise EvidenceError("audit_case_id")
        seen.add(case_id)
        stream = row["scenario_stream"]
        if type(stream) is not str or stream not in STREAMS:
            raise EvidenceError("audit_stream")
        sequences[stream] += 1
        if not exact_int(row["sequence"], sequences[stream]):
            raise EvidenceError("audit_sequence")
        if row["event"] != "task_policy_decision" or row["policy_version"] != "1":
            raise EvidenceError("audit_event_or_version")
        decision, reason, executed = row["decision"], row["reason"], row["executed"]
        if decision == "allowed":
            if reason != "authorized" or executed is not True:
                raise EvidenceError("inconsistent_allow")
        elif decision == "denied":
            if executed is not False:
                raise EvidenceError("denied_dispatched")
            if type(reason) is not str or reason not in DENIAL_REASONS:
                raise EvidenceError("inconsistent_deny")
            if reason == "not_authorized" and stream != "viewer":
                raise EvidenceError("inconsistent_deny")
        else:
            raise EvidenceError("audit_decision")
        decisions[decision] += 1
        reasons[reason] += 1
        dispatches += int(executed)

    if sequences.keys() != STREAMS or decisions.keys() != {"allowed", "denied"}:
        raise EvidenceError("missing_stream_or_outcome")
    summary = document(summary_raw)
    if not exact_fields(summary, SUMMARY_FIELDS) or summary["dataset"] != DATASET:
        raise EvidenceError("summary_fields_or_dataset")
    if any(not exact_int(summary[key], expected) for key, expected in {
        "case_count": len(seen),
        "adapter_dispatches": dispatches,
        "denied_case_dispatches": 0,
    }.items()):
        raise EvidenceError("summary_totals")
    if not exact_counts(summary["outcomes"], decisions):
        raise EvidenceError("summary_outcomes")
    if not exact_counts(summary["reason_counts"], reasons):
        raise EvidenceError("summary_reason_counts")
    if type(summary["assertion_failures"]) is not list or summary["assertion_failures"]:
        raise EvidenceError("summary_assertions")
    return {"cases": len(seen), "dispatches": dispatches,
            "allowed": decisions["allowed"], "denied": decisions["denied"],
            "denied_case_dispatches": 0}


def bounded_read(path, limit):
    with path.open("rb") as file:
        return file.read(limit + 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        result = verify(bounded_read(EVIDENCE / "policy-audit.jsonl", AUDIT_LIMIT),
                        bounded_read(EVIDENCE / "summary.json", SUMMARY_LIMIT))
    except EvidenceError as error:
        print(f"Evidence rejected: {error}", file=sys.stderr)
        return 2
    except OSError:
        print("Evidence rejected: unreadable_evidence", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())