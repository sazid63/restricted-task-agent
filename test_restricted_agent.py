from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import demo_report
from restricted_agent import MAX_REQUEST_BYTES, Profile, ReferenceMonitor, dump

ROOT = Path(__file__).resolve().parent


class PolicyTests(unittest.TestCase):
    def test_reproducible_synthetic_cases(self):
        for case_id, profile, raw, reason in demo_report.CASES:
            with self.subTest(case=case_id):
                agent = ReferenceMonitor(profile)
                response, audit = agent.handle(raw)
                self.assertEqual(audit["reason"], reason)
                self.assertEqual(response["decision"], audit["decision"])
                self.assertEqual(agent.dispatches, int(reason == "authorized"))

    def test_no_denial_even_reaches_the_planner(self):
        with patch("restricted_agent.plan", side_effect=AssertionError("planner called")) as planner:
            for case_id, profile, raw, reason in demo_report.CASES:
                if reason != "authorized":
                    with self.subTest(case=case_id):
                        agent = ReferenceMonitor(profile)
                        result, audit = agent.handle(raw)
                        self.assertEqual(result, {"decision": "denied", "reason": reason})
                        self.assertFalse(audit["executed"])
                        self.assertEqual(agent.dispatches, 0)
            planner.assert_not_called()

    def test_count_checks_fixture_integrity(self):
        agent = ReferenceMonitor(Profile.VIEWER)
        for name, expected_count in (("sample-notes", 2), ("sample-checklist", 3)):
            result, _ = agent.handle(demo_report.req("count_items", name))
            self.assertEqual(result, {"decision": "allowed", "result": {"item_count": expected_count}})

    def test_reader_result_does_not_mutate_static_fixture(self):
        agent = ReferenceMonitor(Profile.READER)
        result, _ = agent.handle(demo_report.req("read_fixture"))
        result["result"]["items"].clear()
        result2, _ = agent.handle(demo_report.req("read_fixture"))
        self.assertEqual(result2["result"]["items"],
                         ["Demo: private fixture text", "Second synthetic note"])

    def test_unknown_operator_profile_fails_closed(self):
        agent = ReferenceMonitor("reader")
        with patch("restricted_agent.plan") as planner:
            result, audit = agent.handle(demo_report.req("read_fixture"))
            planner.assert_not_called()
        self.assertEqual(result["reason"], "unknown_profile")
        self.assertFalse(audit["executed"])

    def test_audit_schema_and_redaction_for_allow_and_deny(self):
        agent = ReferenceMonitor(Profile.READER)
        _, allowed = agent.handle(demo_report.req("read_fixture"))
        response, denied = agent.handle(demo_report.req("count_items", "REDACTION_MARKER"))
        keys = {"event", "policy_version", "sequence", "decision", "reason", "executed"}
        self.assertEqual(set(allowed), keys)
        self.assertEqual(set(denied), keys)
        combined = "\n".join(map(dump, (allowed, denied, response)))
        for value in ("REDACTION_MARKER", "sample-notes", "private fixture text", "reader", "read_fixture"):
            self.assertNotIn(value, combined)
        self.assertEqual((allowed["sequence"], denied["sequence"]), (1, 2))

    def test_exact_byte_limit(self):
        agent = ReferenceMonitor(Profile.VIEWER)
        raw = demo_report.req("count_items").ljust(MAX_REQUEST_BYTES, b" ")
        self.assertEqual(agent.handle(raw)[0]["decision"], "allowed")
        self.assertEqual(agent.handle(raw + b" ")[0]["reason"], "request_too_large")

    def test_nonstandard_json_is_rejected(self):
        agent = ReferenceMonitor(Profile.VIEWER)
        response, _ = agent.handle(b'{"action":NaN,"fixture":"sample-notes"}')
        self.assertEqual(response["reason"], "invalid_json")

    def test_empty_malformed_duplicate_and_deep_json_fail_without_dispatch(self):
        malformed = (
            b"", b"  ", b"\xff",
            b'{"action":"count_items","fixture":"sample-notes","fixture":"sample-notes"}',
            b"[" * 1100 + b"]" * 1100,
        )
        for raw in malformed:
            with self.subTest(size=len(raw)):
                agent = ReferenceMonitor(Profile.READER)
                response, audit = agent.handle(raw)
                self.assertEqual(response["reason"], "invalid_json")
                self.assertFalse(audit["executed"])
                self.assertEqual(agent.dispatches, 0)

    def test_unexpected_field_is_never_ignored(self):
        agent = ReferenceMonitor(Profile.READER)
        response, _ = agent.handle(demo_report.req("count_items", extra="not supported"))
        self.assertEqual(response["reason"], "invalid_schema")
        self.assertEqual(agent.dispatches, 0)


class CLITests(unittest.TestCase):
    def cli(self, raw, *args):
        return subprocess.run([sys.executable, "-B", str(ROOT / "restricted_agent.py"), *args],
                              input=raw, capture_output=True, check=False, timeout=5)

    def test_cli_default_viewer_count(self):
        run = self.cli(demo_report.req("count_items"))
        self.assertEqual(run.returncode, 0)
        self.assertEqual(json.loads(run.stdout)["result"]["item_count"], 2)
        self.assertTrue(json.loads(run.stderr)["executed"])

    def test_cli_default_viewer_read_denial(self):
        run = self.cli(demo_report.req("read_fixture"))
        self.assertEqual(run.returncode, 2)
        self.assertEqual(json.loads(run.stdout)["reason"], "not_authorized")
        self.assertFalse(json.loads(run.stderr)["executed"])
        self.assertNotIn(b"private fixture text", run.stdout + run.stderr)

    def test_cli_reader_is_explicit_local_context(self):
        run = self.cli(demo_report.req("read_fixture"), "--operator-profile", "reader")
        self.assertEqual(run.returncode, 0)
        self.assertEqual(len(json.loads(run.stdout)["result"]["items"]), 2)
        self.assertNotIn(b"private fixture text", run.stderr)


if __name__ == "__main__":
    unittest.main()