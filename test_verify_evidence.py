import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

from verify_evidence import AUDIT_LIMIT, ROW_LIMIT, SUMMARY_LIMIT, EvidenceError, verify

ROOT = Path(__file__).resolve().parent


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.audit = (ROOT / "evidence" / "policy-audit.jsonl").read_bytes()
        cls.summary = (ROOT / "evidence" / "summary.json").read_bytes()

    def setUp(self):
        self.rows = [json.loads(line) for line in self.audit.splitlines()]
        self.report = json.loads(self.summary)

    def check(self, code):
        audit = ("\n".join(json.dumps(row) for row in self.rows) + "\n").encode()
        with self.assertRaisesRegex(EvidenceError, f"^{code}$"):
            verify(audit, json.dumps(self.report).encode())

    def test_existing_evidence_via_cli(self):
        result = subprocess.run([sys.executable, "-B", str(ROOT / "verify_evidence.py")],
                                capture_output=True, check=False, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {
            "cases": 16, "dispatches": 4, "allowed": 4, "denied": 12,
            "denied_case_dispatches": 0,
        })

    def test_denied_must_not_dispatch(self):
        denied = next(row for row in self.rows if row["decision"] == "denied")
        denied["executed"] = True
        self.check("denied_dispatched")

    def test_allowed_requires_expected_reason_and_dispatch(self):
        original = self.rows[0].copy()
        for column, value in (("reason", "unknown_action"), ("executed", False)):
            with self.subTest(column=column):
                self.rows[0] = {**original, column: value}
                self.check("inconsistent_allow")

    def test_summary_counts_match_reported_events(self):
        original = copy.deepcopy(self.report)
        for field, updated, reason in (
            ("adapter_dispatches", 5, "summary_totals"),
            ("denied_case_dispatches", 1, "summary_totals"),
            ("case_count", 15, "summary_totals"),
            ("outcomes", {"allowed": 5, "denied": 11}, "summary_outcomes"),
            ("reason_counts", {"authorized": 4}, "summary_reason_counts"),
            ("assertion_failures", ["viewer_count_notes"], "summary_assertions"),
        ):
            with self.subTest(field=field):
                self.report = {**original, field: updated}
                self.check(reason)

    def test_extra_or_missing_fields_rejected(self):
        self.rows[0]["additional_field"] = "unused"
        self.check("audit_fields")
        del self.rows[0]["additional_field"]
        del self.report["reason_counts"]
        self.check("summary_fields_or_dataset")

    def test_duplicate_case_rejected(self):
        self.rows[1]["case_id"] = self.rows[0]["case_id"]
        self.check("audit_case_id")

    def test_sequence_starts_at_one_and_increases_per_stream(self):
        original = self.rows[0].copy()
        for value in (0, 3, True):
            with self.subTest(value=value):
                self.rows[0] = {**original, "sequence": value}
                self.check("audit_sequence")
        self.rows[0] = original
        self.rows[1]["sequence"] = 1
        self.check("audit_sequence")

    def test_bounds_and_jsonl_termination(self):
        for raw, summary, reason in (
            (b" " * (AUDIT_LIMIT + 1), self.summary, "file_size_limit"),
            (self.audit, b" " * (SUMMARY_LIMIT + 1), "file_size_limit"),
            (self.audit.rstrip(b"\n"), self.summary, "audit_row_count_or_terminator"),
            (b" " * ROW_LIMIT + self.audit, self.summary, "audit_row_size"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(EvidenceError, f"^{reason}$"):
                    verify(raw, summary)

    def test_duplicate_json_key_rejected(self):
        doubled = self.summary.replace(b'"case_count": 16,',
                                       b'"case_count": 16, "case_count": 16,')
        with self.assertRaisesRegex(EvidenceError, "^duplicate_key$"):
            verify(self.audit, doubled)


if __name__ == "__main__":
    unittest.main()