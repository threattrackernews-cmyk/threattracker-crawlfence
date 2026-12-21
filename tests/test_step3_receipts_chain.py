"""Step 3 Proof Tests: SHA-256 Tamper-Evident Proof-of-Trespass Compliance Receipts."""

import json
import tempfile
import unittest
from pathlib import Path

from crawlfence.audit.log_parser import parse_log_line, parse_robots_txt
from crawlfence.audit.scorecard import build_scorecard
from crawlfence.receipts.evidence import (
    generate_compliance_receipt,
    render_receipt_markdown,
    verify_receipt_chain,
)


class TestStep3ComplianceReceipts(unittest.TestCase):
    def _build_sample_report(self):
        policy = parse_robots_txt("User-agent: ClaudeBot\nDisallow: /\n")
        lines = [
            '160.79.104.12 - - [20/Dec/2026:14:02:00 +0000] "GET /robots.txt HTTP/1.1" 200 200 "-" "ClaudeBot/1.0"',
            '160.79.104.12 - - [20/Dec/2026:14:02:01 +0000] "GET /ip/secret-doc HTTP/1.1" 402 420 "-" "ClaudeBot/1.0"',
            '160.79.104.12 - - [20/Dec/2026:14:02:02 +0000] "GET /ip/secret-doc-2 HTTP/1.1" 402 420 "-" "ClaudeBot/1.0"',
        ]
        events = [e for e in (parse_log_line(l) for l in lines) if e is not None]
        return build_scorecard(events, robots_policy=policy), policy

    def test_receipt_chain_verifies_and_catches_tampering(self):
        report, policy = self._build_sample_report()
        with tempfile.TemporaryDirectory() as tmpdir:
            receipt_file = Path(tmpdir) / "evidence.receipt.jsonl"
            summary = generate_compliance_receipt(
                report=report,
                domain="threattrackerlabs.com",
                output_path=receipt_file,
                robots_policy=policy,
                license_contact="licensing@threattrackerlabs.com",
            )
            self.assertEqual(summary["total_violations"], 2)
            self.assertEqual(summary["total_records"], 4)  # genesis + 2 violations + seal

            # 1. Intact chain must verify cleanly
            ok = verify_receipt_chain(receipt_file)
            self.assertTrue(ok.valid, ok.error)
            self.assertEqual(ok.violations_verified, 2)
            self.assertEqual(ok.final_chain_sha256, summary["final_chain_sha256"])

            # 2. Markdown report contains seal hash and verification command
            md = render_receipt_markdown(summary, report)
            self.assertIn(summary["final_chain_sha256"], md)
            self.assertIn("verify-receipt", md)

            # 3. Single-byte content tamper must FAIL immediately
            original_lines = receipt_file.read_text(encoding="utf-8").splitlines()
            tampered_rec = json.loads(original_lines[1])
            tampered_rec["status"] = 200  # Attempt to alter logged 402 -> 200
            tampered_lines = list(original_lines)
            tampered_lines[1] = json.dumps(tampered_rec, sort_keys=True, separators=(",", ":"))
            tampered_path = Path(tmpdir) / "tampered.receipt.jsonl"
            tampered_path.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")

            bad = verify_receipt_chain(tampered_path)
            self.assertFalse(bad.valid)
            self.assertIn("Tampered", bad.error or "")

            # 4. Deleting a middle violation record must FAIL immediately
            deleted_path = Path(tmpdir) / "deleted.receipt.jsonl"
            deleted_path.write_text(
                "\n".join([original_lines[0], original_lines[2], original_lines[3]]) + "\n",
                encoding="utf-8",
            )
            bad_del = verify_receipt_chain(deleted_path)
            self.assertFalse(bad_del.valid)


if __name__ == "__main__":
    unittest.main()
