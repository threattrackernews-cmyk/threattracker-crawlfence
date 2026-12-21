"""Step 4 Proof Tests: nftables, Cloudflare WAF, nginx, Caddy Exporters & End-to-End CLI."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from crawlfence.exporters.cloudflare import build_cloudflare_waf_bundle
from crawlfence.exporters.nftables import TABLE_NAME, apply_nftables_ruleset, render_nftables_ruleset
from crawlfence.exporters.webproxy import render_caddy_snippet, render_nginx_snippet
from crawlfence.feeds.registry import resolve_selection

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestStep4ExportersAndCLI(unittest.TestCase):
    def test_nftables_isolated_table_and_safe_dry_run(self):
        profiles = resolve_selection(["anthropic", "bytedance"])
        ruleset, report = render_nftables_ruleset(
            profiles=profiles,
            protected_ips=["47.246.16.1"],  # Forces ByteDance /20 rejection via guardrail
            ports=(80, 443),
        )
        self.assertIn(f"table inet {TABLE_NAME}", ruleset)
        self.assertIn("160.79.104.0/21", ruleset)
        self.assertNotIn("47.246.16.0/20", ruleset)  # Protected by admin IP guardrail!
        self.assertEqual(len(report.rejected), 1)

        res = apply_nftables_ruleset(ruleset, report, dry_run=True)
        self.assertTrue(res.dry_run)
        self.assertFalse(res.applied)

    def test_cloudflare_waf_polite_402_and_robots_exempt(self):
        profiles = resolve_selection(["anthropic"])
        bundle, report = build_cloudflare_waf_bundle(
            profiles=profiles,
            mode="402",
            domain="threattrackerlabs.com",
            license_contact="licensing@threattrackerlabs.com",
        )
        rule = bundle["cloudflare_waf_rule"]
        self.assertIn('http.request.uri.path ne "/robots.txt"', rule["expression"])
        self.assertIn("160.79.104.0/21", rule["expression"])
        self.assertEqual(rule["action_parameters"]["response"]["status_code"], 402)
        self.assertIn("commercial", rule["action_parameters"]["response"]["content"].lower())
        self.assertEqual(len(report.rejected), 0)

    def test_nginx_and_caddy_402_and_429_modes(self):
        profiles = resolve_selection(["anthropic", "meta"])
        nginx_402, _ = render_nginx_snippet(profiles, mode="402", domain="example.com")
        self.assertIn("return 402", nginx_402)
        self.assertIn("/robots\\.txt", nginx_402)

        nginx_429, _ = render_nginx_snippet(profiles, mode="429", domain="example.com")
        self.assertIn('Retry-After "86400"', nginx_429)
        self.assertIn("return 429", nginx_429)

        caddy_402, _ = render_caddy_snippet(profiles, mode="402", domain="example.com")
        self.assertIn('!path("/robots.txt")', caddy_402)
        self.assertIn("header_regexp", caddy_402)
        self.assertIn("402", caddy_402)

    def test_ua_only_profile_never_overblocks_in_caddy_nginx_cloudflare(self):
        profiles = resolve_selection(["google-extended"])
        caddy_ua, _ = render_caddy_snippet(profiles, mode="402", domain="example.com")
        self.assertIn("Google\\-Extended", caddy_ua)
        self.assertNotIn("remote_ip()", caddy_ua)

        cf_ua, _ = build_cloudflare_waf_bundle(profiles, mode="402", domain="example.com")
        self.assertIn('http.user_agent contains "Google-Extended"', cf_ua["cloudflare_waf_rule"]["expression"])

        nginx_ua, _ = render_nginx_snippet(profiles, mode="402", domain="example.com")
        self.assertIn("Google\\-Extended", nginx_ua)

    def test_end_to_end_cli_workflow(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            robots = tmp / "robots.txt"
            robots.write_text("User-agent: ClaudeBot\nDisallow: /\n", encoding="utf-8")
            logf = tmp / "access.log"
            logf.write_text(
                '160.79.104.12 - - [20/Dec/2026:14:02:00 +0000] "GET /robots.txt HTTP/1.1" 200 100 "-" "ClaudeBot/1.0"\n'
                '160.79.104.12 - - [20/Dec/2026:14:02:01 +0000] "GET /secret HTTP/1.1" 402 400 "-" "ClaudeBot/1.0"\n',
                encoding="utf-8",
            )
            receipt = tmp / "out.receipt.jsonl"
            md = tmp / "summary.md"

            # 1. profiles
            r1 = subprocess.run(
                [sys.executable, "-m", "crawlfence", "profiles", "--json"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("anthropic", json.loads(r1.stdout)["groups"]["all-ai-training"])

            # 2. audit + receipt generation
            r2 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "crawlfence",
                    "audit",
                    str(logf),
                    "--robots",
                    str(robots),
                    "--domain",
                    "demo.example.com",
                    "--receipt-out",
                    str(receipt),
                    "--markdown-out",
                    str(md),
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertTrue(receipt.is_file())
            self.assertTrue(md.is_file())

            # 3. verify-receipt
            r3 = subprocess.run(
                [sys.executable, "-m", "crawlfence", "verify-receipt", str(receipt)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertIn("[PASS]", r3.stdout)

            # 4. export cloudflare JSON
            r4 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "crawlfence",
                    "export",
                    "--target",
                    "cloudflare",
                    "--block",
                    "anthropic",
                    "--mode",
                    "402",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r4.returncode, 0, r4.stderr)
            cf_data = json.loads(r4.stdout)
            self.assertEqual(cf_data["mode"], "402")

            # 5. apply dry-run
            r5 = subprocess.run(
                [sys.executable, "-m", "crawlfence", "apply", "--block", "anthropic"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r5.returncode, 0, r5.stderr)
            self.assertIn("[DRY-RUN]", r5.stdout)


if __name__ == "__main__":
    unittest.main()
