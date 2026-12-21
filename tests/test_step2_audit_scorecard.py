"""Step 2 Proof Tests: Multi-Format Log Parsing, robots.txt & A-F Politeness Scorecard."""

import json
import unittest

from crawlfence.audit.log_parser import (
    parse_log_line,
    parse_robots_txt,
)
from crawlfence.audit.scorecard import build_scorecard, render_scorecard_table


SAMPLE_ROBOTS = """
# Published Crawler Policy
User-agent: ClaudeBot
Disallow: /

User-agent: Bytespider
Disallow: /

User-agent: GPTBot
Disallow: /private/
"""


class TestStep2AuditAndScorecard(unittest.TestCase):
    def test_parse_clf_caddy_and_cloudflare_formats(self):
        clf = '160.79.104.12 - - [20/Dec/2026:14:22:01 +0000] "GET /blog/post HTTP/1.1" 200 18432 "-" "ClaudeBot/1.0"'
        ev_clf = parse_log_line(clf)
        self.assertIsNotNone(ev_clf)
        self.assertEqual(ev_clf.ip, "160.79.104.12")
        self.assertEqual(ev_clf.path, "/blog/post")
        self.assertEqual(ev_clf.bytes_sent, 18432)
        self.assertEqual(ev_clf.source_format, "clf")

        caddy = json.dumps(
            {
                "ts": 1797827000.1,
                "status": 402,
                "size": 512,
                "request": {
                    "remote_ip": "47.246.16.88",
                    "method": "GET",
                    "uri": "/docs/api",
                    "headers": {"User-Agent": ["Mozilla/5.0 (Windows NT 10.0)"]},
                },
            }
        )
        ev_caddy = parse_log_line(caddy)
        self.assertIsNotNone(ev_caddy)
        self.assertEqual(ev_caddy.ip, "47.246.16.88")
        self.assertEqual(ev_caddy.status, 402)
        self.assertEqual(ev_caddy.source_format, "caddy_json")

        cf = json.dumps(
            {
                "ClientIP": "20.171.206.10",
                "EdgeStartTimestamp": "2026-12-20T15:00:00Z",
                "ClientRequestMethod": "GET",
                "ClientRequestURI": "/robots.txt",
                "EdgeResponseStatus": 200,
                "EdgeResponseBytes": 240,
                "ClientRequestUserAgent": "GPTBot/1.2",
            }
        )
        ev_cf = parse_log_line(cf)
        self.assertIsNotNone(ev_cf)
        self.assertEqual(ev_cf.ip, "20.171.206.10")
        self.assertEqual(ev_cf.source_format, "cloudflare_json")

    def test_politeness_scorecard_grades_and_ua_spoofing(self):
        policy = parse_robots_txt(SAMPLE_ROBOTS)
        raw_lines = [
            # Human visitor (ignored by scorecard)
            '198.51.100.7 - - [20/Dec/2026:14:00:00 +0000] "GET / HTTP/1.1" 200 5000 "-" "Mozilla/5.0"',
            # Polite GPTBot: checks robots.txt and only visits allowed public page -> Grade A
            '20.171.206.10 - - [20/Dec/2026:14:01:00 +0000] "GET /robots.txt HTTP/1.1" 200 200 "-" "GPTBot/1.2"',
            '20.171.206.10 - - [20/Dec/2026:14:01:05 +0000] "GET /public/about HTTP/1.1" 200 4096 "-" "GPTBot/1.2"',
            # Anthropic ClaudeBot: checks robots.txt, ignores Disallow: /, gets 402, keeps hitting -> Grade D/F
            '160.79.104.12 - - [20/Dec/2026:14:02:00 +0000] "GET /robots.txt HTTP/1.1" 200 200 "-" "ClaudeBot/1.0"',
            '160.79.104.12 - - [20/Dec/2026:14:02:01 +0000] "GET /articles/1 HTTP/1.1" 402 400 "-" "ClaudeBot/1.0"',
            '160.79.104.12 - - [20/Dec/2026:14:02:02 +0000] "GET /articles/2 HTTP/1.1" 402 400 "-" "ClaudeBot/1.0"',
            '160.79.104.12 - - [20/Dec/2026:14:02:03 +0000] "GET /articles/3 HTTP/1.1" 402 400 "-" "ClaudeBot/1.0"',
            '160.79.104.12 - - [20/Dec/2026:14:02:04 +0000] "GET /articles/4 HTTP/1.1" 402 400 "-" "ClaudeBot/1.0"',
            # ByteDance CIDR spoofing a generic Mozilla desktop UA -> Automatic Grade F!
            '47.246.16.88 - - [20/Dec/2026:14:05:00 +0000] "GET /research/paper HTTP/1.1" 200 99000 "-" "Mozilla/5.0 (Macintosh)"',
        ]
        events = [e for e in (parse_log_line(l) for l in raw_lines) if e is not None]
        report = build_scorecard(events, robots_policy=policy)

        by_key = {s.profile_key: s for s in report.scores}
        self.assertEqual(by_key["openai"].grade, "A")
        self.assertEqual(by_key["openai"].robots_violations, 0)

        self.assertEqual(by_key["anthropic"].grade, "D")
        self.assertEqual(by_key["anthropic"].robots_violations, 4)
        self.assertEqual(by_key["anthropic"].post_notice_hits, 3)

        self.assertEqual(by_key["bytedance"].grade, "F")
        self.assertEqual(by_key["bytedance"].ua_spoof_hits, 1)

        table = render_scorecard_table(report)
        self.assertIn("POLITENESS SCORECARD", table)
        self.assertIn("ByteDance (Bytespider)", table)
        self.assertIn("[F]", table)
        self.assertIn("[A]", table)

    def test_ipv4_mapped_ipv6_unwrapping_detects_spoof(self):
        line = '::ffff:160.79.104.12 - - [20/Dec/2026:14:05:00 +0000] "GET /docs HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'
        ev = parse_log_line(line)
        self.assertIsNotNone(ev)
        report = build_scorecard([ev])
        self.assertEqual(len(report.scores), 1)
        self.assertEqual(report.scores[0].profile_key, "anthropic")
        self.assertEqual(report.scores[0].grade, "F")
        self.assertEqual(report.scores[0].ua_spoof_hits, 1)


if __name__ == "__main__":
    unittest.main()
