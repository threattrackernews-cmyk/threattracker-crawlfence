"""Step 1 Proof Tests: Modular AI Crawler Registry & Anti-Self-Brick Guardrails."""

import json
import unittest

from crawlfence.feeds.registry import (
    CRAWLER_PROFILES,
    list_profiles,
    parse_json_prefix_feed,
    resolve_selection,
)
from crawlfence.safety.guardrails import validate_cidrs


class TestStep1RegistryAndSafety(unittest.TestCase):
    def test_all_builtin_seed_cidrs_pass_guardrails(self):
        for prof in list_profiles():
            report = validate_cidrs(prof.all_seed_cidrs, protect_cloudflare_edge=True)
            self.assertFalse(
                report.has_rejections,
                f"Built-in profile '{prof.key}' had rejected CIDRs: {report.rejected}",
            )

    def test_switchboard_group_minus_allow(self):
        selected = resolve_selection(block=["all-ai-training"], allow=["openai", "apple"])
        keys = [p.key for p in selected]
        self.assertIn("anthropic", keys)
        self.assertIn("bytedance", keys)
        self.assertNotIn("openai", keys)
        self.assertNotIn("apple", keys)

    def test_unknown_profile_raises_clean_key_error(self):
        with self.assertRaises(KeyError):
            resolve_selection(block=["nonexistent-bot"])

    def test_json_prefix_feed_parser(self):
        payload = json.dumps(
            {
                "prefixes": [
                    {"ipv4Prefix": "20.171.206.0/24"},
                    {"ipv6Prefix": "2607:6bc0::/48"},
                    {"ignored": "junk"},
                ]
            }
        ).encode("utf-8")
        cidrs = parse_json_prefix_feed(payload)
        self.assertEqual(cidrs, ["20.171.206.0/24", "2607:6bc0::/48"])

    def test_guardrails_block_all_self_brick_vectors(self):
        dangerous = [
            "0.0.0.0/0",          # Default route
            "::/0",               # IPv6 default route
            "127.0.0.1/32",       # Loopback
            "::1/128",            # IPv6 loopback
            "10.0.0.0/8",         # RFC1918
            "192.168.1.0/24",     # RFC1918 LAN
            "169.254.169.254/32", # Cloud IMDS / link-local
            "100.64.12.5/32",     # CGNAT / Tailscale
            "160.0.0.0/8",        # Overly broad (< /12)
            "2607::/16",          # Overly broad IPv6 (< /28)
            "104.16.5.5/32",      # Cloudflare edge proxy IP
            "not-a-cidr",         # Syntax garbage
            "160.79.104.0/21",    # Valid Anthropic CIDR (should pass!)
        ]
        report = validate_cidrs(dangerous, protect_cloudflare_edge=True)
        self.assertEqual(report.accepted_v4, ["160.79.104.0/21"])
        self.assertEqual(report.accepted_v6, [])
        self.assertEqual(len(report.rejected), 12)

    def test_guardrails_protect_operator_admin_ip(self):
        # If an operator protects an IP inside a candidate CIDR, that CIDR must be rejected.
        report = validate_cidrs(
            ["160.79.104.0/21", "47.246.16.0/20"],
            protected_ips=["160.79.104.42"],
        )
        self.assertEqual(report.accepted_v4, ["47.246.16.0/20"])
        self.assertEqual(len(report.rejected), 1)
        self.assertIn("operator-protected", report.rejected[0].reason)


if __name__ == "__main__":
    unittest.main()
