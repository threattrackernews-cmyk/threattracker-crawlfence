#!/usr/bin/env python3
"""Reproducible performance & safety benchmark suite for ThreatTracker CrawlFence v0.1.0.

Measures real, verifiable performance on this exact machine using zero external
dependencies:
  1. 100,000-line multi-crawler access log audit throughput & peak RSS memory
  2. Anti-Self-Brick CIDR guardrail validation + exporter rendering latency
  3. 1,000-violation SHA-256 compliance receipt seal + offline verification speed
"""

from __future__ import annotations

import json
import resource
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from crawlfence.audit.log_parser import parse_log_file, parse_robots_txt
from crawlfence.audit.scorecard import build_scorecard
from crawlfence.exporters.cloudflare import build_cloudflare_waf_bundle
from crawlfence.exporters.nftables import render_nftables_ruleset
from crawlfence.exporters.webproxy import render_caddy_snippet, render_nginx_snippet
from crawlfence.feeds.registry import resolve_selection
from crawlfence.receipts.evidence import generate_compliance_receipt, verify_receipt_chain
from crawlfence.safety.guardrails import validate_cidrs

LOG_LINES = 100_000


def _generate_synthetic_log(path: Path, count: int) -> None:
    templates = [
        '198.51.100.{i} - - [20/Dec/2026:14:00:00 +0000] "GET /blog/post-{i} HTTP/1.1" 200 14200 "-" "Mozilla/5.0 (X11; Linux x86_64)"\n',
        '203.0.113.{i} - - [20/Dec/2026:14:00:01 +0000] "GET /docs/guide HTTP/1.1" 200 8192 "-" "Mozilla/5.0 (Macintosh)"\n',
        '160.79.104.12 - - [20/Dec/2026:14:00:02 +0000] "GET /research/paper-{i} HTTP/1.1" 402 420 "-" "ClaudeBot/1.0"\n',
        '47.246.16.88 - - [20/Dec/2026:14:00:03 +0000] "GET /articles/item-{i} HTTP/1.1" 200 24576 "-" "Mozilla/5.0 (Windows NT 10.0)"\n',
        '20.171.206.10 - - [20/Dec/2026:14:00:04 +0000] "GET /public/index.html HTTP/1.1" 200 4096 "-" "GPTBot/1.2"\n',
    ]
    with path.open("w", encoding="utf-8") as handle:
        # First lines: bots check robots.txt
        handle.write('20.171.206.10 - - [20/Dec/2026:13:59:58 +0000] "GET /robots.txt HTTP/1.1" 200 240 "-" "GPTBot/1.2"\n')
        handle.write('160.79.104.12 - - [20/Dec/2026:13:59:59 +0000] "GET /robots.txt HTTP/1.1" 200 240 "-" "ClaudeBot/1.0"\n')
        for idx in range(count - 2):
            # 80% normal human traffic, 20% mixed AI crawler traffic
            bucket = idx % 10
            if bucket < 8:
                tpl = templates[bucket % 2]
            elif bucket == 8:
                tpl = templates[2]
            else:
                tpl = templates[3 if (idx % 20 == 9) else 4]
            handle.write(tpl.format(i=(idx % 250) + 1))


def main() -> int:
    policy = parse_robots_txt(
        "User-agent: ClaudeBot\nDisallow: /\n\n"
        "User-agent: Bytespider\nDisallow: /\n\n"
        "User-agent: GPTBot\nDisallow: /private/\n"
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        log_path = tmp / "benchmark_100k.log"
        _generate_synthetic_log(log_path, LOG_LINES)

        # 1. 100k-line audit throughput
        t0 = time.perf_counter()
        report = build_scorecard(parse_log_file(log_path), robots_policy=policy)
        audit_sec = time.perf_counter() - t0
        lines_per_sec = report.total_log_lines / audit_sec

        # 2. Receipt seal + offline verify (first 1,000 violations)
        orig_violations = report.violations
        report.violations = orig_violations[:1000]
        receipt_path = tmp / "bench.receipt.jsonl"

        t1 = time.perf_counter()
        summary = generate_compliance_receipt(
            report=report,
            domain="benchmark.threattrackerlabs.com",
            output_path=receipt_path,
            robots_policy=policy,
        )
        seal_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        verified = verify_receipt_chain(receipt_path)
        verify_ms = (time.perf_counter() - t2) * 1000.0
        assert verified.valid, verified.error

        # 3. Guardrails + all 4 exporters latency
        profiles = resolve_selection(["all-ai-training"])
        poisoned_batch = [
            "0.0.0.0/0", "::/0", "127.0.0.1/32", "::1/128", "10.0.0.0/8",
            "192.168.1.0/24", "169.254.169.254/32", "100.64.0.0/10",
            "160.0.0.0/8", "2607::/16", "104.16.5.5/32", "bad-cidr",
        ]
        t3 = time.perf_counter()
        guard_report = validate_cidrs(poisoned_batch, protected_ips=["160.79.104.55"])
        render_nftables_ruleset(profiles, protected_ips=["198.51.100.10"])
        build_cloudflare_waf_bundle(profiles, mode="402", domain="example.com")
        render_nginx_snippet(profiles, mode="402", domain="example.com")
        render_caddy_snippet(profiles, mode="402", domain="example.com")
        export_ms = (time.perf_counter() - t3) * 1000.0

    # Peak RSS in MB (Linux ru_maxrss is in kilobytes)
    peak_rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0

    results = {
        "log_lines_scanned": report.total_log_lines,
        "crawler_hits_detected": report.matched_crawler_requests,
        "total_violations_detected": len(orig_violations),
        "audit_seconds": round(audit_sec, 3),
        "audit_lines_per_sec": int(lines_per_sec),
        "receipt_violations_sealed": summary["total_violations"],
        "receipt_seal_ms": round(seal_ms, 2),
        "receipt_verify_ms": round(verify_ms, 2),
        "guardrails_blocked_count": len(guard_report.rejected),
        "guardrails_total_poison_tested": len(poisoned_batch),
        "all_4_exporters_total_ms": round(export_ms, 2),
        "peak_rss_mb": round(peak_rss_mb, 1),
        "third_party_dependencies": 0,
    }
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
