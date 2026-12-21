"""Cryptographically hash-chained Proof-of-Trespass Compliance Receipts.

Every receipt is a self-verifying JSON Lines (`.receipt.jsonl`) SHA-256 chain:
  1. Line 0 (`genesis`): Domain, UTC timestamp, SHA-256 digest of the published
     `robots.txt` policy, and CrawlFence version.
  2. Lines 1..N (`violation`): Each observed `robots.txt` disregard, post-402/403
     continued scrape, or User-Agent spoof linked via `prev_sha256` -> `entry_sha256`.
  3. Final Line (`seal`): Aggregate counts, Politeness Grades, and `final_chain_sha256`.

Modifying, deleting, inserting, or reordering even a single byte breaks the chain
and is caught immediately by `verify_receipt_chain()`.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from crawlfence import __product__, __vendor__, __version__
from crawlfence.audit.log_parser import RobotsPolicy
from crawlfence.audit.scorecard import PolitenessReport

GENESIS_PREV_HASH = "0" * 64


def _canonical_json(payload: Dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _hash_record(payload: Dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


@dataclass
class ReceiptVerificationResult:
    valid: bool
    records_checked: int
    violations_verified: int
    final_chain_sha256: str
    error: Optional[str] = None


def generate_compliance_receipt(
    report: PolitenessReport,
    domain: str,
    output_path: Union[str, Path],
    robots_policy: Optional[RobotsPolicy] = None,
    license_contact: str = "",
) -> Dict[str, Any]:
    """Write an fsync-durable SHA-256 hash-chained Proof-of-Trespass receipt."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    robots_text = robots_policy.raw_text if robots_policy is not None else ""
    robots_sha256 = hashlib.sha256(robots_text.encode("utf-8")).hexdigest()

    records: List[Dict[str, Any]] = []
    prev_hash = GENESIS_PREV_HASH

    genesis_body: Dict[str, Any] = {
        "seq": 0,
        "record_type": "genesis",
        "prev_sha256": prev_hash,
        "product": __product__,
        "vendor": __vendor__,
        "version": __version__,
        "domain": domain,
        "generated_utc": now_utc,
        "license_contact": license_contact,
        "robots_txt_present": bool(robots_text.strip()),
        "robots_txt_sha256": robots_sha256,
        "robots_txt_bytes": len(robots_text.encode("utf-8")),
    }
    genesis_hash = _hash_record(genesis_body)
    genesis_record = dict(genesis_body, entry_sha256=genesis_hash)
    records.append(genesis_record)
    prev_hash = genesis_hash

    seq = 1
    for v in report.violations:
        body: Dict[str, Any] = {
            "seq": seq,
            "record_type": "violation",
            "prev_sha256": prev_hash,
            "profile_key": v.profile_key,
            "display_name": v.display_name,
            "timestamp": v.timestamp,
            "ip": v.ip,
            "method": v.method,
            "path": v.path,
            "status": v.status,
            "bytes_sent": v.bytes_sent,
            "user_agent": v.user_agent,
            "match_reason": v.match_reason,
            "violation_types": list(v.violation_types),
        }
        entry_hash = _hash_record(body)
        records.append(dict(body, entry_sha256=entry_hash))
        prev_hash = entry_hash
        seq += 1

    seal_body: Dict[str, Any] = {
        "seq": seq,
        "record_type": "seal",
        "prev_sha256": prev_hash,
        "domain": domain,
        "sealed_utc": now_utc,
        "total_log_lines": report.total_log_lines,
        "matched_crawler_requests": report.matched_crawler_requests,
        "total_crawler_bytes": report.total_crawler_bytes,
        "total_violations": len(report.violations),
        "scores": [s.to_dict() for s in report.scores],
    }
    seal_hash = _hash_record(seal_body)
    records.append(dict(seal_body, entry_sha256=seal_hash))

    with out.open("w", encoding="utf-8") as handle:
        for rec in records:
            handle.write(_canonical_json(rec) + "\n")
        handle.flush()
        os.fsync(handle.fileno())

    return {
        "receipt_path": str(out),
        "domain": domain,
        "generated_utc": now_utc,
        "robots_txt_sha256": robots_sha256,
        "total_records": len(records),
        "total_violations": len(report.violations),
        "final_chain_sha256": seal_hash,
    }


def verify_receipt_chain(receipt_path: Union[str, Path]) -> ReceiptVerificationResult:
    """Independently verify every SHA-256 link, sequence number, and seal in a receipt."""
    path = Path(receipt_path)
    if not path.is_file():
        return ReceiptVerificationResult(
            valid=False,
            records_checked=0,
            violations_verified=0,
            final_chain_sha256="",
            error=f"Receipt file not found: {path}",
        )

    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if len(lines) < 2:
        return ReceiptVerificationResult(
            valid=False,
            records_checked=len(lines),
            violations_verified=0,
            final_chain_sha256="",
            error="Receipt must contain at least genesis and seal records",
        )

    expected_prev = GENESIS_PREV_HASH
    violations_count = 0
    last_hash = ""

    for expected_seq, raw_line in enumerate(lines):
        try:
            rec = json.loads(raw_line)
        except ValueError as exc:
            return ReceiptVerificationResult(
                valid=False,
                records_checked=expected_seq,
                violations_verified=violations_count,
                final_chain_sha256="",
                error=f"Invalid JSON at line {expected_seq + 1}: {exc}",
            )

        if not isinstance(rec, dict) or "entry_sha256" not in rec:
            return ReceiptVerificationResult(
                valid=False,
                records_checked=expected_seq,
                violations_verified=violations_count,
                final_chain_sha256="",
                error=f"Missing entry_sha256 at line {expected_seq + 1}",
            )

        if rec.get("seq") != expected_seq:
            return ReceiptVerificationResult(
                valid=False,
                records_checked=expected_seq,
                violations_verified=violations_count,
                final_chain_sha256="",
                error=f"Sequence mismatch at line {expected_seq + 1}: expected {expected_seq}, got {rec.get('seq')}",
            )

        if rec.get("prev_sha256") != expected_prev:
            return ReceiptVerificationResult(
                valid=False,
                records_checked=expected_seq,
                violations_verified=violations_count,
                final_chain_sha256="",
                error=f"Broken hash chain at seq {expected_seq}",
            )

        claimed_hash = rec["entry_sha256"]
        body = {k: v for k, v in rec.items() if k != "entry_sha256"}
        computed_hash = _hash_record(body)
        if claimed_hash != computed_hash:
            return ReceiptVerificationResult(
                valid=False,
                records_checked=expected_seq,
                violations_verified=violations_count,
                final_chain_sha256="",
                error=f"Tampered record detected at seq {expected_seq}: hash mismatch",
            )

        rtype = rec.get("record_type")
        if expected_seq == 0 and rtype != "genesis":
            return ReceiptVerificationResult(
                valid=False,
                records_checked=1,
                violations_verified=0,
                final_chain_sha256="",
                error="First record must be 'genesis'",
            )
        if rtype == "violation":
            violations_count += 1
        if expected_seq == len(lines) - 1:
            if rtype != "seal":
                return ReceiptVerificationResult(
                    valid=False,
                    records_checked=len(lines),
                    violations_verified=violations_count,
                    final_chain_sha256="",
                    error="Final record must be 'seal'",
                )
            if rec.get("total_violations") != violations_count:
                return ReceiptVerificationResult(
                    valid=False,
                    records_checked=len(lines),
                    violations_verified=violations_count,
                    final_chain_sha256="",
                    error="Seal violation count does not match verified violation records",
                )

        expected_prev = claimed_hash
        last_hash = claimed_hash

    return ReceiptVerificationResult(
        valid=True,
        records_checked=len(lines),
        violations_verified=violations_count,
        final_chain_sha256=last_hash,
        error=None,
    )


def render_receipt_markdown(summary: Dict[str, Any], report: PolitenessReport) -> str:
    """Render an executive/legal-ready Markdown summary of the sealed receipt."""
    lines = [
        f"# ThreatTracker CrawlFence — Proof-of-Trespass Compliance Receipt",
        "",
        f"- **Domain:** `{summary['domain']}`",
        f"- **Generated (UTC):** `{summary['generated_utc']}`",
        f"- **Published `robots.txt` SHA-256:** `{summary['robots_txt_sha256']}`",
        f"- **Final Tamper-Evident Chain SHA-256:** `{summary['final_chain_sha256']}`",
        f"- **Verified Violation Events:** `{summary['total_violations']}`",
        f"- **Chain File:** `{summary['receipt_path']}`",
        "",
        "## AI Crawler Politeness Scorecard",
        "",
        "| Grade | Crawler | Requests | Bytes | Checked `robots.txt` | `robots.txt` Violations | Post-402/403 Hits | Spoofed UA Hits |",
        "|---|---|---:|---:|---|---:|---:|---:|",
    ]
    for s in report.scores:
        lines.append(
            f"| **{s.grade}** | {s.display_name} | {s.total_requests:,} | {s.bytes_transferred:,} | "
            f"{'Yes' if s.checked_robots_txt else 'No'} | {s.robots_violations:,} | "
            f"{s.post_notice_hits:,} | {s.ua_spoof_hits:,} |"
        )
    lines.extend(
        [
            "",
            "## Verification",
            "",
            "Verify chain integrity offline at any time with zero external dependencies:",
            "",
            "```bash",
            f"python3 -m crawlfence verify-receipt {summary['receipt_path']}",
            "```",
            "",
            "*Generated by ThreatTracker CrawlFence — ThreatTracker Labs (https://threattrackerlabs.com)*",
        ]
    )
    return "\n".join(lines)
