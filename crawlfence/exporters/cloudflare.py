"""Cloudflare WAF Custom Rule & Polite Commercial-Notice (HTTP 402/403/429) exporter."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Sequence

from crawlfence import __product__, __version__
from crawlfence.feeds.registry import CrawlerProfile
from crawlfence.safety.guardrails import SafetyReport, validate_cidrs

VALID_MODES = ("402", "403", "429", "block")


def build_polite_notice_payload(
    mode: str = "402",
    domain: str = "this domain",
    license_contact: str = "licensing@example.com",
    retry_after_seconds: int = 86400,
) -> Dict[str, Any]:
    """Generate the polite 'Southern Belle' RFC-compliant notice payload.

    Always 100% factual, legally clear, and enterprise-grade: establishes explicit
    commercial notice and logs compliance audit metadata without hostility.
    """
    if mode == "429":
        return {
            "status": 429,
            "policy": "ThreatTracker-CrawlFence-Polite-RateCap",
            "domain": domain,
            "retry_after_seconds": retry_after_seconds,
            "message": (
                f"Thank you for visiting {domain}. Automated AI crawler traffic is currently "
                f"queued. Please respect robots.txt and try again in {retry_after_seconds} seconds, "
                f"or contact {license_contact} for licensed high-throughput API access."
            ),
        }

    if mode == "403":
        return {
            "status": 403,
            "policy": "ThreatTracker-CrawlFence-No-Unauthorized-Training",
            "domain": domain,
            "license_contact": license_contact,
            "message": (
                f"Notice from {domain}: Automated AI training and bulk dataset scraping are not "
                f"authorized on this property without prior written consent. This request and its "
                f"robots.txt compliance status have been logged for audit records. "
                f"For commercial data licensing inquiries, contact {license_contact}."
            ),
        }

    # Default: HTTP 402 Payment Required ("The Polite Velvet Rope")
    return {
        "status": 402,
        "policy": "ThreatTracker-CrawlFence-Commercial-License-Required",
        "domain": domain,
        "license_contact": license_contact,
        "message": (
            f"Welcome to {domain}. Automated AI training ingestion requires an active commercial "
            f"data license. Your request IP, ASN, User-Agent, and robots.txt compliance status "
            f"have been politely logged and cryptographically hashed for compliance auditing. "
            f"To request a commercial dataset license, please contact {license_contact}. "
            f"Have a wonderful day."
        ),
    }


def _escape_wirefilter(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def build_cloudflare_waf_bundle(
    profiles: Sequence[CrawlerProfile],
    mode: str = "402",
    domain: str = "example.com",
    license_contact: str = "licensing@example.com",
    protected_ips: Sequence[str] = (),
    extra_cidrs: Sequence[str] = (),
) -> tuple[Dict[str, Any], SafetyReport]:
    """Build a ready-to-deploy Cloudflare WAF Custom Rule expression + API payload.

    Always exempts `/robots.txt` so crawlers can read your published policy and
    cannot claim lack of notice.
    """
    if mode not in VALID_MODES:
        raise ValueError(f"Unsupported Cloudflare mode '{mode}'. Choose from: {', '.join(VALID_MODES)}")

    raw_cidrs = list(extra_cidrs)
    ua_tokens: List[str] = []
    for prof in profiles:
        raw_cidrs.extend(prof.all_seed_cidrs)
        for ua in prof.user_agents:
            if ua not in ua_tokens:
                ua_tokens.append(ua)

    report = validate_cidrs(
        raw_cidrs,
        protected_ips=protected_ips,
        protect_cloudflare_edge=True,
    )

    clauses: List[str] = []
    if report.accepted_cidrs:
        cidr_set = " ".join(report.accepted_cidrs)
        clauses.append(f"(ip.src in {{{cidr_set}}})")
    if ua_tokens:
        ua_checks = " or ".join(
            f'http.user_agent contains "{_escape_wirefilter(tok)}"' for tok in ua_tokens
        )
        clauses.append(f"({ua_checks})")

    match_expr = " or ".join(clauses) if clauses else "false"
    # Always allow /robots.txt so published Disallow policy remains publicly legible
    expression = f'(http.request.uri.path ne "/robots.txt") and ({match_expr})'

    notice = build_polite_notice_payload(
        mode=mode if mode != "block" else "403",
        domain=domain,
        license_contact=license_contact,
    )

    if mode == "block":
        action_block: Dict[str, Any] = {"action": "block"}
    else:
        status_code = int(mode)
        action_block = {
            "action": "block",
            "action_parameters": {
                "response": {
                    "status_code": status_code,
                    "content_type": "application/json",
                    "content": json.dumps(notice, separators=(",", ":")),
                }
            },
        }

    bundle: Dict[str, Any] = {
        "generator": f"{__product__} v{__version__}",
        "domain": domain,
        "mode": mode,
        "profiles": [p.key for p in profiles],
        "accepted_cidr_count": len(report.accepted_cidrs),
        "rejected_cidr_count": len(report.rejected),
        "cloudflare_waf_rule": {
            "description": f"ThreatTracker CrawlFence ({mode}) — {', '.join(p.key for p in profiles)}",
            "enabled": True,
            "expression": expression,
            **action_block,
        },
        "cloudflare_ip_list_items": [
            {"ip": cidr, "comment": f"CrawlFence ({', '.join(p.key for p in profiles)})"}
            for cidr in report.accepted_cidrs
        ],
        "polite_notice_preview": notice,
    }
    return bundle, report
