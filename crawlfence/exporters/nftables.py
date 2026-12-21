"""Isolated Linux nftables generator & safe dry-run-first applier.

Owns ONLY `table inet threattracker_crawlfence` so UFW, firewalld, Docker,
WireGuard/Tailscale, and existing SSH rules remain 100% untouched.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Sequence

from crawlfence import __product__, __version__
from crawlfence.feeds.registry import CrawlerProfile
from crawlfence.safety.guardrails import SafetyReport, validate_cidrs

TABLE_NAME = "threattracker_crawlfence"


@dataclass
class ApplyResult:
    applied: bool
    dry_run: bool
    command: str
    message: str
    safety_report: SafetyReport


def render_nftables_ruleset(
    profiles: Sequence[CrawlerProfile],
    protected_ips: Sequence[str] = (),
    protect_cloudflare_edge: bool = True,
    ports: Sequence[int] = (80, 443),
    extra_cidrs: Sequence[str] = (),
) -> tuple[str, SafetyReport]:
    """Generate an atomic, isolated `nftables` ruleset for the selected profiles."""
    raw_cidrs = list(extra_cidrs)
    for prof in profiles:
        raw_cidrs.extend(prof.all_seed_cidrs)

    report = validate_cidrs(
        raw_cidrs,
        protected_ips=protected_ips,
        protect_cloudflare_edge=protect_cloudflare_edge,
    )

    profile_names = ", ".join(p.key for p in profiles) or "custom"
    port_list = ", ".join(str(int(p)) for p in ports) if ports else "80, 443"

    lines = [
        f"# {__product__} v{__version__} — Isolated Atomic nftables Ruleset",
        f"# Profiles: {profile_names}",
        "# Owns ONLY `table inet threattracker_crawlfence` (never touches UFW/Docker/SSH).",
        "",
        f"table inet {TABLE_NAME}",
        f"delete table inet {TABLE_NAME}",
        "",
        f"table inet {TABLE_NAME} {{",
        "    set blocked_crawlers_v4 {",
        "        type ipv4_addr",
        "        flags interval",
        "        auto-merge",
    ]
    if report.accepted_v4:
        lines.append("        elements = {")
        for idx, cidr in enumerate(report.accepted_v4):
            comma = "," if idx < len(report.accepted_v4) - 1 else ""
            lines.append(f"            {cidr}{comma}")
        lines.append("        }")
    lines.append("    }")
    lines.append("")

    lines.extend(
        [
            "    set blocked_crawlers_v6 {",
            "        type ipv6_addr",
            "        flags interval",
            "        auto-merge",
        ]
    )
    if report.accepted_v6:
        lines.append("        elements = {")
        for idx, cidr in enumerate(report.accepted_v6):
            comma = "," if idx < len(report.accepted_v6) - 1 else ""
            lines.append(f"            {cidr}{comma}")
        lines.append("        }")
    lines.append("    }")
    lines.append("")

    lines.extend(
        [
            "    chain input {",
            "        type filter hook input priority -5; policy accept;",
            "        iifname \"lo\" accept",
            "        ct state established,related accept",
            f"        tcp dport {{ {port_list} }} ip saddr @blocked_crawlers_v4 counter drop",
            f"        tcp dport {{ {port_list} }} ip6 saddr @blocked_crawlers_v6 counter drop",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines), report


def render_nftables_teardown() -> str:
    """Cleanly remove only CrawlFence's isolated nftables table."""
    return f"delete table inet {TABLE_NAME}\n"


def apply_nftables_ruleset(
    ruleset: str,
    safety_report: SafetyReport,
    dry_run: bool = True,
) -> ApplyResult:
    """Apply (or dry-run validate) the isolated nftables ruleset.

    Safe by default (`dry_run=True`): prints/checks without mutating kernel state
    until the operator explicitly passes `--execute`.
    """
    nft_bin = shutil.which("nft")
    if dry_run:
        return ApplyResult(
            applied=False,
            dry_run=True,
            command="nft -f - (DRY-RUN — no firewall changes made)",
            message=(
                f"Dry-run validated {len(safety_report.accepted_v4)} IPv4 and "
                f"{len(safety_report.accepted_v6)} IPv6 CIDRs "
                f"({len(safety_report.rejected)} unsafe CIDRs blocked by guardrails). "
                "Re-run with --execute as root to apply atomically."
            ),
            safety_report=safety_report,
        )

    if not nft_bin:
        return ApplyResult(
            applied=False,
            dry_run=False,
            command="nft",
            message="nft binary not found in PATH; install nftables or use --target nginx/cloudflare.",
            safety_report=safety_report,
        )

    # Pre-check syntax with `nft -c -f -` before touching live kernel tables
    check = subprocess.run(
        [nft_bin, "-c", "-f", "-"],
        input=ruleset,
        text=True,
        capture_output=True,
        check=False,
    )
    if check.returncode != 0:
        return ApplyResult(
            applied=False,
            dry_run=False,
            command=f"{nft_bin} -c -f -",
            message=f"nftables syntax check failed (aborted cleanly): {check.stderr.strip()}",
            safety_report=safety_report,
        )

    applied = subprocess.run(
        [nft_bin, "-f", "-"],
        input=ruleset,
        text=True,
        capture_output=True,
        check=False,
    )
    if applied.returncode != 0:
        return ApplyResult(
            applied=False,
            dry_run=False,
            command=f"{nft_bin} -f -",
            message=f"nftables apply failed (requires root/CAP_NET_ADMIN): {applied.stderr.strip()}",
            safety_report=safety_report,
        )

    return ApplyResult(
        applied=True,
        dry_run=False,
        command=f"{nft_bin} -f -",
        message=(
            f"Applied isolated table `inet {TABLE_NAME}` with "
            f"{len(safety_report.accepted_v4)} IPv4 + {len(safety_report.accepted_v6)} IPv6 CIDRs."
        ),
        safety_report=safety_report,
    )
