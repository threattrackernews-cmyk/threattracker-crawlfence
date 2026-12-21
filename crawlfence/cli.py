"""ThreatTracker CrawlFence CLI.

Zero-dependency sovereign perimeter control for AI crawlers:
  - `profiles`        List modular AI crawler switches and category groups
  - `audit`           Scan nginx/Apache/Caddy/Cloudflare logs -> A-F Politeness Scorecard
  - `receipt`         Generate SHA-256 hash-chained Proof-of-Trespass compliance receipt
  - `verify-receipt`  Independently verify any CrawlFence receipt offline
  - `export`          Generate nftables, Cloudflare WAF, nginx, or Caddy configs
  - `apply`           Dry-run (default) or atomically apply isolated Linux nftables table
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from crawlfence import __product__, __vendor__, __version__, __website__
from crawlfence.audit.log_parser import RobotsPolicy, parse_log_file, parse_robots_txt
from crawlfence.audit.scorecard import build_scorecard, render_scorecard_table
from crawlfence.exporters.cloudflare import build_cloudflare_waf_bundle
from crawlfence.exporters.nftables import apply_nftables_ruleset, render_nftables_ruleset
from crawlfence.exporters.webproxy import render_caddy_snippet, render_nginx_snippet
from crawlfence.feeds.registry import (
    PROFILE_GROUPS,
    list_profiles,
    refresh_profile_from_url,
    resolve_selection,
)
from crawlfence.receipts.evidence import (
    generate_compliance_receipt,
    render_receipt_markdown,
    verify_receipt_chain,
)


def _load_robots(path: Optional[str]) -> Optional[RobotsPolicy]:
    if not path:
        return None
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return parse_robots_txt(text)


def _cmd_profiles(args: argparse.Namespace) -> int:
    profiles = list_profiles()
    if args.json:
        payload = {
            "groups": PROFILE_GROUPS,
            "profiles": [
                {
                    "key": p.key,
                    "display_name": p.display_name,
                    "category": p.category,
                    "asns": list(p.asns),
                    "user_agents": list(p.user_agents),
                    "seed_cidr_count": len(p.all_seed_cidrs),
                    "official_docs_url": p.official_docs_url,
                }
                for p in profiles
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"{__product__} v{__version__} — Modular AI Crawler Switchboard")
    print("=" * 84)
    print(f"  {'KEY':<17} {'CATEGORY':<13} {'CIDRS':>5}  {'USER-AGENTS'}")
    print("  " + "-" * 80)
    for p in profiles:
        uas = ", ".join(p.user_agents[:3])
        if len(p.user_agents) > 3:
            uas += f" (+{len(p.user_agents) - 3})"
        print(f"  {p.key:<17} {p.category:<13} {len(p.all_seed_cidrs):>5}  {uas}")
    print("\nCategory Presets:")
    for gname, members in sorted(PROFILE_GROUPS.items()):
        print(f"  {gname:<17} -> {', '.join(members)}")
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    policy = _load_robots(args.robots)
    events = parse_log_file(args.log_file)
    report = build_scorecard(events, robots_policy=policy)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render_scorecard_table(report))

    if args.receipt_out:
        summary = generate_compliance_receipt(
            report=report,
            domain=args.domain,
            output_path=args.receipt_out,
            robots_policy=policy,
            license_contact=args.contact,
        )
        print(f"\n[+] Tamper-evident receipt written: {summary['receipt_path']}")
        print(f"[+] Final SHA-256 Chain Seal:       {summary['final_chain_sha256']}")
        if args.markdown_out:
            md = render_receipt_markdown(summary, report)
            Path(args.markdown_out).write_text(md, encoding="utf-8")
            print(f"[+] Compliance summary Markdown:    {args.markdown_out}")

    return 0


def _cmd_receipt(args: argparse.Namespace) -> int:
    policy = _load_robots(args.robots)
    events = parse_log_file(args.log_file)
    report = build_scorecard(events, robots_policy=policy)
    summary = generate_compliance_receipt(
        report=report,
        domain=args.domain,
        output_path=args.output,
        robots_policy=policy,
        license_contact=args.contact,
    )
    if args.markdown_out:
        md = render_receipt_markdown(summary, report)
        Path(args.markdown_out).write_text(md, encoding="utf-8")

    print(json.dumps(summary, indent=2))
    return 0


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    result = verify_receipt_chain(args.receipt_file)
    if args.json:
        print(
            json.dumps(
                {
                    "valid": result.valid,
                    "records_checked": result.records_checked,
                    "violations_verified": result.violations_verified,
                    "final_chain_sha256": result.final_chain_sha256,
                    "error": result.error,
                },
                indent=2,
            )
        )
    else:
        if result.valid:
            print(f"[PASS] Receipt chain INTACT ({result.records_checked} records, {result.violations_verified} violations).")
            print(f"       Final SHA-256 Seal: {result.final_chain_sha256}")
        else:
            print(f"[FAIL] Receipt integrity FAILED: {result.error}", file=sys.stderr)
    return 0 if result.valid else 2


def _collect_online_extra_cidrs(profiles, protected_ips: Sequence[str], refresh_online: bool) -> List[str]:
    if not refresh_online:
        return []
    extra: List[str] = []
    for prof in profiles:
        if prof.official_json_feed_url:
            try:
                cidrs, _ = refresh_profile_from_url(prof, protected_ips=protected_ips)
                extra.extend(cidrs)
            except Exception as exc:
                print(f"[warn] Online refresh skipped for {prof.key} ({exc}); using verified seed CIDRs.", file=sys.stderr)
    return extra


def _cmd_export(args: argparse.Namespace) -> int:
    profiles = resolve_selection(block=args.block, allow=args.allow or ())
    if not profiles:
        print("[error] No crawler profiles selected after applying --allow exclusions.", file=sys.stderr)
        return 1

    protected = args.protect_ip or ()
    extra = _collect_online_extra_cidrs(profiles, protected, args.refresh_online)

    if args.target == "nftables":
        output_text, report = render_nftables_ruleset(
            profiles=profiles,
            protected_ips=protected,
            ports=args.port or (80, 443),
            extra_cidrs=extra,
        )
    elif args.target == "cloudflare":
        cf_mode = "block" if args.mode == "drop" else args.mode
        bundle, report = build_cloudflare_waf_bundle(
            profiles=profiles,
            mode=cf_mode,
            domain=args.domain,
            license_contact=args.contact,
            protected_ips=protected,
            extra_cidrs=extra,
        )
        output_text = json.dumps(bundle, indent=2)
    elif args.target == "nginx":
        web_mode = "drop" if args.mode == "block" else args.mode
        output_text, report = render_nginx_snippet(
            profiles=profiles,
            mode=web_mode,
            domain=args.domain,
            license_contact=args.contact,
            protected_ips=protected,
            extra_cidrs=extra,
        )
    elif args.target == "caddy":
        web_mode = "drop" if args.mode == "block" else args.mode
        output_text, report = render_caddy_snippet(
            profiles=profiles,
            mode=web_mode,
            domain=args.domain,
            license_contact=args.contact,
            protected_ips=protected,
            extra_cidrs=extra,
        )
    else:
        print(f"[error] Unknown target '{args.target}'", file=sys.stderr)
        return 1

    if args.output:
        Path(args.output).write_text(output_text, encoding="utf-8")
        print(f"[+] Exported {args.target} config -> {args.output}")
        print(
            f"[+] Guardrails: {len(report.accepted_v4)} IPv4 + {len(report.accepted_v6)} IPv6 accepted, "
            f"{len(report.rejected)} unsafe CIDRs blocked."
        )
    else:
        print(output_text)
    return 0


def _cmd_apply(args: argparse.Namespace) -> int:
    profiles = resolve_selection(block=args.block, allow=args.allow or ())
    if not profiles:
        print("[error] No crawler profiles selected.", file=sys.stderr)
        return 1

    protected = args.protect_ip or ()
    extra = _collect_online_extra_cidrs(profiles, protected, args.refresh_online)
    ruleset, report = render_nftables_ruleset(
        profiles=profiles,
        protected_ips=protected,
        ports=args.port or (80, 443),
        extra_cidrs=extra,
    )
    res = apply_nftables_ruleset(ruleset, report, dry_run=not args.execute)
    print(f"[{'DRY-RUN' if res.dry_run else ('APPLIED' if res.applied else 'ERROR')}] {res.message}")
    if args.show_rules:
        print("\n" + ruleset)
    return 0 if (res.dry_run or res.applied) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crawlfence",
        description=(
            f"{__product__} v{__version__} ({__vendor__} — {__website__})\n"
            "Sovereign AI Crawler Audit, Polite Commercial Enforcement (HTTP 402/403/429), "
            "Isolated nftables/Cloudflare/nginx Perimeter Control & SHA-256 Receipts."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{__product__} {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # profiles
    p_prof = sub.add_parser("profiles", help="List available AI crawler profiles and category presets.")
    p_prof.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p_prof.set_defaults(func=_cmd_profiles)

    # audit
    p_audit = sub.add_parser("audit", help="Scan access logs and render the A-F Politeness Scorecard.")
    p_audit.add_argument("log_file", help="Path to nginx/Apache CLF, Caddy JSON, or Cloudflare JSON log.")
    p_audit.add_argument("--robots", help="Optional path to your published robots.txt to score violations.")
    p_audit.add_argument("--domain", default="example.com", help="Your site domain name.")
    p_audit.add_argument("--contact", default="licensing@example.com", help="Commercial licensing contact email.")
    p_audit.add_argument("--receipt-out", help="Optional path to write a SHA-256 Proof-of-Trespass .receipt.jsonl.")
    p_audit.add_argument("--markdown-out", help="Optional path to write a Markdown compliance summary.")
    p_audit.add_argument("--json", action="store_true", help="Output machine-readable JSON scorecard.")
    p_audit.set_defaults(func=_cmd_audit)

    # receipt
    p_rec = sub.add_parser("receipt", help="Generate a SHA-256 hash-chained Proof-of-Trespass receipt.")
    p_rec.add_argument("log_file", help="Path to access log file.")
    p_rec.add_argument("--domain", required=True, help="Domain name covered by this receipt.")
    p_rec.add_argument("--robots", help="Path to published robots.txt file.")
    p_rec.add_argument("--contact", default="licensing@example.com", help="Licensing contact email.")
    p_rec.add_argument("-o", "--output", required=True, help="Output path for .receipt.jsonl.")
    p_rec.add_argument("--markdown-out", help="Optional Markdown summary output path.")
    p_rec.set_defaults(func=_cmd_receipt)

    # verify-receipt
    p_ver = sub.add_parser("verify-receipt", help="Verify cryptographic integrity of a CrawlFence receipt offline.")
    p_ver.add_argument("receipt_file", help="Path to .receipt.jsonl file.")
    p_ver.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    p_ver.set_defaults(func=_cmd_verify_receipt)

    # export
    p_exp = sub.add_parser("export", help="Export safe perimeter rules for nftables, Cloudflare, nginx, or Caddy.")
    p_exp.add_argument("--target", required=True, choices=["nftables", "cloudflare", "nginx", "caddy"])
    p_exp.add_argument("--block", nargs="+", required=True, help="Profiles or groups to block (e.g., anthropic bytedance or all-ai-training).")
    p_exp.add_argument("--allow", nargs="*", help="Profiles to keep allowed (exempted from --block).")
    p_exp.add_argument("--mode", default="402", choices=["402", "403", "429", "block", "drop"], help="Enforcement mode (default: 402 Payment Required).")
    p_exp.add_argument("--domain", default="example.com", help="Your domain name for polite notices.")
    p_exp.add_argument("--contact", default="licensing@example.com", help="Commercial licensing email for notices.")
    p_exp.add_argument("--protect-ip", action="append", help="Admin IP/CIDR that guardrails must never block.")
    p_exp.add_argument("--port", action="append", type=int, help="Target TCP port for nftables (default: 80 443).")
    p_exp.add_argument("--refresh-online", action="store_true", help="Fetch latest official JSON IP feeds online before exporting.")
    p_exp.add_argument("-o", "--output", help="Write exported rules to file instead of stdout.")
    p_exp.set_defaults(func=_cmd_export)

    # apply
    p_app = sub.add_parser("apply", help="Validate (dry-run default) or atomically apply isolated Linux nftables table.")
    p_app.add_argument("--block", nargs="+", required=True, help="Profiles or groups to block.")
    p_app.add_argument("--allow", nargs="*", help="Profiles to keep allowed.")
    p_app.add_argument("--protect-ip", action="append", help="Admin IP/CIDR that guardrails must never block.")
    p_app.add_argument("--port", action="append", type=int, help="Target TCP port (default: 80 443).")
    p_app.add_argument("--refresh-online", action="store_true", help="Refresh official JSON feeds before applying.")
    p_app.add_argument("--show-rules", action="store_true", help="Print the generated nftables ruleset.")
    p_app.add_argument("--execute", action="store_true", help="Actually apply to kernel nftables (default is safe dry-run).")
    p_app.set_defaults(func=_cmd_apply)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
