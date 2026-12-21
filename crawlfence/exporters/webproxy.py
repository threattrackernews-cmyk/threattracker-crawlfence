"""Drop-in nginx & Caddy reverse-proxy exporters (drop, 402, 403, 429 modes).

Always exempts `/robots.txt` so crawlers can read your published policy and
cannot claim lack of notice.
"""

from __future__ import annotations

import json
import re
from typing import List, Sequence

from crawlfence import __product__, __version__
from crawlfence.exporters.cloudflare import build_polite_notice_payload
from crawlfence.feeds.registry import CrawlerProfile
from crawlfence.safety.guardrails import SafetyReport, validate_cidrs

VALID_WEB_MODES = ("402", "403", "429", "drop")


def _collect_targets(
    profiles: Sequence[CrawlerProfile],
    protected_ips: Sequence[str],
    extra_cidrs: Sequence[str],
) -> tuple[List[str], SafetyReport]:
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
    return ua_tokens, report


def render_nginx_snippet(
    profiles: Sequence[CrawlerProfile],
    mode: str = "402",
    domain: str = "example.com",
    license_contact: str = "licensing@example.com",
    protected_ips: Sequence[str] = (),
    extra_cidrs: Sequence[str] = (),
) -> tuple[str, SafetyReport]:
    """Generate a drop-in nginx config snippet using `geo` + `map` (zero regex backtracking)."""
    if mode not in VALID_WEB_MODES:
        raise ValueError(f"Unsupported nginx mode '{mode}'. Choose from: {', '.join(VALID_WEB_MODES)}")

    ua_tokens, report = _collect_targets(profiles, protected_ips, extra_cidrs)
    notice = build_polite_notice_payload(
        mode=mode if mode != "drop" else "403",
        domain=domain,
        license_contact=license_contact,
    )
    escaped_json = json.dumps(notice, separators=(",", ":")).replace("\\", "\\\\").replace("'", "\\'")
    profile_list = ", ".join(p.key for p in profiles) or "custom"

    lines = [
        f"# {__product__} v{__version__} — nginx Drop-In Perimeter Config (mode: {mode})",
        f"# Profiles: {profile_list}",
        "# Place `geo` and `map` blocks inside `http { ... }`, and the `if` block inside `server { ... }`.",
        "",
        "geo $crawlfence_blocked_ip {",
        "    default 0;",
    ]
    for cidr in report.accepted_cidrs:
        lines.append(f"    {cidr} 1;")
    lines.append("}")
    lines.append("")

    lines.append("map $http_user_agent $crawlfence_blocked_ua {")
    lines.append("    default 0;")
    for tok in ua_tokens:
        safe_tok = re.escape(tok)
        lines.append(f"    ~*{safe_tok} 1;")
    lines.append("}")
    lines.append("")

    lines.extend(
        [
            'map "$crawlfence_blocked_ip:$crawlfence_blocked_ua:$uri" $crawlfence_enforce {',
            '    default 0;',
            '    "~^.*:/robots\\.txt$" 0;  # Always serve robots.txt to prove clear published notice',
            '    "~^1:.*$" 1;',
            '    "~^0:1:.*$" 1;',
            "}",
            "",
            "# --- Inside your server { ... } block ---",
            "if ($crawlfence_enforce = 1) {",
        ]
    )

    if mode == "drop":
        lines.append("    return 444;  # Silent connection close")
    elif mode == "429":
        lines.append('    add_header Retry-After "86400" always;')
        lines.append('    add_header X-CrawlFence-Policy "Polite-RateCap" always;')
        lines.append("    default_type application/json;")
        lines.append(f"    return 429 '{escaped_json}';")
    elif mode == "403":
        lines.append('    add_header X-CrawlFence-Policy "No-Unauthorized-AI-Training" always;')
        lines.append("    default_type application/json;")
        lines.append(f"    return 403 '{escaped_json}';")
    else:  # 402 Payment Required
        lines.append('    add_header X-CrawlFence-Policy "Commercial-License-Required" always;')
        lines.append("    default_type application/json;")
        lines.append(f"    return 402 '{escaped_json}';")

    lines.append("}")
    lines.append("")
    return "\n".join(lines), report


def render_caddy_snippet(
    profiles: Sequence[CrawlerProfile],
    mode: str = "402",
    domain: str = "example.com",
    license_contact: str = "licensing@example.com",
    protected_ips: Sequence[str] = (),
    extra_cidrs: Sequence[str] = (),
) -> tuple[str, SafetyReport]:
    """Generate a drop-in Caddyfile snippet."""
    if mode not in VALID_WEB_MODES:
        raise ValueError(f"Unsupported Caddy mode '{mode}'. Choose from: {', '.join(VALID_WEB_MODES)}")

    ua_tokens, report = _collect_targets(profiles, protected_ips, extra_cidrs)
    notice = build_polite_notice_payload(
        mode=mode if mode != "drop" else "403",
        domain=domain,
        license_contact=license_contact,
    )
    notice_json = json.dumps(notice, separators=(",", ":"))
    profile_list = ", ".join(p.key for p in profiles) or "custom"

    lines = [
        f"# {__product__} v{__version__} — Caddyfile Snippet (mode: {mode})",
        f"# Profiles: {profile_list}",
        "# Import inside your site block: `import crawlfence.caddy`",
        "",
    ]

    match_clauses: List[str] = []
    if report.accepted_cidrs:
        cidr_args = ", ".join(f'"{c}"' for c in report.accepted_cidrs)
        match_clauses.append(f"remote_ip({cidr_args})")
    if ua_tokens:
        ua_regex = "|".join(re.escape(t) for t in ua_tokens)
        match_clauses.append(f'header_regexp("User-Agent", "(?i)({ua_regex})")')

    if match_clauses:
        combined = " || ".join(match_clauses)
        cel_expr = f'!path("/robots.txt") && ({combined})'
    else:
        cel_expr = "false"

    lines.extend(
        [
            "@crawlfence_blocked {",
            f"    expression `{cel_expr}`",
            "}",
            "",
            "handle @crawlfence_blocked {",
        ]
    )
    if mode == "drop":
        lines.append("    abort")
    elif mode == "429":
        lines.append('    header Content-Type "application/json"')
        lines.append('    header Retry-After "86400"')
        lines.append('    header X-CrawlFence-Policy "Polite-RateCap"')
        lines.append(f"    respond `{notice_json}` 429")
    elif mode == "403":
        lines.append('    header Content-Type "application/json"')
        lines.append('    header X-CrawlFence-Policy "No-Unauthorized-AI-Training"')
        lines.append(f"    respond `{notice_json}` 403")
    else:
        lines.append('    header Content-Type "application/json"')
        lines.append('    header X-CrawlFence-Policy "Commercial-License-Required"')
        lines.append(f"    respond `{notice_json}` 402")
    lines.append("}")
    lines.append("")
    return "\n".join(lines), report
