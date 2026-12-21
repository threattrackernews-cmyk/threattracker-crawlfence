"""Zero-dependency log parser for nginx, Apache, Caddy JSON, and Cloudflare JSON logs.

Also parses `robots.txt` rules so CrawlFence can prove when an automated crawler
explicitly disregarded published `Disallow` directives or spoofed its User-Agent
from a known vendor CIDR.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple, Union

from crawlfence.feeds.registry import CRAWLER_PROFILES, CrawlerProfile

# Non-backtracking linear pattern for Combined/Common Log Format:
# 160.79.104.12 - - [20/Dec/2026:14:22:01 +0000] "GET /blog/post HTTP/1.1" 200 18432 "-" "ClaudeBot/1.0"
_CLF_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^"\s]+)(?:\s+[^"]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)


@dataclass(frozen=True)
class ParsedLogEvent:
    ip: str
    timestamp: str
    method: str
    path: str
    status: int
    bytes_sent: int
    user_agent: str
    source_format: str
    raw_line: str


@dataclass
class RobotsPolicy:
    """Parsed `robots.txt` Disallow rules keyed by lowercased User-Agent."""

    rules: Dict[str, List[str]] = field(default_factory=dict)
    raw_text: str = ""

    def is_disallowed(self, user_agent: str, path: str, profile: Optional[CrawlerProfile] = None) -> bool:
        """Return True if the requested path is disallowed for this crawler or `*`."""
        clean_path = path.split("?", 1)[0] or "/"
        if clean_path == "/robots.txt":
            return False

        candidates: List[str] = []
        ua_low = user_agent.lower()
        if profile is not None:
            for token in profile.user_agents:
                t_low = token.lower()
                if t_low in self.rules:
                    candidates.append(t_low)
        for agent_key in self.rules:
            if agent_key != "*" and agent_key in ua_low and agent_key not in candidates:
                candidates.append(agent_key)

        # Standard robots.txt precedence: specific group beats wildcard `*`
        if candidates:
            active_keys = candidates
        elif "*" in self.rules:
            active_keys = ["*"]
        else:
            return False

        for key in active_keys:
            for prefix in self.rules.get(key, []):
                if not prefix:
                    continue
                if prefix == "/" or clean_path.startswith(prefix):
                    return True
        return False


def parse_robots_txt(text: str) -> RobotsPolicy:
    """Parse standard `robots.txt` User-agent and Disallow directives."""
    rules: Dict[str, List[str]] = {}
    current_agents: List[str] = []
    saw_rule_since_agent = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        directive = key.strip().lower()
        value = val.strip()
        if directive == "user-agent":
            if saw_rule_since_agent:
                current_agents = []
                saw_rule_since_agent = False
            agent = value.lower()
            if agent:
                current_agents.append(agent)
                rules.setdefault(agent, [])
        elif directive == "disallow" and current_agents:
            saw_rule_since_agent = True
            if value:
                for agent in current_agents:
                    rules.setdefault(agent, []).append(value)

    return RobotsPolicy(rules=rules, raw_text=text)


def _parse_json_log_line(line: str) -> Optional[ParsedLogEvent]:
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None

    # Cloudflare Logpush / HTTP JSON schema
    if "ClientIP" in obj or "ClientRequestURI" in obj:
        return ParsedLogEvent(
            ip=str(obj.get("ClientIP", "")).strip(),
            timestamp=str(obj.get("EdgeStartTimestamp", "")),
            method=str(obj.get("ClientRequestMethod", "GET")),
            path=str(obj.get("ClientRequestURI", "/")),
            status=int(obj.get("EdgeResponseStatus", 0) or 0),
            bytes_sent=int(obj.get("EdgeResponseBytes", 0) or 0),
            user_agent=str(obj.get("ClientRequestUserAgent", "")),
            source_format="cloudflare_json",
            raw_line=line,
        )

    # Caddy structured JSON access log schema
    req = obj.get("request")
    if isinstance(req, dict):
        headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
        ua_val = headers.get("User-Agent", [""])
        ua = ua_val[0] if isinstance(ua_val, list) and ua_val else str(ua_val or "")
        ip_raw = str(req.get("client_ip") or req.get("remote_ip") or "").strip()
        return ParsedLogEvent(
            ip=ip_raw,
            timestamp=str(obj.get("ts", "")),
            method=str(req.get("method", "GET")),
            path=str(req.get("uri", "/")),
            status=int(obj.get("status", 0) or 0),
            bytes_sent=int(obj.get("size", 0) or 0),
            user_agent=ua,
            source_format="caddy_json",
            raw_line=line,
        )

    return None


def parse_log_line(line: str) -> Optional[ParsedLogEvent]:
    """Parse a single access log line from nginx/Apache CLF, Caddy JSON, or Cloudflare JSON."""
    stripped = line.strip()
    if not stripped:
        return None

    if stripped.startswith("{"):
        return _parse_json_log_line(stripped)

    match = _CLF_RE.match(stripped)
    if not match:
        return None

    raw_bytes = match.group("bytes")
    bytes_sent = int(raw_bytes) if raw_bytes.isdigit() else 0
    return ParsedLogEvent(
        ip=match.group("ip"),
        timestamp=match.group("ts"),
        method=match.group("method"),
        path=match.group("path"),
        status=int(match.group("status")),
        bytes_sent=bytes_sent,
        user_agent=match.group("ua") or "",
        source_format="clf",
        raw_line=stripped,
    )


def parse_log_file(path: Union[str, Path], max_lines: int = 500_000) -> Iterator[ParsedLogEvent]:
    """Stream-parse an access log file with bounded line safety."""
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for idx, line in enumerate(handle):
            if idx >= max_lines:
                break
            event = parse_log_line(line)
            if event is not None:
                yield event


class CrawlerMatcher:
    """Fast IP-CIDR + User-Agent classifier with UA-spoofing detection."""

    def __init__(self, profiles: Optional[Sequence[CrawlerProfile]] = None) -> None:
        active = list(profiles) if profiles is not None else list(CRAWLER_PROFILES.values())
        self._profiles: List[CrawlerProfile] = active
        self._cidr_index: List[Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], CrawlerProfile]] = []
        for prof in active:
            for cidr in prof.all_seed_cidrs:
                self._cidr_index.append((ipaddress.ip_network(cidr, strict=False), prof))

    def classify(self, event: ParsedLogEvent) -> Tuple[Optional[CrawlerProfile], str, bool]:
        """Return `(matched_profile, match_reason, ua_spoofed)`.

        `ua_spoofed` is True when the request originates from a vendor's known
        crawler CIDR while omitting that vendor's declared User-Agent token
        (for example, presenting a generic desktop browser User-Agent).
        """
        ua_low = event.user_agent.lower()
        ua_match: Optional[CrawlerProfile] = None
        for prof in self._profiles:
            for token in prof.user_agents:
                if token.lower() in ua_low:
                    ua_match = prof
                    break
            if ua_match is not None:
                break

        ip_match: Optional[CrawlerProfile] = None
        try:
            addr = ipaddress.ip_address(event.ip)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            for net, prof in self._cidr_index:
                if net.version == addr.version and addr in net:
                    ip_match = prof
                    break
        except ValueError:
            ip_match = None

        if ip_match is not None and ua_match is not None and ip_match.key == ua_match.key:
            return ip_match, "ip+ua", False

        if ip_match is not None and ua_match is None:
            # Originated from a known crawler IP block without declaring the crawler UA!
            return ip_match, "ip-only", True

        if ip_match is not None and ua_match is not None and ip_match.key != ua_match.key:
            # Originated from Vendor A's CIDR claiming to be Vendor B's bot!
            return ip_match, "ip-ua-mismatch", True

        if ua_match is not None:
            return ua_match, "ua-only", False

        return None, "none", False


def classify_event(
    event: ParsedLogEvent,
    profiles: Optional[Sequence[CrawlerProfile]] = None,
) -> Tuple[Optional[CrawlerProfile], str, bool]:
    """Convenience single-event wrapper around `CrawlerMatcher`."""
    return CrawlerMatcher(profiles=profiles).classify(event)
