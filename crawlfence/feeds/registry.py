"""Modular AI crawler switchboard registry.

Pure Python standard library. Works 100% offline using verified seed CIDRs and
optionally refreshes official JSON IP feeds when explicitly requested by the
operator. Every CIDR is passed through Anti-Self-Brick safety guardrails before
export or firewall enforcement.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from crawlfence.safety.guardrails import SafetyReport, validate_cidrs


@dataclass(frozen=True)
class CrawlerProfile:
    """Definition of a single crawler vendor/bot switch."""

    key: str
    display_name: str
    vendor: str
    category: str  # "ai-training", "ai-search", "archive"
    asns: Tuple[str, ...]
    user_agents: Tuple[str, ...]
    seed_cidrs_v4: Tuple[str, ...] = field(default_factory=tuple)
    seed_cidrs_v6: Tuple[str, ...] = field(default_factory=tuple)
    official_docs_url: str = ""
    official_json_feed_url: Optional[str] = None
    notes: str = ""

    @property
    def all_seed_cidrs(self) -> Tuple[str, ...]:
        return self.seed_cidrs_v4 + self.seed_cidrs_v6


CRAWLER_PROFILES: Dict[str, CrawlerProfile] = {
    "anthropic": CrawlerProfile(
        key="anthropic",
        display_name="Anthropic (ClaudeBot)",
        vendor="Anthropic",
        category="ai-training",
        asns=("AS399358",),
        user_agents=(
            "ClaudeBot",
            "Claude-Web",
            "Claude-User",
            "Claude-SearchBot",
            "anthropic-ai",
        ),
        seed_cidrs_v4=(
            "160.79.104.0/21",
        ),
        seed_cidrs_v6=(
            "2607:6bc0::/48",
        ),
        official_docs_url="https://docs.anthropic.com/en/api/ip-addresses",
        official_json_feed_url=None,
        notes="Official published Anthropic outbound & crawler IP blocks.",
    ),
    "openai": CrawlerProfile(
        key="openai",
        display_name="OpenAI (GPTBot / OAI-SearchBot)",
        vendor="OpenAI",
        category="ai-training",
        asns=("AS8075",),
        user_agents=(
            "GPTBot",
            "OAI-SearchBot",
            "ChatGPT-User",
        ),
        seed_cidrs_v4=(
            "20.15.240.64/28",
            "20.171.206.0/24",
            "20.171.207.0/24",
            "40.84.180.224/28",
            "52.230.152.0/24",
            "132.196.86.0/24",
            "172.182.202.0/25",
            "172.182.204.0/24",
        ),
        seed_cidrs_v6=(),
        official_docs_url="https://platform.openai.com/docs/bots",
        official_json_feed_url="https://openai.com/gptbot.json",
        notes="Official OpenAI GPTBot/SearchBot CIDRs; supports live JSON refresh.",
    ),
    "bytedance": CrawlerProfile(
        key="bytedance",
        display_name="ByteDance (Bytespider)",
        vendor="ByteDance",
        category="ai-training",
        asns=("AS396986", "AS138699"),
        user_agents=(
            "Bytespider",
            "TikTokSpider",
        ),
        seed_cidrs_v4=(
            "47.246.16.0/20",
            "110.249.201.0/24",
            "110.249.202.0/24",
            "111.225.148.0/24",
            "111.225.149.0/24",
        ),
        seed_cidrs_v6=(),
        official_docs_url="https://www.bytedance.com/",
        official_json_feed_url=None,
        notes="Known high-volume Bytespider crawler ranges and User-Agent signatures.",
    ),
    "meta": CrawlerProfile(
        key="meta",
        display_name="Meta (Meta-ExternalAgent)",
        vendor="Meta",
        category="ai-training",
        asns=("AS32934",),
        user_agents=(
            "Meta-ExternalAgent",
            "Meta-ExternalFetcher",
            "FacebookBot",
        ),
        seed_cidrs_v4=(
            "66.220.144.0/20",
            "69.63.176.0/20",
            "69.171.224.0/19",
            "173.252.64.0/18",
        ),
        seed_cidrs_v6=(
            "2a03:2880::/32",
        ),
        official_docs_url="https://developers.facebook.com/docs/sharing/webmasters/web-crawlers/",
        official_json_feed_url=None,
        notes="Meta AI external crawler ranges and User-Agent signatures.",
    ),
    "perplexity": CrawlerProfile(
        key="perplexity",
        display_name="Perplexity (PerplexityBot)",
        vendor="Perplexity AI",
        category="ai-search",
        asns=("AS14618",),
        user_agents=(
            "PerplexityBot",
            "Perplexity-User",
        ),
        seed_cidrs_v4=(
            "3.224.62.45/32",
            "18.210.90.17/32",
            "34.193.163.52/32",
            "44.208.221.197/32",
            "107.20.236.150/32",
        ),
        seed_cidrs_v6=(),
        official_docs_url="https://docs.perplexity.ai/guides/bots",
        official_json_feed_url="https://www.perplexity.ai/perplexitybot.json",
        notes="Published PerplexityBot NAT endpoints; supports live JSON refresh.",
    ),
    "commoncrawl": CrawlerProfile(
        key="commoncrawl",
        display_name="Common Crawl (CCBot)",
        vendor="Common Crawl",
        category="archive",
        asns=("AS14618",),
        user_agents=(
            "CCBot",
        ),
        seed_cidrs_v4=(
            "34.229.115.206/32",
            "54.84.208.118/32",
        ),
        seed_cidrs_v6=(),
        official_docs_url="https://commoncrawl.org/ccbot",
        official_json_feed_url=None,
        notes="Uses tight endpoints + User-Agent matching to avoid over-blocking AWS.",
    ),
    "amazon": CrawlerProfile(
        key="amazon",
        display_name="Amazon (Amazonbot)",
        vendor="Amazon",
        category="ai-training",
        asns=("AS16509",),
        user_agents=(
            "Amazonbot",
        ),
        seed_cidrs_v4=(
            "52.70.240.171/32",
            "54.236.1.11/32",
        ),
        seed_cidrs_v6=(),
        official_docs_url="https://developer.amazon.com/amazonbot",
        official_json_feed_url=None,
        notes="Amazonbot crawler signatures (conservative IP seed + User-Agent enforcement).",
    ),
    "apple": CrawlerProfile(
        key="apple",
        display_name="Apple (Applebot-Extended)",
        vendor="Apple",
        category="ai-training",
        asns=("AS714",),
        user_agents=(
            "Applebot-Extended",
        ),
        seed_cidrs_v4=(
            "17.58.80.0/20",
            "17.58.96.0/19",
        ),
        seed_cidrs_v6=(),
        official_docs_url="https://support.apple.com/en-us/119829",
        official_json_feed_url=None,
        notes="Apple AI training opt-out crawler slice (never blocks broader AS714 consumer range).",
    ),
    "google-extended": CrawlerProfile(
        key="google-extended",
        display_name="Google AI Training (Google-Extended)",
        vendor="Google",
        category="ai-training",
        asns=("AS15169",),
        user_agents=(
            "Google-Extended",
        ),
        seed_cidrs_v4=(),
        seed_cidrs_v6=(),
        official_docs_url="https://developers.google.com/search/docs/crawling-indexing/google-common-crawlers",
        official_json_feed_url=None,
        notes="Enforced via User-Agent/robots.txt so normal Google Search indexing stays intact.",
    ),
}


PROFILE_GROUPS: Dict[str, Tuple[str, ...]] = {
    "all-ai-training": (
        "anthropic",
        "openai",
        "bytedance",
        "meta",
        "amazon",
        "apple",
        "google-extended",
    ),
    "all-ai": (
        "anthropic",
        "openai",
        "bytedance",
        "meta",
        "perplexity",
        "commoncrawl",
        "amazon",
        "apple",
        "google-extended",
    ),
    "ai-search": (
        "perplexity",
    ),
    "archive": (
        "commoncrawl",
    ),
}


def list_profiles() -> List[CrawlerProfile]:
    """Return all registered crawler profiles in deterministic order."""
    return [CRAWLER_PROFILES[k] for k in sorted(CRAWLER_PROFILES.keys())]


def get_profile(key: str) -> CrawlerProfile:
    """Lookup a single profile by normalized key."""
    norm = key.strip().lower()
    if norm not in CRAWLER_PROFILES:
        valid = ", ".join(sorted(CRAWLER_PROFILES.keys()))
        raise KeyError(f"Unknown crawler profile '{key}'. Valid profiles: {valid}")
    return CRAWLER_PROFILES[norm]


def _expand_tokens(tokens: Iterable[str]) -> List[str]:
    expanded: List[str] = []
    for raw in tokens:
        for part in raw.split(","):
            item = part.strip().lower()
            if not item:
                continue
            if item in PROFILE_GROUPS:
                expanded.extend(PROFILE_GROUPS[item])
            elif item in CRAWLER_PROFILES:
                expanded.append(item)
            else:
                valid = ", ".join(sorted(list(CRAWLER_PROFILES.keys()) + list(PROFILE_GROUPS.keys())))
                raise KeyError(f"Unknown profile or group '{item}'. Valid options: {valid}")
    return expanded


def resolve_selection(
    block: Sequence[str],
    allow: Sequence[str] = (),
) -> List[CrawlerProfile]:
    """Resolve `--block` minus `--allow` into an ordered, deduplicated list of profiles."""
    blocked_keys = _expand_tokens(block)
    allowed_keys: Set[str] = set(_expand_tokens(allow))
    seen: Set[str] = set()
    result: List[CrawlerProfile] = []
    for key in blocked_keys:
        if key in allowed_keys or key in seen:
            continue
        seen.add(key)
        result.append(CRAWLER_PROFILES[key])
    return result


def parse_json_prefix_feed(payload: bytes) -> List[str]:
    """Extract ipv4Prefix / ipv6Prefix entries from official Google/OpenAI/Perplexity JSON feeds."""
    data = json.loads(payload.decode("utf-8"))
    prefixes = data.get("prefixes", [])
    if not isinstance(prefixes, list):
        raise ValueError("Feed JSON missing 'prefixes' list")
    cidrs: List[str] = []
    for entry in prefixes:
        if not isinstance(entry, dict):
            continue
        v4 = entry.get("ipv4Prefix")
        v6 = entry.get("ipv6Prefix")
        if isinstance(v4, str) and v4.strip():
            cidrs.append(v4.strip())
        if isinstance(v6, str) and v6.strip():
            cidrs.append(v6.strip())
    return cidrs


def refresh_profile_from_url(
    profile: CrawlerProfile,
    timeout_seconds: float = 10.0,
    protected_ips: Sequence[str] = (),
) -> Tuple[List[str], SafetyReport]:
    """Fetch an official JSON feed for a profile and filter through Anti-Self-Brick guardrails.

    Only called when the operator explicitly passes `--refresh-online`.
    Falls back cleanly if the profile has no JSON feed URL.
    """
    if not profile.official_json_feed_url:
        report = validate_cidrs(profile.all_seed_cidrs, protected_ips=protected_ips)
        return report.accepted_cidrs, report

    req = urllib.request.Request(
        profile.official_json_feed_url,
        headers={"User-Agent": "ThreatTracker-CrawlFence/0.1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
        raw = resp.read(2 * 1024 * 1024)  # 2 MB hard safety cap
    fetched = parse_json_prefix_feed(raw)
    report = validate_cidrs(fetched, protected_ips=protected_ips)
    return report.accepted_cidrs, report
