"""A-F AI Crawler Politeness Scorecard builder and ASCII renderer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set

from crawlfence.audit.log_parser import (
    CrawlerMatcher,
    ParsedLogEvent,
    RobotsPolicy,
)
from crawlfence.feeds.registry import CrawlerProfile

NOTICE_STATUS_CODES = {402, 403, 429}


@dataclass
class ViolationEvent:
    profile_key: str
    display_name: str
    timestamp: str
    ip: str
    method: str
    path: str
    status: int
    bytes_sent: int
    user_agent: str
    match_reason: str
    violation_types: List[str]


@dataclass
class CrawlerScore:
    profile_key: str
    display_name: str
    vendor: str
    total_requests: int = 0
    bytes_transferred: int = 0
    checked_robots_txt: bool = False
    robots_violations: int = 0
    post_notice_hits: int = 0
    ua_spoof_hits: int = 0
    unique_ips: Set[str] = field(default_factory=set)
    grade: str = "A"
    verdict: str = "Polite / Compliant"

    def compute_grade(self) -> None:
        """Deterministic A-F Politeness Grade based strictly on observed telemetry."""
        if self.ua_spoof_hits > 0:
            self.grade = "F"
            self.verdict = "FAIL — Undisclosed / Spoofed User-Agent from Vendor CIDR"
            return

        if self.robots_violations > 25 or self.post_notice_hits >= 10:
            self.grade = "F"
            self.verdict = "FAIL — Mass robots.txt / Legal Notice Disregard"
            return

        if self.robots_violations >= 6 or self.post_notice_hits >= 3:
            self.grade = "D"
            self.verdict = "POOR — Repeated Disallow / Notice Violations"
            return

        if self.robots_violations >= 1 or self.post_notice_hits >= 1:
            self.grade = "C"
            self.verdict = "WARN — Ignored robots.txt or Continued After Notice"
            return

        if not self.checked_robots_txt and self.total_requests > 0:
            self.grade = "B"
            self.verdict = "OK — No Violations Observed (Did Not Fetch robots.txt)"
            return

        self.grade = "A"
        self.verdict = "POLITE — Checked & Respected Published Policy"

    def to_dict(self) -> Dict[str, object]:
        return {
            "profile_key": self.profile_key,
            "display_name": self.display_name,
            "vendor": self.vendor,
            "grade": self.grade,
            "verdict": self.verdict,
            "total_requests": self.total_requests,
            "bytes_transferred": self.bytes_transferred,
            "unique_ips": len(self.unique_ips),
            "checked_robots_txt": self.checked_robots_txt,
            "robots_violations": self.robots_violations,
            "post_notice_hits": self.post_notice_hits,
            "ua_spoof_hits": self.ua_spoof_hits,
        }


@dataclass
class PolitenessReport:
    total_log_lines: int
    matched_crawler_requests: int
    total_crawler_bytes: int
    scores: List[CrawlerScore]
    violations: List[ViolationEvent]

    def to_dict(self) -> Dict[str, object]:
        return {
            "total_log_lines": self.total_log_lines,
            "matched_crawler_requests": self.matched_crawler_requests,
            "total_crawler_bytes": self.total_crawler_bytes,
            "crawlers_detected": len(self.scores),
            "total_violations": len(self.violations),
            "scores": [s.to_dict() for s in self.scores],
        }


def _human_bytes(num: int) -> str:
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num} B"


def build_scorecard(
    events: Iterable[ParsedLogEvent],
    robots_policy: Optional[RobotsPolicy] = None,
    profiles: Optional[Sequence[CrawlerProfile]] = None,
) -> PolitenessReport:
    """Analyze parsed log events and produce an A-F Politeness Scorecard + violations list."""
    matcher = CrawlerMatcher(profiles=profiles)
    policy = robots_policy or RobotsPolicy()
    scores_by_key: Dict[str, CrawlerScore] = {}
    saw_notice_by_key: Dict[str, bool] = {}
    violations: List[ViolationEvent] = []

    total_lines = 0
    matched_requests = 0
    total_bytes = 0

    for event in events:
        total_lines += 1
        prof, match_reason, ua_spoofed = matcher.classify(event)
        if prof is None:
            continue

        matched_requests += 1
        total_bytes += event.bytes_sent

        score = scores_by_key.get(prof.key)
        if score is None:
            score = CrawlerScore(
                profile_key=prof.key,
                display_name=prof.display_name,
                vendor=prof.vendor,
            )
            scores_by_key[prof.key] = score

        score.total_requests += 1
        score.bytes_transferred += event.bytes_sent
        score.unique_ips.add(event.ip)

        clean_path = event.path.split("?", 1)[0]
        if clean_path == "/robots.txt":
            score.checked_robots_txt = True

        event_violations: List[str] = []

        if ua_spoofed:
            score.ua_spoof_hits += 1
            event_violations.append("UA_SPOOF_OR_UNDISCLOSED_CIDR")

        if policy.is_disallowed(event.user_agent, event.path, profile=prof):
            score.robots_violations += 1
            event_violations.append("ROBOTS_TXT_DISREGARD")

        if saw_notice_by_key.get(prof.key, False) and clean_path != "/robots.txt":
            score.post_notice_hits += 1
            event_violations.append("CONTINUED_AFTER_402_403_429_NOTICE")

        if event.status in NOTICE_STATUS_CODES:
            saw_notice_by_key[prof.key] = True

        if event_violations:
            violations.append(
                ViolationEvent(
                    profile_key=prof.key,
                    display_name=prof.display_name,
                    timestamp=event.timestamp,
                    ip=event.ip,
                    method=event.method,
                    path=event.path,
                    status=event.status,
                    bytes_sent=event.bytes_sent,
                    user_agent=event.user_agent,
                    match_reason=match_reason,
                    violation_types=event_violations,
                )
            )

    grade_rank = {"F": 0, "D": 1, "C": 2, "B": 3, "A": 4}
    scores = list(scores_by_key.values())
    for s in scores:
        s.compute_grade()
    scores.sort(key=lambda s: (grade_rank.get(s.grade, 9), -s.total_requests, s.profile_key))

    return PolitenessReport(
        total_log_lines=total_lines,
        matched_crawler_requests=matched_requests,
        total_crawler_bytes=total_bytes,
        scores=scores,
        violations=violations,
    )


def render_scorecard_table(report: PolitenessReport) -> str:
    """Render a crisp, share-ready terminal Politeness Scorecard."""
    lines: List[str] = [
        "==========================================================================================",
        "  THREATTRACKER CRAWLFENCE — AI CRAWLER POLITENESS SCORECARD",
        "==========================================================================================",
        f"  Lines Scanned: {report.total_log_lines:,}  |  AI Crawler Hits: {report.matched_crawler_requests:,}  |  "
        f"Bandwidth Burned: {_human_bytes(report.total_crawler_bytes)}  |  Violations: {len(report.violations):,}",
        "------------------------------------------------------------------------------------------",
    ]

    if not report.scores:
        lines.append("  No known AI crawler traffic detected in this log file.")
        lines.append("==========================================================================================")
        return "\n".join(lines)

    header = (
        f"  {'GRADE':<6} {'CRAWLER':<28} {'HITS':>7} {'DATA':>10} "
        f"{'ROBOTS':>6} {'VIOL':>6} {'POST-402':>8} {'SPOOF':>6}"
    )
    lines.append(header)
    lines.append("  " + "-" * 86)

    for s in report.scores:
        robots_flag = "YES" if s.checked_robots_txt else "NO"
        lines.append(
            f"  [{s.grade}]    {s.display_name[:27]:<28} {s.total_requests:>7,} "
            f"{_human_bytes(s.bytes_transferred):>10} {robots_flag:>6} "
            f"{s.robots_violations:>6,} {s.post_notice_hits:>8,} {s.ua_spoof_hits:>6,}"
        )
        lines.append(f"         -> {s.verdict}")

    lines.append("==========================================================================================")
    return "\n".join(lines)
