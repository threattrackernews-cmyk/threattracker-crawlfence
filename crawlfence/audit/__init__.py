"""Web server log parser and A-F AI Crawler Politeness Scorecard."""

from crawlfence.audit.log_parser import (
    ParsedLogEvent,
    RobotsPolicy,
    classify_event,
    parse_log_file,
    parse_log_line,
    parse_robots_txt,
)
from crawlfence.audit.scorecard import (
    CrawlerScore,
    PolitenessReport,
    build_scorecard,
    render_scorecard_table,
)

__all__ = [
    "ParsedLogEvent",
    "RobotsPolicy",
    "classify_event",
    "parse_log_file",
    "parse_log_line",
    "parse_robots_txt",
    "CrawlerScore",
    "PolitenessReport",
    "build_scorecard",
    "render_scorecard_table",
]
