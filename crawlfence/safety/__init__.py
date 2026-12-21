"""Anti-Self-Brick CIDR safety guardrails."""

from crawlfence.safety.guardrails import (
    CLOUDFLARE_EDGE_CIDRS_V4,
    RejectedCIDR,
    SafetyReport,
    validate_cidrs,
)

__all__ = [
    "CLOUDFLARE_EDGE_CIDRS_V4",
    "RejectedCIDR",
    "SafetyReport",
    "validate_cidrs",
]
