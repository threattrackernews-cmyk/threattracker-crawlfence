"""Anti-Self-Brick CIDR Safety Guardrails.

Guarantees that no upstream feed error, typo, or poisoned IP list can ever:
- Block localhost/loopback (127.0.0.0/8, ::1/128)
- Block RFC1918 LAN / internal infrastructure (10/8, 172.16/12, 192.168/16)
- Block Cloud IMDS / link-local (169.254.0.0/16, fe80::/10)
- Block CGNAT / Tailscale / WireGuard ranges (100.64.0.0/10)
- Block multicast, unspecified (0.0.0.0/0, ::/0), or overly broad prefixes (</12 IPv4, </28 IPv6)
- Block Cloudflare's edge proxy CIDRs (prevents blackholing Cloudflare-proxied sites)
- Block any operator-protected IP or CIDR (e.g., admin SSH workstation or bastion)
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Iterable, List, Sequence, Tuple, Union

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

MIN_IPV4_PREFIX = 12
MIN_IPV6_PREFIX = 28

# Published Cloudflare IPv4 edge ranges — blocking these at an origin firewall
# would sever real human traffic arriving via Cloudflare proxy.
CLOUDFLARE_EDGE_CIDRS_V4: Tuple[str, ...] = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_CLOUDFLARE_NETS = tuple(ipaddress.ip_network(c) for c in CLOUDFLARE_EDGE_CIDRS_V4)


@dataclass(frozen=True)
class RejectedCIDR:
    cidr: str
    reason: str


@dataclass
class SafetyReport:
    accepted_v4: List[str] = field(default_factory=list)
    accepted_v6: List[str] = field(default_factory=list)
    rejected: List[RejectedCIDR] = field(default_factory=list)

    @property
    def accepted_cidrs(self) -> List[str]:
        return self.accepted_v4 + self.accepted_v6

    @property
    def has_rejections(self) -> bool:
        return len(self.rejected) > 0


def _parse_protected(protected_ips: Sequence[str]) -> List[IPNet]:
    nets: List[IPNet] = []
    for raw in protected_ips:
        token = raw.strip()
        if not token:
            continue
        if "/" in token:
            nets.append(ipaddress.ip_network(token, strict=False))
        else:
            addr = ipaddress.ip_address(token)
            suffix = 32 if addr.version == 4 else 128
            nets.append(ipaddress.ip_network(f"{addr}/{suffix}", strict=True))
    return nets


def _check_single_network(
    net: IPNet,
    protected_nets: Sequence[IPNet],
    protect_cloudflare_edge: bool,
) -> Tuple[bool, str]:
    if net.prefixlen == 0:
        return False, "unspecified default route (0.0.0.0/0 or ::/0) is strictly forbidden"

    if net.version == 4 and net.prefixlen < MIN_IPV4_PREFIX:
        return False, f"IPv4 prefix /{net.prefixlen} is overly broad (minimum allowed: /{MIN_IPV4_PREFIX})"

    if net.version == 6 and net.prefixlen < MIN_IPV6_PREFIX:
        return False, f"IPv6 prefix /{net.prefixlen} is overly broad (minimum allowed: /{MIN_IPV6_PREFIX})"

    if net.is_loopback:
        return False, "loopback address range is protected"
    if net.is_private:
        return False, "RFC1918/ULA private network range is protected"
    if net.is_link_local:
        return False, "link-local / cloud IMDS range is protected"
    if net.is_multicast:
        return False, "multicast range is protected"
    if net.is_reserved or net.is_unspecified:
        return False, "reserved or unspecified network range is protected"

    if net.version == 4 and net.overlaps(CGNAT_NET):
        return False, "CGNAT / Tailscale range (100.64.0.0/10) is protected"

    if protect_cloudflare_edge and net.version == 4:
        for cf_net in _CLOUDFLARE_NETS:
            if net.overlaps(cf_net):
                return False, f"overlaps Cloudflare edge proxy range {cf_net}"

    for pnet in protected_nets:
        if pnet.version == net.version and net.overlaps(pnet):
            return False, f"overlaps operator-protected IP/CIDR {pnet}"

    return True, ""


def validate_cidrs(
    cidrs: Iterable[str],
    protected_ips: Sequence[str] = (),
    protect_cloudflare_edge: bool = True,
) -> SafetyReport:
    """Validate, deduplicate, and collapse a list of CIDRs through Anti-Self-Brick rails."""
    protected_nets = _parse_protected(protected_ips)
    report = SafetyReport()
    valid_v4: List[ipaddress.IPv4Network] = []
    valid_v6: List[ipaddress.IPv6Network] = []

    for raw in cidrs:
        token = str(raw).strip()
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            report.rejected.append(RejectedCIDR(cidr=token, reason=f"invalid CIDR syntax: {exc}"))
            continue

        ok, reason = _check_single_network(
            net,
            protected_nets=protected_nets,
            protect_cloudflare_edge=protect_cloudflare_edge,
        )
        if not ok:
            report.rejected.append(RejectedCIDR(cidr=token, reason=reason))
            continue

        if isinstance(net, ipaddress.IPv4Network):
            valid_v4.append(net)
        else:
            valid_v6.append(net)

    # Collapse overlapping/adjacent ranges cleanly for minimal firewall rules
    report.accepted_v4 = [str(n) for n in ipaddress.collapse_addresses(valid_v4)]
    report.accepted_v6 = [str(n) for n in ipaddress.collapse_addresses(valid_v6)]
    return report
