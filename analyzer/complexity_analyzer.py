"""
Policy complexity analyzer — computes a complexity score for each policy
based on address/service group depth, schedule usage, and object count.
"""

from dataclasses import dataclass

from models.policy import FirewallPolicy
from models.address import AddressGroup
from models.service import ServiceGroup
from utils.logger import get_logger

logger = get_logger(__name__)


@dataclass
class PolicyComplexity:
    policy_id: int
    policy_name: str
    score: float
    factors: dict[str, int | float]


def analyze_policy_complexity(
    policies: list[FirewallPolicy],
    address_groups: dict[str, AddressGroup] | None = None,
    service_groups: dict[str, ServiceGroup] | None = None,
) -> list[PolicyComplexity]:
    """
    Compute complexity score (0–10) for each policy.
    Higher = more complex, harder to maintain and audit.
    """
    address_groups = address_groups or {}
    service_groups = service_groups or {}

    results = []
    for p in policies:
        score = 0.0
        factors = {}

        # Object count
        src_count = len(p.srcaddr)
        dst_count = len(p.dstaddr)
        svc_count = len(p.service)
        factors["srcaddr_count"] = src_count
        factors["dstaddr_count"] = dst_count
        factors["service_count"] = svc_count
        score += min((src_count + dst_count) * 0.3, 2.0)
        score += min(svc_count * 0.2, 1.5)

        # Group depth (nested groups)
        max_addr_depth = _max_group_depth(p.srcaddr + p.dstaddr, address_groups)
        max_svc_depth = _max_group_depth(p.service, service_groups)
        factors["address_group_depth"] = max_addr_depth
        factors["service_group_depth"] = max_svc_depth
        score += min(max_addr_depth * 0.5, 2.0)
        score += min(max_svc_depth * 0.5, 2.0)

        # Schedule (non-always)
        if p.schedule and p.schedule.lower() != "always":
            factors["custom_schedule"] = 1
            score += 1.0

        # UTM profiles
        utm_count = sum(1 for x in [p.ips_sensor, p.av_profile, p.ssl_ssh_profile] if x)
        factors["utm_profiles"] = utm_count
        score += min(utm_count * 0.3, 1.0)

        score = min(score, 10.0)
        results.append(PolicyComplexity(
            policy_id=p.policy_id,
            policy_name=p.name,
            score=round(score, 2),
            factors=factors,
        ))
    return results


def _max_group_depth(
    names: list[str],
    groups: dict,
    _visited: set | None = None,
    _depth: int = 0,
) -> int:
    if _depth > 5:
        return _depth
    _visited = _visited or set()
    max_d = _depth
    for name in names:
        if name not in groups or name in _visited:
            continue
        _visited.add(name)
        g = groups[name]
        members = getattr(g, "members", []) or getattr(g, "member", [])
        d = _max_group_depth(members, groups, _visited, _depth + 1)
        max_d = max(max_d, d)
        _visited.discard(name)
    return max_d
