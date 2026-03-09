"""
Config diff analyzer — compares two firewall configs and reports added, removed,
and changed policies. Supports baseline comparison for change management.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from models.policy import FirewallPolicy
from utils.logger import get_logger

logger = get_logger(__name__)


@dataclass
class PolicyDiff:
    change_type: str  # "added" | "removed" | "modified"
    policy_id: int
    policy_name: str
    old_policy: FirewallPolicy | None = None
    new_policy: FirewallPolicy | None = None
    changed_fields: list[str] = field(default_factory=list)


@dataclass
class DiffResult:
    added: list[FirewallPolicy] = field(default_factory=list)
    removed: list[FirewallPolicy] = field(default_factory=list)
    modified: list[PolicyDiff] = field(default_factory=list)
    unchanged_count: int = 0

    @property
    def total_changes(self) -> int:
        return len(self.added) + len(self.removed) + len(self.modified)


def _policy_key(p: FirewallPolicy) -> tuple:
    """Normalized key for policy comparison (by match criteria)."""
    return (
        tuple(sorted(i.lower() for i in p.srcintf)),
        tuple(sorted(i.lower() for i in p.dstintf)),
        tuple(sorted(i.lower() for i in p.srcaddr)),
        tuple(sorted(i.lower() for i in p.dstaddr)),
        tuple(sorted(i.upper() for i in p.service)),
        p.action.lower(),
    )


def _policy_by_id(policies: list[FirewallPolicy]) -> dict[int, FirewallPolicy]:
    return {p.policy_id: p for p in policies}


def _diff_policy_fields(
    old_p: FirewallPolicy,
    new_p: FirewallPolicy,
) -> list[str]:
    """Return list of field names that differ between two policies."""
    fields = [
        "srcintf", "dstintf", "srcaddr", "dstaddr", "service",
        "action", "logtraffic", "utm_status", "ips_sensor", "av_profile",
        "ssl_ssh_profile", "nat", "status", "schedule", "comments",
    ]
    changed = []
    for f in fields:
        old_v = getattr(old_p, f, None)
        new_v = getattr(new_p, f, None)
        if old_v != new_v:
            changed.append(f)
    return changed


def diff_policies(
    baseline_policies: list[FirewallPolicy],
    current_policies: list[FirewallPolicy],
    compare_by_id: bool = True,
) -> DiffResult:
    """
    Compare baseline (old) and current policy sets.
    Returns added, removed, and modified policies.
    """
    baseline_by_key = {_policy_key(p): p for p in baseline_policies}
    current_by_key = {_policy_key(p): p for p in current_policies}
    baseline_by_id = _policy_by_id(baseline_policies)
    current_by_id = _policy_by_id(current_policies)

    result = DiffResult()

    # Added: in current but not in baseline (by key)
    for key, p in current_by_key.items():
        if key not in baseline_by_key:
            result.added.append(p)

    # Removed: in baseline but not in current (by key)
    for key, p in baseline_by_key.items():
        if key not in current_by_key:
            result.removed.append(p)

    # Modified: same key but different policy_id or other fields
    if compare_by_id:
        for key in baseline_by_key:
            if key not in current_by_key:
                continue
            old_p = baseline_by_key[key]
            new_p = current_by_key[key]
            changed = _diff_policy_fields(old_p, new_p)
            if changed or old_p.policy_id != new_p.policy_id:
                result.modified.append(PolicyDiff(
                    change_type="modified",
                    policy_id=new_p.policy_id,
                    policy_name=new_p.name,
                    old_policy=old_p,
                    new_policy=new_p,
                    changed_fields=changed,
                ))

    # Unchanged count
    result.unchanged_count = len(baseline_policies) - result.total_changes
    if result.unchanged_count < 0:
        result.unchanged_count = len(current_policies) - len(result.added) - len(result.modified)

    logger.info("diff_analyzer.complete", extra={
        "added": len(result.added),
        "removed": len(result.removed),
        "modified": len(result.modified),
    })
    return result
