"""
Duplicate & Redundant Rule Analyzer for FortiGate firewall policies.

Detects three categories of policy redundancy:

  1. Exact Duplicates  — Policies with identical match criteria (src, dst,
                         service, action). One of them is completely useless.

  2. Shadow Rules      — Rule B is shadowed by Rule A (which appears earlier
                         in the ordered policy table) because A's match
                         criteria is a superset of B's. Rule B can never be
                         reached; traffic that would have matched B is already
                         handled (or blocked) by A.

  3. Mergeable Rules   — Policies with the same src/dst/action but different
                         services (or the same service/action but different
                         src/dst objects) that could safely be collapsed into
                         a single, cleaner rule.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

from models.policy import FirewallPolicy
from models.risk import RiskLevel
from utils.logger import get_logger

logger = get_logger(__name__)


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

@dataclass
class DuplicatePolicy:
    policy_id: int
    policy_name: str
    status: str
    srcintf: list[str]
    dstintf: list[str]
    srcaddr: list[str]
    dstaddr: list[str]
    service: list[str]
    action: str


@dataclass
class DuplicateGroup:
    group_id: str
    duplicate_type: str   # "exact" | "shadow" | "mergeable"
    severity: str         # RiskLevel value
    title: str
    description: str
    policies: list[DuplicatePolicy]
    recommendation: str


@dataclass
class DuplicateAnalysisResult:
    groups: list[DuplicateGroup] = field(default_factory=list)
    exact_count: int = 0
    shadow_count: int = 0
    mergeable_count: int = 0

    @property
    def total_affected_policies(self) -> int:
        seen: set[int] = set()
        for g in self.groups:
            for p in g.policies:
                seen.add(p.policy_id)
        return len(seen)

    @property
    def total_groups(self) -> int:
        return len(self.groups)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def analyze_duplicates(
    policies: list[FirewallPolicy],
    enabled_only: bool = False,
) -> DuplicateAnalysisResult:
    """
    Analyse all firewall policies for duplication, shadowing, and
    merge opportunities.

    Parameters
    ----------
    policies:
        Full policy list (ordered as they appear in the config).
    enabled_only:
        When True, disabled policies are excluded from all comparisons
        (useful if you only care about active rules).

    Returns
    -------
    DuplicateAnalysisResult
    """
    candidates = [p for p in policies if p.is_enabled] if enabled_only else list(policies)

    if not candidates:
        return DuplicateAnalysisResult()

    groups: list[DuplicateGroup] = []
    _counter = [0]

    def next_id(prefix: str) -> str:
        _counter[0] += 1
        return f"{prefix}-{_counter[0]:04d}"

    # Run detectors
    exact_groups   = _detect_exact_duplicates(candidates, next_id)
    shadow_groups  = _detect_shadow_rules(candidates, next_id)
    merge_groups   = _detect_mergeable_rules(candidates, next_id)

    groups.extend(exact_groups)
    groups.extend(shadow_groups)
    groups.extend(merge_groups)

    result = DuplicateAnalysisResult(
        groups=groups,
        exact_count=len(exact_groups),
        shadow_count=len(shadow_groups),
        mergeable_count=len(merge_groups),
    )

    logger.info("duplicate_analyzer.complete", extra={
        "exact": result.exact_count,
        "shadow": result.shadow_count,
        "mergeable": result.mergeable_count,
        "affected_policies": result.total_affected_policies,
    })

    return result


# ---------------------------------------------------------------------------
# Detector: Exact Duplicates
# ---------------------------------------------------------------------------

def _detect_exact_duplicates(
    policies: list[FirewallPolicy],
    next_id,
) -> list[DuplicateGroup]:
    """
    Group policies whose (srcintf, dstintf, srcaddr, dstaddr, service, action)
    match sets are identical.
    """
    seen: dict[tuple, list[FirewallPolicy]] = {}

    for p in policies:
        key = (
            frozenset(_norm_list(p.srcintf)),
            frozenset(_norm_list(p.dstintf)),
            frozenset(_norm_list(p.srcaddr)),
            frozenset(_norm_list(p.dstaddr)),
            frozenset(_norm_list(p.service)),
            p.action.lower(),
        )
        seen.setdefault(key, []).append(p)

    groups: list[DuplicateGroup] = []
    for key, bucket in seen.items():
        if len(bucket) < 2:
            continue

        policy_list = [_to_dup_policy(p) for p in bucket]
        ids = ", ".join(f"#{p.policy_id}" for p in bucket)
        names = " / ".join(f'"{p.name}"' for p in bucket)

        groups.append(DuplicateGroup(
            group_id=next_id("EXACT"),
            duplicate_type="exact",
            severity=RiskLevel.HIGH.value,
            title=f"Exact Duplicate Rules — {ids}",
            description=(
                f"Policies {ids} ({names}) have identical match criteria "
                f"(same source, destination, service and action). "
                f"Only the first rule in the table is ever evaluated; "
                f"all subsequent copies are dead rules that inflate the "
                f"rule-base without any security effect."
            ),
            policies=policy_list,
            recommendation=(
                "Keep only one of the duplicate rules. "
                "Review which copy has the most accurate name/comment and "
                "remove the rest. If different UTM profiles are attached, "
                "consolidate them into a single policy."
            ),
        ))

    return groups


# ---------------------------------------------------------------------------
# Detector: Shadow Rules
# ---------------------------------------------------------------------------

def _detect_shadow_rules(
    policies: list[FirewallPolicy],
    next_id,
) -> list[DuplicateGroup]:
    """
    Detect pairs (R_early, R_late) where R_early's match criteria is a
    superset of R_late's, making R_late unreachable.

    Only policies with the same action are compared (a DENY rule shadowing
    an ACCEPT rule is already handled by the risk analyzer as a separate
    concern, though we note same-action shadowing here).
    """
    groups: list[DuplicateGroup] = []
    n = len(policies)

    for i in range(n):
        for j in range(i + 1, n):
            r_early = policies[i]
            r_late  = policies[j]

            # Only flag same-action shadows (the semantically unambiguous case)
            if r_early.action.lower() != r_late.action.lower():
                continue

            if _policy_covers(r_early, r_late):
                groups.append(DuplicateGroup(
                    group_id=next_id("SHADOW"),
                    duplicate_type="shadow",
                    severity=RiskLevel.HIGH.value,
                    title=(
                        f"Shadow Rule — #{r_late.policy_id} "
                        f'"{r_late.name}" shadowed by '
                        f"#{r_early.policy_id} \"{r_early.name}\""
                    ),
                    description=(
                        f"Policy #{r_late.policy_id} (\"{r_late.name}\") "
                        f"can never be reached because policy "
                        f"#{r_early.policy_id} (\"{r_early.name}\"), which "
                        f"appears earlier in the rule table, already matches "
                        f"all traffic that would have matched the later rule. "
                        f"Both rules perform the same action "
                        f"({r_early.action.upper()}), so the later rule is "
                        f"effectively dead."
                    ),
                    policies=[_to_dup_policy(r_early), _to_dup_policy(r_late)],
                    recommendation=(
                        f"Remove or re-order rule #{r_late.policy_id}. "
                        f"If it was intended as a more specific exception, "
                        f"move it above rule #{r_early.policy_id}. "
                        f"If both rules are intentional, narrow the "
                        f"source/destination/service on the earlier rule."
                    ),
                ))

    return groups


# ---------------------------------------------------------------------------
# Detector: Mergeable Rules
# ---------------------------------------------------------------------------

def _detect_mergeable_rules(
    policies: list[FirewallPolicy],
    next_id,
) -> list[DuplicateGroup]:
    """
    Find rules that share the same src/dst/action but differ only in service
    (Service-Merge), or share the same service/action but differ only in
    source/destination addresses (Address-Merge).
    """
    groups: list[DuplicateGroup] = []

    # Key: (srcintf, dstintf, srcaddr, dstaddr, action) — vary service
    svc_merge_buckets: dict[tuple, list[FirewallPolicy]] = {}
    # Key: (srcintf, dstintf, service, action) — vary address
    addr_merge_buckets: dict[tuple, list[FirewallPolicy]] = {}

    for p in policies:
        svc_key = (
            frozenset(_norm_list(p.srcintf)),
            frozenset(_norm_list(p.dstintf)),
            frozenset(_norm_list(p.srcaddr)),
            frozenset(_norm_list(p.dstaddr)),
            p.action.lower(),
        )
        svc_merge_buckets.setdefault(svc_key, []).append(p)

        addr_key = (
            frozenset(_norm_list(p.srcintf)),
            frozenset(_norm_list(p.dstintf)),
            frozenset(_norm_list(p.service)),
            p.action.lower(),
        )
        addr_merge_buckets.setdefault(addr_key, []).append(p)

    seen_pairs: set[frozenset] = set()

    for bucket in svc_merge_buckets.values():
        if len(bucket) < 2:
            continue
        pair_key = frozenset(p.policy_id for p in bucket)
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)

        policy_list = [_to_dup_policy(p) for p in bucket]
        ids = ", ".join(f"#{p.policy_id}" for p in bucket)
        svc_sets = [frozenset(_norm_list(p.service)) for p in bucket]
        all_same_svc = len(set(svc_sets)) == 1
        if all_same_svc:
            continue  # already caught as exact duplicate

        combined_svc = sorted(set().union(*svc_sets))
        groups.append(DuplicateGroup(
            group_id=next_id("MERGE-SVC"),
            duplicate_type="mergeable",
            severity=RiskLevel.MEDIUM.value,
            title=(
                f"Mergeable Rules (service) — {ids}"
            ),
            description=(
                f"Policies {ids} have identical source, destination and "
                f"action but different service objects. They can be "
                f"consolidated into a single rule with combined service: "
                f"{', '.join(combined_svc[:10])}{'...' if len(combined_svc) > 10 else ''}. "
                f"Fewer rules reduce complexity and the risk of "
                f"configuration drift."
            ),
            policies=policy_list,
            recommendation=(
                f"Merge all {len(bucket)} rules into one policy. "
                f"Add service objects "
                f"{', '.join(combined_svc[:5])}{'...' if len(combined_svc) > 5 else ''} "
                f"to a single rule and remove the redundant copies. "
                f"Ensure UTM profiles and logging settings are aligned."
            ),
        ))

    for bucket in addr_merge_buckets.values():
        if len(bucket) < 2:
            continue
        pair_key = frozenset(p.policy_id for p in bucket)
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)

        # Exclude groups already identified as exact duplicates or svc-merges
        src_sets = [frozenset(_norm_list(p.srcaddr)) for p in bucket]
        dst_sets = [frozenset(_norm_list(p.dstaddr)) for p in bucket]
        all_same = len(set(src_sets)) == 1 and len(set(dst_sets)) == 1
        if all_same:
            continue

        policy_list = [_to_dup_policy(p) for p in bucket]
        ids = ", ".join(f"#{p.policy_id}" for p in bucket)

        groups.append(DuplicateGroup(
            group_id=next_id("MERGE-ADDR"),
            duplicate_type="mergeable",
            severity=RiskLevel.MEDIUM.value,
            title=f"Mergeable Rules (address) — {ids}",
            description=(
                f"Policies {ids} permit the same services with the same "
                f"action but target different source or destination addresses. "
                f"They could be merged into one rule using an address group, "
                f"reducing rule-base complexity."
            ),
            policies=policy_list,
            recommendation=(
                f"Create an address group containing all source/destination "
                f"addresses used by policies {ids}, then consolidate into a "
                f"single rule that references the group."
            ),
        ))

    return groups


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _norm_list(values: list[str]) -> list[str]:
    """Return a sorted, lowercased copy of the string list."""
    return sorted(v.lower() for v in values)


def _is_universal(names: list[str], universal_tokens: set[str]) -> bool:
    return any(n.lower() in universal_tokens for n in names)


_UNIVERSAL_ADDR = {"all", "any"}
_UNIVERSAL_SVC  = {"all", "any"}
_UNIVERSAL_INTF = {"any"}


def _policy_covers(broad: FirewallPolicy, narrow: FirewallPolicy) -> bool:
    """
    Return True if *broad* matches every packet that *narrow* would match,
    i.e. every field of *broad* is a superset of the corresponding field in
    *narrow* (at the object-name level).
    """
    return (
        _set_covers(broad.srcintf, narrow.srcintf, _UNIVERSAL_INTF)
        and _set_covers(broad.dstintf, narrow.dstintf, _UNIVERSAL_INTF)
        and _set_covers(broad.srcaddr, narrow.srcaddr, _UNIVERSAL_ADDR)
        and _set_covers(broad.dstaddr, narrow.dstaddr, _UNIVERSAL_ADDR)
        and _set_covers(broad.service, narrow.service, _UNIVERSAL_SVC)
    )


def _set_covers(
    broad_vals: list[str],
    narrow_vals: list[str],
    universal_tokens: set[str],
) -> bool:
    """
    Return True if *broad_vals* semantically covers all of *narrow_vals*.

    Rules:
      • If *broad_vals* contains a universal token ("all", "any", "ALL") it
        covers everything.
      • If *narrow_vals* contains a universal token, *broad_vals* must also
        contain a universal token (handled above).
      • Otherwise, every element of *narrow_vals* must appear in *broad_vals*
        (name-level superset check).
    """
    broad_lower  = {v.lower() for v in broad_vals}
    narrow_lower = {v.lower() for v in narrow_vals}

    if broad_lower & universal_tokens:
        return True  # broad covers everything
    if narrow_lower & universal_tokens:
        return False  # narrow has universal but broad doesn't

    return narrow_lower.issubset(broad_lower)


def _to_dup_policy(p: FirewallPolicy) -> DuplicatePolicy:
    return DuplicatePolicy(
        policy_id=p.policy_id,
        policy_name=p.name,
        status="enabled" if p.is_enabled else "disabled",
        srcintf=p.srcintf,
        dstintf=p.dstintf,
        srcaddr=p.srcaddr,
        dstaddr=p.dstaddr,
        service=p.service,
        action=p.action,
    )
