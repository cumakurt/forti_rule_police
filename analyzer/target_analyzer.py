"""
Target IP analysis — bidirectional access analysis for specified IP addresses.
Reads target.txt and determines inbound/outbound access paths for each target.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import ipaddress

from models.policy import FirewallPolicy
from models.address import Address, AddressGroup
from models.service import VirtualIP
from models.risk import RiskLevel, get_risk_order
from utils.ip_utils import cidr_covers_address, is_valid_ip, is_valid_cidr
from utils.logger import get_logger

logger = get_logger(__name__)


def _target_to_check_ip(target: str) -> str:
    """Return a representative IP for overlap check. For CIDR, use network address."""
    target = target.strip()
    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=False)
            return str(net.network_address)
        except ValueError:
            return target
    return target


def _address_list_overlaps_target_explicit(
    target_ip: str,
    addr_names: list[str],
    addresses: dict[str, Address],
    groups: dict[str, AddressGroup],
    vips: dict[str, VirtualIP],
    _depth: int = 0,
    _visited: set[str] | None = None,
) -> bool:
    """
    True if target_ip is covered by addr_names (resolved addresses).
    Unlike _address_list_covers, does NOT include 'all'/'any' — used for strict
    --only-target filtering so wildcard policies are excluded.
    """
    if _depth > 10:
        return False
    _visited = _visited or set()

    for name in addr_names:
        name_lower = name.lower()
        if name_lower in ("all", "any"):
            continue

        if name in vips:
            vip = vips[name]
            if vip.mappedip and cidr_covers_address(target_ip, vip.mappedip):
                return True
            if vip.extip and cidr_covers_address(target_ip, vip.extip):
                return True

        if name in addresses:
            addr = addresses[name]
            if addr.is_any:
                continue
            val = addr.resolved_value
            if val and cidr_covers_address(target_ip, val):
                return True

        if name in groups:
            if name in _visited:
                continue
            _visited.add(name)
            try:
                if _address_list_overlaps_target_explicit(
                    target_ip, groups[name].members, addresses, groups, vips,
                    _depth + 1, _visited,
                ):
                    return True
            finally:
                _visited.discard(name)

        if name not in addresses and name not in groups and name not in vips:
            try:
                if cidr_covers_address(target_ip, name):
                    return True
            except Exception:
                pass

    return False


def filter_policies_by_targets(
    targets: list[str],
    policies: list[FirewallPolicy],
    addresses: dict[str, Address],
    address_groups: dict[str, AddressGroup],
    vips: dict[str, VirtualIP],
) -> list[FirewallPolicy]:
    """
    Return only policies whose srcaddr or dstaddr explicitly overlaps with any
    target IP/subnet. Excludes 'all'/'any' — only policies with concrete address
    objects that overlap targets are included.
    """
    if not targets:
        return []

    policy_by_id = {p.policy_id: p for p in policies}
    matching_ids: set[int] = set()

    for target in targets:
        check_ip = _target_to_check_ip(target)
        for policy in policies:
            if policy.policy_id in matching_ids:
                continue
            target_in_dst = _address_list_overlaps_target_explicit(
                check_ip, policy.dstaddr, addresses, address_groups, vips
            )
            target_in_src = _address_list_overlaps_target_explicit(
                check_ip, policy.srcaddr, addresses, address_groups, vips
            )
            if target_in_dst or target_in_src:
                matching_ids.add(policy.policy_id)

    result = [policy_by_id[pid] for pid in matching_ids]
    result.sort(key=lambda p: p.policy_id)
    logger.info(
        "target_analyzer.filtered_policies",
        extra={"target_count": len(targets), "total": len(policies), "matching": len(result)},
    )
    return result


@dataclass
class AccessEntry:
    policy_id: int
    policy_name: str
    direction: str
    src_zone: str
    src_address: str
    dst_zone: str
    dst_address: str
    service: list[str]
    action: str
    has_logging: bool
    has_ips: bool
    risk_level: str
    nat_applied: bool
    via_vip: bool


@dataclass
class TargetAnalysis:
    target_ip: str
    inbound: list[AccessEntry] = field(default_factory=list)
    outbound: list[AccessEntry] = field(default_factory=list)
    internet_accessible: bool = False
    lateral_movement_risk: bool = False
    risk_summary: list[str] = field(default_factory=list)
    highest_risk: str = RiskLevel.INFO.value


def load_targets(target_file: str | Path) -> list[str]:
    """Load target IP/CIDR list from file. Lines starting with '#' are comments."""
    path = Path(target_file)
    if not path.exists():
        logger.warning("target_analyzer.target_file_missing", extra={"path": str(path)})
        return []

    targets = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if is_valid_ip(line) or is_valid_cidr(line):
            targets.append(line)
        else:
            logger.warning("target_analyzer.invalid_target", extra={"value": line})

    logger.info("target_analyzer.targets_loaded", extra={"count": len(targets)})
    return targets


def analyze_targets(
    targets: list[str],
    policies: list[FirewallPolicy],
    addresses: dict[str, Address],
    address_groups: dict[str, AddressGroup],
    vips: dict[str, VirtualIP],
    zone_interface_map: dict[str, str],
    wan_interfaces: set[str],
) -> list[TargetAnalysis]:
    """
    For each target IP/CIDR, determine all inbound and outbound access rules.
    """
    results = []
    for target in targets:
        analysis = _analyze_single_target(
            target, policies, addresses, address_groups, vips,
            zone_interface_map, wan_interfaces
        )
        results.append(analysis)
    return results


def _analyze_single_target(
    target_ip: str,
    policies: list[FirewallPolicy],
    addresses: dict[str, Address],
    address_groups: dict[str, AddressGroup],
    vips: dict[str, VirtualIP],
    zone_interface_map: dict[str, str],
    wan_interfaces: set[str],
) -> TargetAnalysis:
    analysis = TargetAnalysis(target_ip=target_ip)

    for policy in policies:
        if not policy.is_enabled:
            continue

        src_zones = [zone_interface_map.get(i, i) for i in policy.srcintf]
        dst_zones = [zone_interface_map.get(i, i) for i in policy.dstintf]

        target_in_dst = _address_list_covers(
            target_ip, policy.dstaddr, addresses, address_groups, vips
        )
        target_in_src = _address_list_covers(
            target_ip, policy.srcaddr, addresses, address_groups, vips
        )

        if target_in_dst:
            entry = AccessEntry(
                policy_id=policy.policy_id,
                policy_name=policy.name,
                direction="inbound",
                src_zone=", ".join(src_zones),
                src_address=", ".join(policy.srcaddr),
                dst_zone=", ".join(dst_zones),
                dst_address=", ".join(policy.dstaddr),
                service=list(policy.service),
                action=policy.action,
                has_logging=policy.has_logging,
                has_ips=policy.has_ips,
                risk_level=policy.risk_level,
                nat_applied=policy.nat,
                via_vip=_destination_is_vip(policy.dstaddr, vips),
            )
            analysis.inbound.append(entry)

            # Check Internet accessibility
            src_intf_names = set(policy.srcintf)
            if src_intf_names & wan_interfaces or any(
                any(p in i.lower() for p in ["wan", "internet", "outside"])
                for i in policy.srcintf
            ):
                if policy.is_accept:
                    analysis.internet_accessible = True

        if target_in_src and policy.is_accept:
            entry = AccessEntry(
                policy_id=policy.policy_id,
                policy_name=policy.name,
                direction="outbound",
                src_zone=", ".join(src_zones),
                src_address=", ".join(policy.srcaddr),
                dst_zone=", ".join(dst_zones),
                dst_address=", ".join(policy.dstaddr),
                service=list(policy.service),
                action=policy.action,
                has_logging=policy.has_logging,
                has_ips=policy.has_ips,
                risk_level=policy.risk_level,
                nat_applied=policy.nat,
                via_vip=False,
            )
            analysis.outbound.append(entry)

    # Assess lateral movement risk
    analysis.lateral_movement_risk = _assess_lateral_movement(
        analysis.inbound, wan_interfaces
    )

    # Build risk summary
    analysis.risk_summary = _build_risk_summary(analysis)
    analysis.highest_risk = _compute_highest_risk(analysis)

    return analysis


def _address_list_covers(
    target_ip: str,
    addr_names: list[str],
    addresses: dict[str, Address],
    groups: dict[str, AddressGroup],
    vips: dict[str, VirtualIP],
    _depth: int = 0,
    _visited: set[str] | None = None,
) -> bool:
    if _depth > 10:
        return False
    _visited = _visited or set()

    for name in addr_names:
        name_lower = name.lower()
        if name_lower in ("all", "any"):
            return True

        # VIP mappings (check both external and mapped IPs)
        if name in vips:
            vip = vips[name]
            if vip.mappedip and cidr_covers_address(target_ip, vip.mappedip):
                return True
            if vip.extip and cidr_covers_address(target_ip, vip.extip):
                return True

        # Named address object
        if name in addresses:
            addr = addresses[name]
            if addr.is_any:
                return True
            val = addr.resolved_value
            if val and cidr_covers_address(target_ip, val):
                return True

        # Address group (recursive, with cycle detection)
        if name in groups:
            if name in _visited:
                continue
            _visited.add(name)
            try:
                if _address_list_covers(
                    target_ip, groups[name].members, addresses, groups, vips,
                    _depth + 1, _visited,
                ):
                    return True
            finally:
                _visited.discard(name)

        # Fallback: the field value itself might be an inline IP or CIDR
        # (common in YAML-format exports where IPs appear directly in policies)
        if name not in addresses and name not in groups and name not in vips:
            try:
                if cidr_covers_address(target_ip, name):
                    return True
            except Exception:
                pass

    return False


def _destination_is_vip(dstaddr: list[str], vips: dict[str, VirtualIP]) -> bool:
    return any(name in vips for name in dstaddr)


def _assess_lateral_movement(
    inbound_entries: list[AccessEntry],
    wan_interfaces: set[str],
) -> bool:
    """
    True if target is reachable from a risky source zone (DMZ, VPN, guest, IoT).
    Lateral movement risk: non-LAN zone can reach this target.
    """
    risky_src_patterns = ("dmz", "vpn", "guest", "iot", "untrust", "external")
    for entry in inbound_entries:
        if entry.action != "accept":
            continue
        src_zone_lower = entry.src_zone.lower()
        if any(p in src_zone_lower for p in risky_src_patterns):
            return True
        if any(p in src_zone_lower for p in ["wan", "internet", "outside"]):
            return True
    return False


def _build_risk_summary(analysis: TargetAnalysis) -> list[str]:
    summary = []

    if analysis.internet_accessible:
        summary.append(f"CRITICAL: {analysis.target_ip} is directly accessible from the Internet")

    no_log_inbound = [e for e in analysis.inbound if not e.has_logging and e.action == "accept"]
    if no_log_inbound:
        summary.append(
            f"HIGH: {len(no_log_inbound)} inbound policy(ies) have logging disabled — "
            f"traffic is invisible to SOC"
        )

    no_ips_inbound = [e for e in analysis.inbound if not e.has_ips and e.action == "accept"]
    if no_ips_inbound:
        summary.append(
            f"MEDIUM: {len(no_ips_inbound)} inbound policy(ies) lack IPS inspection"
        )

    if analysis.lateral_movement_risk:
        summary.append(
            f"HIGH: DMZ zone has access to {analysis.target_ip} — lateral movement risk"
        )

    vip_entries = [e for e in analysis.inbound if e.via_vip]
    if vip_entries:
        summary.append(
            f"INFO: {len(vip_entries)} inbound rule(s) use VIP/DNAT forwarding to reach this host"
        )

    return summary


def _compute_highest_risk(analysis: TargetAnalysis) -> str:
    """
    Derive the highest risk level by scanning the risk_summary strings first
    (which contain explicit severity labels such as "CRITICAL: …", "HIGH: …"),
    then fall back to the risk_level field on each AccessEntry.
    """
    candidates: list[str] = []

    # Primary source: the human-readable risk_summary already contains severity
    level_values = {lvl.value for lvl in RiskLevel}
    for summary_line in analysis.risk_summary:
        prefix = summary_line.split(":")[0].strip().upper()
        if prefix in level_values:
            candidates.append(prefix)

    # Secondary source: access entry risk levels (set by risk_analyzer)
    if not candidates:
        candidates = [
            e.risk_level
            for e in analysis.inbound + analysis.outbound
            if e.risk_level
        ]

    if not candidates:
        return RiskLevel.INFO.value

    return max(candidates, key=lambda r: get_risk_order(r))
