"""
Zone isolation analysis engine.
Builds a zone-to-zone traffic matrix and identifies isolation violations.
"""

from dataclasses import dataclass, field
from typing import Any

from models.policy import FirewallPolicy
from models.zone import Interface, Zone
from models.risk import RiskLevel
from config.settings import WAN_PATTERNS, WAN_ZONE_ALIASES, DMZ_PATTERNS, MGMT_PATTERNS
from models.risk import get_risk_order
from utils.logger import get_logger

logger = get_logger(__name__)


@dataclass
class ZoneTrafficEntry:
    src_zone: str
    dst_zone: str
    policies: list[int] = field(default_factory=list)
    risk_level: str = "INFO"
    is_violation: bool = False
    violation_description: str = ""


@dataclass
class ZoneAnalysisResult:
    zones: list[str]
    matrix: dict[tuple[str, str], ZoneTrafficEntry]
    violations: list[ZoneTrafficEntry]
    wan_zones: list[str]
    mgmt_zones: list[str]
    dmz_zones: list[str]


def analyze_zone_isolation(
    policies: list[FirewallPolicy],
    interfaces: list[Interface],
    zones: list[Zone],
    zone_interface_map: dict[str, str],
) -> ZoneAnalysisResult:
    """
    Build a zone traffic matrix from all accept policies.
    Identify isolation violations based on security zone relationships.
    """
    all_zone_names = _collect_zone_names(interfaces, zones, zone_interface_map)
    wan_zones = _identify_wan_zones(interfaces, zones, zone_interface_map)
    mgmt_zones = _identify_mgmt_zones(interfaces, zones, zone_interface_map)
    dmz_zones = _identify_dmz_zones(interfaces, zones, zone_interface_map)

    matrix: dict[tuple[str, str], ZoneTrafficEntry] = {}

    for policy in policies:
        if not policy.is_accept or not policy.is_enabled:
            continue

        src_zones = _resolve_interface_zones(policy.srcintf, zone_interface_map)
        dst_zones = _resolve_interface_zones(policy.dstintf, zone_interface_map)

        for src_z in src_zones:
            for dst_z in dst_zones:
                key = (src_z, dst_z)
                if key not in matrix:
                    matrix[key] = ZoneTrafficEntry(
                        src_zone=src_z, dst_zone=dst_z
                    )
                matrix[key].policies.append(policy.policy_id)

    # Evaluate risk and violations for each zone pair
    violations = []
    for key, entry in matrix.items():
        src_z, dst_z = key
        risk, is_viol, desc = _evaluate_zone_pair_risk(
            src_z, dst_z, wan_zones, mgmt_zones, dmz_zones
        )
        entry.risk_level = risk
        entry.is_violation = is_viol
        entry.violation_description = desc
        if is_viol:
            violations.append(entry)

    violations.sort(
        key=lambda e: get_risk_order(e.risk_level), reverse=True
    )

    logger.info("zone_analyzer.complete", extra={
        "zone_pairs": len(matrix),
        "violations": len(violations),
    })

    return ZoneAnalysisResult(
        zones=all_zone_names,
        matrix=matrix,
        violations=violations,
        wan_zones=wan_zones,
        mgmt_zones=mgmt_zones,
        dmz_zones=dmz_zones,
    )


def build_matrix_table(
    result: ZoneAnalysisResult,
) -> dict[str, Any]:
    """
    Build a structured matrix table for rendering in HTML/PDF reports.
    Returns a dict with 'zones', 'rows' (list of lists with risk values).
    """
    zones = sorted(result.zones)
    rows = []
    for src_z in zones:
        row = []
        for dst_z in zones:
            if src_z == dst_z:
                row.append({"risk": "-", "policies": [], "violation": False})
            else:
                entry = result.matrix.get((src_z, dst_z))
                if entry:
                    row.append({
                        "risk": entry.risk_level,
                        "policies": entry.policies,
                        "violation": entry.is_violation,
                    })
                else:
                    row.append({"risk": "", "policies": [], "violation": False})
        rows.append({"zone": src_z, "cells": row})

    return {"zones": zones, "rows": rows}


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _collect_zone_names(
    interfaces: list[Interface],
    zones: list[Zone],
    zone_interface_map: dict[str, str],
) -> list[str]:
    names = set()
    for zone in zones:
        names.add(zone.name)
    for iface in interfaces:
        zone_name = zone_interface_map.get(iface.name, iface.name)
        names.add(zone_name)
    return sorted(names)


def _identify_wan_zones(
    interfaces: list[Interface],
    zones: list[Zone],
    zone_interface_map: dict[str, str],
) -> list[str]:
    wan_zones = set()
    for iface in interfaces:
        if iface.is_wan:
            wan_zones.add(zone_interface_map.get(iface.name, iface.name))
    # Also check by name pattern
    for zone in zones:
        if any(p in zone.name.lower() for p in WAN_PATTERNS):
            wan_zones.add(zone.name)
    wan_zones.update(WAN_ZONE_ALIASES)
    return list(wan_zones)


def _identify_mgmt_zones(
    interfaces: list[Interface],
    zones: list[Zone],
    zone_interface_map: dict[str, str],
) -> list[str]:
    mgmt_zones = set()
    for iface in interfaces:
        if iface.is_management:
            mgmt_zones.add(zone_interface_map.get(iface.name, iface.name))
    for zone in zones:
        if any(p in zone.name.lower() for p in MGMT_PATTERNS):
            mgmt_zones.add(zone.name)
    mgmt_zones.update({"mgmt", "management", "oob"})
    return list(mgmt_zones)


def _identify_dmz_zones(
    interfaces: list[Interface],
    zones: list[Zone],
    zone_interface_map: dict[str, str],
) -> list[str]:
    dmz_zones = set()
    for iface in interfaces:
        if iface.is_dmz:
            dmz_zones.add(zone_interface_map.get(iface.name, iface.name))
    for zone in zones:
        if any(p in zone.name.lower() for p in DMZ_PATTERNS):
            dmz_zones.add(zone.name)
    dmz_zones.add("dmz")
    return list(dmz_zones)


def _resolve_interface_zones(
    interface_names: list[str],
    zone_interface_map: dict[str, str],
) -> list[str]:
    return [zone_interface_map.get(name, name) for name in interface_names]


def _evaluate_zone_pair_risk(
    src_zone: str,
    dst_zone: str,
    wan_zones: list[str],
    mgmt_zones: list[str],
    dmz_zones: list[str],
) -> tuple[str, bool, str]:
    """Return (risk_level, is_violation, description)."""
    src_is_wan = src_zone in wan_zones or any(p in src_zone.lower() for p in WAN_PATTERNS)
    src_is_dmz = src_zone in dmz_zones or "dmz" in src_zone.lower()
    dst_is_mgmt = dst_zone in mgmt_zones or any(p in dst_zone.lower() for p in MGMT_PATTERNS)
    dst_is_wan = dst_zone in wan_zones or any(p in dst_zone.lower() for p in WAN_PATTERNS)
    dst_is_dmz = dst_zone in dmz_zones or "dmz" in dst_zone.lower()

    # Critical violations
    if src_is_wan and dst_is_mgmt:
        return (
            RiskLevel.CRITICAL.value, True,
            "Internet → Management: Direct attack surface on management plane"
        )
    if src_is_dmz and dst_is_mgmt:
        return (
            RiskLevel.CRITICAL.value, True,
            "DMZ → Management: DMZ compromise could lead to full management takeover"
        )
    if src_is_wan and not dst_is_wan and not dst_is_dmz:
        return (
            RiskLevel.CRITICAL.value, True,
            "Internet → Internal: Direct Internet access to internal network"
        )

    # High violations
    if src_is_dmz and not dst_is_wan and not dst_is_dmz:
        return (
            RiskLevel.HIGH.value, True,
            "DMZ → Internal LAN: Zone isolation breach — lateral movement risk"
        )
    if src_is_wan and dst_is_dmz:
        return (
            RiskLevel.MEDIUM.value, False,
            "Internet → DMZ: Controlled — ensure UTM inspection is active"
        )

    # Low risk
    if not dst_is_wan and not src_is_wan:
        return (RiskLevel.LOW.value, False, "Internal zone traffic")

    return (RiskLevel.INFO.value, False, "")


