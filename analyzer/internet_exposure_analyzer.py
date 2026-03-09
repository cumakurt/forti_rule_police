"""
Internet exposure analysis — identifies all services reachable from the Internet.
Handles direct access, VIP/DNAT forwarding, and management plane exposure.
"""

from dataclasses import dataclass, field
from typing import Any

from models.policy import FirewallPolicy
from models.zone import Interface
from models.service import VirtualIP
from models.risk import RiskLevel
from config.settings import WAN_PATTERNS, MGMT_PATTERNS
from utils.port_utils import (
    MANAGEMENT_PORTS,
    HIGH_RISK_PORTS,
    port_is_management,
    port_is_high_risk,
    parse_port_range,
)
from utils.logger import get_logger

logger = get_logger(__name__)


@dataclass
class ExposedService:
    policy_id: int
    policy_name: str
    external_interface: str
    destination_address: str
    service: str
    ports: list[str]
    is_vip_forwarded: bool
    internal_ip: str
    risk_level: str
    exposure_type: str


@dataclass
class InternetExposureResult:
    exposed_services: list[ExposedService]
    management_exposures: list[ExposedService]
    vip_mappings: list[dict]
    total_exposed_ports: int
    critical_count: int
    high_count: int


def analyze_internet_exposure(
    policies: list[FirewallPolicy],
    interfaces: list[Interface],
    vips: dict[str, VirtualIP],
    zone_interface_map: dict[str, str],
) -> InternetExposureResult:
    """
    Identify all policies that allow inbound Internet traffic and classify the exposure.
    """
    wan_interfaces = _collect_wan_interface_names(interfaces)
    exposed: list[ExposedService] = []
    mgmt_exposed: list[ExposedService] = []

    for policy in policies:
        if not policy.is_accept or not policy.is_enabled:
            continue

        if not _policy_accepts_from_wan(policy.srcintf, wan_interfaces):
            continue

        internal_ip, is_vip = _resolve_destination_ip(
            policy.dstaddr, vips
        )
        exposure_type = _classify_exposure(policy, vips, interfaces, wan_interfaces)

        for svc in policy.service:
            ports = _resolve_service_ports(svc)
            risk = _assess_service_risk(svc, ports, policy)

            entry = ExposedService(
                policy_id=policy.policy_id,
                policy_name=policy.name,
                external_interface=", ".join(policy.srcintf),
                destination_address=", ".join(policy.dstaddr),
                service=svc,
                ports=ports,
                is_vip_forwarded=is_vip,
                internal_ip=internal_ip,
                risk_level=risk,
                exposure_type=exposure_type,
            )

            # Separate management exposures
            if _is_management_service(svc, ports):
                mgmt_exposed.append(entry)
            else:
                exposed.append(entry)

    exposed.sort(key=lambda e: _risk_order(e.risk_level), reverse=True)
    mgmt_exposed.sort(key=lambda e: _risk_order(e.risk_level), reverse=True)

    all_exposed = mgmt_exposed + exposed
    vip_summary = _build_vip_summary(vips)

    result = InternetExposureResult(
        exposed_services=all_exposed,
        management_exposures=mgmt_exposed,
        vip_mappings=vip_summary,
        total_exposed_ports=_count_unique_ports(all_exposed),
        critical_count=sum(1 for e in all_exposed if e.risk_level == RiskLevel.CRITICAL),
        high_count=sum(1 for e in all_exposed if e.risk_level == RiskLevel.HIGH),
    )

    logger.info("internet_exposure_analyzer.complete", extra={
        "exposed_services": len(all_exposed),
        "management_exposures": len(mgmt_exposed),
        "vip_count": len(vip_summary),
    })

    return result


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _collect_wan_interface_names(interfaces: list[Interface]) -> set[str]:
    wan = set()
    for iface in interfaces:
        if iface.is_wan:
            wan.add(iface.name)
    # Always include common WAN interface names as fallback
    wan.update({"wan1", "wan2", "port1", "internet", "outside", "untrust", "external"})
    return wan


def _policy_accepts_from_wan(
    srcintf: list[str], wan_interfaces: set[str]
) -> bool:
    for name in srcintf:
        name_lower = name.lower()
        if name in wan_interfaces:
            return True
        if any(p in name_lower for p in WAN_PATTERNS):
            return True
    return False


def _resolve_destination_ip(
    dstaddr: list[str],
    vips: dict[str, VirtualIP],
) -> tuple[str, bool]:
    """Return (internal_ip, is_vip_forwarded)."""
    for name in dstaddr:
        if name in vips:
            vip = vips[name]
            return (vip.mappedip or name, True)
    return (", ".join(dstaddr), False)


def _classify_exposure(
    policy: FirewallPolicy,
    vips: dict[str, VirtualIP],
    interfaces: list[Interface],
    wan_interfaces: set[str],
) -> str:
    has_vip = any(addr in vips for addr in policy.dstaddr)
    dst_is_wan = any(
        name in wan_interfaces for name in policy.dstintf
    )

    if has_vip:
        return "VIP/DNAT Forward"
    if policy.has_any_destination:
        return "Any Destination (Unrestricted)"
    if dst_is_wan:
        return "WAN Hairpin"
    return "Direct"


def _resolve_service_ports(service_name: str) -> list[str]:
    from utils.port_utils import WELL_KNOWN_SERVICES
    svc_upper = service_name.upper()
    if svc_upper in ("ALL", "ANY"):
        return ["ALL"]
    ports = WELL_KNOWN_SERVICES.get(svc_upper, [])
    return [str(p) for p in ports] if ports else [service_name]


def _assess_service_risk(
    service_name: str,
    ports: list[str],
    policy: FirewallPolicy,
) -> str:
    svc_upper = service_name.upper()

    if svc_upper in ("ALL", "ANY"):
        return RiskLevel.CRITICAL.value

    if svc_upper in ("RDP", "TELNET", "SMB"):
        return RiskLevel.CRITICAL.value

    if svc_upper == "SSH":
        return RiskLevel.HIGH.value

    for port_str in ports:
        try:
            port_num = int(port_str)
            if port_is_high_risk(port_num):
                return RiskLevel.HIGH.value
            if port_is_management(port_num):
                return RiskLevel.HIGH.value
        except ValueError:
            pass

    if not policy.has_utm:
        return RiskLevel.MEDIUM.value

    return RiskLevel.LOW.value


def _is_management_service(service_name: str, ports: list[str]) -> bool:
    svc_upper = service_name.upper()
    if svc_upper in ("SSH", "TELNET", "RDP", "SNMP", "WINRM", "HTTP-ALT", "HTTPS-ALT"):
        return True
    for port_str in ports:
        try:
            if port_is_management(int(port_str)):
                return True
        except ValueError:
            pass
    return False


def _build_vip_summary(vips: dict[str, VirtualIP]) -> list[dict]:
    return [
        {
            "name": vip.name,
            "external_ip": vip.extip,
            "external_interface": vip.extintf,
            "internal_ip": vip.mappedip,
            "port_forward": vip.is_port_forward,
            "external_port": vip.extport,
            "mapped_port": vip.mappedport,
            "protocol": vip.protocol,
        }
        for vip in vips.values()
    ]


def _count_unique_ports(services: list[ExposedService]) -> int:
    ports = set()
    for svc in services:
        for port in svc.ports:
            if port != "ALL":
                ports.add(port)
    return len(ports)


def _risk_order(risk_level: str) -> int:
    order = {
        RiskLevel.CRITICAL.value: 5,
        RiskLevel.HIGH.value: 4,
        RiskLevel.MEDIUM.value: 3,
        RiskLevel.LOW.value: 2,
        RiskLevel.INFO.value: 1,
    }
    return order.get(risk_level, 0)
