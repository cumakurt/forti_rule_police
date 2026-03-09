"""Extract zone and interface definitions from parsed FortiGate config."""

from typing import Any

from models.zone import Interface, Zone
from parser.config_parser import get_vdom_config
from utils.logger import get_logger

logger = get_logger(__name__)


def parse_interfaces(
    config: dict[str, Any], vdom: str = "root"
) -> list[Interface]:
    """Return all Interface objects from config system interface block."""
    # Interfaces live at the global level (not per-VDOM)
    iface_block = config.get("system interface", {})
    entries = iface_block.get("_entries", {})

    interfaces: list[Interface] = []
    for name, data in entries.items():
        try:
            iface = _build_interface(name, data)
            if vdom == "root" or iface.vdom == vdom:
                interfaces.append(iface)
        except Exception as exc:
            logger.warning("zone_parser.skip_interface", extra={
                "name": name,
                "reason": str(exc),
            })

    logger.info("zone_parser.interfaces_parsed", extra={"count": len(interfaces)})
    return interfaces


def parse_zones(
    config: dict[str, Any], vdom: str = "root"
) -> list[Zone]:
    """Return all Zone objects from config system zone block."""
    vdom_cfg = get_vdom_config(config, vdom)
    zone_block = vdom_cfg.get("system zone", {})
    entries = zone_block.get("_entries", {})

    zones: list[Zone] = []
    for name, data in entries.items():
        try:
            zones.append(_build_zone(name, data))
        except Exception as exc:
            logger.warning("zone_parser.skip_zone", extra={
                "name": name,
                "reason": str(exc),
            })

    logger.info("zone_parser.zones_parsed", extra={"count": len(zones)})
    return zones


def build_zone_interface_map(
    interfaces: list[Interface], zones: list[Zone]
) -> dict[str, str]:
    """Return a mapping of interface_name -> zone_name."""
    zone_map: dict[str, str] = {}

    # Build from explicit zone membership first
    for zone in zones:
        for iface_name in zone.interfaces:
            zone_map[iface_name] = zone.name

    # Fallback: assign interfaces to their own "zone" by role
    for iface in interfaces:
        if iface.name not in zone_map:
            if iface.is_wan:
                zone_map[iface.name] = "wan"
            elif iface.is_management:
                zone_map[iface.name] = "management"
            elif iface.is_dmz:
                zone_map[iface.name] = "dmz"
            else:
                zone_map[iface.name] = iface.name

    return zone_map


def identify_wan_interfaces(interfaces: list[Interface]) -> list[str]:
    return [i.name for i in interfaces if i.is_wan]


def identify_mgmt_interfaces(interfaces: list[Interface]) -> list[str]:
    return [i.name for i in interfaces if i.is_management]


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------

def _build_interface(name: str, data: dict[str, Any]) -> Interface:
    def to_list(value: Any) -> list[str]:
        if isinstance(value, list):
            return value
        if isinstance(value, str):
            return value.split()
        return []

    def to_str(val: Any, default: str = "") -> str:
        return str(val).strip('"') if val is not None else default

    ip_val = data.get("ip", "")
    ip_addr, mask = "", ""
    if isinstance(ip_val, list) and len(ip_val) >= 2:
        ip_addr, mask = str(ip_val[0]), str(ip_val[1])
    elif isinstance(ip_val, str) and " " in ip_val:
        parts = ip_val.split()
        ip_addr, mask = parts[0], parts[1] if len(parts) > 1 else ""
    elif isinstance(ip_val, str):
        ip_addr = ip_val

    vlan_id = None
    vlan_val = data.get("vlanid")
    if vlan_val is not None:
        try:
            vlan_id = int(vlan_val)
        except (ValueError, TypeError):
            pass

    return Interface(
        name=name,
        ip=ip_addr,
        mask=mask,
        alias=to_str(data.get("alias")),
        role=to_str(data.get("role")),
        vdom=to_str(data.get("vdom", "root")),
        interface_type=to_str(data.get("type", "physical")),
        vlan_id=vlan_id,
        allowaccess=to_list(data.get("allowaccess", [])),
        status=to_str(data.get("status", "up")),
        description=to_str(data.get("description")),
    )


def _build_zone(name: str, data: dict[str, Any]) -> Zone:
    def to_list(value: Any) -> list[str]:
        if isinstance(value, list):
            return value
        if isinstance(value, str):
            return value.split()
        return []

    return Zone(
        name=name,
        interfaces=to_list(data.get("interface", [])),
        intrazone=str(data.get("intrazone", "deny")),
        description=str(data.get("description", "")).strip('"'),
    )
