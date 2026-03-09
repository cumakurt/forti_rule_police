"""Extract address and address-group objects from FortiGate config."""

from typing import Any

from models.address import Address, AddressGroup
from parser.config_parser import get_vdom_config
from utils.logger import get_logger

logger = get_logger(__name__)


def parse_addresses(
    config: dict[str, Any], vdom: str = "root"
) -> dict[str, Address]:
    """Return {name: Address} for all firewall address objects."""
    vdom_cfg = get_vdom_config(config, vdom)
    addr_block = vdom_cfg.get("firewall address", {})
    entries = addr_block.get("_entries", {})

    addresses: dict[str, Address] = {}
    for name, data in entries.items():
        try:
            addr = _build_address(name, data)
            addresses[name] = addr
        except Exception as exc:
            logger.warning("address_parser.skip_address", extra={
                "name": name,
                "reason": str(exc),
            })

    # Always include the built-in "all" object
    if "all" not in addresses:
        addresses["all"] = Address(
            name="all",
            addr_type="ipmask",
            subnet="0.0.0.0/0",
        )

    logger.info("address_parser.addresses_parsed", extra={"count": len(addresses)})
    return addresses


def parse_address_groups(
    config: dict[str, Any], vdom: str = "root"
) -> dict[str, AddressGroup]:
    """Return {name: AddressGroup} for all firewall addrgrp objects."""
    vdom_cfg = get_vdom_config(config, vdom)
    grp_block = vdom_cfg.get("firewall addrgrp", {})
    entries = grp_block.get("_entries", {})

    groups: dict[str, AddressGroup] = {}
    for name, data in entries.items():
        try:
            groups[name] = _build_address_group(name, data)
        except Exception as exc:
            logger.warning("address_parser.skip_group", extra={
                "name": name,
                "reason": str(exc),
            })

    return groups


def resolve_address(
    name: str,
    addresses: dict[str, Address],
    groups: dict[str, AddressGroup],
    _depth: int = 0,
) -> list[str]:
    """
    Recursively resolve an address name to a list of CIDR/IP strings.
    Returns ['any'] for wildcard addresses.
    """
    if _depth > 10:
        return [name]

    name_lower = name.lower()
    if name_lower in ("all", "any"):
        return ["0.0.0.0/0"]

    if name in addresses:
        addr = addresses[name]
        if addr.is_any:
            return ["0.0.0.0/0"]
        val = addr.resolved_value
        return [val] if val else [name]

    if name in groups:
        result = []
        for member in groups[name].members:
            result.extend(
                resolve_address(member, addresses, groups, _depth + 1)
            )
        return result or [name]

    return [name]


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------

def _build_address(name: str, data: dict[str, Any]) -> Address:
    def to_str(val: Any, default: str = "") -> str:
        return str(val).strip('"') if val is not None else default

    addr_type = to_str(data.get("type", "ipmask"))
    subnet = ""

    raw_subnet = data.get("subnet")
    if raw_subnet is not None:
        if isinstance(raw_subnet, list) and len(raw_subnet) >= 2:
            from utils.ip_utils import resolve_subnet_from_mask
            subnet = resolve_subnet_from_mask(str(raw_subnet[0]), str(raw_subnet[1]))
        elif isinstance(raw_subnet, str):
            if " " in raw_subnet:
                parts = raw_subnet.split()
                from utils.ip_utils import resolve_subnet_from_mask
                subnet = resolve_subnet_from_mask(parts[0], parts[1])
            else:
                subnet = raw_subnet

    return Address(
        name=name,
        addr_type=addr_type,
        subnet=subnet,
        start_ip=to_str(data.get("start-ip")),
        end_ip=to_str(data.get("end-ip")),
        fqdn=to_str(data.get("fqdn")),
        country=to_str(data.get("country")),
        comment=to_str(data.get("comment")),
        associated_interface=to_str(data.get("associated-interface")),
    )


def _build_address_group(name: str, data: dict[str, Any]) -> AddressGroup:
    def to_list(value: Any) -> list[str]:
        if isinstance(value, list):
            return [str(v).strip('"') for v in value]
        if isinstance(value, str):
            return [value.strip('"')] if value else []
        return []

    return AddressGroup(
        name=name,
        members=to_list(data.get("member", [])),
        comment=str(data.get("comment", "")).strip('"'),
    )
