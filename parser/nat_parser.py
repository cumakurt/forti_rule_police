"""Extract NAT/VIP definitions from FortiGate config."""

from typing import Any

from models.service import VirtualIP
from parser.config_parser import get_vdom_config
from utils.logger import get_logger

logger = get_logger(__name__)


def parse_vips(
    config: dict[str, Any], vdom: str = "root"
) -> dict[str, VirtualIP]:
    """Return {name: VirtualIP} for all firewall VIP objects."""
    vdom_cfg = get_vdom_config(config, vdom)
    vip_block = vdom_cfg.get("firewall vip", {})
    entries = vip_block.get("_entries", {})

    vips: dict[str, VirtualIP] = {}
    for name, data in entries.items():
        try:
            vips[name] = _build_vip(name, data)
        except Exception as exc:
            logger.warning("nat_parser.skip_vip", extra={
                "name": name,
                "reason": str(exc),
            })

    logger.info("nat_parser.vips_parsed", extra={"count": len(vips)})
    return vips


def parse_vip_groups(
    config: dict[str, Any], vdom: str = "root"
) -> dict[str, list[str]]:
    """Return {group_name: [vip_name, ...]} for firewall vipgrp objects."""
    vdom_cfg = get_vdom_config(config, vdom)
    grp_block = vdom_cfg.get("firewall vipgrp", {})
    entries = grp_block.get("_entries", {})

    groups: dict[str, list[str]] = {}
    for name, data in entries.items():
        members = data.get("member", [])
        if isinstance(members, list):
            groups[name] = [str(m).strip('"') for m in members]
        elif isinstance(members, str):
            groups[name] = [members.strip('"')]

    return groups


def parse_central_snat(
    config: dict[str, Any], vdom: str = "root"
) -> list[dict[str, Any]]:
    """Return a list of Central SNAT map entries."""
    vdom_cfg = get_vdom_config(config, vdom)
    snat_block = vdom_cfg.get("firewall central-snat-map", {})
    entries = snat_block.get("_entries", {})

    results = []
    for entry_id, data in entries.items():
        def to_list(val: Any) -> list[str]:
            if isinstance(val, list):
                return [str(v).strip('"') for v in val]
            if isinstance(val, str):
                return [val.strip('"')] if val else []
            return []

        results.append({
            "id": entry_id,
            "srcintf": to_list(data.get("srcintf", [])),
            "dstintf": to_list(data.get("dstintf", [])),
            "srcaddr": to_list(data.get("orig-addr", [])),
            "nat_ippool": to_list(data.get("nat-ippool", [])),
            "status": str(data.get("status", "enable")),
        })

    return results


def resolve_vip_destination(
    dst_name: str,
    vips: dict[str, VirtualIP],
    vip_groups: dict[str, list[str]],
) -> list[str]:
    """Resolve a destination address name to its real internal IP (via VIP)."""
    if dst_name in vips:
        vip = vips[dst_name]
        return [vip.mappedip] if vip.mappedip else [dst_name]

    if dst_name in vip_groups:
        result = []
        for member in vip_groups[dst_name]:
            result.extend(resolve_vip_destination(member, vips, vip_groups))
        return result

    return [dst_name]


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

def _build_vip(name: str, data: dict[str, Any]) -> VirtualIP:
    def to_str(val: Any, default: str = "") -> str:
        if val is None:
            return default
        if isinstance(val, list):
            return str(val[0]).strip('"') if val else default
        return str(val).strip('"')

    mappedip_raw = data.get("mappedip")
    mapped_ip = ""
    if isinstance(mappedip_raw, list):
        entries = mappedip_raw
        if entries:
            first = entries[0]
            if isinstance(first, dict):
                mapped_ip = str(first.get("range", "")).strip('"')
            else:
                mapped_ip = str(first).strip('"')
    elif isinstance(mappedip_raw, str):
        mapped_ip = mappedip_raw.strip('"')

    return VirtualIP(
        name=name,
        extip=to_str(data.get("extip")),
        extintf=to_str(data.get("extintf")),
        mappedip=mapped_ip,
        portforward=to_str(data.get("portforward", "disable")),
        extport=to_str(data.get("extport")),
        mappedport=to_str(data.get("mappedport")),
        protocol=to_str(data.get("protocol", "tcp")),
        comment=to_str(data.get("comment")),
    )
