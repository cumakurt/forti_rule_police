"""Extract firewall policy rules from parsed FortiGate config."""

from typing import Any

from models.policy import FirewallPolicy
from parser.config_parser import get_vdom_config
from utils.logger import get_logger

logger = get_logger(__name__)


def parse_policies(
    config: dict[str, Any], vdom: str = "root"
) -> list[FirewallPolicy]:
    """Return all FirewallPolicy objects parsed from the config."""
    vdom_cfg = get_vdom_config(config, vdom)
    policy_block = vdom_cfg.get("firewall policy", {})
    entries = policy_block.get("_entries", {})

    policies: list[FirewallPolicy] = []
    for entry_id, entry_data in entries.items():
        try:
            policies.append(_build_policy(entry_id, entry_data))
        except Exception as exc:
            logger.warning("policy_parser.skip_entry", extra={
                "entry_id": entry_id,
                "reason": str(exc),
            })

    # Also try policy6 (IPv6 policies)
    policy6_block = vdom_cfg.get("firewall policy6", {})
    for entry_id, entry_data in policy6_block.get("_entries", {}).items():
        try:
            policies.append(_build_policy(entry_id, entry_data, is_ipv6=True))
        except Exception as exc:
            logger.warning("policy_parser.skip_policy6_entry", extra={
                "entry_id": entry_id,
                "reason": str(exc),
            })

    policies.sort(key=lambda p: p.policy_id)
    logger.info("policy_parser.complete", extra={
        "vdom": vdom,
        "policy_count": len(policies),
    })
    return policies


def _build_policy(
    entry_id: str, data: dict[str, Any], is_ipv6: bool = False
) -> FirewallPolicy:
    def to_list(value: Any) -> list[str]:
        if isinstance(value, list):
            return [str(v).strip('"') for v in value]
        if isinstance(value, str):
            return [value.strip('"')] if value else []
        return []

    def to_bool(value: Any) -> bool:
        return str(value).lower() in ("enable", "true", "1", "yes")

    def to_str(value: Any, default: str = "") -> str:
        if value is None:
            return default
        return str(value).strip('"')

    try:
        pid = int(entry_id)
    except (ValueError, TypeError):
        pid = abs(hash(entry_id)) % 1_000_000

    return FirewallPolicy(
        policy_id=pid,
        name=to_str(data.get("name")),
        srcintf=to_list(data.get("srcintf", [])),
        dstintf=to_list(data.get("dstintf", [])),
        srcaddr=to_list(data.get("srcaddr", [])),
        dstaddr=to_list(data.get("dstaddr", [])),
        service=to_list(data.get("service", [])),
        action=to_str(data.get("action", "deny")).lower(),
        schedule=to_str(data.get("schedule", "always")),
        nat=to_bool(data.get("nat", False)),
        logtraffic=to_str(data.get("logtraffic", "disable")).lower(),
        status=to_str(data.get("status", "enable")).lower(),
        comments=to_str(data.get("comments")),
        utm_status=to_str(data.get("utm-status", "disable")).lower(),
        av_profile=to_str(data.get("av-profile")),
        ips_sensor=to_str(data.get("ips-sensor")),
        ssl_ssh_profile=to_str(data.get("ssl-ssh-profile")),
        application_list=to_str(data.get("application-list")),
        groups=to_list(data.get("groups", [])),
        users=to_list(data.get("users", [])),
    )
