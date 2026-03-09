"""Extract service and service-group objects from FortiGate config."""

from typing import Any

from models.service import Service, ServiceGroup
from parser.config_parser import get_vdom_config
from utils.logger import get_logger

logger = get_logger(__name__)


def parse_services(
    config: dict[str, Any], vdom: str = "root"
) -> dict[str, Service]:
    """Return {name: Service} for all firewall service custom objects."""
    vdom_cfg = get_vdom_config(config, vdom)
    svc_block = vdom_cfg.get("firewall service custom", {})
    entries = svc_block.get("_entries", {})

    services: dict[str, Service] = {}
    for name, data in entries.items():
        try:
            services[name] = _build_service(name, data)
        except Exception as exc:
            logger.warning("service_parser.skip_service", extra={
                "name": name,
                "reason": str(exc),
            })

    # Inject built-in services that appear in policies but not in custom definitions
    for builtin in _BUILTIN_SERVICES:
        if builtin.name not in services:
            services[builtin.name] = builtin

    logger.info("service_parser.services_parsed", extra={"count": len(services)})
    return services


def parse_service_groups(
    config: dict[str, Any], vdom: str = "root"
) -> dict[str, ServiceGroup]:
    """Return {name: ServiceGroup} for all firewall service group objects."""
    vdom_cfg = get_vdom_config(config, vdom)
    grp_block = vdom_cfg.get("firewall service group", {})
    entries = grp_block.get("_entries", {})

    groups: dict[str, ServiceGroup] = {}
    for name, data in entries.items():
        try:
            groups[name] = _build_service_group(name, data)
        except Exception:
            pass

    return groups


def resolve_service_ports(
    service_name: str,
    services: dict[str, Service],
    groups: dict[str, ServiceGroup],
    _depth: int = 0,
) -> list[str]:
    """Recursively resolve a service name to a list of 'PROTO:port' strings."""
    if _depth > 10:
        return [service_name]

    name_upper = service_name.upper()
    if name_upper in ("ALL", "ANY"):
        return ["ALL"]

    if service_name in services:
        ports = services[service_name].ports
        return ports if ports else [service_name]

    if service_name in groups:
        result: list[str] = []
        for member in groups[service_name].members:
            result.extend(resolve_service_ports(member, services, groups, _depth + 1))
        return result or [service_name]

    return [service_name]


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------

def _build_service(name: str, data: dict[str, Any]) -> Service:
    def to_str(val: Any, default: str = "") -> str:
        if val is None:
            return default
        if isinstance(val, list):
            return " ".join(str(v) for v in val)
        return str(val).strip('"')

    return Service(
        name=name,
        protocol=to_str(data.get("protocol", "TCP/UDP/SCTP")),
        tcp_portrange=to_str(data.get("tcp-portrange")),
        udp_portrange=to_str(data.get("udp-portrange")),
        icmp_type=to_str(data.get("icmptype")),
        comment=to_str(data.get("comment")),
    )


def _build_service_group(name: str, data: dict[str, Any]) -> ServiceGroup:
    def to_list(value: Any) -> list[str]:
        if isinstance(value, list):
            return [str(v).strip('"') for v in value]
        if isinstance(value, str):
            return [value.strip('"')] if value else []
        return []

    return ServiceGroup(
        name=name,
        members=to_list(data.get("member", [])),
        comment=str(data.get("comment", "")).strip('"'),
    )


# ---------------------------------------------------------------------------
# Built-in FortiOS service definitions
# ---------------------------------------------------------------------------

_BUILTIN_SERVICES = [
    Service(name="ALL", protocol="ANY"),
    Service(name="HTTP", protocol="TCP/UDP/SCTP", tcp_portrange="80"),
    Service(name="HTTPS", protocol="TCP/UDP/SCTP", tcp_portrange="443"),
    Service(name="FTP", protocol="TCP/UDP/SCTP", tcp_portrange="21"),
    Service(name="FTP-DATA", protocol="TCP/UDP/SCTP", tcp_portrange="20"),
    Service(name="SSH", protocol="TCP/UDP/SCTP", tcp_portrange="22"),
    Service(name="TELNET", protocol="TCP/UDP/SCTP", tcp_portrange="23"),
    Service(name="SMTP", protocol="TCP/UDP/SCTP", tcp_portrange="25"),
    Service(name="DNS", protocol="TCP/UDP/SCTP", tcp_portrange="53", udp_portrange="53"),
    Service(name="HTTP-ALT", protocol="TCP/UDP/SCTP", tcp_portrange="8080"),
    Service(name="HTTPS-ALT", protocol="TCP/UDP/SCTP", tcp_portrange="8443"),
    Service(name="POP3", protocol="TCP/UDP/SCTP", tcp_portrange="110"),
    Service(name="IMAP", protocol="TCP/UDP/SCTP", tcp_portrange="143"),
    Service(name="SNMP", protocol="TCP/UDP/SCTP", udp_portrange="161"),
    Service(name="SNMPTRAP", protocol="TCP/UDP/SCTP", udp_portrange="162"),
    Service(name="LDAP", protocol="TCP/UDP/SCTP", tcp_portrange="389"),
    Service(name="SMB", protocol="TCP/UDP/SCTP", tcp_portrange="445"),
    Service(name="NETBIOS-NS", protocol="TCP/UDP/SCTP", udp_portrange="137"),
    Service(name="RDP", protocol="TCP/UDP/SCTP", tcp_portrange="3389"),
    Service(name="MSSQL", protocol="TCP/UDP/SCTP", tcp_portrange="1433"),
    Service(name="MYSQL", protocol="TCP/UDP/SCTP", tcp_portrange="3306"),
    Service(name="PING", protocol="ICMP", icmp_type="8"),
    Service(name="TRACEROUTE", protocol="ICMP"),
    Service(name="ALL_ICMP", protocol="ICMP"),
    Service(name="WINRM", protocol="TCP/UDP/SCTP", tcp_portrange="5985 5986"),
]
