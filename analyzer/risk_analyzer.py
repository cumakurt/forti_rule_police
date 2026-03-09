"""
Risk scoring engine for FortiGate firewall policies.
Implements the weighted scoring methodology defined in the project specification.
"""

from typing import Any, Callable

from models.policy import FirewallPolicy
from models.risk import RiskFinding, RiskLevel, MITRE_MAPPINGS, score_to_level
from models.zone import Interface
from models.service import VirtualIP
from config.settings import RISK_WEIGHTS, RISK_MULTIPLIERS, WAN_PATTERNS, MGMT_PATTERNS
from utils.port_utils import (
    MANAGEMENT_PORTS,
    INSECURE_PROTOCOLS,
    HIGH_RISK_PORTS,
    parse_port_range,
)
from itertools import count
from utils.logger import get_logger

logger = get_logger(__name__)


def analyze_policy_risks(
    policies: list[FirewallPolicy],
    interfaces: list[Interface],
    vips: dict[str, VirtualIP] | None = None,
    zone_interface_map: dict[str, str] | None = None,
) -> list[RiskFinding]:
    """
    Analyse all firewall policies and return a flat list of RiskFinding objects.
    Each policy may produce multiple findings of different severity levels.
    """
    vips = vips or {}
    zone_interface_map = zone_interface_map or {}

    wan_interfaces = {i.name for i in interfaces if i.is_wan}
    mgmt_interfaces = {i.name for i in interfaces if i.is_management}

    finding_counter = count(1)

    def next_finding_id() -> str:
        return f"RISK-{next(finding_counter):04d}"

    all_findings: list[RiskFinding] = []

    for policy in policies:
        if not policy.is_enabled:
            all_findings.extend(_check_disabled_policy(policy, next_finding_id))
            continue

        policy_findings = _evaluate_policy(
            policy, wan_interfaces, mgmt_interfaces, vips, zone_interface_map, next_finding_id
        )
        all_findings.extend(policy_findings)
        policy.risk_findings = policy_findings

        if policy_findings:
            max_score = max(f.score for f in policy_findings)
            policy.risk_score = round(max_score, 2)
            policy.risk_level = score_to_level(max_score).value
        else:
            policy.risk_score = 0.0
            policy.risk_level = RiskLevel.INFO.value

    all_findings.sort(key=lambda f: f.level_order, reverse=True)
    logger.info("risk_analyzer.complete", extra={"finding_count": len(all_findings)})
    return all_findings


def _evaluate_policy(
    policy: FirewallPolicy,
    wan_interfaces: set[str],
    mgmt_interfaces: set[str],
    vips: dict[str, VirtualIP],
    zone_interface_map: dict[str, str],
    next_finding_id: Callable[[], str],
) -> list[RiskFinding]:
    findings: list[RiskFinding] = []

    src_is_wan = _interfaces_contain_wan(policy.srcintf, wan_interfaces)
    dst_is_mgmt = _interfaces_contain_mgmt(policy.dstintf, mgmt_interfaces)
    dst_is_wan = _interfaces_contain_wan(policy.dstintf, wan_interfaces)
    src_is_mgmt = _interfaces_contain_mgmt(policy.srcintf, mgmt_interfaces)

    src_zones = _resolve_zones(policy.srcintf, zone_interface_map)
    dst_zones = _resolve_zones(policy.dstintf, zone_interface_map)

    if not policy.is_accept:
        return findings

    # ------------------------------------------------------------------
    # 1. ANY-ANY accept
    # ------------------------------------------------------------------
    if policy.has_any_source and policy.has_any_destination and policy.has_all_services:
        score = _apply_multipliers(
            RISK_WEIGHTS["ANY_ANY_ACCEPT"],
            policy,
            src_is_wan,
        )
        findings.append(RiskFinding(
            finding_id=next_finding_id(),
            level=score_to_level(score),
            category="ANY-ANY Rule",
            policy_id=policy.policy_id,
            rule_name=policy.name,
            source=", ".join(policy.srcintf),
            destination=", ".join(policy.dstintf),
            service="ALL",
            description=(
                f"Policy '{policy.name}' (ID:{policy.policy_id}) allows traffic from ANY source "
                f"to ANY destination for ALL services. This is an unrestricted bypass of the "
                f"firewall — the most dangerous configuration possible."
            ),
            mitre_techniques=MITRE_MAPPINGS["ANY_ANY"],
            score=score,
            recommendations=[
                "Immediately restrict srcaddr, dstaddr and service fields.",
                "Apply the principle of least privilege — only allow necessary traffic.",
                "Enable full UTM inspection (IPS, AV, SSL inspection, App Control).",
                "Enable logtraffic = all to ensure visibility.",
            ],
        ))

    # ------------------------------------------------------------------
    # 2. Internet → Management interface
    # ------------------------------------------------------------------
    if src_is_wan and dst_is_mgmt:
        score = RISK_WEIGHTS["MGMT_INTERNET_EXPOSURE"]
        findings.append(RiskFinding(
            finding_id=next_finding_id(),
            level=RiskLevel.CRITICAL,
            category="Management Exposure",
            policy_id=policy.policy_id,
            rule_name=policy.name,
            source="WAN (Internet)",
            destination=", ".join(policy.dstintf),
            service=", ".join(policy.service),
            description=(
                f"Policy '{policy.name}' allows Internet access to a management interface. "
                f"This exposes the firewall management plane to external attackers."
            ),
            mitre_techniques=MITRE_MAPPINGS["INTERNET_MGMT"],
            score=score,
            recommendations=[
                "Block all inbound Internet traffic to management interfaces.",
                "Use dedicated out-of-band management network.",
                "If remote access is required, mandate VPN + MFA.",
                "Apply IP allowlisting for management access.",
            ],
        ))

    # ------------------------------------------------------------------
    # 3. Internet → LAN/internal — critical if no UTM
    # ------------------------------------------------------------------
    if src_is_wan and not dst_is_wan and not dst_is_mgmt:
        score = _apply_multipliers(
            RISK_WEIGHTS["CRITICAL_INTERNET_ACCESS"],
            policy,
            src_is_wan,
        )
        # Check for high-risk services
        risky_services = _get_risky_services(policy.service)
        if risky_services:
            for svc in risky_services:
                svc_score = _apply_multipliers(
                    RISK_WEIGHTS["CRITICAL_INTERNET_ACCESS"],
                    policy,
                    src_is_wan,
                )
                findings.append(RiskFinding(
                    finding_id=next_finding_id(),
                    level=score_to_level(svc_score),
                    category="Internet Exposure — High Risk Service",
                    policy_id=policy.policy_id,
                    rule_name=policy.name,
                    source="WAN (Internet)",
                    destination=", ".join(policy.dstintf),
                    service=svc["name"],
                    description=(
                        f"Policy '{policy.name}' exposes {svc['name']} (port {svc['port']}) "
                        f"to the Internet. {svc['description']}"
                    ),
                    mitre_techniques=svc.get("mitre", []),
                    score=svc_score,
                    recommendations=svc.get("recommendations", []),
                ))
        elif not policy.has_utm and not policy.has_ips:
            findings.append(RiskFinding(
                finding_id=next_finding_id(),
                level=score_to_level(RISK_WEIGHTS["NO_IPS_INTERNET_RULE"]),
                category="No UTM — Internet-bound Policy",
                policy_id=policy.policy_id,
                rule_name=policy.name,
                source=", ".join(policy.srcintf),
                destination=", ".join(policy.dstintf),
                service=", ".join(policy.service),
                description=(
                    f"Policy '{policy.name}' permits Internet traffic without IPS or AV inspection. "
                    f"Threats passing through this rule are invisible to the security stack."
                ),
                mitre_techniques=MITRE_MAPPINGS["NO_UTM_INTERNET"],
                score=RISK_WEIGHTS["NO_IPS_INTERNET_RULE"],
                recommendations=[
                    "Assign an IPS sensor profile to this policy.",
                    "Enable Antivirus profile for protocols carrying files (HTTP, SMTP, FTP).",
                    "Enable SSL/SSH inspection profile to inspect encrypted traffic.",
                ],
            ))

    # ------------------------------------------------------------------
    # 4. DMZ → LAN / DMZ → MGMT isolation violations
    # ------------------------------------------------------------------
    src_dmz = _zones_contain_dmz(src_zones)
    dst_lan = _zones_contain_lan(dst_zones)
    dst_mgmt_zone = _zones_contain_mgmt(dst_zones)

    if src_dmz and dst_lan:
        score = RISK_WEIGHTS["DMZ_TO_LAN_ACCEPT"]
        findings.append(RiskFinding(
            finding_id=next_finding_id(),
            level=score_to_level(score),
            category="Zone Isolation Violation — DMZ→LAN",
            policy_id=policy.policy_id,
            rule_name=policy.name,
            source=", ".join(policy.srcintf),
            destination=", ".join(policy.dstintf),
            service=", ".join(policy.service),
            description=(
                f"Policy '{policy.name}' allows traffic from DMZ to the internal LAN. "
                f"A compromised DMZ host can directly attack internal systems (lateral movement)."
            ),
            mitre_techniques=MITRE_MAPPINGS["DMZ_TO_LAN"],
            score=score,
            recommendations=[
                "Deny all DMZ → LAN traffic by default.",
                "If a specific service is required (e.g. DB from web server), restrict "
                "to the exact source IP, destination IP and port.",
                "Deploy host-based IDS on DMZ hosts.",
                "Enable application control and IPS on this rule.",
            ],
        ))

    if src_dmz and dst_mgmt_zone:
        score = RISK_WEIGHTS["DMZ_TO_MGMT_ACCEPT"]
        findings.append(RiskFinding(
            finding_id=next_finding_id(),
            level=RiskLevel.CRITICAL,
            category="Zone Isolation Violation — DMZ→Management",
            policy_id=policy.policy_id,
            rule_name=policy.name,
            source=", ".join(policy.srcintf),
            destination=", ".join(policy.dstintf),
            service=", ".join(policy.service),
            description=(
                f"Policy '{policy.name}' allows DMZ hosts to reach the management zone. "
                f"A DMZ compromise could lead to full management plane takeover."
            ),
            mitre_techniques=MITRE_MAPPINGS["DMZ_TO_MGMT"],
            score=score,
            recommendations=[
                "Immediately block DMZ → Management traffic.",
                "Audit all DMZ hosts for compromise indicators.",
                "Implement strict zero-trust segmentation between DMZ and MGMT.",
            ],
        ))

    # ------------------------------------------------------------------
    # 5. No logging
    # ------------------------------------------------------------------
    if not policy.has_logging:
        score = RISK_WEIGHTS["NO_LOG"]
        findings.append(RiskFinding(
            finding_id=next_finding_id(),
            level=score_to_level(score),
            category="Visibility Gap — Logging Disabled",
            policy_id=policy.policy_id,
            rule_name=policy.name,
            source=", ".join(policy.srcintf),
            destination=", ".join(policy.dstintf),
            service=", ".join(policy.service),
            description=(
                f"Policy '{policy.name}' has logtraffic disabled. "
                f"Traffic matching this rule leaves no audit trail and is invisible to SIEM/SOC."
            ),
            mitre_techniques=MITRE_MAPPINGS["NO_LOG"],
            score=score,
            recommendations=[
                "Set logtraffic = all on all accept policies.",
                "Forward logs to a SIEM in real-time.",
                "Review if this policy was intentionally set to suppress logging.",
            ],
        ))

    # ------------------------------------------------------------------
    # 6. Insecure protocols
    # ------------------------------------------------------------------
    for svc_name in policy.service:
        insecure = _is_insecure_service(svc_name)
        if insecure:
            score = RISK_WEIGHTS["INSECURE_PROTOCOL"]
            findings.append(RiskFinding(
                finding_id=next_finding_id(),
                level=score_to_level(score),
                category="Insecure Protocol",
                policy_id=policy.policy_id,
                rule_name=policy.name,
                source=", ".join(policy.srcintf),
                destination=", ".join(policy.dstintf),
                service=svc_name,
                description=(
                    f"Policy '{policy.name}' permits {insecure['name']} which transmits "
                    f"credentials and data in plaintext, enabling credential theft and MITM attacks."
                ),
                mitre_techniques=[insecure.get("mitre", "T1040")],
                score=score,
                recommendations=[insecure["recommendation"]],
            ))

    return findings


def _check_disabled_policy(
    policy: FirewallPolicy,
    next_finding_id: Callable[[], str],
) -> list[RiskFinding]:
    score = RISK_WEIGHTS["DISABLED_RULE"]
    level = score_to_level(score)
    return [
        RiskFinding(
            finding_id=next_finding_id(),
            level=level,
            category="Disabled Rule",
            policy_id=policy.policy_id,
            rule_name=policy.name,
            source=", ".join(policy.srcintf),
            destination=", ".join(policy.dstintf),
            service=", ".join(policy.service),
            description=(
                f"Policy '{policy.name}' (ID:{policy.policy_id}) is disabled. "
                f"Disabled rules represent residual attack surface and should be removed if unused."
            ),
            mitre_techniques=[],
            score=score,
            recommendations=[
                "Review and remove disabled rules that are no longer needed.",
                "Document the reason if the rule is being kept for future use.",
            ],
        )
    ]


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _apply_multipliers(
    base_score: float,
    policy: FirewallPolicy,
    src_is_wan: bool,
) -> float:
    score = base_score
    if policy.has_any_source:
        score *= RISK_MULTIPLIERS["srcaddr_any"]
    if policy.has_any_destination:
        score *= RISK_MULTIPLIERS["dstaddr_any"]
    if policy.has_all_services:
        score *= RISK_MULTIPLIERS["service_all"]
    if not policy.has_logging:
        score *= RISK_MULTIPLIERS["no_log"]
    if not policy.has_utm and src_is_wan:
        score *= RISK_MULTIPLIERS["no_utm"]
    return min(score, 10.0)


def _interfaces_contain_wan(interface_names: list[str], wan_set: set[str]) -> bool:
    for name in interface_names:
        name_lower = name.lower()
        if name in wan_set:
            return True
        if any(p in name_lower for p in WAN_PATTERNS):
            return True
    return False


def _interfaces_contain_mgmt(interface_names: list[str], mgmt_set: set[str]) -> bool:
    for name in interface_names:
        name_lower = name.lower()
        if name in mgmt_set:
            return True
        if any(p in name_lower for p in MGMT_PATTERNS):
            return True
    return False


def _resolve_zones(
    interface_names: list[str],
    zone_interface_map: dict[str, str],
) -> list[str]:
    return [zone_interface_map.get(name, name).lower() for name in interface_names]


def _zones_contain_dmz(zones: list[str]) -> bool:
    return any("dmz" in z for z in zones)


def _zones_contain_lan(zones: list[str]) -> bool:
    """LAN zone detection; excludes VLAN subnets (e.g. vlan10, corporate-vlan)."""
    lan_names = {"lan", "inside", "trust", "internal", "local"}
    for z in zones:
        z_lower = z.lower()
        if z_lower in lan_names:
            return True
        if z_lower.startswith("lan") and "vlan" not in z_lower:
            return True
    return False


def _zones_contain_mgmt(zones: list[str]) -> bool:
    return any("mgmt" in z or "management" in z for z in zones)


def _get_risky_services(service_names: list[str]) -> list[dict]:
    """Return details for each service that maps to a high-risk port."""
    risky = []
    service_map = {
        "RDP": {
            "name": "RDP", "port": 3389,
            "description": "RDP is a prime target for brute force and exploit attacks (BlueKeep CVE-2019-0708).",
            "mitre": MITRE_MAPPINGS["INTERNET_RDP"],
            "recommendations": [
                "Disable direct Internet RDP access immediately.",
                "Require VPN + MFA for remote desktop access.",
                "Deploy RDP Gateway for controlled access.",
                "Enable NLA (Network Level Authentication).",
            ],
        },
        "SSH": {
            "name": "SSH", "port": 22,
            "description": "SSH exposed to the Internet is subject to automated brute-force campaigns.",
            "mitre": MITRE_MAPPINGS["INTERNET_SSH"],
            "recommendations": [
                "Restrict SSH to trusted IP ranges only.",
                "Disable password authentication; use key-based auth.",
                "Implement fail2ban or equivalent rate limiting.",
                "Use VPN as the access layer for SSH.",
            ],
        },
        "TELNET": {
            "name": "Telnet", "port": 23,
            "description": "Telnet transmits all data including credentials in plaintext.",
            "mitre": MITRE_MAPPINGS["INTERNET_TELNET"],
            "recommendations": [
                "Replace Telnet with SSH immediately.",
                "Block Telnet (TCP:23) at the perimeter.",
            ],
        },
        "SMB": {
            "name": "SMB", "port": 445,
            "description": "SMB exposed to Internet is a critical ransomware vector (EternalBlue, WannaCry).",
            "mitre": ["T1021.002", "T1210"],
            "recommendations": [
                "Block SMB (TCP:445) at the Internet perimeter unconditionally.",
                "Apply MS17-010 and all subsequent SMB patches immediately.",
            ],
        },
    }

    for svc_name in service_names:
        svc_upper = svc_name.upper()
        if svc_upper in service_map:
            risky.append(service_map[svc_upper])

    return risky


def _is_insecure_service(service_name: str) -> dict | None:
    """Return insecure protocol details if service_name is an insecure protocol."""
    svc_upper = service_name.upper()
    insecure_map = {
        "TELNET": {
            "name": "Telnet (TCP:23)",
            "mitre": "T1040",
            "recommendation": "Replace Telnet with SSH. Block TCP:23 globally.",
        },
        "FTP": {
            "name": "FTP (TCP:21)",
            "mitre": "T1040",
            "recommendation": "Replace FTP with SFTP or FTPS.",
        },
        "HTTP": {
            "name": "HTTP (TCP:80)",
            "mitre": "T1040",
            "recommendation": "Migrate all web services to HTTPS (TCP:443) with valid TLS certificates.",
        },
        "SNMP": {
            "name": "SNMPv1/v2c (UDP:161)",
            "mitre": "T1040",
            "recommendation": "Upgrade to SNMPv3 with authentication and encryption.",
        },
    }
    return insecure_map.get(svc_upper)
