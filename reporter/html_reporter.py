"""
HTML report generator — produces a standalone, dark-themed SOC-style report
using Jinja2 templates and embedded Plotly interactive charts.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from models.policy import FirewallPolicy
from models.zone import Interface, Zone
from models.address import Address, AddressGroup
from models.service import Service, ServiceGroup, VirtualIP
from models.risk import RiskFinding, RiskLevel, RISK_COLORS, get_risk_color
from analyzer.zone_analyzer import ZoneAnalysisResult, build_matrix_table
from analyzer.internet_exposure_analyzer import InternetExposureResult
from analyzer.target_analyzer import TargetAnalysis
from analyzer.traffic_flow_analyzer import TrafficFlowResult
from analyzer.duplicate_analyzer import DuplicateAnalysisResult
from config.settings import (
    APP_NAME,
    APP_VERSION,
    DEVELOPER,
    REPORT_CLASSIFICATION,
    TEMPLATES_DIR,
)
from utils.logger import get_logger

logger = get_logger(__name__)


def generate_html_report(
    config_file: str,
    policies: list[FirewallPolicy],
    interfaces: list[Interface],
    zones: list[Zone],
    addresses: dict[str, Address],
    address_groups: dict[str, AddressGroup],
    services: dict[str, Service],
    vips: dict[str, VirtualIP],
    risk_findings: list[RiskFinding],
    zone_analysis: ZoneAnalysisResult,
    exposure_result: InternetExposureResult,
    target_analyses: list[TargetAnalysis],
    traffic_result: TrafficFlowResult,
    duplicate_result: DuplicateAnalysisResult | None = None,
    output_path: Path = Path("report.html"),
    vdom: str = "root",
) -> Path:
    """Render the HTML report and write it to output_path. Returns the output path."""
    env = _create_jinja_env()
    template = env.get_template("report_base.html")

    context = _build_template_context(
        config_file=config_file,
        policies=policies,
        interfaces=interfaces,
        zones=zones,
        addresses=addresses,
        address_groups=address_groups,
        services=services,
        vips=vips,
        risk_findings=risk_findings,
        zone_analysis=zone_analysis,
        exposure_result=exposure_result,
        target_analyses=target_analyses,
        traffic_result=traffic_result,
        duplicate_result=duplicate_result,
        vdom=vdom,
    )

    html_content = template.render(**context)
    output_path.write_text(html_content, encoding="utf-8")
    try:
        output_path.chmod(0o600)
    except OSError:
        pass

    logger.info("html_reporter.report_written", extra={
        "path": str(output_path),
        "size_kb": round(output_path.stat().st_size / 1024, 1),
    })

    return output_path


def _create_jinja_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html"]),
    )
    env.filters["tojson_safe"] = lambda v: json.dumps(v, ensure_ascii=False)
    env.filters["risk_color"] = get_risk_color
    return env


def _build_template_context(
    config_file: str,
    policies: list[FirewallPolicy],
    interfaces: list[Interface],
    zones: list[Zone],
    addresses: dict[str, Address],
    address_groups: dict[str, AddressGroup],
    services: dict[str, Service],
    vips: dict[str, VirtualIP],
    risk_findings: list[RiskFinding],
    zone_analysis: ZoneAnalysisResult,
    exposure_result: InternetExposureResult,
    target_analyses: list[TargetAnalysis],
    traffic_result: TrafficFlowResult,
    duplicate_result: DuplicateAnalysisResult | None,
    vdom: str,
) -> dict[str, Any]:
    now = datetime.now()

    # Summary metrics
    active_policies = [p for p in policies if p.is_enabled]
    accept_policies = [p for p in active_policies if p.is_accept]
    findings_by_level = _group_findings_by_level(risk_findings)

    # Overall security score (inverted risk — 0=worst, 100=best)
    overall_score = _compute_overall_score(risk_findings, len(active_policies))

    # Top 5 critical findings for executive summary
    top_findings = [f for f in risk_findings if f.level in (RiskLevel.CRITICAL, RiskLevel.HIGH)][:5]

    # Chart data
    chart_risk_dist = _build_risk_distribution_chart(findings_by_level)
    chart_policy_actions = _build_policy_actions_chart(policies)
    chart_zone_heatmap = _build_zone_heatmap_chart(zone_analysis)
    chart_exposure_trend = _build_exposure_chart(exposure_result)

    # Zone matrix table
    matrix_table = build_matrix_table(zone_analysis)

    return {
        # Meta
        "app_name": APP_NAME,
        "app_version": APP_VERSION,
        "developer": DEVELOPER,
        "classification": REPORT_CLASSIFICATION,
        "report_date": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "report_timestamp": now.strftime("%Y%m%d_%H%M%S"),
        "config_file": Path(config_file).name,
        "vdom": vdom,

        # Summary
        "summary": {
            "total_policies": len(policies),
            "active_policies": len(active_policies),
            "accept_policies": len(accept_policies),
            "total_interfaces": len(interfaces),
            "total_zones": len(zones),
            "total_vips": len(vips),
            "overall_score": overall_score,
            "score_grade": _score_to_grade(overall_score),
            "critical_count": len(findings_by_level.get(RiskLevel.CRITICAL, [])),
            "high_count": len(findings_by_level.get(RiskLevel.HIGH, [])),
            "medium_count": len(findings_by_level.get(RiskLevel.MEDIUM, [])),
            "low_count": len(findings_by_level.get(RiskLevel.LOW, [])),
            "info_count": len(findings_by_level.get(RiskLevel.INFO, [])),
            "total_findings": len(risk_findings),
            "exposed_services": len(exposure_result.exposed_services),
            "mgmt_exposures": len(exposure_result.management_exposures),
            "zone_violations": len(zone_analysis.violations),
            "duplicate_groups": duplicate_result.total_groups if duplicate_result else 0,
            "exact_duplicates": duplicate_result.exact_count if duplicate_result else 0,
            "shadow_rules": duplicate_result.shadow_count if duplicate_result else 0,
            "mergeable_rules": duplicate_result.mergeable_count if duplicate_result else 0,
            "duplicate_affected": duplicate_result.total_affected_policies if duplicate_result else 0,
        },

        # Data
        "policies": [p.to_dict() for p in policies],
        "interfaces": [i.to_dict() for i in interfaces],
        "zones": [z.to_dict() for z in zones],
        "vips": [v.to_dict() for v in vips.values()],
        "addresses": [a.to_dict() for a in list(addresses.values())[:500]],
        "address_groups": [g.to_dict() for g in list(address_groups.values())[:200]],
        "services": [s.to_dict() for s in list(services.values())[:200]],

        # Risk
        "risk_findings": [_finding_to_dict(f) for f in risk_findings],
        "top_findings": [_finding_to_dict(f) for f in top_findings],
        "findings_by_level": {
            level.value: [_finding_to_dict(f) for f in findings]
            for level, findings in findings_by_level.items()
        },

        # Zone analysis
        "zone_violations": [
            {
                "src": v.src_zone,
                "dst": v.dst_zone,
                "risk": v.risk_level,
                "policies": v.policies,
                "description": v.violation_description,
            }
            for v in zone_analysis.violations
        ],
        "matrix_table": matrix_table,

        # Exposure
        "exposed_services": [
            {
                "policy_id": e.policy_id,
                "policy_name": e.policy_name,
                "external_interface": e.external_interface,
                "destination": e.destination_address,
                "service": e.service,
                "ports": e.ports,
                "is_vip": e.is_vip_forwarded,
                "internal_ip": e.internal_ip,
                "risk": e.risk_level,
                "type": e.exposure_type,
            }
            for e in exposure_result.exposed_services
        ],
        "vip_mappings": exposure_result.vip_mappings,

        # Target analyses
        "target_analyses": [
            {
                "target": t.target_ip,
                "inbound": [_access_entry_to_dict(e) for e in t.inbound],
                "outbound": [_access_entry_to_dict(e) for e in t.outbound],
                "internet_accessible": t.internet_accessible,
                "lateral_movement_risk": t.lateral_movement_risk,
                "risk_summary": t.risk_summary,
                "highest_risk": t.highest_risk,
            }
            for t in target_analyses
        ],

        # Duplicate / shadow / mergeable rules
        "duplicate_result": _duplicate_result_to_dict(duplicate_result),

        # Traffic flow
        "top_talkers": traffic_result.top_talkers,
        "zone_connectivity": traffic_result.zone_connectivity,

        # Charts (Plotly JSON)
        "chart_risk_distribution": chart_risk_dist,
        "chart_policy_actions": chart_policy_actions,
        "chart_zone_heatmap": chart_zone_heatmap,
        "chart_exposure": chart_exposure_trend,

        # Recommendations
        "recommendations": _build_recommendations(risk_findings, exposure_result, zone_analysis),
    }


def _group_findings_by_level(
    findings: list[RiskFinding],
) -> dict[RiskLevel, list[RiskFinding]]:
    grouped: dict[RiskLevel, list[RiskFinding]] = {level: [] for level in RiskLevel}
    for finding in findings:
        grouped[finding.level].append(finding)
    return grouped


def _compute_overall_score(
    findings: list[RiskFinding], total_policies: int
) -> int:
    if not findings:
        return 100
    critical = sum(1 for f in findings if f.level == RiskLevel.CRITICAL)
    high = sum(1 for f in findings if f.level == RiskLevel.HIGH)
    medium = sum(1 for f in findings if f.level == RiskLevel.MEDIUM)
    penalty = (critical * 15) + (high * 8) + (medium * 3)
    score = max(0, 100 - penalty)
    return score


def _score_to_grade(score: int) -> str:
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _finding_to_dict(f: RiskFinding) -> dict:
    return {
        "id": f.finding_id,
        "level": f.level.value,
        "category": f.category,
        "policy_id": f.policy_id,
        "rule_name": f.rule_name,
        "source": f.source,
        "destination": f.destination,
        "service": f.service,
        "description": f.description,
        "mitre": f.mitre_techniques,
        "mitre_links": f.mitre_links,
        "score": round(f.score, 2),
        "recommendations": f.recommendations,
        "color": f.color,
    }


def _duplicate_result_to_dict(result: DuplicateAnalysisResult | None) -> dict:
    if not result:
        return {
            "total_groups": 0,
            "exact_count": 0,
            "shadow_count": 0,
            "mergeable_count": 0,
            "total_affected_policies": 0,
            "groups": [],
        }
    return {
        "total_groups": result.total_groups,
        "exact_count": result.exact_count,
        "shadow_count": result.shadow_count,
        "mergeable_count": result.mergeable_count,
        "total_affected_policies": result.total_affected_policies,
        "groups": [
            {
                "group_id": g.group_id,
                "duplicate_type": g.duplicate_type,
                "severity": g.severity,
                "title": g.title,
                "description": g.description,
                "recommendation": g.recommendation,
                "policies": [
                    {
                        "policy_id": p.policy_id,
                        "policy_name": p.policy_name,
                        "status": p.status,
                        "srcintf": p.srcintf,
                        "dstintf": p.dstintf,
                        "srcaddr": p.srcaddr,
                        "dstaddr": p.dstaddr,
                        "service": p.service,
                        "action": p.action,
                    }
                    for p in g.policies
                ],
            }
            for g in result.groups
        ],
    }


def _access_entry_to_dict(e: Any) -> dict:
    return {
        "policy_id": e.policy_id,
        "policy_name": e.policy_name,
        "direction": e.direction,
        "src_zone": e.src_zone,
        "src_address": e.src_address,
        "dst_zone": e.dst_zone,
        "dst_address": e.dst_address,
        "service": e.service,
        "action": e.action,
        "has_logging": e.has_logging,
        "has_ips": e.has_ips,
        "risk_level": e.risk_level,
        "nat_applied": e.nat_applied,
        "via_vip": e.via_vip,
    }


def _build_recommendations(
    findings: list[RiskFinding],
    exposure: InternetExposureResult,
    zones: ZoneAnalysisResult,
) -> list[dict]:
    recs = []
    priority = 1

    if any(f.level == RiskLevel.CRITICAL for f in findings):
        recs.append({
            "priority": priority,
            "severity": "CRITICAL",
            "title": "Remediate all CRITICAL risk policies immediately",
            "description": (
                "There are CRITICAL severity findings that expose your network to direct attack. "
                "These must be addressed within 24 hours."
            ),
            "steps": [
                "Disable or restrict any ANY-ANY accept policies",
                "Block Internet access to management interfaces",
                "Close direct Internet-to-LAN paths without VPN",
            ],
        })
        priority += 1

    if exposure.management_exposures:
        recs.append({
            "priority": priority,
            "severity": "CRITICAL",
            "title": "Protect management interfaces from Internet access",
            "description": (
                f"{len(exposure.management_exposures)} management service(s) are reachable "
                f"from the Internet. This exposes admin credentials to brute-force attacks."
            ),
            "steps": [
                "Block all management ports (22, 23, 80, 443, 3389, 161) from WAN",
                "Implement jump server or bastion host for admin access",
                "Require MFA + VPN for all remote management",
                "Apply IP allowlisting for management access",
            ],
        })
        priority += 1

    if zones.violations:
        recs.append({
            "priority": priority,
            "severity": "HIGH",
            "title": "Fix zone isolation violations",
            "description": (
                f"{len(zones.violations)} zone isolation violation(s) detected. "
                f"DMZ or Internet traffic reaching internal zones creates lateral movement paths."
            ),
            "steps": [
                "Deny all DMZ → LAN traffic by default",
                "Create explicit, minimal-scope rules for necessary DMZ → LAN services",
                "Deploy IPS/AV on all cross-zone policies",
                "Review and remove unnecessary trust relationships",
            ],
        })
        priority += 1

    no_log_findings = [f for f in findings if "Logging Disabled" in f.category]
    if no_log_findings:
        recs.append({
            "priority": priority,
            "severity": "MEDIUM",
            "title": "Enable logging on all accept policies",
            "description": (
                f"{len(no_log_findings)} policy(ies) have logging disabled. "
                f"These create blind spots in your security monitoring."
            ),
            "steps": [
                "Set logtraffic = all on all accept policies",
                "Stream logs to a SIEM in real-time",
                "Set up alerting for critical traffic patterns",
            ],
        })
        priority += 1

    no_utm_findings = [f for f in findings if "UTM" in f.category]
    if no_utm_findings:
        recs.append({
            "priority": priority,
            "severity": "MEDIUM",
            "title": "Apply UTM inspection to Internet-facing policies",
            "description": (
                f"{len(no_utm_findings)} Internet-facing policies lack UTM inspection. "
                f"Threats transiting these rules are not detected."
            ),
            "steps": [
                "Assign IPS sensor profile to all Internet-facing accept policies",
                "Enable Antivirus on policies carrying file transfer protocols",
                "Enable SSL/SSH deep inspection for HTTPS/SSH traffic",
                "Deploy Application Control to limit risky application categories",
            ],
        })
        priority += 1

    recs.append({
        "priority": priority,
        "severity": "INFO",
        "title": "Implement a regular firewall policy review process",
        "description": (
            "Establish a formal quarterly review process for all firewall policies."
        ),
        "steps": [
            "Remove disabled and unused policies",
            "Validate that all rules have business justifications and comments",
            "Re-evaluate 'any' source/destination addresses",
            "Review schedule objects — restrict time-limited access where appropriate",
            "Align policies with CIS FortiGate Benchmark",
        ],
    })

    return recs


# ---------------------------------------------------------------------------
# Chart builders (Plotly JSON)
# ---------------------------------------------------------------------------

def _build_risk_distribution_chart(
    findings_by_level: dict[RiskLevel, list[RiskFinding]],
) -> str:
    labels = []
    values = []
    colors = []

    for level in [RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.INFO]:
        count = len(findings_by_level.get(level, []))
        if count > 0:
            labels.append(level.value)
            values.append(count)
            colors.append(get_risk_color(level))

    chart = {
        "data": [{
            "type": "pie",
            "labels": labels,
            "values": values,
            "hole": 0.55,
            "marker": {"colors": colors},
            "textinfo": "label+value",
            "textfont": {"color": "#f1f5f9", "size": 12},
            "hovertemplate": "<b>%{label}</b><br>Count: %{value}<br>%{percent}<extra></extra>",
        }],
        "layout": {
            "paper_bgcolor": "rgba(0,0,0,0)",
            "plot_bgcolor": "rgba(0,0,0,0)",
            "font": {"color": "#94a3b8"},
            "legend": {"font": {"color": "#f1f5f9"}, "bgcolor": "rgba(0,0,0,0)"},
            "margin": {"t": 10, "b": 10, "l": 10, "r": 10},
            "showlegend": True,
        },
    }
    return json.dumps(chart)


def _build_policy_actions_chart(policies: list[FirewallPolicy]) -> str:
    accept = sum(1 for p in policies if p.is_accept and p.is_enabled)
    deny = sum(1 for p in policies if not p.is_accept and p.is_enabled)
    disabled = sum(1 for p in policies if not p.is_enabled)

    chart = {
        "data": [{
            "type": "bar",
            "x": ["Accept", "Deny", "Disabled"],
            "y": [accept, deny, disabled],
            "marker": {
                "color": ["#22c55e", "#ef4444", "#6b7280"],
            },
            "text": [accept, deny, disabled],
            "textposition": "auto",
        }],
        "layout": {
            "paper_bgcolor": "rgba(0,0,0,0)",
            "plot_bgcolor": "rgba(0,0,0,0)",
            "font": {"color": "#94a3b8"},
            "xaxis": {"color": "#94a3b8", "gridcolor": "#1e293b"},
            "yaxis": {"color": "#94a3b8", "gridcolor": "#334155"},
            "margin": {"t": 10, "b": 40, "l": 40, "r": 10},
        },
    }
    return json.dumps(chart)


def _build_zone_heatmap_chart(zone_analysis: ZoneAnalysisResult) -> str:
    zones = sorted(zone_analysis.zones)
    if not zones:
        return json.dumps({"data": [], "layout": {}})

    risk_to_num = {
        RiskLevel.CRITICAL.value: 5,
        RiskLevel.HIGH.value: 4,
        RiskLevel.MEDIUM.value: 3,
        RiskLevel.LOW.value: 2,
        RiskLevel.INFO.value: 1,
        "": 0,
        "-": -1,
    }

    z_matrix = []
    text_matrix = []
    for src_z in zones:
        row_vals = []
        row_text = []
        for dst_z in zones:
            if src_z == dst_z:
                row_vals.append(-1)
                row_text.append("-")
            else:
                entry = zone_analysis.matrix.get((src_z, dst_z))
                if entry:
                    row_vals.append(risk_to_num.get(entry.risk_level, 0))
                    row_text.append(f"{entry.risk_level}<br>{len(entry.policies)} rules")
                else:
                    row_vals.append(0)
                    row_text.append("No traffic")
        z_matrix.append(row_vals)
        text_matrix.append(row_text)

    chart = {
        "data": [{
            "type": "heatmap",
            "z": z_matrix,
            "x": zones,
            "y": zones,
            "text": text_matrix,
            "texttemplate": "%{text}",
            "colorscale": [
                [0, "#1e293b"],
                [0.2, "#22c55e"],
                [0.4, "#eab308"],
                [0.6, "#f97316"],
                [0.8, "#ef4444"],
                [1.0, "#7f1d1d"],
            ],
            "showscale": False,
            "hovertemplate": "From: %{y}<br>To: %{x}<br>Risk: %{text}<extra></extra>",
        }],
        "layout": {
            "paper_bgcolor": "rgba(0,0,0,0)",
            "plot_bgcolor": "rgba(0,0,0,0)",
            "font": {"color": "#94a3b8", "size": 11},
            "xaxis": {"color": "#94a3b8", "side": "top"},
            "yaxis": {"color": "#94a3b8"},
            "margin": {"t": 80, "b": 20, "l": 100, "r": 20},
        },
    }
    return json.dumps(chart)


def _build_exposure_chart(exposure: InternetExposureResult) -> str:
    services = exposure.exposed_services[:15]
    if not services:
        return json.dumps({"data": [], "layout": {}})

    labels = [f"{s.service} ({s.policy_name})" for s in services]
    colors_map = {
        RiskLevel.CRITICAL.value: "#ef4444",
        RiskLevel.HIGH.value: "#f97316",
        RiskLevel.MEDIUM.value: "#eab308",
        RiskLevel.LOW.value: "#22c55e",
    }
    colors = [colors_map.get(s.risk_level, "#6b7280") for s in services]
    risk_values = [
        {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}.get(s.risk_level, 1)
        for s in services
    ]

    chart = {
        "data": [{
            "type": "bar",
            "orientation": "h",
            "y": labels[::-1],
            "x": risk_values[::-1],
            "marker": {"color": colors[::-1]},
            "text": [s.risk_level for s in services][::-1],
            "textposition": "auto",
        }],
        "layout": {
            "paper_bgcolor": "rgba(0,0,0,0)",
            "plot_bgcolor": "rgba(0,0,0,0)",
            "font": {"color": "#94a3b8", "size": 11},
            "xaxis": {
                "color": "#94a3b8",
                "gridcolor": "#334155",
                "tickvals": [1, 2, 3, 4, 5],
                "ticktext": ["INFO", "LOW", "MED", "HIGH", "CRIT"],
            },
            "yaxis": {"color": "#94a3b8"},
            "margin": {"t": 10, "b": 40, "l": 250, "r": 10},
        },
    }
    return json.dumps(chart)
