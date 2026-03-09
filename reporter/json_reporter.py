"""
JSON report generator — produces machine-readable analysis output for SIEM,
API consumption, and automation pipelines.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from models.policy import FirewallPolicy
from models.risk import RiskFinding, RiskLevel, compute_security_score
from analyzer.zone_analyzer import ZoneAnalysisResult, build_matrix_table
from analyzer.internet_exposure_analyzer import InternetExposureResult
from analyzer.target_analyzer import TargetAnalysis
from analyzer.traffic_flow_analyzer import TrafficFlowResult
from analyzer.duplicate_analyzer import DuplicateAnalysisResult
from config.settings import APP_NAME, APP_VERSION, REPORT_CLASSIFICATION
from utils.logger import get_logger

logger = get_logger(__name__)


def generate_json_report(
    config_file: str,
    policies: list[FirewallPolicy],
    risk_findings: list[RiskFinding],
    zone_analysis: ZoneAnalysisResult,
    exposure_result: InternetExposureResult,
    output_path: Path,
    vdom: str = "root",
    target_analyses: list[TargetAnalysis] | None = None,
    traffic_result: TrafficFlowResult | None = None,
    duplicate_result: DuplicateAnalysisResult | None = None,
) -> Path:
    """Generate JSON report and write it to output_path. Returns the output path."""
    target_analyses = target_analyses or []
    traffic_result = traffic_result or TrafficFlowResult()
    duplicate_result = duplicate_result or DuplicateAnalysisResult()

    now = datetime.now()
    active_policies = [p for p in policies if p.is_enabled]
    findings_by_level = _group_findings_by_level(risk_findings)

    critical_count = len(findings_by_level.get(RiskLevel.CRITICAL, []))
    high_count = len(findings_by_level.get(RiskLevel.HIGH, []))
    medium_count = len(findings_by_level.get(RiskLevel.MEDIUM, []))
    low_count = len(findings_by_level.get(RiskLevel.LOW, []))

    security_score = compute_security_score(
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        zone_violations=len(zone_analysis.violations),
        exposed_services=len(exposure_result.exposed_services),
    )

    report = {
        "meta": {
            "app": APP_NAME,
            "version": APP_VERSION,
            "classification": REPORT_CLASSIFICATION,
            "config_file": Path(config_file).name,
            "vdom": vdom,
            "report_date": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "report_timestamp": now.strftime("%Y%m%d_%H%M%S"),
        },
        "summary": {
            "total_policies": len(policies),
            "active_policies": len(active_policies),
            "accept_policies": len([p for p in active_policies if p.is_accept]),
            "total_findings": len(risk_findings),
            "critical_count": critical_count,
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
            "info_count": len(findings_by_level.get(RiskLevel.INFO, [])),
            "zone_violations": len(zone_analysis.violations),
            "exposed_services": len(exposure_result.exposed_services),
            "duplicate_groups": duplicate_result.total_groups,
            "exact_duplicates": duplicate_result.exact_count,
            "shadow_rules": duplicate_result.shadow_count,
            "mergeable_rules": duplicate_result.mergeable_count,
            "target_ips_analyzed": len(target_analyses),
            "security_score": security_score,
        },
        "risk_findings": [_finding_to_dict(f) for f in risk_findings],
        "findings_by_level": {
            level.value: [_finding_to_dict(f) for f in findings]
            for level, findings in findings_by_level.items()
        },
        "zone_analysis": {
            "zones": zone_analysis.zones,
            "wan_zones": zone_analysis.wan_zones,
            "mgmt_zones": zone_analysis.mgmt_zones,
            "dmz_zones": zone_analysis.dmz_zones,
            "violations": [
                {
                    "src_zone": v.src_zone,
                    "dst_zone": v.dst_zone,
                    "risk_level": v.risk_level,
                    "policies": v.policies,
                    "is_violation": v.is_violation,
                    "description": v.violation_description,
                }
                for v in zone_analysis.violations
            ],
            "matrix": build_matrix_table(zone_analysis),
        },
        "exposure": {
            "exposed_services": [
                {
                    "policy_id": e.policy_id,
                    "policy_name": e.policy_name,
                    "external_interface": e.external_interface,
                    "destination_address": e.destination_address,
                    "service": e.service,
                    "ports": e.ports,
                    "is_vip_forwarded": e.is_vip_forwarded,
                    "internal_ip": e.internal_ip,
                    "risk_level": e.risk_level,
                    "exposure_type": e.exposure_type,
                }
                for e in exposure_result.exposed_services
            ],
            "management_exposures": [
                {
                    "policy_id": e.policy_id,
                    "policy_name": e.policy_name,
                    "service": e.service,
                    "ports": e.ports,
                    "risk_level": e.risk_level,
                }
                for e in exposure_result.management_exposures
            ],
        },
        "duplicate_analysis": _duplicate_result_to_dict(duplicate_result),
        "target_analyses": [
            {
                "target_ip": t.target_ip,
                "inbound": [_access_entry_to_dict(e) for e in t.inbound],
                "outbound": [_access_entry_to_dict(e) for e in t.outbound],
                "internet_accessible": t.internet_accessible,
                "lateral_movement_risk": t.lateral_movement_risk,
                "risk_summary": t.risk_summary,
                "highest_risk": t.highest_risk,
            }
            for t in target_analyses
        ],
        "traffic_flow": {
            "top_talkers": traffic_result.top_talkers,
            "zone_connectivity": traffic_result.zone_connectivity,
            "unused_policies": traffic_result.unused_policies,
        },
        "policies": [p.to_dict() for p in policies],
    }

    output_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    try:
        output_path.chmod(0o600)
    except OSError:
        pass

    logger.info("json_reporter.report_written", extra={
        "path": str(output_path),
        "size_kb": round(output_path.stat().st_size / 1024, 1),
    })
    return output_path


def _group_findings_by_level(
    findings: list[RiskFinding],
) -> dict[RiskLevel, list[RiskFinding]]:
    grouped: dict[RiskLevel, list[RiskFinding]] = {level: [] for level in RiskLevel}
    for finding in findings:
        grouped[finding.level].append(finding)
    return grouped


def _finding_to_dict(f: RiskFinding) -> dict[str, Any]:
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
        "mitre_techniques": f.mitre_techniques,
        "score": round(f.score, 2),
        "recommendations": f.recommendations,
    }


def _duplicate_result_to_dict(result: DuplicateAnalysisResult) -> dict[str, Any]:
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


def _access_entry_to_dict(e: Any) -> dict[str, Any]:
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
