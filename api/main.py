"""
REST API for FortiGate configuration analysis.
Run with: uvicorn api.main:app --reload --host 0.0.0.0 --port 8000
"""

from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from config.settings import APP_NAME, APP_VERSION, MAX_CONFIG_SIZE_MB

app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description="FortiGate Firewall Configuration Security Analyzer API",
)


class AnalysisRequest(BaseModel):
    vdom: str = "root"
    targets: list[str] | None = None


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": APP_VERSION}


@app.post("/api/v1/analyze")
async def analyze(
    config_file: UploadFile = File(...),
    vdom: str = "root",
) -> JSONResponse:
    """
    Upload a FortiGate config file and return analysis results.
    """
    content = await config_file.read()
    if len(content) > MAX_CONFIG_SIZE_MB * 1024 * 1024:
        raise HTTPException(
            status_code=413,
            detail=f"Config file exceeds {MAX_CONFIG_SIZE_MB} MB limit",
        )

    # Write to temp file (parser expects file path)
    import tempfile
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".conf", delete=False) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)

    try:
        from parser.config_parser import detect_format, parse_config
        from parser.policy_parser import parse_policies
        from parser.zone_parser import parse_interfaces, parse_zones, build_zone_interface_map
        from parser.address_parser import parse_addresses, parse_address_groups
        from parser.service_parser import parse_services, parse_service_groups
        from parser.nat_parser import parse_vips, parse_vip_groups
        from analyzer.risk_analyzer import analyze_policy_risks
        from analyzer.zone_analyzer import analyze_zone_isolation
        from analyzer.internet_exposure_analyzer import analyze_internet_exposure
        from analyzer.duplicate_analyzer import analyze_duplicates
        from models.risk import RiskLevel, compute_security_score

        raw_config = parse_config(tmp_path)
        policies = parse_policies(raw_config, vdom=vdom)
        interfaces = parse_interfaces(raw_config, vdom=vdom)
        zones = parse_zones(raw_config, vdom=vdom)
        addresses = parse_addresses(raw_config, vdom=vdom)
        address_groups = parse_address_groups(raw_config, vdom=vdom)
        services = parse_services(raw_config, vdom=vdom)
        service_groups = parse_service_groups(raw_config, vdom=vdom)
        vips = parse_vips(raw_config, vdom=vdom)
        vip_groups = parse_vip_groups(raw_config, vdom=vdom)
        zone_interface_map = build_zone_interface_map(interfaces, zones)

        risk_findings = analyze_policy_risks(
            policies=policies,
            interfaces=interfaces,
            vips=vips,
            zone_interface_map=zone_interface_map,
        )
        zone_analysis = analyze_zone_isolation(
            policies=policies,
            interfaces=interfaces,
            zones=zones,
            zone_interface_map=zone_interface_map,
        )
        exposure_result = analyze_internet_exposure(
            policies=policies,
            interfaces=interfaces,
            vips=vips,
            zone_interface_map=zone_interface_map,
        )
        duplicate_result = analyze_duplicates(policies)

        critical = sum(1 for f in risk_findings if f.level == RiskLevel.CRITICAL)
        high = sum(1 for f in risk_findings if f.level == RiskLevel.HIGH)
        medium = sum(1 for f in risk_findings if f.level == RiskLevel.MEDIUM)
        low = sum(1 for f in risk_findings if f.level == RiskLevel.LOW)

        score = compute_security_score(
            critical_count=critical,
            high_count=high,
            medium_count=medium,
            low_count=low,
            zone_violations=len(zone_analysis.violations),
            exposed_services=len(exposure_result.exposed_services),
        )

        return JSONResponse(content={
            "summary": {
                "total_policies": len(policies),
                "active_policies": sum(1 for p in policies if p.is_enabled),
                "total_findings": len(risk_findings),
                "critical": critical,
                "high": high,
                "medium": medium,
                "low": low,
                "zone_violations": len(zone_analysis.violations),
                "exposed_services": len(exposure_result.exposed_services),
                "duplicate_groups": duplicate_result.total_groups,
                "security_score": score,
            },
            "findings": [
                {
                    "id": f.finding_id,
                    "level": f.level.value,
                    "category": f.category,
                    "policy_id": f.policy_id,
                    "rule_name": f.rule_name,
                    "description": f.description,
                    "score": f.score,
                }
                for f in risk_findings[:50]
            ],
        })
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        tmp_path.unlink(missing_ok=True)
