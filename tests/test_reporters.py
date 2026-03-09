"""Tests for reporter modules."""

import pytest
from pathlib import Path

from reporter.html_reporter import generate_html_report
from reporter.pdf_reporter import generate_pdf_report
from reporter.json_reporter import generate_json_report


class TestHtmlReporter:
    """Tests for html_reporter."""

    def test_generate_html_report(self, full_analysis_data, sample_config_path, tmp_path):
        from analyzer.risk_analyzer import analyze_policy_risks
        from analyzer.zone_analyzer import analyze_zone_isolation
        from analyzer.internet_exposure_analyzer import analyze_internet_exposure
        from analyzer.traffic_flow_analyzer import analyze_traffic_flows
        from analyzer.duplicate_analyzer import analyze_duplicates

        data = full_analysis_data
        risk_findings = analyze_policy_risks(
            policies=data["policies"],
            interfaces=data["interfaces"],
            vips=data["vips"],
            zone_interface_map=data["zone_interface_map"],
        )
        zone_analysis = analyze_zone_isolation(
            policies=data["policies"],
            interfaces=data["interfaces"],
            zones=data["zones"],
            zone_interface_map=data["zone_interface_map"],
        )
        exposure_result = analyze_internet_exposure(
            policies=data["policies"],
            interfaces=data["interfaces"],
            vips=data["vips"],
            zone_interface_map=data["zone_interface_map"],
        )
        traffic_result = analyze_traffic_flows(
            policies=data["policies"],
            zone_interface_map=data["zone_interface_map"],
        )
        duplicate_result = analyze_duplicates(data["policies"])

        out_path = tmp_path / "report.html"
        result = generate_html_report(
            config_file=str(sample_config_path),
            policies=data["policies"],
            interfaces=data["interfaces"],
            zones=data["zones"],
            addresses=data["addresses"],
            address_groups=data["address_groups"],
            services=data["services"],
            vips=data["vips"],
            risk_findings=risk_findings,
            zone_analysis=zone_analysis,
            exposure_result=exposure_result,
            target_analyses=[],
            traffic_result=traffic_result,
            duplicate_result=duplicate_result,
            output_path=out_path,
            vdom="root",
        )
        assert result == out_path
        assert out_path.exists()
        content = out_path.read_text(encoding="utf-8")
        assert "FortiGate" in content or "Security" in content


class TestPdfReporter:
    """Tests for pdf_reporter."""

    def test_generate_pdf_report(self, full_analysis_data, sample_config_path, tmp_path):
        from analyzer.risk_analyzer import analyze_policy_risks
        from analyzer.zone_analyzer import analyze_zone_isolation
        from analyzer.internet_exposure_analyzer import analyze_internet_exposure
        from analyzer.traffic_flow_analyzer import analyze_traffic_flows
        from analyzer.duplicate_analyzer import analyze_duplicates

        data = full_analysis_data
        risk_findings = analyze_policy_risks(
            policies=data["policies"],
            interfaces=data["interfaces"],
            vips=data["vips"],
            zone_interface_map=data["zone_interface_map"],
        )
        zone_analysis = analyze_zone_isolation(
            policies=data["policies"],
            interfaces=data["interfaces"],
            zones=data["zones"],
            zone_interface_map=data["zone_interface_map"],
        )
        exposure_result = analyze_internet_exposure(
            policies=data["policies"],
            interfaces=data["interfaces"],
            vips=data["vips"],
            zone_interface_map=data["zone_interface_map"],
        )
        traffic_result = analyze_traffic_flows(
            policies=data["policies"],
            zone_interface_map=data["zone_interface_map"],
        )
        duplicate_result = analyze_duplicates(data["policies"])

        out_path = tmp_path / "report.pdf"
        result = generate_pdf_report(
            config_file=str(sample_config_path),
            policies=data["policies"],
            risk_findings=risk_findings,
            zone_analysis=zone_analysis,
            exposure_result=exposure_result,
            target_analyses=[],
            traffic_result=traffic_result,
            duplicate_result=duplicate_result,
            output_path=out_path,
            vdom="root",
        )
        assert result == out_path
        assert out_path.exists()
        assert out_path.stat().st_size > 0


class TestJsonReporter:
    """Tests for json_reporter."""

    def test_generate_json_report(self, full_analysis_data, sample_config_path, tmp_path):
        import json
        from analyzer.risk_analyzer import analyze_policy_risks
        from analyzer.zone_analyzer import analyze_zone_isolation
        from analyzer.internet_exposure_analyzer import analyze_internet_exposure
        from analyzer.traffic_flow_analyzer import analyze_traffic_flows
        from analyzer.duplicate_analyzer import analyze_duplicates

        data = full_analysis_data
        risk_findings = analyze_policy_risks(
            policies=data["policies"],
            interfaces=data["interfaces"],
            vips=data["vips"],
            zone_interface_map=data["zone_interface_map"],
        )
        zone_analysis = analyze_zone_isolation(
            policies=data["policies"],
            interfaces=data["interfaces"],
            zones=data["zones"],
            zone_interface_map=data["zone_interface_map"],
        )
        exposure_result = analyze_internet_exposure(
            policies=data["policies"],
            interfaces=data["interfaces"],
            vips=data["vips"],
            zone_interface_map=data["zone_interface_map"],
        )
        traffic_result = analyze_traffic_flows(
            policies=data["policies"],
            zone_interface_map=data["zone_interface_map"],
        )
        duplicate_result = analyze_duplicates(data["policies"])

        out_path = tmp_path / "report.json"
        result = generate_json_report(
            config_file=str(sample_config_path),
            policies=data["policies"],
            risk_findings=risk_findings,
            zone_analysis=zone_analysis,
            exposure_result=exposure_result,
            target_analyses=[],
            traffic_result=traffic_result,
            duplicate_result=duplicate_result,
            output_path=out_path,
            vdom="root",
        )
        assert result == out_path
        assert out_path.exists()
        parsed = json.loads(out_path.read_text(encoding="utf-8"))
        assert "summary" in parsed or "findings" in parsed or "policies" in parsed
