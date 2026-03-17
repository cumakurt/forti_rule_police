"""Tests for analyzer modules."""

import pytest

from analyzer.risk_analyzer import analyze_policy_risks
from analyzer.zone_analyzer import analyze_zone_isolation, build_matrix_table
from analyzer.traffic_flow_analyzer import analyze_traffic_flows
from analyzer.internet_exposure_analyzer import analyze_internet_exposure
from analyzer.target_analyzer import load_targets, analyze_targets, filter_policies_by_targets
from analyzer.duplicate_analyzer import analyze_duplicates
from analyzer.diff_analyzer import diff_policies
from analyzer.remediation_generator import generate_remediation_script
from analyzer.complexity_analyzer import analyze_policy_complexity
from models.risk import RiskLevel


class TestRiskAnalyzer:
    """Tests for risk_analyzer."""

    def test_analyze_policy_risks(self, full_analysis_data):
        findings = analyze_policy_risks(
            policies=full_analysis_data["policies"],
            interfaces=full_analysis_data["interfaces"],
            vips=full_analysis_data["vips"],
            zone_interface_map=full_analysis_data["zone_interface_map"],
        )
        assert isinstance(findings, list)
        for f in findings:
            assert f.level in RiskLevel
            assert f.finding_id.startswith("RISK-")
            assert f.score >= 0

    def test_any_any_detection(self, full_analysis_data):
        findings = analyze_policy_risks(
            policies=full_analysis_data["policies"],
            interfaces=full_analysis_data["interfaces"],
            vips=full_analysis_data["vips"],
            zone_interface_map=full_analysis_data["zone_interface_map"],
        )
        any_any = [f for f in findings if "ANY-ANY" in f.category]
        assert len(any_any) >= 1


class TestZoneAnalyzer:
    """Tests for zone_analyzer."""

    def test_analyze_zone_isolation(self, full_analysis_data):
        result = analyze_zone_isolation(
            policies=full_analysis_data["policies"],
            interfaces=full_analysis_data["interfaces"],
            zones=full_analysis_data["zones"],
            zone_interface_map=full_analysis_data["zone_interface_map"],
        )
        assert hasattr(result, "zones")
        assert hasattr(result, "matrix")
        assert hasattr(result, "violations")
        assert hasattr(result, "wan_zones")

    def test_build_matrix_table(self, full_analysis_data):
        zone_result = analyze_zone_isolation(
            policies=full_analysis_data["policies"],
            interfaces=full_analysis_data["interfaces"],
            zones=full_analysis_data["zones"],
            zone_interface_map=full_analysis_data["zone_interface_map"],
        )
        table = build_matrix_table(zone_result)
        assert "zones" in table
        assert "rows" in table


class TestTrafficFlowAnalyzer:
    """Tests for traffic_flow_analyzer."""

    def test_analyze_traffic_flows(self, full_analysis_data):
        result = analyze_traffic_flows(
            policies=full_analysis_data["policies"],
            zone_interface_map=full_analysis_data["zone_interface_map"],
        )
        assert hasattr(result, "macro_graph_data")
        assert hasattr(result, "micro_graph_data")
        assert hasattr(result, "top_talkers")
        assert hasattr(result, "zone_connectivity")


class TestInternetExposureAnalyzer:
    """Tests for internet_exposure_analyzer."""

    def test_analyze_internet_exposure(self, full_analysis_data):
        result = analyze_internet_exposure(
            policies=full_analysis_data["policies"],
            interfaces=full_analysis_data["interfaces"],
            vips=full_analysis_data["vips"],
            zone_interface_map=full_analysis_data["zone_interface_map"],
        )
        assert hasattr(result, "exposed_services")
        assert hasattr(result, "management_exposures")
        assert hasattr(result, "vip_mappings")


class TestTargetAnalyzer:
    """Tests for target_analyzer."""

    def test_load_targets_exists(self, target_file_path):
        if target_file_path.exists():
            targets = load_targets(target_file_path)
            assert isinstance(targets, list)

    def test_load_targets_missing(self, tmp_path):
        targets = load_targets(tmp_path / "nonexistent.txt")
        assert targets == []

    def test_analyze_targets(self, full_analysis_data, target_file_path):
        if not target_file_path.exists():
            pytest.skip("target.txt not found")
        targets = load_targets(target_file_path)
        if not targets:
            pytest.skip("target.txt is empty")
        results = analyze_targets(
            targets=targets,
            policies=full_analysis_data["policies"],
            addresses=full_analysis_data["addresses"],
            address_groups=full_analysis_data["address_groups"],
            vips=full_analysis_data["vips"],
            zone_interface_map=full_analysis_data["zone_interface_map"],
            wan_interfaces=full_analysis_data["wan_interfaces"],
        )
        assert len(results) == len(targets)
        for r in results:
            assert hasattr(r, "target_ip")
            assert hasattr(r, "inbound")
            assert hasattr(r, "outbound")

    def test_filter_policies_by_targets(self, full_analysis_data):
        """Test filter_policies_by_targets returns only matching policies."""
        policies = full_analysis_data["policies"]
        addresses = full_analysis_data["addresses"]
        address_groups = full_analysis_data["address_groups"]
        vips = full_analysis_data["vips"]
        filtered = filter_policies_by_targets(
            targets=["192.168.1.50", "172.16.10.10"],
            policies=policies,
            addresses=addresses,
            address_groups=address_groups,
            vips=vips,
        )
        assert isinstance(filtered, list)
        assert len(filtered) <= len(policies)
        for p in filtered:
            assert p in policies


class TestDuplicateAnalyzer:
    """Tests for duplicate_analyzer."""

    def test_analyze_duplicates(self, full_analysis_data):
        result = analyze_duplicates(full_analysis_data["policies"])
        assert hasattr(result, "groups")
        assert hasattr(result, "exact_count")
        assert hasattr(result, "shadow_count")
        assert hasattr(result, "mergeable_count")
        assert result.total_groups == len(result.groups)


class TestDiffAnalyzer:
    """Tests for diff_analyzer."""

    def test_diff_policies_same(self, full_analysis_data):
        policies = full_analysis_data["policies"]
        result = diff_policies(policies, policies)
        assert len(result.added) == 0
        assert len(result.removed) == 0

    def test_diff_policies_added(self, full_analysis_data):
        from models.policy import FirewallPolicy
        policies = full_analysis_data["policies"]
        extra = FirewallPolicy(policy_id=99999, name="NewRule", srcintf=["wan"], dstintf=["lan"])
        result = diff_policies(policies, policies + [extra])
        assert len(result.added) >= 1

    def test_diff_policies_removed(self, full_analysis_data):
        policies = full_analysis_data["policies"]
        result = diff_policies(policies, policies[:-1] if len(policies) > 1 else [])
        assert isinstance(result.removed, list)


class TestRemediationGenerator:
    """Tests for remediation_generator."""

    def test_generate_remediation_script(self, full_analysis_data):
        from analyzer.risk_analyzer import analyze_policy_risks
        findings = analyze_policy_risks(
            policies=full_analysis_data["policies"],
            interfaces=full_analysis_data["interfaces"],
            vips=full_analysis_data["vips"],
            zone_interface_map=full_analysis_data["zone_interface_map"],
        )
        script = generate_remediation_script(findings, vdom="root")
        assert "config vdom" in script
        assert "config firewall policy" in script or len(findings) == 0

    def test_generate_remediation_to_file(self, full_analysis_data, tmp_path):
        from analyzer.risk_analyzer import analyze_policy_risks
        findings = analyze_policy_risks(
            policies=full_analysis_data["policies"],
            interfaces=full_analysis_data["interfaces"],
            vips=full_analysis_data["vips"],
            zone_interface_map=full_analysis_data["zone_interface_map"],
        )
        out_path = tmp_path / "remediation.conf"
        generate_remediation_script(findings, output_path=out_path, vdom="root")
        assert out_path.exists()


class TestComplexityAnalyzer:
    """Tests for complexity_analyzer."""

    def test_analyze_policy_complexity(self, full_analysis_data):
        result = analyze_policy_complexity(
            policies=full_analysis_data["policies"],
            address_groups=full_analysis_data["address_groups"],
            service_groups=full_analysis_data["service_groups"],
        )
        assert len(result) == len(full_analysis_data["policies"])
        for r in result:
            assert 0 <= r.score <= 10
            assert r.policy_id >= 0
            assert "factors" in r.__dict__
