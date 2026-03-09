"""Tests for models module."""

import pytest

from models.risk import (
    RiskLevel,
    RISK_LEVEL_ORDER,
    get_risk_order,
    RISK_COLORS,
    get_risk_color,
    compute_security_score,
    score_to_level,
    RiskFinding,
)
from models.policy import FirewallPolicy


class TestRiskModel:
    """Tests for risk model."""

    def test_risk_level_order(self):
        assert get_risk_order("CRITICAL") == 5
        assert get_risk_order("HIGH") == 4
        assert get_risk_order("INFO") == 1
        assert get_risk_order("UNKNOWN") == 0

    def test_get_risk_color_enum(self):
        assert get_risk_color(RiskLevel.CRITICAL) == "#ef4444"
        assert get_risk_color(RiskLevel.HIGH) == "#f97316"
        assert get_risk_color(RiskLevel.INFO) == "#6b7280"

    def test_get_risk_color_string(self):
        assert get_risk_color("CRITICAL") == "#ef4444"
        assert get_risk_color("HIGH") == "#f97316"
        assert get_risk_color("UNKNOWN") == "#6b7280"

    def test_compute_security_score(self):
        score = compute_security_score(0, 0, 0, 0)
        assert score == 100
        score = compute_security_score(1, 0, 0, 0)
        assert score < 100
        score = compute_security_score(10, 10, 10, 10)
        assert score >= 0 and score <= 100

    def test_score_to_level(self):
        assert score_to_level(9.5) == RiskLevel.CRITICAL
        assert score_to_level(7.5) == RiskLevel.HIGH
        assert score_to_level(5.5) == RiskLevel.MEDIUM
        assert score_to_level(3.5) == RiskLevel.LOW
        assert score_to_level(1.0) == RiskLevel.INFO

    def test_risk_finding(self):
        f = RiskFinding(
            finding_id="RISK-0001",
            level=RiskLevel.CRITICAL,
            category="Test",
            policy_id=1,
            rule_name="Test Rule",
            source="wan",
            destination="lan",
            service="ALL",
            description="Test finding",
        )
        assert f.level_order == 5
        assert f.color == "#ef4444"
        assert len(f.mitre_links) == 0


class TestPolicyModel:
    """Tests for policy model."""

    def test_policy_properties(self):
        p = FirewallPolicy(
            policy_id=1,
            name="Test",
            srcintf=["wan1"],
            dstintf=["lan"],
            srcaddr=["all"],
            dstaddr=["all"],
            service=["ALL"],
            action="accept",
            status="enable",
            logtraffic="all",
            ips_sensor="default",
        )
        assert p.is_enabled is True
        assert p.is_accept is True
        assert p.has_any_source is True
        assert p.has_any_destination is True
        assert p.has_all_services is True
        assert p.has_logging is True
        assert p.has_ips is True
        assert p.has_utm is True

    def test_policy_disabled(self):
        p = FirewallPolicy(policy_id=1, status="disable")
        assert p.is_enabled is False

    def test_policy_deny(self):
        p = FirewallPolicy(policy_id=1, action="deny")
        assert p.is_accept is False
