"""Tests for exceptions loader."""

import pytest
from pathlib import Path

from utils.exceptions_loader import load_exceptions, filter_accepted_findings, AcceptedRisk
from models.risk import RiskFinding, RiskLevel


class TestExceptionsLoader:
    """Tests for exceptions_loader."""

    def test_load_exceptions_nonexistent(self):
        """Load when no file exists returns empty list."""
        result = load_exceptions(Path("/nonexistent/exceptions.yaml"))
        assert result == []

    def test_filter_accepted_findings_empty_exceptions(self):
        """Filter with empty exceptions returns all findings."""
        findings = [
            RiskFinding(
                finding_id="R1",
                level=RiskLevel.CRITICAL,
                category="Test",
                policy_id=1,
                rule_name="R1",
                source="wan",
                destination="lan",
                service="ALL",
                description="Test finding",
            ),
        ]
        remaining, accepted = filter_accepted_findings(findings, [])
        assert len(remaining) == 1
        assert len(accepted) == 0

    def test_filter_accepted_findings_match(self):
        """Filter with matching exception excludes finding."""
        findings = [
            RiskFinding(
                finding_id="R1",
                level=RiskLevel.CRITICAL,
                category="Disabled Rule",
                policy_id=42,
                rule_name="R1",
                source="wan",
                destination="lan",
                service="ALL",
                description="Policy permits HTTP",
            ),
        ]
        exceptions = [
            AcceptedRisk(
                finding_pattern="permits HTTP",
                policy_id_pattern="42",
                category_pattern="Disabled Rule",
                justification="Accepted",
            ),
        ]
        remaining, accepted = filter_accepted_findings(findings, exceptions)
        assert len(remaining) == 0
        assert len(accepted) == 1
