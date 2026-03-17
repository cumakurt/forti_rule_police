"""Integration tests for CLI and API."""

import json
import tempfile
from pathlib import Path

import pytest


class TestCLI:
    """Tests for CLI entry point."""

    def test_cli_analyze_basic(self, sample_config_path):
        """Test basic analyze command."""
        from click.testing import CliRunner
        from forti_rule_police import cli

        runner = CliRunner()
        result = runner.invoke(cli, ["--config", str(sample_config_path), "--no-banner", "--format", "html"])
        assert result.exit_code == 0

    def test_cli_analyze_all_formats(self, sample_config_path, tmp_path):
        """Test all report formats."""
        from click.testing import CliRunner
        from forti_rule_police import cli

        runner = CliRunner()
        result = runner.invoke(cli, [
            "--config", str(sample_config_path),
            "--output", str(tmp_path),
            "--no-banner",
            "--format", "all",
        ])
        assert result.exit_code == 0
        html_files = list(tmp_path.glob("*.html"))
        pdf_files = list(tmp_path.glob("*.pdf"))
        json_files = list(tmp_path.glob("*.json"))
        assert len(html_files) >= 1
        assert len(pdf_files) >= 1
        assert len(json_files) >= 1

    def test_cli_with_targets(self, sample_config_path, target_file_path, tmp_path):
        """Test analyze with target file."""
        from click.testing import CliRunner
        from forti_rule_police import cli

        if not target_file_path.exists():
            pytest.skip("target.txt not found")
        runner = CliRunner()
        result = runner.invoke(cli, [
            "--config", str(sample_config_path),
            "--targets", str(target_file_path),
            "--output", str(tmp_path),
            "--no-banner",
            "--format", "json",
        ])
        assert result.exit_code == 0

    def test_cli_only_target(self, sample_config_path, tmp_path):
        """Test --only-target produces filtered report (requires --targets)."""
        from click.testing import CliRunner
        from forti_rule_police import cli

        target_file = tmp_path / "targets.txt"
        target_file.write_text("192.168.1.50\n172.16.10.10\n")
        runner = CliRunner()
        result = runner.invoke(cli, [
            "--config", str(sample_config_path),
            "--targets", str(target_file),
            "--only-target",
            "--output", str(tmp_path),
            "--no-banner",
            "--format", "json",
        ])
        assert result.exit_code == 0
        json_files = list(tmp_path.glob("*.json"))
        assert len(json_files) >= 1
        with open(json_files[0]) as f:
            data = json.load(f)
        assert "summary" in data
        assert data["summary"]["total_policies"] <= 8

    def test_cli_only_target_requires_targets(self, sample_config_path):
        """Test --only-target without --targets fails."""
        from click.testing import CliRunner
        from forti_rule_police import cli

        runner = CliRunner()
        result = runner.invoke(cli, [
            "--config", str(sample_config_path),
            "--only-target",
            "--no-banner",
        ])
        assert result.exit_code != 0
        assert "only-target" in result.output.lower() or "targets" in result.output.lower()

    def test_cli_remediation(self, sample_config_path, tmp_path):
        """Test remediation script generation."""
        from click.testing import CliRunner
        from forti_rule_police import cli

        runner = CliRunner()
        result = runner.invoke(cli, [
            "--config", str(sample_config_path),
            "--output", str(tmp_path),
            "--no-banner",
            "--remediation",
            "--format", "json",
        ])
        assert result.exit_code == 0
        conf_files = list(tmp_path.glob("*remediation*.conf"))
        assert len(conf_files) >= 1

    def test_cli_diff(self, sample_config_path):
        """Test diff command."""
        from click.testing import CliRunner
        from forti_rule_police import cli

        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            "--baseline", str(sample_config_path),
            "--current", str(sample_config_path),
        ])
        assert result.exit_code == 0

    def test_cli_missing_config(self):
        """Test error when config is missing."""
        from click.testing import CliRunner
        from forti_rule_police import cli

        runner = CliRunner()
        result = runner.invoke(cli, ["--no-banner"])
        assert result.exit_code != 0


class TestAPI:
    """Tests for REST API (requires FastAPI)."""

    @pytest.fixture
    def api_client(self):
        """Create FastAPI test client."""
        pytest.importorskip("fastapi")
        from fastapi.testclient import TestClient
        from api.main import app
        return TestClient(app)

    def test_health_endpoint(self, api_client):
        """Test health check."""
        response = api_client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data.get("status") == "ok"
        assert "version" in data

    def test_analyze_endpoint(self, api_client, sample_config_path):
        """Test analyze endpoint with file upload."""
        with open(sample_config_path, "rb") as f:
            response = api_client.post(
                "/api/v1/analyze",
                files={"config_file": (sample_config_path.name, f, "text/plain")},
                params={"vdom": "root"},
            )
        assert response.status_code == 200
        data = response.json()
        assert "summary" in data
        assert "findings" in data
        assert "total_policies" in data["summary"]
