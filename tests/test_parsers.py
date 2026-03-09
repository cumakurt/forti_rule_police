"""Tests for parser modules."""

from pathlib import Path

import pytest

from parser.config_parser import (
    detect_format,
    parse_config,
    extract_vdoms,
    extract_block,
    get_vdom_config,
)
from parser.policy_parser import parse_policies
from parser.zone_parser import parse_interfaces, parse_zones, build_zone_interface_map
from parser.address_parser import parse_addresses, parse_address_groups, resolve_address
from parser.service_parser import parse_services, parse_service_groups, resolve_service_ports
from parser.nat_parser import parse_vips, parse_vip_groups, parse_central_snat, resolve_vip_destination


class TestConfigParser:
    """Tests for config_parser."""

    def test_detect_format_conf(self, sample_config_path):
        assert detect_format(sample_config_path) == "conf"

    def test_detect_format_yaml(self):
        """Test YAML format detection when YAML file exists."""
        yaml_path = Path(__file__).parent.parent / "DC.yaml"
        if yaml_path.exists():
            assert detect_format(yaml_path) == "yaml"

    def test_parse_config(self, sample_config_path):
        config = parse_config(sample_config_path)
        assert isinstance(config, dict)
        assert "system interface" in config or "system_interface" in config or "firewall policy" in config

    def test_extract_vdoms(self, parsed_config):
        vdoms = extract_vdoms(parsed_config)
        assert isinstance(vdoms, list)
        assert len(vdoms) >= 1

    def test_get_vdom_config(self, parsed_config):
        vdom_cfg = get_vdom_config(parsed_config, "root")
        assert isinstance(vdom_cfg, dict)

    def test_extract_block(self, parsed_config):
        block = extract_block(parsed_config, ["firewall policy"])
        assert isinstance(block, dict)


class TestPolicyParser:
    """Tests for policy_parser."""

    def test_parse_policies(self, parsed_config):
        policies = parse_policies(parsed_config, vdom="root")
        assert len(policies) >= 1
        p = policies[0]
        assert hasattr(p, "policy_id")
        assert hasattr(p, "name")
        assert hasattr(p, "srcintf")
        assert hasattr(p, "dstintf")
        assert hasattr(p, "action")

    def test_policy_ordering(self, parsed_config):
        policies = parse_policies(parsed_config, vdom="root")
        ids = [p.policy_id for p in policies]
        assert ids == sorted(ids)


class TestZoneParser:
    """Tests for zone_parser."""

    def test_parse_interfaces(self, parsed_config):
        interfaces = parse_interfaces(parsed_config, vdom="root")
        assert len(interfaces) >= 1
        iface = interfaces[0]
        assert hasattr(iface, "name")
        assert hasattr(iface, "ip")
        assert hasattr(iface, "is_wan")

    def test_parse_zones(self, parsed_config):
        zones = parse_zones(parsed_config, vdom="root")
        assert isinstance(zones, list)

    def test_build_zone_interface_map(self, full_analysis_data):
        zone_map = full_analysis_data["zone_interface_map"]
        assert isinstance(zone_map, dict)
        assert len(zone_map) >= 1


class TestAddressParser:
    """Tests for address_parser."""

    def test_parse_addresses(self, parsed_config):
        addresses = parse_addresses(parsed_config, vdom="root")
        assert "all" in addresses
        assert len(addresses) >= 1

    def test_parse_address_groups(self, parsed_config):
        groups = parse_address_groups(parsed_config, vdom="root")
        assert isinstance(groups, dict)

    def test_resolve_address(self, full_analysis_data):
        addresses = full_analysis_data["addresses"]
        groups = full_analysis_data["address_groups"]
        result = resolve_address("all", addresses, groups)
        assert "0.0.0.0/0" in result


class TestServiceParser:
    """Tests for service_parser."""

    def test_parse_services(self, parsed_config):
        services = parse_services(parsed_config, vdom="root")
        assert len(services) >= 1
        assert "RDP" in services or "HTTPS" in services

    def test_parse_service_groups(self, parsed_config):
        groups = parse_service_groups(parsed_config, vdom="root")
        assert isinstance(groups, dict)

    def test_resolve_service_ports(self, full_analysis_data):
        services = full_analysis_data["services"]
        groups = full_analysis_data["service_groups"]
        ports = resolve_service_ports("HTTPS", services, groups)
        assert "443" in str(ports) or "HTTPS" in str(ports)


class TestNatParser:
    """Tests for nat_parser."""

    def test_parse_vips(self, parsed_config):
        vips = parse_vips(parsed_config, vdom="root")
        assert isinstance(vips, dict)
        if vips:
            vip = list(vips.values())[0]
            assert hasattr(vip, "extip")
            assert hasattr(vip, "mappedip")

    def test_parse_vip_groups(self, parsed_config):
        groups = parse_vip_groups(parsed_config, vdom="root")
        assert isinstance(groups, dict)

    def test_parse_central_snat(self, parsed_config):
        snat = parse_central_snat(parsed_config, vdom="root")
        assert isinstance(snat, list)

    def test_resolve_vip_destination(self, full_analysis_data):
        vips = full_analysis_data["vips"]
        vip_groups = full_analysis_data["vip_groups"]
        if vips:
            name = list(vips.keys())[0]
            result = resolve_vip_destination(name, vips, vip_groups)
            assert isinstance(result, list)
