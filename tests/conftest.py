"""Pytest fixtures for forti_rule_police tests."""

import sys
from pathlib import Path

import pytest

# Add project root to path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

SAMPLE_CONF = PROJECT_ROOT / "sample_firewall.conf"
TARGET_TXT = PROJECT_ROOT / "target.txt"
OUTPUT_DIR = PROJECT_ROOT / "output"


@pytest.fixture
def sample_config_path() -> Path:
    """Path to sample firewall config."""
    return SAMPLE_CONF


@pytest.fixture
def target_file_path() -> Path:
    """Path to target.txt."""
    return TARGET_TXT


@pytest.fixture
def parsed_config(sample_config_path):
    """Parse sample config once for reuse."""
    from parser.config_parser import parse_config
    return parse_config(sample_config_path)


@pytest.fixture
def full_analysis_data(parsed_config):
    """Full parsed data: policies, interfaces, zones, addresses, services, vips."""
    from parser.policy_parser import parse_policies
    from parser.zone_parser import parse_interfaces, parse_zones, build_zone_interface_map
    from parser.address_parser import parse_addresses, parse_address_groups
    from parser.service_parser import parse_services, parse_service_groups
    from parser.nat_parser import parse_vips, parse_vip_groups

    vdom = "root"
    policies = parse_policies(parsed_config, vdom=vdom)
    interfaces = parse_interfaces(parsed_config, vdom=vdom)
    zones = parse_zones(parsed_config, vdom=vdom)
    addresses = parse_addresses(parsed_config, vdom=vdom)
    address_groups = parse_address_groups(parsed_config, vdom=vdom)
    services = parse_services(parsed_config, vdom=vdom)
    service_groups = parse_service_groups(parsed_config, vdom=vdom)
    vips = parse_vips(parsed_config, vdom=vdom)
    vip_groups = parse_vip_groups(parsed_config, vdom=vdom)
    zone_interface_map = build_zone_interface_map(interfaces, zones)

    return {
        "policies": policies,
        "interfaces": interfaces,
        "zones": zones,
        "addresses": addresses,
        "address_groups": address_groups,
        "services": services,
        "service_groups": service_groups,
        "vips": vips,
        "vip_groups": vip_groups,
        "zone_interface_map": zone_interface_map,
        "wan_interfaces": {i.name for i in interfaces if i.is_wan},
    }
