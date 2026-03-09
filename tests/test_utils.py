"""Tests for utils module."""

import pytest

from utils.ip_utils import (
    is_valid_ip,
    is_valid_cidr,
    ip_in_network,
    is_private_ip,
    is_public_ip,
    cidr_covers_address,
    get_network_size,
    is_broad_subnet,
    normalize_subnet,
    resolve_subnet_from_mask,
)
from utils.port_utils import (
    port_is_management,
    port_is_insecure,
    port_is_high_risk,
    get_service_name,
    parse_port_range,
    is_critical_service,
    get_insecure_recommendation,
)


class TestIpUtils:
    """Tests for ip_utils."""

    def test_is_valid_ip(self):
        assert is_valid_ip("192.168.1.1") is True
        assert is_valid_ip("10.0.0.1") is True
        assert is_valid_ip("::1") is True
        assert is_valid_ip("invalid") is False
        assert is_valid_ip("256.1.1.1") is False
        assert is_valid_ip("") is False

    def test_is_valid_cidr(self):
        assert is_valid_cidr("192.168.0.0/24") is True
        assert is_valid_cidr("10.0.0.0/8") is True
        assert is_valid_cidr("192.168.1.1/32") is True
        assert is_valid_cidr("invalid") is False
        assert is_valid_cidr("192.168.1.0/33") is False

    def test_ip_in_network(self):
        assert ip_in_network("192.168.1.50", "192.168.1.0/24") is True
        assert ip_in_network("192.168.2.1", "192.168.1.0/24") is False
        assert ip_in_network("10.0.0.1", "10.0.0.0/8") is True

    def test_is_private_ip(self):
        assert is_private_ip("192.168.1.1") is True
        assert is_private_ip("10.0.0.1") is True
        assert is_private_ip("172.16.0.1") is True
        assert is_private_ip("8.8.8.8") is False

    def test_is_public_ip(self):
        assert is_public_ip("8.8.8.8") is True
        assert is_public_ip("192.168.1.1") is False

    def test_cidr_covers_address(self):
        assert cidr_covers_address("192.168.1.10", "192.168.1.0/24") is True
        assert cidr_covers_address("192.168.1.10", "192.168.1.10") is True
        assert cidr_covers_address("192.168.1.10", "all") is True
        assert cidr_covers_address("192.168.1.10", "0.0.0.0/0") is True
        assert cidr_covers_address("192.168.1.10", "10.0.0.0/8") is False

    def test_cidr_covers_ip_range(self):
        assert cidr_covers_address("192.168.1.50", "192.168.1.1-192.168.1.100") is True
        assert cidr_covers_address("192.168.1.150", "192.168.1.1-192.168.1.100") is False

    def test_get_network_size(self):
        assert get_network_size("192.168.0.0/24") == 256
        assert get_network_size("10.0.0.0/8") == 16777216
        assert get_network_size("invalid") is None

    def test_is_broad_subnet(self):
        assert is_broad_subnet("10.0.0.0/8", 65536) is True
        assert is_broad_subnet("192.168.0.0/24", 65536) is False

    def test_normalize_subnet(self):
        assert normalize_subnet("192.168.1.0", "255.255.255.0") == "192.168.1.0/24"

    def test_resolve_subnet_from_mask(self):
        assert "0.0.0.0/0" in resolve_subnet_from_mask("0.0.0.0", "0.0.0.0")
        assert "192.168.1.0/24" in resolve_subnet_from_mask("192.168.1.0", "255.255.255.0")


class TestPortUtils:
    """Tests for port_utils."""

    def test_port_is_management(self):
        assert port_is_management(22) is True
        assert port_is_management(3389) is True
        assert port_is_management(9999) is False

    def test_port_is_insecure(self):
        assert port_is_insecure(23) is True
        assert port_is_insecure(21) is True
        assert port_is_insecure(80) is True
        assert port_is_insecure(443) is False

    def test_port_is_high_risk(self):
        assert port_is_high_risk(3389) is True
        assert port_is_high_risk(445) is True
        assert port_is_high_risk(22) is True

    def test_get_service_name(self):
        assert "SSH" in get_service_name(22) or "22" in get_service_name(22)
        assert "HTTP" in get_service_name(80) or "80" in get_service_name(80)

    def test_parse_port_range(self):
        assert 80 in parse_port_range("80")
        assert 8080 in parse_port_range("8080-8090")
        assert 443 in parse_port_range("443 8443")

    def test_is_critical_service(self):
        assert is_critical_service("ALL") is True
        assert is_critical_service("RDP") is True
        assert is_critical_service("SMB") is True

    def test_get_insecure_recommendation(self):
        rec = get_insecure_recommendation(23)
        assert rec != ""
        assert "SSH" in rec or "Telnet" in rec
