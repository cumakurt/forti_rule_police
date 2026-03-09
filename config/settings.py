"""Application-wide constants and configuration."""

from pathlib import Path

# Project metadata
APP_NAME = "forti_rule_police"
APP_VERSION = "1.0.0"
APP_DESCRIPTION = "FortiGate Firewall Configuration Analyzer"

DEVELOPER = {
    "name": "Cuma KURT",
    "email": "cumakurt@gmail.com",
    "linkedin": "https://www.linkedin.com/in/cuma-kurt-34414917/",
    "github": "https://github.com/cumakurt/forti_rule_police",
}

# Paths
BASE_DIR = Path(__file__).parent.parent
OUTPUT_DIR = BASE_DIR / "output"

# Security limits
MAX_CONFIG_SIZE_MB = 50
TEMPLATES_DIR = BASE_DIR / "reporter" / "templates"
ASSETS_DIR = BASE_DIR / "reporter" / "assets"

# Supported FortiOS versions
SUPPORTED_FORTIOS_VERSIONS = ["6.x", "7.x"]

# Risk scoring weights
RISK_WEIGHTS = {
    "CRITICAL_INTERNET_ACCESS": 10.0,
    "MGMT_INTERNET_EXPOSURE": 9.5,
    "ANY_ANY_ACCEPT": 9.0,
    "HIGH_MGMT_PORT_INTERNET": 8.0,
    "NO_IPS_INTERNET_RULE": 7.0,
    "DMZ_TO_LAN_ACCEPT": 7.5,
    "DMZ_TO_MGMT_ACCEPT": 9.0,
    "INSECURE_PROTOCOL": 4.0,
    "NO_LOG": 5.0,
    "BROAD_SOURCE_SENSITIVE": 5.0,
    "NO_SSL_INSPECTION_HTTPS": 4.0,
    "DISABLED_RULE": 2.0,
    "NO_COMMENT": 1.0,
    "VPN_TO_MGMT": 6.0,
}

# Risk multipliers
RISK_MULTIPLIERS = {
    "srcaddr_any": 2.0,
    "dstaddr_any": 1.5,
    "service_all": 1.8,
    "no_nat_public": 1.3,
    "no_log": 1.4,
    "no_utm": 1.2,
}

# WAN interface/zone name patterns (substring match)
WAN_PATTERNS = ["wan", "port1", "internet", "outside", "untrust", "external"]
# Canonical WAN zone names (exact match when resolving policies)
WAN_ZONE_ALIASES = {"wan", "wan1", "wan2", "internet", "outside", "untrust", "external"}

# DMZ interface name patterns
DMZ_PATTERNS = ["dmz", "demilitarized", "screened"]

# Management interface name patterns
MGMT_PATTERNS = ["mgmt", "management", "oob", "out-of-band"]

# Known management ports
MANAGEMENT_PORTS = [22, 23, 80, 443, 161, 162, 3389, 5985, 5986, 8080, 8443]

# Insecure protocol ports
INSECURE_PORTS = [21, 23, 69, 80, 161, 162, 512, 513, 514]

# Zone isolation rules (src_zone -> dst_zone -> risk_level)
ZONE_ISOLATION_MATRIX = {
    ("wan", "lan"): "CRITICAL",
    ("wan", "mgmt"): "CRITICAL",
    ("wan", "management"): "CRITICAL",
    ("dmz", "lan"): "HIGH",
    ("dmz", "mgmt"): "CRITICAL",
    ("dmz", "management"): "CRITICAL",
    ("vpn", "mgmt"): "HIGH",
    ("vpn", "management"): "HIGH",
}

# Report configuration
REPORT_CLASSIFICATION = "CONFIDENTIAL"
REPORT_AUTHOR = DEVELOPER["name"]
MAX_POLICIES_IN_SUMMARY = 5

# PDF styling
PDF_COLORS = {
    "CRITICAL": (0.937, 0.267, 0.267),
    "HIGH": (0.976, 0.573, 0.086),
    "MEDIUM": (0.918, 0.702, 0.031),
    "LOW": (0.133, 0.773, 0.369),
    "INFO": (0.420, 0.447, 0.502),
    "header_bg": (0.063, 0.090, 0.102),
    "header_text": (0.945, 0.965, 0.984),
    "table_alt": (0.118, 0.161, 0.231),
}

# MITRE ATT&CK base URL
MITRE_BASE_URL = "https://attack.mitre.org/techniques/"
