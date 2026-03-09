"""Port and service reference database for risk classification."""

MANAGEMENT_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    80: "HTTP (Management)",
    443: "HTTPS (Management)",
    161: "SNMP",
    162: "SNMP Trap",
    3389: "RDP",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    8080: "HTTP Alt",
    8443: "HTTPS Alt",
    8888: "HTTP Management",
    4443: "HTTPS Alt",
}

INSECURE_PROTOCOLS: dict[int, dict] = {
    21: {"name": "FTP", "replacement": "SFTP/FTPS", "mitre": "T1040"},
    23: {"name": "Telnet", "replacement": "SSH", "mitre": "T1040"},
    69: {"name": "TFTP", "replacement": "SFTP", "mitre": "T1040"},
    80: {"name": "HTTP", "replacement": "HTTPS", "mitre": "T1040"},
    161: {"name": "SNMPv1/v2", "replacement": "SNMPv3", "mitre": "T1040"},
    162: {"name": "SNMP Trap", "replacement": "SNMPv3 Trap", "mitre": "T1040"},
    512: {"name": "rexec", "replacement": "SSH", "mitre": "T1040"},
    513: {"name": "rlogin", "replacement": "SSH", "mitre": "T1040"},
    514: {"name": "rsh/syslog", "replacement": "SSH/TLS Syslog", "mitre": "T1040"},
}

HIGH_RISK_PORTS: dict[int, str] = {
    3389: "RDP — Brute force & exploit target (BlueKeep CVE-2019-0708)",
    22: "SSH — Brute force target",
    23: "Telnet — Plaintext credential exposure",
    445: "SMB — Ransomware & lateral movement vector",
    135: "RPC/DCOM — Exploitation vector",
    139: "NetBIOS — Information disclosure",
    1433: "MSSQL — Database exposure",
    3306: "MySQL — Database exposure",
    5432: "PostgreSQL — Database exposure",
    6379: "Redis — Unauthenticated access risk",
    27017: "MongoDB — Unauthenticated access risk",
    2375: "Docker API — Container escape risk",
    2379: "etcd — Kubernetes secrets exposure",
    8080: "HTTP Alt — Web application exposure",
    4848: "GlassFish Admin — Admin console exposure",
    9200: "Elasticsearch — Unauthenticated access",
    9300: "Elasticsearch Cluster",
    5601: "Kibana — Admin panel exposure",
    8161: "ActiveMQ Admin",
    61616: "ActiveMQ Broker",
}

WELL_KNOWN_SERVICES: dict[str, list[int]] = {
    "HTTP": [80],
    "HTTPS": [443],
    "FTP": [21],
    "FTP-DATA": [20],
    "SSH": [22],
    "TELNET": [23],
    "SMTP": [25],
    "DNS": [53],
    "DHCP": [67, 68],
    "TFTP": [69],
    "HTTP-ALT": [8080],
    "POP3": [110],
    "IMAP": [143],
    "SNMP": [161],
    "LDAP": [389],
    "HTTPS-ALT": [8443],
    "SMTPS": [465],
    "IMAPS": [993],
    "POP3S": [995],
    "RDP": [3389],
    "MSSQL": [1433],
    "MYSQL": [3306],
    "POSTGRESQL": [5432],
    "REDIS": [6379],
    "MONGODB": [27017],
    "ELASTICSEARCH": [9200, 9300],
    "SMB": [445],
    "NETBIOS": [139],
    "WINRM": [5985, 5986],
    "NFS": [111, 2049],
    "KERBEROS": [88],
    "ORACLE": [1521],
    "MEMCACHED": [11211],
    "KAFKA": [9092],
    "ZOOKEEPER": [2181],
    "BGP": [179],
    "OSPF": [89],
}


def port_is_management(port: int) -> bool:
    return port in MANAGEMENT_PORTS


def port_is_insecure(port: int) -> bool:
    return port in INSECURE_PROTOCOLS


def port_is_high_risk(port: int) -> bool:
    return port in HIGH_RISK_PORTS


def get_service_name(port: int, protocol: str = "tcp") -> str:
    """Resolve a port number to a well-known service name."""
    for svc_name, ports in WELL_KNOWN_SERVICES.items():
        if port in ports:
            return svc_name
    return f"{protocol.upper()}:{port}"


def parse_port_range(portrange: str) -> list[int]:
    """Parse FortiOS port range strings like '80', '8080-8090', '443 8443'."""
    ports = []
    for part in portrange.split():
        if "-" in part:
            bounds = part.split("-")
            try:
                start, end = int(bounds[0]), int(bounds[1])
                ports.extend(range(start, min(end + 1, start + 1000)))
            except (ValueError, IndexError):
                pass
        else:
            try:
                ports.append(int(part))
            except ValueError:
                pass
    return ports


def is_critical_service(service_name: str) -> bool:
    """True if service name maps to a high-risk port or is wildcard."""
    name_upper = service_name.upper()
    if name_upper in ("ALL", "ANY"):
        return True
    ports = WELL_KNOWN_SERVICES.get(name_upper, [])
    return any(port_is_high_risk(p) for p in ports)


def get_insecure_recommendation(port: int) -> str:
    info = INSECURE_PROTOCOLS.get(port)
    if info:
        return f"Replace {info['name']} (port {port}) with {info['replacement']}"
    return ""
