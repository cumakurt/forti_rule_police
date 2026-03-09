from typing import Optional
import ipaddress


def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False


def is_valid_cidr(cidr: str) -> bool:
    try:
        ipaddress.ip_network(cidr.strip(), strict=False)
        return True
    except ValueError:
        return False


def normalize_subnet(ip: str, mask: str) -> str:
    """Convert IP + netmask to CIDR notation."""
    try:
        network = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
        return str(network)
    except ValueError:
        return f"{ip}/{mask}"


def ip_in_network(ip: str, network: str) -> bool:
    """Check if an IP address belongs to a network/CIDR."""
    try:
        addr = ipaddress.ip_address(ip.strip())
        net = ipaddress.ip_network(network.strip(), strict=False)
        return addr in net
    except ValueError:
        return False


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.strip()).is_private
    except ValueError:
        return False


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.strip())
        return not addr.is_private and not addr.is_loopback and not addr.is_link_local
    except ValueError:
        return False


def cidr_covers_address(target_ip: str, addr_or_cidr: str) -> bool:
    """Return True if target_ip is covered by addr_or_cidr (IP, subnet, or range)."""
    addr_or_cidr = addr_or_cidr.strip()

    if addr_or_cidr.lower() in ("all", "any", "0.0.0.0/0"):
        return True

    # Handle IP range "start-end"
    if "-" in addr_or_cidr and "/" not in addr_or_cidr:
        parts = addr_or_cidr.split("-")
        if len(parts) == 2:
            try:
                start = ipaddress.ip_address(parts[0].strip())
                end = ipaddress.ip_address(parts[1].strip())
                target = ipaddress.ip_address(target_ip)
                return start <= target <= end
            except ValueError:
                return False

    # Handle CIDR / single IP
    try:
        if "/" in addr_or_cidr:
            return ip_in_network(target_ip, addr_or_cidr)
        else:
            return ipaddress.ip_address(target_ip) == ipaddress.ip_address(addr_or_cidr)
    except ValueError:
        return False


def get_network_size(cidr: str) -> Optional[int]:
    try:
        return ipaddress.ip_network(cidr, strict=False).num_addresses
    except ValueError:
        return None


def is_broad_subnet(cidr: str, threshold: int = 65536) -> bool:
    """True if the subnet covers more than threshold addresses."""
    size = get_network_size(cidr)
    return size is not None and size > threshold


def resolve_subnet_from_mask(ip: str, mask: str) -> str:
    """Resolve FortiOS-style 'ip mask' to CIDR."""
    # Handle "0.0.0.0 0.0.0.0" style
    mask = mask.strip()
    if mask in ("0.0.0.0", "255.255.255.255"):
        prefix = "0" if mask == "0.0.0.0" else "32"
        return f"{ip}/{prefix}"
    try:
        from netaddr import IPAddress
        prefix = IPAddress(mask).netmask_bits()
        return f"{ip}/{prefix}"
    except Exception:
        return f"{ip}/{mask}"
