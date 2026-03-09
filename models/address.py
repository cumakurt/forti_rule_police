from dataclasses import dataclass, field
from enum import Enum


class AddressType(str, Enum):
    IPMASK = "ipmask"
    IPRANGE = "iprange"
    FQDN = "fqdn"
    WILDCARD = "wildcard"
    GEOGRAPHY = "geography"
    DYNAMIC = "dynamic"
    INTERFACE_SUBNET = "interface-subnet"
    MAC = "mac"


@dataclass
class Address:
    name: str
    addr_type: str = "ipmask"
    subnet: str = ""
    start_ip: str = ""
    end_ip: str = ""
    fqdn: str = ""
    country: str = ""
    comment: str = ""
    associated_interface: str = ""

    @property
    def is_any(self) -> bool:
        return (
            self.name.lower() in ("all", "any")
            or self.subnet in ("0.0.0.0/0", "0.0.0.0 0.0.0.0", "0.0.0.0/0.0.0.0")
        )

    @property
    def resolved_value(self) -> str:
        addr_type = self.addr_type.lower()
        if addr_type == AddressType.IPMASK:
            return self.subnet or self.name
        elif addr_type == AddressType.IPRANGE:
            return f"{self.start_ip} - {self.end_ip}"
        elif addr_type == AddressType.FQDN:
            return self.fqdn or self.name
        elif addr_type == AddressType.GEOGRAPHY:
            return f"Country: {self.country}"
        return self.name

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.addr_type,
            "value": self.resolved_value,
            "comment": self.comment,
            "is_any": self.is_any,
        }


@dataclass
class AddressGroup:
    name: str
    members: list[str] = field(default_factory=list)
    comment: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "members": self.members,
            "comment": self.comment,
        }
