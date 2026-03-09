from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Interface:
    name: str
    ip: str = ""
    mask: str = ""
    alias: str = ""
    role: str = ""
    vdom: str = "root"
    interface_type: str = "physical"
    vlan_id: Optional[int] = None
    zone: str = ""
    allowaccess: list[str] = field(default_factory=list)
    status: str = "up"
    description: str = ""

    @property
    def is_wan(self) -> bool:
        role_lower = self.role.lower()
        name_lower = self.name.lower()
        alias_lower = self.alias.lower()
        return (
            role_lower == "wan"
            or "wan" in name_lower
            or "wan" in alias_lower
            or name_lower.startswith("port1")
        )

    @property
    def is_management(self) -> bool:
        name_lower = self.name.lower()
        alias_lower = self.alias.lower()
        return (
            "mgmt" in name_lower
            or "mgmt" in alias_lower
            or "management" in alias_lower
        )

    @property
    def is_dmz(self) -> bool:
        name_lower = self.name.lower()
        alias_lower = self.alias.lower()
        return "dmz" in name_lower or "dmz" in alias_lower

    @property
    def cidr(self) -> str:
        if not self.ip:
            return ""
        if self.mask:
            try:
                from netaddr import IPAddress
                prefix = IPAddress(self.mask).netmask_bits()
                return f"{self.ip}/{prefix}"
            except Exception:
                return f"{self.ip}/{self.mask}"
        return self.ip

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "ip": self.ip,
            "mask": self.mask,
            "cidr": self.cidr,
            "alias": self.alias,
            "role": self.role,
            "vdom": self.vdom,
            "interface_type": self.interface_type,
            "zone": self.zone,
            "allowaccess": self.allowaccess,
            "status": self.status,
            "is_wan": self.is_wan,
            "is_management": self.is_management,
            "is_dmz": self.is_dmz,
        }


@dataclass
class Zone:
    name: str
    interfaces: list[str] = field(default_factory=list)
    intrazone: str = "deny"
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "interfaces": self.interfaces,
            "intrazone": self.intrazone,
            "description": self.description,
        }
