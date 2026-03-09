from dataclasses import dataclass, field


@dataclass
class Service:
    name: str
    protocol: str = ""
    tcp_portrange: str = ""
    udp_portrange: str = ""
    icmp_type: str = ""
    comment: str = ""

    @property
    def is_any(self) -> bool:
        return self.name.upper() in ("ALL", "ANY")

    @property
    def ports(self) -> list[str]:
        result = []
        if self.tcp_portrange:
            for p in self.tcp_portrange.split():
                result.append(f"TCP:{p}")
        if self.udp_portrange:
            for p in self.udp_portrange.split():
                result.append(f"UDP:{p}")
        if self.icmp_type:
            result.append(f"ICMP:{self.icmp_type}")
        return result

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "protocol": self.protocol,
            "ports": self.ports,
            "comment": self.comment,
        }


@dataclass
class ServiceGroup:
    name: str
    members: list[str] = field(default_factory=list)
    comment: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "members": self.members,
            "comment": self.comment,
        }


@dataclass
class VirtualIP:
    name: str
    extip: str = ""
    extintf: str = ""
    mappedip: str = ""
    portforward: str = "disable"
    extport: str = ""
    mappedport: str = ""
    protocol: str = "tcp"
    comment: str = ""

    @property
    def is_port_forward(self) -> bool:
        return self.portforward.lower() == "enable"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "external_ip": self.extip,
            "external_interface": self.extintf,
            "mapped_ip": self.mappedip,
            "port_forward": self.is_port_forward,
            "external_port": self.extport,
            "mapped_port": self.mappedport,
            "protocol": self.protocol,
            "comment": self.comment,
        }
