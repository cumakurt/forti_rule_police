from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from models.risk import RiskFinding


@dataclass
class FirewallPolicy:
    policy_id: int
    name: str = ""
    srcintf: list[str] = field(default_factory=list)
    dstintf: list[str] = field(default_factory=list)
    srcaddr: list[str] = field(default_factory=list)
    dstaddr: list[str] = field(default_factory=list)
    service: list[str] = field(default_factory=list)
    action: str = "deny"
    schedule: str = "always"
    nat: bool = False
    logtraffic: str = "disable"
    status: str = "enable"
    comments: str = ""
    utm_status: str = "disable"
    av_profile: str = ""
    ips_sensor: str = ""
    ssl_ssh_profile: str = ""
    application_list: str = ""
    groups: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    # Risk computed fields
    risk_score: float = 0.0
    risk_level: str = "INFO"
    risk_findings: list[RiskFinding] = field(default_factory=list)

    @property
    def is_enabled(self) -> bool:
        return self.status.lower() == "enable"

    @property
    def is_accept(self) -> bool:
        return self.action.lower() == "accept"

    @property
    def has_any_source(self) -> bool:
        return any(addr.lower() in ("all", "any") for addr in self.srcaddr)

    @property
    def has_any_destination(self) -> bool:
        return any(addr.lower() in ("all", "any") for addr in self.dstaddr)

    @property
    def has_all_services(self) -> bool:
        return any(svc.upper() in ("ALL", "ANY") for svc in self.service)

    @property
    def has_ips(self) -> bool:
        return bool(self.ips_sensor)

    @property
    def has_av(self) -> bool:
        return bool(self.av_profile)

    @property
    def has_ssl_inspection(self) -> bool:
        return bool(self.ssl_ssh_profile) and self.ssl_ssh_profile.lower() != "no-inspection"

    @property
    def has_logging(self) -> bool:
        return self.logtraffic.lower() != "disable"

    @property
    def has_utm(self) -> bool:
        return self.utm_status.lower() == "enable" or self.has_ips or self.has_av

    def to_dict(self) -> dict:
        return {
            "policy_id": self.policy_id,
            "name": self.name,
            "srcintf": self.srcintf,
            "dstintf": self.dstintf,
            "srcaddr": self.srcaddr,
            "dstaddr": self.dstaddr,
            "service": self.service,
            "action": self.action,
            "nat": self.nat,
            "logtraffic": self.logtraffic,
            "status": self.status,
            "comments": self.comments,
            "utm_status": self.utm_status,
            "av_profile": self.av_profile,
            "ips_sensor": self.ips_sensor,
            "ssl_ssh_profile": self.ssl_ssh_profile,
            "application_list": self.application_list,
            "risk_score": round(self.risk_score, 2),
            "risk_level": self.risk_level,
        }
