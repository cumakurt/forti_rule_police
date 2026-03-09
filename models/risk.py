from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


RISK_LEVEL_ORDER: dict[str, int] = {
    RiskLevel.CRITICAL.value: 5,
    RiskLevel.HIGH.value: 4,
    RiskLevel.MEDIUM.value: 3,
    RiskLevel.LOW.value: 2,
    RiskLevel.INFO.value: 1,
}


def get_risk_order(risk_level: str) -> int:
    """Return numeric order for risk level (higher = more severe). Used for sorting."""
    return RISK_LEVEL_ORDER.get(risk_level, 0)

RISK_COLORS: dict[str, str] = {
    RiskLevel.CRITICAL.value: "#ef4444",
    RiskLevel.HIGH.value: "#f97316",
    RiskLevel.MEDIUM.value: "#eab308",
    RiskLevel.LOW.value: "#22c55e",
    RiskLevel.INFO.value: "#6b7280",
}


def get_risk_color(level: RiskLevel | str) -> str:
    """Return hex color for risk level. Accepts enum or string."""
    key = level.value if hasattr(level, "value") else level
    return RISK_COLORS.get(str(key), "#6b7280")

MITRE_MAPPINGS: dict[str, list[str]] = {
    "INTERNET_RDP": ["T1021.001", "T1133"],
    "INTERNET_SSH": ["T1021.004", "T1133"],
    "INTERNET_TELNET": ["T1021.004", "T1133", "T1040"],
    "DMZ_TO_LAN": ["T1021", "T1210"],
    "DMZ_TO_MGMT": ["T1078", "T1210"],
    "ANY_ANY": ["T1190"],
    "NO_LOG": ["T1562.004"],
    "TELNET_USE": ["T1040"],
    "FTP_USE": ["T1040"],
    "HTTP_MGMT": ["T1040", "T1557"],
    "INTERNET_MGMT": ["T1133", "T1190"],
    "VPN_TO_MGMT": ["T1078", "T1133"],
    "NO_UTM_INTERNET": ["T1190"],
    "BROAD_SOURCE": ["T1190", "T1021"],
}


def compute_security_score(
    critical_count: int,
    high_count: int,
    medium_count: int,
    low_count: int,
    zone_violations: int = 0,
    exposed_services: int = 0,
) -> int:
    """
    Compute 0-100 security score from finding counts.
    Aligned with risk_analyzer methodology; used for CLI and reports.
    """
    penalty = (
        critical_count * 15
        + high_count * 8
        + medium_count * 3
        + low_count * 1
        + zone_violations * 2
        + min(exposed_services * 2, 10)
    )
    return max(0, min(100, 100 - penalty))


def score_to_level(score: float) -> RiskLevel:
    if score >= 9.0:
        return RiskLevel.CRITICAL
    elif score >= 7.0:
        return RiskLevel.HIGH
    elif score >= 5.0:
        return RiskLevel.MEDIUM
    elif score >= 3.0:
        return RiskLevel.LOW
    return RiskLevel.INFO


@dataclass
class RiskFinding:
    finding_id: str
    level: RiskLevel
    category: str
    policy_id: Optional[int]
    rule_name: str
    source: str
    destination: str
    service: str
    description: str
    mitre_techniques: list[str] = field(default_factory=list)
    score: float = 0.0
    recommendations: list[str] = field(default_factory=list)

    @property
    def level_order(self) -> int:
        return get_risk_order(self.level.value)

    @property
    def color(self) -> str:
        return get_risk_color(self.level)

    @property
    def mitre_links(self) -> list[dict[str, str]]:
        return [
            {
                "id": t,
                "url": f"https://attack.mitre.org/techniques/{t.replace('.', '/')}",
            }
            for t in self.mitre_techniques
        ]
