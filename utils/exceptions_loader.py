"""
Exceptions / baseline loader — loads accepted-risk definitions from YAML.
Allows operators to mark specific findings as accepted with justification.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from utils.logger import get_logger

logger = get_logger(__name__)


@dataclass
class AcceptedRisk:
    finding_pattern: str
    policy_id_pattern: str | None = None
    category_pattern: str | None = None
    justification: str = ""
    approved_by: str = ""
    expires: str | None = None


def load_exceptions(
    path: str | Path | None = None,
) -> list[AcceptedRisk]:
    """
    Load accepted-risk exceptions from YAML file.
    Returns empty list if file missing or invalid.
    """
    candidates = [
        Path(path) if path else None,
        Path("exceptions.yaml"),
        Path("exceptions.local.yaml"),
        Path("config/exceptions.yaml"),
    ]
    for p in candidates:
        if p and p.exists():
            return _parse_exceptions_file(p)
    return []


def _parse_exceptions_file(path: Path) -> list[AcceptedRisk]:
    try:
        import yaml
    except ImportError:
        logger.warning("exceptions_loader.yaml_missing", extra={"message": "PyYAML not installed"})
        return []

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("exceptions_loader.parse_error", extra={"path": str(path), "reason": str(exc)})
        return []

    if not data or not isinstance(data, dict):
        return []

    accepted = data.get("accepted_risks", [])
    if not isinstance(accepted, list):
        return []

    result = []
    for item in accepted:
        if not isinstance(item, dict):
            continue
        result.append(AcceptedRisk(
            finding_pattern=str(item.get("finding_pattern", "")),
            policy_id_pattern=item.get("policy_id_pattern"),
            category_pattern=item.get("category_pattern"),
            justification=str(item.get("justification", "")),
            approved_by=str(item.get("approved_by", "")),
            expires=item.get("expires"),
        ))
    logger.info("exceptions_loader.loaded", extra={"path": str(path), "count": len(result)})
    return result


def filter_accepted_findings(
    findings: list[Any],
    exceptions: list[AcceptedRisk],
) -> tuple[list[Any], list[Any]]:
    """
    Split findings into filtered (accepted) and remaining (not accepted).
    """
    from datetime import datetime

    remaining = []
    accepted = []
    for f in findings:
        matched = False
        for ex in exceptions:
            if _finding_matches_exception(f, ex):
                accepted.append(f)
                matched = True
                break
        if not matched:
            remaining.append(f)
    return remaining, accepted


def _finding_matches_exception(finding: Any, ex: AcceptedRisk) -> bool:
    from datetime import datetime

    if ex.expires:
        try:
            exp = datetime.fromisoformat(ex.expires.replace("Z", "+00:00"))
            now = datetime.now()
            if hasattr(exp, "tzinfo") and exp.tzinfo:
                from datetime import timezone
                now = now.replace(tzinfo=timezone.utc)
            if now > exp:
                return False
        except Exception:
            pass

    if ex.finding_pattern and ex.finding_pattern.lower() not in str(getattr(finding, "description", "")).lower():
        return False
    if ex.policy_id_pattern:
        fid = getattr(finding, "policy_id", None)
        if fid is None or str(fid) != str(ex.policy_id_pattern):
            return False
    if ex.category_pattern and ex.category_pattern.lower() not in str(getattr(finding, "category", "")).lower():
        return False
    return True
