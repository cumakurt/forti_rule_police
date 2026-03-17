"""
FortiGate/FortiOS configuration parser — supports both formats:

  • Standard .conf format  (config / edit / set / next / end blocks)
  • YAML-like export format (indentation-based, underscore section names)

Use ``parse_config()`` for automatic format detection.
Use ``detect_format()`` to query which format a file uses before parsing.
"""

import shlex
import re
from pathlib import Path
from typing import Any, Literal, Optional

from config.settings import MAX_CONFIG_SIZE_MB
from utils.logger import get_logger

logger = get_logger(__name__)

# First non-blank, non-comment line of a YAML-format export
_YAML_HEADER_RE = re.compile(r"^[a-z][a-z0-9_-]*:$")


class FortiConfigParser:
    """
    Stateful parser for FortiGate configuration files.
    Converts the hierarchical FortiOS config syntax into a Python dict tree.
    """

    def __init__(self) -> None:
        self._lines: list[str] = []
        self._pos: int = 0

    def parse_file(self, filepath: str | Path) -> dict[str, Any]:
        filepath = Path(filepath)
        if not filepath.exists():
            raise FileNotFoundError(f"Config file not found: {filepath}")

        content = self._read_file(filepath)
        self._lines = [line.strip() for line in content.splitlines()]
        self._pos = 0

        logger.info("config_parser.parse_file", extra={
            "file": str(filepath),
            "size_bytes": filepath.stat().st_size,
            "line_count": len(self._lines),
        })

        return self._parse_block()

    # -------------------------------------------------------------------------
    # Private helpers
    # -------------------------------------------------------------------------

    @staticmethod
    def _read_file(filepath: Path) -> str:
        size_mb = filepath.stat().st_size / (1024 * 1024)
        if size_mb > MAX_CONFIG_SIZE_MB:
            raise ValueError(
                f"Config file too large: {size_mb:.1f} MB > {MAX_CONFIG_SIZE_MB} MB limit. "
                "Increase MAX_CONFIG_SIZE_MB in config/settings.py if legitimate."
            )
        for encoding in ("utf-8", "latin-1", "cp1252"):
            try:
                return filepath.read_text(encoding=encoding)
            except UnicodeDecodeError:
                continue
        return filepath.read_bytes().decode("utf-8", errors="replace")

    def _advance(self) -> Optional[str]:
        """Return the next non-empty, non-comment line and advance position."""
        while self._pos < len(self._lines):
            line = self._lines[self._pos]
            self._pos += 1
            if line and not line.startswith("#"):
                return line
        return None

    def _has_unclosed_quote(self, s: str) -> bool:
        """True if string has odd number of unescaped double-quotes."""
        count = 0
        i = 0
        while i < len(s):
            if s[i] == '"' and (i == 0 or s[i - 1] != "\\"):
                count += 1
            i += 1
        return count % 2 == 1

    def _read_full_set_line(self, initial_line: str) -> str:
        """
        Read a complete set line. FortiGate allows multi-line quoted values
        (e.g. certificates, HTML). When the first line has an unclosed quote,
        keep reading until the quote is closed.
        """
        if not initial_line.startswith("set "):
            return initial_line
        content = initial_line[4:]
        if not self._has_unclosed_quote(content):
            return initial_line
        while self._pos < len(self._lines):
            line = self._lines[self._pos]
            self._pos += 1
            content += "\n" + line
            if not self._has_unclosed_quote(content):
                break
        return "set " + content

    def _parse_block(self) -> dict[str, Any]:
        """
        Parse a config block until 'end' is encountered.
        Returns a dict that may contain nested blocks and '_entries'.
        """
        result: dict[str, Any] = {}
        entries: dict[str, Any] = {}

        while True:
            line = self._advance()
            if line is None or line == "end":
                break

            if line.startswith("config "):
                block_name = line[7:].strip()
                block_data = self._parse_block()
                # Merge if block name already exists (duplicate config blocks)
                if block_name in result and isinstance(result[block_name], dict):
                    existing = result[block_name]
                    if "_entries" in block_data and "_entries" in existing:
                        existing["_entries"].update(block_data["_entries"])
                    else:
                        existing.update(block_data)
                else:
                    result[block_name] = block_data

            elif line.startswith("edit "):
                entry_key = line[5:].strip().strip('"')
                entry_data = self._parse_entry()
                entries[entry_key] = entry_data

            elif line.startswith("set "):
                full_line = self._read_full_set_line(line)
                key, value = self._parse_set(full_line[4:])
                result[key] = value

            elif line == "next":
                break

        if entries:
            result["_entries"] = entries

        return result

    def _parse_entry(self) -> dict[str, Any]:
        """Parse an edit...next block."""
        result: dict[str, Any] = {}

        while True:
            line = self._advance()
            if line is None or line in ("next", "end"):
                break

            if line.startswith("config "):
                block_name = line[7:].strip()
                result[block_name] = self._parse_block()

            elif line.startswith("set "):
                full_line = self._read_full_set_line(line)
                key, value = self._parse_set(full_line[4:])
                result[key] = value

            elif line.startswith("edit "):
                # Nested edit (rare but valid in VDOM context)
                entry_key = line[5:].strip().strip('"')
                if "_entries" not in result:
                    result["_entries"] = {}
                result["_entries"][entry_key] = self._parse_entry()

        return result

    @staticmethod
    def _parse_set(set_line: str) -> tuple[str, Any]:
        """Parse a 'set key value...' directive."""
        try:
            parts = shlex.split(set_line)
        except ValueError as exc:
            logger.debug(
                "config_parser.shlex_fallback",
                extra={"line_preview": set_line[:80], "reason": str(exc)},
            )
            parts = set_line.split()

        if not parts:
            return ("", "")

        key = parts[0]
        values = parts[1:]

        if not values:
            return (key, True)
        if len(values) == 1:
            return (key, values[0])
        return (key, values)


# ---------------------------------------------------------------------------
# Module-level convenience functions
# ---------------------------------------------------------------------------

def detect_format(filepath: str | Path) -> Literal["yaml", "conf"]:
    """
    Auto-detect whether *filepath* uses the FortiOS YAML export format or the
    classic .conf format.

    Detection is based on the first non-blank, non-comment line:
      - YAML format:  'system_global:'  (underscore name, ends with ':')
      - Conf format:  'config system global'  (starts with 'config')

    Returns ``'yaml'`` or ``'conf'``.
    """
    filepath = Path(filepath)
    for encoding in ("utf-8", "latin-1", "cp1252"):
        try:
            with filepath.open(encoding=encoding, errors="replace") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        if _YAML_HEADER_RE.match(stripped):
                            return "yaml"
                        return "conf"
            break
        except OSError:
            break
    return "conf"


def parse_config(filepath: str | Path) -> dict[str, Any]:
    """
    Parse a FortiGate configuration file.

    Automatically detects whether the file uses the standard .conf format
    (``config … edit … set … next … end``) or the YAML-like export format
    (indentation-based with underscore section names).

    Both formats produce an identical normalised dict tree so that all
    downstream parsers (policy, zone, address, service, nat) work without
    modification.

    Returns
    -------
    dict[str, Any]
        Structured configuration tree.
    """
    filepath = Path(filepath)
    fmt = detect_format(filepath)

    logger.info("config_parser.detect_format", extra={
        "file": str(filepath),
        "detected_format": fmt,
    })

    if fmt == "yaml":
        from parser.yaml_config_parser import FortiYAMLParser
        return FortiYAMLParser().parse_file(filepath)

    return FortiConfigParser().parse_file(filepath)


def extract_vdoms(config: dict[str, Any]) -> list[str]:
    """Return the list of VDOMs defined in the config."""
    vdom_entries = config.get("vdom", {}).get("_entries", {})
    return list(vdom_entries.keys()) if vdom_entries else ["root"]


def extract_block(config: dict[str, Any], block_path: list[str]) -> dict[str, Any]:
    """Navigate the config tree and return the sub-dict at block_path."""
    current: Any = config
    for key in block_path:
        if isinstance(current, dict):
            current = current.get(key, {})
        else:
            return {}
    return current if isinstance(current, dict) else {}


def get_vdom_config(config: dict[str, Any], vdom: str = "root") -> dict[str, Any]:
    """
    Return the effective config dict for the given VDOM.
    Falls back to the top-level config when VDOM routing is unavailable.
    """
    vdom_entries = config.get("vdom", {}).get("_entries", {})
    if vdom in vdom_entries:
        return vdom_entries[vdom]
    return config
