"""
FortiOS YAML-format configuration parser.

FortiGate devices can export their configuration in a YAML-like format
(distinct from the standard .conf/CLI format). This module parses that
YAML-like format and normalises the output to the same internal dict
structure produced by FortiConfigParser so that all downstream parsers
(policy, zone, address, service, nat) can work transparently with both
file types.

YAML format characteristics:
  - Section names use underscores:   firewall_policy
  - Conf format uses spaces:         firewall policy
  - Entries appear as list items:    - 1: / - port1:
  - Multiple values are space-sep quoted strings: "val1" "val2" "val3"
  - Indentation is always multiples of 4 spaces
"""

import shlex
import re
from pathlib import Path
from typing import Any, Optional

from utils.logger import get_logger

logger = get_logger(__name__)

# Regex that matches a top-level YAML section name (indent 0, ends with ':')
_TOP_SECTION_RE = re.compile(r'^[a-z][a-z0-9_-]*:$')

# Regex that matches an entry line: starts with '- ' after stripping
_ENTRY_LINE_RE = re.compile(r'^- ')


class FortiYAMLParser:
    """
    Parses a FortiGate YAML-format config file into a normalised dict tree
    identical in structure to the output of FortiConfigParser.

    Key normalisation rules:
      1. Section key underscores → spaces:  firewall_policy → firewall policy
      2. List entries (- key:) → _entries dict
      3. Multi-value scalars → Python list
      4. Single-value scalars → Python string
    """

    INDENT_STEP = 4

    def parse_file(self, filepath: str | Path) -> dict[str, Any]:
        filepath = Path(filepath)
        if not filepath.exists():
            raise FileNotFoundError(f"Config file not found: {filepath}")

        lines = self._read_file(filepath)

        logger.info("yaml_config_parser.parse_file", extra={
            "file": str(filepath),
            "size_bytes": filepath.stat().st_size,
            "line_count": len(lines),
        })

        return self._parse_document(lines)

    # -------------------------------------------------------------------------
    # Internal helpers
    # -------------------------------------------------------------------------

    @staticmethod
    def _read_file(filepath: Path) -> list[str]:
        for encoding in ("utf-8", "latin-1", "cp1252"):
            try:
                return filepath.read_text(encoding=encoding).splitlines()
            except UnicodeDecodeError:
                continue
        return filepath.read_bytes().decode("utf-8", errors="replace").splitlines()

    def _parse_document(self, lines: list[str]) -> dict[str, Any]:
        """
        Iterate over top-level section headers (indent==0, ends with ':')
        and delegate each block to _parse_block().
        """
        result: dict[str, Any] = {}
        i = 0
        n = len(lines)

        while i < n:
            raw = lines[i]
            stripped = raw.strip()

            # Skip blank lines and FortiOS header comments
            if not stripped or stripped.startswith("#"):
                i += 1
                continue

            indent = _indent_of(raw)

            if indent != 0:
                i += 1
                continue

            # Top-level section header: "system_global:", "firewall_policy:", …
            if _TOP_SECTION_RE.match(stripped):
                yaml_section_name = stripped[:-1]
                conf_section_name = yaml_section_name.replace("_", " ")

                section_data, i = self._parse_block(lines, i + 1, self.INDENT_STEP)

                if conf_section_name in result:
                    _deep_merge(result[conf_section_name], section_data)
                else:
                    result[conf_section_name] = section_data
            else:
                i += 1

        return result

    def _parse_block(
        self, lines: list[str], start: int, expected_indent: int
    ) -> tuple[dict[str, Any], int]:
        """
        Parse a block whose direct content sits at *expected_indent*.

        Returns (data_dict, next_line_index).

        The data_dict may contain:
          - Regular key/value pairs from 'key: value' lines
          - Nested section dicts from 'key:' (no value) lines
          - '_entries' dict from '- entry_key:' lines
        """
        result: dict[str, Any] = {}
        entries: dict[str, Any] = {}
        i = start
        n = len(lines)

        while i < n:
            raw = lines[i]
            stripped = raw.strip()

            if not stripped:
                i += 1
                continue

            indent = _indent_of(raw)

            # A line at a shallower indent signals the end of this block.
            if indent < expected_indent:
                break

            # Lines deeper than expected belong to a nested block that
            # should have been consumed by a recursive call — skip them.
            if indent > expected_indent:
                i += 1
                continue

            # ---- Entry line: starts with '- ' after stripping ----
            if _ENTRY_LINE_RE.match(stripped):
                entry_key = _extract_entry_key(stripped)
                entry_data, i = self._parse_block(
                    lines, i + 1, expected_indent + self.INDENT_STEP
                )
                entries[entry_key] = entry_data
                continue

            # ---- Key line ----
            if ":" in stripped:
                key, _, value_raw = stripped.partition(":")
                key = key.strip()
                value_raw = value_raw.strip()

                if not value_raw:
                    # Subsection header (no value after colon)
                    sub_data, i = self._parse_block(
                        lines, i + 1, expected_indent + self.INDENT_STEP
                    )
                    result[key] = sub_data
                else:
                    result[key] = _parse_scalar(value_raw)
                    i += 1
            else:
                i += 1

        if entries:
            result["_entries"] = entries

        return result, i


# ---------------------------------------------------------------------------
# Module-level pure functions
# ---------------------------------------------------------------------------

def _indent_of(line: str) -> int:
    """Return the number of leading spaces in *line*."""
    return len(line) - len(line.lstrip(" "))


def _extract_entry_key(stripped: str) -> str:
    """
    Extract the entry identifier from a line like '- 243:' or '- "admin":'.
    Handles numeric IDs, plain names, and quoted names.
    """
    # Remove leading '- '
    after_dash = stripped[2:].strip()

    if ":" in after_dash:
        # Everything before the *last* colon is the key
        # (handles UUIDs or names that themselves contain ':' — rare but safe)
        key_part = after_dash.rpartition(":")[0].strip()
    else:
        key_part = after_dash

    return key_part.strip('"').strip("'")


def _parse_scalar(value_str: str) -> Any:
    """
    Parse a scalar value from a YAML-like field.

    Handles:
      - Single quoted string:    "Country_Block"         → 'Country_Block'
      - Multiple quoted strings: "SMTP" "tcp_587" "SMTPS"→ ['SMTP', 'tcp_587', 'SMTPS']
      - Unquoted single token:   enable                  → 'enable'
      - Unquoted multiple tokens:ping https ssh          → ['ping', 'https', 'ssh']
      - IP+mask:                 10.0.0.1 255.255.255.0  → ['10.0.0.1', '255.255.255.0']
    """
    value_str = value_str.strip()
    if not value_str:
        return True  # bare flag (no value)

    try:
        parts = shlex.split(value_str)
    except ValueError:
        # shlex fails on unmatched quotes — return raw string
        return value_str

    if not parts:
        return True
    if len(parts) == 1:
        return parts[0]
    return parts


def _deep_merge(target: dict, source: dict) -> None:
    """
    Merge *source* into *target* in-place.
    '_entries' dicts are merged rather than overwritten.
    """
    for key, val in source.items():
        if key == "_entries" and "_entries" in target:
            target["_entries"].update(val)
        elif (
            key in target
            and isinstance(target[key], dict)
            and isinstance(val, dict)
        ):
            _deep_merge(target[key], val)
        else:
            target[key] = val


# ---------------------------------------------------------------------------
# Public convenience functions (mirrors config_parser.py API)
# ---------------------------------------------------------------------------

def parse_yaml_config(filepath: str | Path) -> dict[str, Any]:
    """Parse a FortiOS YAML-format config file. Returns normalised dict."""
    return FortiYAMLParser().parse_file(filepath)


def is_yaml_format(filepath: str | Path) -> bool:
    """
    Return True if the file looks like a FortiOS YAML-format export.

    Detection heuristic: the first non-blank, non-comment line matches
    the pattern of a top-level YAML section name (e.g. 'system_global:').
    """
    filepath = Path(filepath)
    for encoding in ("utf-8", "latin-1", "cp1252"):
        try:
            with filepath.open(encoding=encoding, errors="replace") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#"):
                        return bool(_TOP_SECTION_RE.match(stripped))
            break
        except OSError:
            break
    return False
