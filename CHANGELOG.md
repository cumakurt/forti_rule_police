# Changelog

All notable changes to forti_rule_police will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-03-17

### Added

- **`--only-target` mode** — Produce reports filtered to only firewall rules whose source or destination overlaps with IPs/subnets in the target file. Excludes `all`/`any` wildcard policies. Ideal for PCI scope, audit targets, or focused assessments.

### Changed

- **WAN interface detection** — Removed hardcoded assumption that `port1` is WAN. WAN is now determined solely from the config `role` field, supporting custom interface layouts (e.g. management on port1, WAN on port10).
- **`.conf` parser** — Added support for multi-line quoted values (certificates, HTML buffers, etc.). Previously caused shlex fallback warnings.
- **Logging** — Shlex fallback messages downgraded from WARNING to DEBUG to avoid console spam when parsing edge cases.

### Fixed

- `.conf` files with embedded certificates or HTML content no longer trigger repeated parser warnings.
- Reports with `--only-target` now strictly contain only data related to target IPs/subnets.

## [1.0.0] - 2026-03-01

### Added

- Initial release
- FortiOS 6.x/7.x config parser (`.conf` and YAML export)
- Risk scoring engine with weighted methodology
- Zone isolation analysis and violation detection
- Internet exposure analysis (VIP/DNAT mapping)
- Target IP bidirectional analysis (`target.txt`)
- MITRE ATT&CK mapping for findings
- HTML report (dark SOC theme, Plotly, DataTables)
- PDF report (A4, executive summary)
- JSON report (SIEM/API integration)
- Traffic flow graphs (NetworkX)
- Duplicate/shadow/mergeable rule detection
- Config diff command
- REST API (optional FastAPI)
- Remediation script generation

[1.1.0]: https://github.com/cumakurt/forti_rule_police/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/cumakurt/forti_rule_police/releases/tag/v1.0.0
