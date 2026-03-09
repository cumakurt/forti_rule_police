# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |

## Reporting a Vulnerability

**Please do not open a public issue for security vulnerabilities.**

If you discover a security issue, please email **cumakurt@gmail.com** with:

- A clear description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

We will respond within a reasonable timeframe and keep you updated on the resolution.

## Security Considerations

- **Config files**: This tool parses FortiGate configuration files. Do not commit production configs or `target.txt` with real IPs to public repositories.
- **Output reports**: Generated HTML/PDF/JSON may contain sensitive network topology. Handle with care.
- **API**: If deploying the REST API, ensure authentication, rate limiting, and proper access controls are in place.
