# Contributing to forti_rule_police

Thank you for your interest in contributing! This project is licensed under AGPL-3.0.

## How to Contribute

### Reporting Bugs

- Use the [GitHub Issues](https://github.com/cumakurt/forti_rule_police/issues) page
- Include FortiOS version, config format (.conf or YAML), and steps to reproduce
- Do **not** attach production config files — use anonymized samples

### Suggesting Features

- Open an issue with the `enhancement` label
- Describe the use case and expected behavior

### Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Follow existing code style (type hints, docstrings, modular structure)
4. Add tests for new functionality
5. Ensure all tests pass: `pytest tests/ -v`
6. Update documentation if needed
7. Submit a PR with a clear description

### Code Style

- Python 3.9+ with type hints
- Functional style preferred; avoid classes where not needed
- Use `utils/logger` for logging
- Guard clauses and early returns for error handling

### Testing

```bash
pip install -r requirements.txt
pytest tests/ -v --tb=short
```

### License

By contributing, you agree that your contributions will be licensed under the AGPL-3.0.
