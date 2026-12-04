# Contributing to MeshGuard

Thank you for considering contributing to **MeshGuard (`wireguard-mesh-configurator`)**.

## Core Principles

- **Zero Third-Party Dependencies:** All runtime and test code must use the Python 3.9+ standard library only (`dependencies = []` in `pyproject.toml`).
- **Safety & Privacy First:** Never commit real private keys, live endpoints, personal IP addresses, or sensitive network blueprints. Use disposable RFC 5737 / RFC 1918 documentation ranges in tests and examples.
- **Engineering Standards:** Follow the repository conventions in [MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md) and [MAGI_BIBLE.md](MAGI_BIBLE.md).

## Submitting Changes

1. Fork the repository and create a focused feature or bugfix branch from `main`.
2. Keep changes minimal, well-documented, and covered by unit tests in `tests/`.
3. Verify byte-compilation and the full unit test suite locally before opening a Pull Request:

```sh
python3 -B -m py_compile meshguard/*.py tests/*.py
python3 -B -m unittest discover -s tests -v
```

4. Open a Pull Request describing the motivation, behavior changes, and test results.

## Security Issues

Do **not** open public issues for security vulnerabilities. Please report them privately as described in [SECURITY.md](SECURITY.md).

## License

By contributing to this repository, you agree that your contributions will be licensed under the [MIT License](LICENSE).
