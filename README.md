# MeshGuard — WireGuard Mesh Configurator

[![CI](https://github.com/Ethan-da-Tech-Wizard/wireguard-mesh-configurator/actions/workflows/ci.yml/badge.svg)](https://github.com/Ethan-da-Tech-Wizard/wireguard-mesh-configurator/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Dependencies: Zero | Python Stdlib](https://img.shields.io/badge/Dependencies-Zero%20%7C%20Python%20Stdlib-brightgreen.svg)
![Networking: WireGuard Full-Mesh](https://img.shields.io/badge/Networking-WireGuard%20Full--Mesh-88171a.svg)

MeshGuard is a zero-dependency Python project for synthesizing, visualizing, and auditing WireGuard mesh configurations. Its CLI includes blueprint synthesis, topology visualization, RFC 7748 Curve25519 key derivation, systemd service unit generation, and automated subnet collision checks.

**Status:** Experimental configuration tooling. Its output and cryptographic implementation have not been independently security audited in this review. A passing audit is not proof that a network is secure or reachable; review generated settings and validate them in a disposable environment before deployment.

## Why Use This? (Plain English)

- **Automatic Full-Mesh Configs:** WireGuard is fast, but wiring every laptop, server, and homelab node to every other node by hand is tedious and error-prone. MeshGuard generates every peer's `.conf` file and Curve25519 keypair from one simple blueprint.
- **See & Audit Before You Deploy:** Visualize your mesh topology and run automated checks for overlapping subnets, bad CIDRs, and MTU misconfigurations before touching a live interface.
- **Zero Dependencies & Zero Cloud Coordinators:** Runs on plain Python 3.9+ standard library only—no `pip install`, no third-party control plane, and no external server holding your private keys.

## 30-Second Quickstart

Requires Python 3.9 or newer (standard library only, zero pip dependencies). From the repository root:

```sh
# 1. Inspect the CLI & verify the test suite
python3 -m meshguard --help
python3 -m unittest discover -s tests -v

# 2. Generate, visualize, render, and audit a 3-node full-mesh blueprint
python3 -m meshguard init --topology full_mesh --nodes 3 --output mesh.json
python3 -m meshguard visualize --config mesh.json
python3 -m meshguard generate --config mesh.json --output-dir ./output --interface wg0
python3 -m meshguard audit --dir ./output
```

Initialization generates keys and writes a blueprint; generated configuration may also contain private keys. Use disposable values while experimenting, restrict access to those files, and avoid committing or sharing them. Endpoint addresses in a starter blueprint must be reviewed and replaced for the intended network. `keygen`, `export-systemd`, and other options are described by `python3 -m meshguard --help` and the subcommand help.

The configuration generator does not replace WireGuard installation, firewall setup, routing review, or real connectivity testing.

## Live Execution Proof (Real Run)

Verbatim terminal capture of initializing a 3-node full-mesh blueprint, visualizing its topology and cryptokey routing matrix, generating per-node `wg0.conf` files, and passing the automated audit:

![Real live terminal run of wireguard-mesh-configurator](assets/live-run-screenshot.png)

## Visual Walkthrough & Execution Previews

### 1. WireGuard Mesh Topology & Cryptokey Routing Visualizer
![Topology Visualizer](docs/assets/meshguard_topology_visualization.svg)

### 2. Subnet Collision & MTU Hardening Audit
![Collision and Hardening Audit](docs/assets/meshguard_collision_audit.svg)

## Tests & CI Verification

The repository includes a comprehensive unit test suite in [tests/](tests/):

```sh
python3 -m unittest discover -s tests -v
```

All 22 test cases pass across Python 3.9 through 3.13 on Ubuntu and macOS in GitHub Actions CI (`.github/workflows/ci.yml`).

## Engineering Standards & Magi Bible 📖

All code, documentation, and operational protocols follow the open-source **Magi AI Engineering Standard**:
- **[MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md):** Contributor & autonomous agent operational rules, code of conduct, and verification criteria.
- **[MAGI_BIBLE.md](MAGI_BIBLE.md):** The Universal Magi Bible establishing Rule 16 commentary ($\ge 25\%$), visual walkthrough previews, fail-closed boundaries, and standard library reliance.

## Project layout

[CLI source](meshguard/cli.py) · [Package metadata](pyproject.toml) · [Tests](tests/) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Issues](https://github.com/Ethan-da-Tech-Wizard/wireguard-mesh-configurator/issues)

## License

Project code is distributed under the [MIT License](LICENSE). WireGuard and any other external tools retain their own licenses.
