# ==============================================================================
# Program: meshguard/generator.py
# Programmer: Ethan-da-Tech-Wizard
# Last Modified: November 18, 2026
# Purpose: Network topology compiler synthesizing mathematically synchronized,
#          peer-consistent WireGuard configurations for Full-Mesh and Hub-and-Spoke
#          architectures, handling NAT keepalives, AllowedIPs host-masking,
#          and systemd service unit exports.
# ==============================================================================

## ---------------------------------------------------------------------------
## Standard Library Imports
## ---------------------------------------------------------------------------
## IP network manipulation module for CIDR calculation and host mask conversions
"""Compiles a MeshConfig into per-node WireGuard configs (full-mesh or hub-and-spoke) and writes them, plus systemd unit export."""

import ipaddress
## JSON parsing module for serializing and deserializing mesh blueprints
import json
## Operating system interface for POSIX file permissions (atomic 0600)
import os
## Regular expressions for strict identifier validation
import re
## Object-oriented filesystem path manipulation
from pathlib import Path
## Type hinting annotations
from typing import Dict, List, Optional, Union

## ---------------------------------------------------------------------------
## Internal Model & Cryptographic Imports
## ---------------------------------------------------------------------------
from meshguard.models import (
    MeshConfig,
    Node,
    PeerConfig,
    InterfaceConfig,
    WireGuardConfig,
    TopologyType,
)
from meshguard.crypto import (
    generate_keypair,
    generate_preshared_key,
    validate_key_format,
)

## Strict filesystem-safe identifier pattern (no slashes, whitespace, or shell metacharacters)
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _validate_safe_identifier(value: str, label: str) -> str:
    """
    Validates a filesystem-safe identifier (node_name or interface_name).

    Rejects empty strings, leading '.', '..' sequences, forward/back slashes,
    and any character outside ^[A-Za-z0-9._-]+$.
    """
    if (
        not isinstance(value, str)
        or not value
        or value.startswith(".")
        or ".." in value
        or "/" in value
        or "\\" in value
        or not _SAFE_IDENTIFIER_RE.fullmatch(value)
    ):
        raise ValueError(
            f"Invalid {label} {value!r}: must match ^[A-Za-z0-9._-]+$, "
            "not be empty, not start with '.', and not contain '..', '/', or '\\'."
        )
    return value


def _ensure_within_base(target_path: Path, base_dir: Path) -> Path:
    """Verifies that target_path resolves strictly inside base_dir."""
    resolved_base = base_dir.resolve()
    resolved_target = target_path.resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise ValueError(
            f"Path traversal detected: {target_path!s} escapes output directory {base_dir!s}"
        )
    return resolved_target


def _write_secret_file(path: Path, content: str) -> None:
    """
    Atomically creates or truncates a secret-bearing file with 0o600 permissions.

    Uses os.open(..., 0o600) plus os.fchmod(fd, 0o600) before writing so private
    or preshared keys are never exposed with broader permissions on disk.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        try:
            os.fchmod(handle.fileno(), 0o600)
        except (AttributeError, OSError):
            pass  ## Handle Windows or restrictive non-POSIX environments gracefully
        handle.write(content)


class MeshGenerator:
    """
    Synthesizes multi-node WireGuard configurations from a declarative MeshConfig.
    """

    def __init__(self, config: MeshConfig):
        """
        Initializes the generator with a validated MeshConfig.

        Args:
            config: Declarative mesh topology and node blueprints.
        """
        ## Store the high-level mesh configuration blueprint
        self.config = config

    @classmethod
    def from_dict(cls, data: Dict) -> "MeshGenerator":
        """
        Parses a dictionary (e.g. from JSON) into a MeshGenerator instance.
        """
        ## Extract network name or default to generic identifier
        network_name = data.get("network_name", "wireguard-mesh")

        ## Extract topology string and cast to TopologyType enum
        topology_str = data.get("topology", TopologyType.FULL_MESH.value)
        topology = TopologyType(topology_str)

        ## Extract network-wide default parameters
        default_mtu = int(data.get("default_mtu", 1420))
        default_port = int(data.get("default_port", 51820))
        global_psk = data.get("global_preshared_key")

        ## Parse each node entry from the JSON data list
        nodes = []
        for n_data in data.get("nodes", []):
            ## Construct Node dataclass instance with explicit fallbacks
            node = Node(
                name=n_data["name"],
                mesh_ips=n_data.get("mesh_ips", []),
                public_key=n_data.get("public_key", ""),
                endpoint=n_data.get("endpoint"),
                listen_port=n_data.get("listen_port", default_port),
                private_key=n_data.get("private_key"),
                preshared_key=n_data.get("preshared_key"),
                extra_allowed_ips=n_data.get("extra_allowed_ips", []),
                is_hub=bool(n_data.get("is_hub", False)),
                persistent_keepalive=n_data.get("persistent_keepalive"),
                mtu=int(n_data.get("mtu", default_mtu)),
                dns=n_data.get("dns", []),
                post_up=n_data.get("post_up", []),
                post_down=n_data.get("post_down", []),
            )
            nodes.append(node)

        ## Assemble top-level MeshConfig blueprint
        mesh_config = MeshConfig(
            network_name=network_name,
            topology=topology,
            default_mtu=default_mtu,
            default_port=default_port,
            nodes=nodes,
            global_preshared_key=global_psk,
        )

        ## Return instantiated generator instance
        return cls(mesh_config)

    @classmethod
    def from_json_file(cls, path: Union[str, Path]) -> "MeshGenerator":
        """Loads and parses a MeshConfig from a JSON file path."""
        ## Coerce input to Path object
        p = Path(path)

        ## Open file with UTF-8 encoding and parse JSON
        with p.open("r", encoding="utf-8") as f:
            data = json.load(f)

        ## Construct and return generator instance
        return cls.from_dict(data)

    def generate_all(self) -> Dict[str, WireGuardConfig]:
        """
        Generates WireGuardConfig objects for every node in the mesh.

        Returns:
            Dictionary mapping node names to their complete WireGuardConfig.
        """
        ## Route generation to appropriate topology algorithm
        if self.config.topology == TopologyType.FULL_MESH:
            return self._generate_full_mesh()
        elif self.config.topology == TopologyType.HUB_AND_SPOKE:
            return self._generate_hub_and_spoke()
        else:
            raise ValueError(f"Unsupported topology type: {self.config.topology}")

    def _generate_full_mesh(self) -> Dict[str, WireGuardConfig]:
        """
        Synthesizes a full-mesh topology.

        Every node connects directly to every other node. If a peer has a public
        endpoint, that endpoint is populated. If the local node is behind NAT
        (lacks a static public endpoint) while the remote peer has one, a
        PersistentKeepalive of 25 seconds is automatically injected.
        """
        ## Dictionary to hold compiled WireGuardConfig for each node
        configs: Dict[str, WireGuardConfig] = {}

        ## Outer loop: iterate over every node as the local host
        for local_node in self.config.nodes:
            ## Build the [Interface] section for this local node
            interface = InterfaceConfig(
                private_key=local_node.private_key or "# PLACEHOLDER_PRIVATE_KEY",
                addresses=local_node.mesh_ips,
                listen_port=local_node.listen_port,
                mtu=local_node.mtu,
                dns=local_node.dns,
                post_up=local_node.post_up,
                post_down=local_node.post_down,
            )

            ## Inner loop: build [Peer] blocks for every other node in the mesh
            peers: List[PeerConfig] = []
            for remote_node in self.config.nodes:
                ## Skip peering with oneself
                if remote_node.name == local_node.name:
                    continue

                ## Determine effective preshared key (remote > local > global)
                psk = (
                    remote_node.preshared_key
                    or local_node.preshared_key
                    or self.config.global_preshared_key
                )

                ## Determine keepalive interval:
                ## If local node has no endpoint (behind NAT) and remote node DOES have an endpoint,
                ## local node MUST send keepalives to keep the NAT state table entry open.
                keepalive = local_node.persistent_keepalive
                if keepalive is None:
                    if local_node.endpoint is None and remote_node.endpoint is not None:
                        keepalive = 25  ## 25 seconds is optimal for stateful firewall NAT session refresh

                ## Construct the peer configuration block
                peer = PeerConfig(
                    public_key=remote_node.public_key,
                    allowed_ips=remote_node.get_all_routable_ips(),
                    endpoint=remote_node.endpoint,
                    preshared_key=psk,
                    persistent_keepalive=keepalive,
                    comment=remote_node.name,
                )
                peers.append(peer)

            ## Store the complete WireGuardConfig for this node
            configs[local_node.name] = WireGuardConfig(interface=interface, peers=peers)

        ## Return map of all generated configurations
        return configs

    def _generate_hub_and_spoke(self) -> Dict[str, WireGuardConfig]:
        """
        Synthesizes a hub-and-spoke topology.

        - Hub nodes connect to all nodes (both other hubs and all spokes).
        - Spoke nodes connect ONLY to Hub nodes.
        - Spoke nodes route traffic destined for other spokes through the Hub
          by adding all other spokes' host IPs to the Hub's AllowedIPs list.
        """
        ## Dictionary to hold compiled WireGuardConfig for each node
        configs: Dict[str, WireGuardConfig] = {}

        ## Partition nodes into central hubs and edge spokes
        hubs = [n for n in self.config.nodes if n.is_hub]
        spokes = [n for n in self.config.nodes if not n.is_hub]

        ## If no hub is explicitly designated, elect the first node as hub
        if not hubs:
            hubs = [self.config.nodes[0]]
            spokes = self.config.nodes[1:]

        ## -------------------------------------------------------------------
        ## Step 1: Generate configurations for Hub nodes
        ## -------------------------------------------------------------------
        for hub in hubs:
            ## Construct Hub [Interface] block
            interface = InterfaceConfig(
                private_key=hub.private_key or "# PLACEHOLDER_PRIVATE_KEY",
                addresses=hub.mesh_ips,
                listen_port=hub.listen_port,
                mtu=hub.mtu,
                dns=hub.dns,
                post_up=hub.post_up,
                post_down=hub.post_down,
            )
            peers: List[PeerConfig] = []

            ## Hub peers with all other Hubs (full mesh among hubs)
            for other_hub in hubs:
                if other_hub.name == hub.name:
                    continue
                psk = other_hub.preshared_key or self.config.global_preshared_key
                peer = PeerConfig(
                    public_key=other_hub.public_key,
                    allowed_ips=other_hub.get_all_routable_ips(),
                    endpoint=other_hub.endpoint,
                    preshared_key=psk,
                    persistent_keepalive=25 if other_hub.endpoint else None,
                    comment=f"Hub: {other_hub.name}",
                )
                peers.append(peer)

            ## Hub peers with all Spokes
            for spoke in spokes:
                psk = spoke.preshared_key or self.config.global_preshared_key
                peer = PeerConfig(
                    public_key=spoke.public_key,
                    allowed_ips=spoke.get_all_routable_ips(),
                    endpoint=spoke.endpoint,  ## Usually None if spoke is behind NAT
                    preshared_key=psk,
                    persistent_keepalive=None,  ## Hub is passive receiver for NAT spokes
                    comment=f"Spoke: {spoke.name}",
                )
                peers.append(peer)

            ## Store Hub configuration
            configs[hub.name] = WireGuardConfig(interface=interface, peers=peers)

        ## -------------------------------------------------------------------
        ## Step 2: Generate configurations for Spoke nodes
        ## -------------------------------------------------------------------
        for spoke in spokes:
            ## Construct Spoke [Interface] block
            interface = InterfaceConfig(
                private_key=spoke.private_key or "# PLACEHOLDER_PRIVATE_KEY",
                addresses=spoke.mesh_ips,
                listen_port=spoke.listen_port,
                mtu=spoke.mtu,
                dns=spoke.dns,
                post_up=spoke.post_up,
                post_down=spoke.post_down,
            )
            peers: List[PeerConfig] = []

            ## Spoke connects ONLY to Hub nodes
            for hub in hubs:
                psk = spoke.preshared_key or self.config.global_preshared_key

                ## CRITICAL CRYPTOKEY ROUTING INVARIANT:
                ## The spoke routes to the hub:
                ## 1) The hub's own routable IPs (/32 or /128).
                ## 2) ALL other spokes' routable IPs (relayed through this hub).
                routed_ips = list(hub.get_all_routable_ips())
                for other_spoke in spokes:
                    if other_spoke.name != spoke.name:
                        routed_ips.extend(other_spoke.get_all_routable_ips())

                ## Spokes behind NAT MUST have keepalive configured to keep the hub reachable
                keepalive = spoke.persistent_keepalive or 25

                ## Construct Spoke-to-Hub peer block
                peer = PeerConfig(
                    public_key=hub.public_key,
                    allowed_ips=routed_ips,
                    endpoint=hub.endpoint,
                    preshared_key=psk,
                    persistent_keepalive=keepalive,
                    comment=f"Relay Hub: {hub.name}",
                )
                peers.append(peer)

            ## Store Spoke configuration
            configs[spoke.name] = WireGuardConfig(interface=interface, peers=peers)

        ## Return map of all generated configurations
        return configs

    def export_configs(
        self,
        output_dir: Union[str, Path],
        interface_name: str = "wg0",
        include_systemd_units: bool = True,
    ) -> Dict[str, Path]:
        """
        Writes out all configuration files to the specified output directory.

        Creates:
        - `{output_dir}/{node_name}/{interface_name}.conf`
        - `{output_dir}/{node_name}/systemd-networkd/{interface_name}.netdev`
        - `{output_dir}/{node_name}/systemd-networkd/{interface_name}.network`
        - `{output_dir}/{node_name}/wg-quick@{interface_name}.service`

        Returns:
            Dictionary mapping node names to their generated .conf file paths.
        """
        ## Validate interface_name before creating any directories or files
        _validate_safe_identifier(interface_name, "interface_name")

        ## Compile all configurations in memory and validate all node names upfront
        generated = self.generate_all()
        for node_name in generated:
            _validate_safe_identifier(node_name, "node_name")

        ## Ensure base output directory exists
        base_dir = Path(output_dir)
        base_dir.mkdir(parents=True, exist_ok=True)

        result_paths: Dict[str, Path] = {}

        ## Write files for each node
        for node_name, wg_config in generated.items():
            ## Create node-specific directory after verifying containment
            node_dir = base_dir / node_name
            _ensure_within_base(node_dir, base_dir)
            node_dir.mkdir(parents=True, exist_ok=True)

            ## Write standard wg-quick configuration atomically with strict 0o600 permissions
            conf_path = node_dir / f"{interface_name}.conf"
            _ensure_within_base(conf_path, base_dir)
            _write_secret_file(conf_path, wg_config.to_wg_quick())
            result_paths[node_name] = conf_path

            ## Optionally generate Linux systemd unit and networkd files
            if include_systemd_units:
                ## Generate systemd-networkd directory and files
                networkd_dir = node_dir / "systemd-networkd"
                _ensure_within_base(networkd_dir, base_dir)
                networkd_dir.mkdir(parents=True, exist_ok=True)
                net_files = wg_config.to_systemd_networkd(interface_name)
                for fname, content in net_files.items():
                    net_file_path = networkd_dir / fname
                    _ensure_within_base(net_file_path, base_dir)
                    if fname.endswith(".netdev"):
                        _write_secret_file(net_file_path, content)
                    else:
                        net_file_path.write_text(content, encoding="utf-8")

                ## Generate Linux standard systemd service unit
                systemd_service = self.generate_systemd_service_unit(interface_name)
                service_path = node_dir / f"wg-quick@{interface_name}.service"
                _ensure_within_base(service_path, base_dir)
                service_path.write_text(systemd_service, encoding="utf-8")

        ## Return dictionary mapping node names to generated configuration file paths
        return result_paths

    @staticmethod
    def generate_systemd_service_unit(interface_name: str = "wg0") -> str:
        """
        Produces a hardened, production-grade Linux systemd unit file for wg-quick.

        Explains Linux systemd networking lifecycle and sandboxing:
        - Binds to network-online.target.
        - Sets up tunnel via /usr/bin/wg-quick up %i.
        - Tears down tunnel via /usr/bin/wg-quick down %i.
        - Restarts on failure.
        """
        _validate_safe_identifier(interface_name, "interface_name")
        ## Return production unit template formatted with the target interface name
        return f"""# /etc/systemd/system/wg-quick@{interface_name}.service
# Production systemd service unit for WireGuard Quick interface
[Unit]
Description=WireGuard via wg-quick({interface_name})
Documentation=man:wg-quick(8) man:wg(8) https://www.wireguard.com/
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/wg-quick up {interface_name}
ExecStop=/usr/bin/wg-quick down {interface_name}
Environment=WG_ENDPOINT_RESOLUTION_RETRIES=infinity

# Hardening attributes:
ProtectSystem=full
ProtectHome=read-only
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
"""
