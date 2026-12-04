# ==============================================================================
# Program: tests/test_meshguard.py
# Programmer: Ethan-da-Tech-Wizard
# Last Modified: November 18, 2026
# Purpose: Comprehensive unit and integration test suite verifying RFC 7748
#          Curve25519 cryptography, data models, full-mesh and hub-spoke synthesis,
#          cryptokey routing collision detection, MTU boundaries, visualizer
#          diagrams, and CLI commands.
# ==============================================================================

## ---------------------------------------------------------------------------
## Standard Library Imports
## ---------------------------------------------------------------------------
## Binary encoding utilities for base64 and hexadecimal conversions
"""Unit and integration tests for MeshGuard crypto, models, generation, auditing, visualization and CLI."""

import base64
import binascii
## In-memory string streams for capturing standard output in tests
import io
## JSON serialization for blueprint verification
import json
## Operating system interfaces for file permissions and cleanup
import os
## Object-oriented filesystem path manipulation
from pathlib import Path
## High-level file operations for directory removal
import shutil
## File permission bit masks for verifying strict POSIX modes (0o600)
import stat
## System-level parameters and exit handlers
import sys
## Temporary directory and file generation for isolated test environments
import tempfile
## Python standard unittesting framework
import unittest

## ---------------------------------------------------------------------------
## Internal Module Imports Under Test
## ---------------------------------------------------------------------------
from meshguard.crypto import (
    clamp_scalar,
    derive_public_key,
    generate_keypair,
    generate_preshared_key,
    generate_private_key,
    validate_key_format,
    x25519_scalar_mult,
)
from meshguard.models import (
    AuditFinding,
    AuditSeverity,
    InterfaceConfig,
    MeshConfig,
    Node,
    PeerConfig,
    TopologyType,
    WireGuardConfig,
)
from meshguard.generator import MeshGenerator
from meshguard.auditor import MeshAuditor
from meshguard.visualizer import MeshVisualizer
from meshguard.cli import main


class TestCrypto(unittest.TestCase):
    """Verifies RFC 7748 Curve25519 and WireGuard key handling."""

    def test_bit_clamping(self):
        """Checks RFC 7748 bit clamping rules (clearing bits 0,1,2,255 and setting bit 254)."""
        ## Create a 32-byte test buffer filled with all 1s (0xFF)
        raw = bytearray([0xFF] * 32)
        clamped = clamp_scalar(bytes(raw))

        ## Byte 0 must have lowest 3 bits cleared: 0xFF & 0xF8 = 0xF8 (248)
        self.assertEqual(clamped[0], 0xF8)

        ## Byte 31 must have bit 255 cleared and bit 254 set:
        ## 0xFF & 127 = 0x7F (01111111); 0x7F | 64 = 0x7F (127)
        self.assertEqual(clamped[31], 127)

        ## Test second edge case: 32-byte buffer of all zeros
        zero_raw = bytearray([0x00] * 32)
        zero_clamped = clamp_scalar(bytes(zero_raw))
        ## Byte 0 remains 0
        self.assertEqual(zero_clamped[0], 0x00)
        ## Byte 31 has bit 254 set (0 | 64 = 64)
        self.assertEqual(zero_clamped[31], 64)

    def test_rfc7748_alice_vector(self):
        """Verifies scalar multiplication against RFC 7748 Section 6.1 Alice test vector."""
        ## RFC 7748 Section 6.1 official test scalar for Alice
        alice_priv_hex = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        ## Decode hex string to bytes and clamp
        alice_priv_bytes = clamp_scalar(binascii.unhexlify(alice_priv_hex))
        ## Compute scalar multiplication Q = scalar * G (where base point u = 9)
        alice_pub = x25519_scalar_mult(alice_priv_bytes, 9)

        ## Official RFC 7748 expected public key for Alice
        expected_pub_hex = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        ## Assert exact match with RFC test vector
        self.assertEqual(binascii.hexlify(alice_pub).decode(), expected_pub_hex)

    def test_keypair_generation_and_derivation(self):
        """Ensures generated keys are valid and public key is deterministically derivable."""
        ## Generate synchronized keypair
        priv, pub = generate_keypair()

        ## Validate Base64 formatting of private key
        valid_priv, msg_priv = validate_key_format(priv)
        self.assertTrue(valid_priv, msg_priv)

        ## Validate Base64 formatting of public key
        valid_pub, msg_pub = validate_key_format(pub)
        self.assertTrue(valid_pub, msg_pub)

        ## Derive public key from private key independently and assert mathematical identity
        derived = derive_public_key(priv)
        self.assertEqual(derived, pub)

    def test_preshared_key(self):
        """Verifies PSK generation and format."""
        ## Generate symmetric preshared key
        psk = generate_preshared_key()
        ## Validate that PSK conforms to 32-byte Base64 format
        valid, msg = validate_key_format(psk)
        self.assertTrue(valid, msg)

    def test_validate_key_format_invalid_inputs(self):
        """Tests rejection of malformed keys."""
        ## Reject non-string data types
        valid, _ = validate_key_format(12345)  # type: ignore
        self.assertFalse(valid)

        ## Reject strings not matching 44 character length
        valid, _ = validate_key_format("too-short=")
        self.assertFalse(valid)

        ## Reject strings with invalid characters outside Base64 charset
        valid, _ = validate_key_format("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA*")
        self.assertFalse(valid)

        ## Reject all-zero dummy placeholder keys
        zero_key = base64.b64encode(b"\x00" * 32).decode()
        valid, msg = validate_key_format(zero_key)
        self.assertFalse(valid)
        self.assertIn("placeholder", msg)

        ## Reject repetitive 'AAA...' dummy strings
        dummy_key = "A" * 43 + "="
        valid, msg = validate_key_format(dummy_key)
        self.assertFalse(valid)


class TestModels(unittest.TestCase):
    """Verifies WireGuard dataclasses and serialization."""

    def test_wg_quick_block_serialization(self):
        """Tests serialization to wg-quick format."""
        ## Define sample interface configuration
        iface = InterfaceConfig(
            private_key="a" * 43 + "=",
            addresses=["10.100.0.1/24", "fd00:mesh::1/64"],
            listen_port=51820,
            mtu=1420,
            dns=["1.1.1.1"],
            post_up=["iptables -A FORWARD -i wg0 -j ACCEPT"],
        )
        ## Define sample peer configuration
        peer = PeerConfig(
            public_key="b" * 43 + "=",
            allowed_ips=["10.100.0.2/32"],
            endpoint="198.51.100.2:51820",
            persistent_keepalive=25,
            comment="peer-02",
        )
        ## Combine into top-level WireGuardConfig
        config = WireGuardConfig(interface=iface, peers=[peer])

        ## Serialize to wg-quick format text
        serialized = config.to_wg_quick()

        ## Verify [Interface] section directives
        self.assertIn("[Interface]", serialized)
        self.assertIn(f"PrivateKey = {iface.private_key}", serialized)
        self.assertIn("Address = 10.100.0.1/24", serialized)
        self.assertIn("ListenPort = 51820", serialized)
        self.assertIn("MTU = 1420", serialized)
        self.assertIn("DNS = 1.1.1.1", serialized)
        self.assertIn("PostUp = iptables -A FORWARD -i wg0 -j ACCEPT", serialized)

        ## Verify [Peer] section directives
        self.assertIn("[Peer]", serialized)
        self.assertIn(f"PublicKey = {peer.public_key}", serialized)
        self.assertIn("Endpoint = 198.51.100.2:51820", serialized)
        self.assertIn("AllowedIPs = 10.100.0.2/32", serialized)
        self.assertIn("PersistentKeepalive = 25", serialized)

    def test_systemd_networkd_generation(self):
        """Tests generation of systemd-networkd .netdev and .network files."""
        iface = InterfaceConfig(
            private_key="a" * 43 + "=",
            addresses=["10.100.0.1/24"],
            listen_port=51820,
            mtu=1420,
        )
        peer = PeerConfig(
            public_key="b" * 43 + "=",
            allowed_ips=["10.100.0.2/32"],
            endpoint="198.51.100.2:51820",
        )
        config = WireGuardConfig(interface=iface, peers=[peer])

        ## Generate systemd-networkd dictionary
        files = config.to_systemd_networkd("wg0")
        self.assertIn("wg0.netdev", files)
        self.assertIn("wg0.network", files)

        ## Verify virtual device settings in .netdev
        netdev = files["wg0.netdev"]
        self.assertIn("Kind=wireguard", netdev)
        self.assertIn("[WireGuardPeer]", netdev)

        ## Verify IP addressing in .network
        network = files["wg0.network"]
        self.assertIn("Address=10.100.0.1/24", network)
        self.assertIn("MTUBytes=1420", network)

    def test_node_routable_ips(self):
        """Verifies conversion of mesh subnet IPs to host /32 or /128 masks."""
        node = Node(
            name="gateway",
            mesh_ips=["10.100.0.1/24", "fd00:42::1/64"],
            public_key="k" * 43 + "=",
            extra_allowed_ips=["192.168.1.0/24"],
        )
        routable = node.get_all_routable_ips()

        ## IPv4 /24 subnet address must be converted to /32 host route for peer AllowedIPs
        self.assertIn("10.100.0.1/32", routable)
        ## IPv6 /64 prefix address must be converted to /128 host route
        self.assertIn("fd00:42::1/128", routable)
        ## Extra LAN subnet must be preserved verbatim
        self.assertIn("192.168.1.0/24", routable)


class TestGenerator(unittest.TestCase):
    """Verifies mesh generation algorithms."""

    def setUp(self):
        """Generate fresh keypairs before each test."""
        ## Pre-generate fresh keypairs for testing
        self.priv1, self.pub1 = generate_keypair()
        self.priv2, self.pub2 = generate_keypair()
        self.priv3, self.pub3 = generate_keypair()

    def test_full_mesh_generation(self):
        """Checks full-mesh pairwise peering across 3 nodes."""
        nodes = [
            Node(
                name="node-01",
                mesh_ips=["10.100.0.1/24"],
                public_key=self.pub1,
                private_key=self.priv1,
                endpoint="vpn1.example.com:51820",
            ),
            Node(
                name="node-02",
                mesh_ips=["10.100.0.2/24"],
                public_key=self.pub2,
                private_key=self.priv2,
                endpoint="vpn2.example.com:51820",
            ),
            Node(
                name="node-03",
                mesh_ips=["10.100.0.3/24"],
                public_key=self.pub3,
                private_key=self.priv3,
                endpoint=None,  ## Node 3 is behind NAT
            ),
        ]
        mesh = MeshConfig(network_name="test-mesh", topology=TopologyType.FULL_MESH, nodes=nodes)
        gen = MeshGenerator(mesh)
        configs = gen.generate_all()

        ## Must generate configs for all 3 nodes
        self.assertEqual(len(configs), 3)

        ## node-01 must have 2 peers (node-02 and node-03)
        conf1 = configs["node-01"]
        self.assertEqual(len(conf1.peers), 2)
        peer_keys = [p.public_key for p in conf1.peers]
        self.assertIn(self.pub2, peer_keys)
        self.assertIn(self.pub3, peer_keys)

        ## node-03 (behind NAT) connecting to node-01 (public endpoint) must have keepalive 25
        conf3 = configs["node-03"]
        peer_to_1 = [p for p in conf3.peers if p.public_key == self.pub1][0]
        self.assertEqual(peer_to_1.persistent_keepalive, 25)

    def test_hub_and_spoke_generation(self):
        """Checks hub-and-spoke routing where spoke traffic relays through hub."""
        nodes = [
            Node(
                name="hub",
                mesh_ips=["10.100.0.1/24"],
                public_key=self.pub1,
                private_key=self.priv1,
                endpoint="hub.example.com:51820",
                is_hub=True,
            ),
            Node(
                name="spoke-01",
                mesh_ips=["10.100.0.2/24"],
                public_key=self.pub2,
                private_key=self.priv2,
                is_hub=False,
            ),
            Node(
                name="spoke-02",
                mesh_ips=["10.100.0.3/24"],
                public_key=self.pub3,
                private_key=self.priv3,
                is_hub=False,
            ),
        ]
        mesh = MeshConfig(
            network_name="hub-mesh",
            topology=TopologyType.HUB_AND_SPOKE,
            nodes=nodes,
        )
        gen = MeshGenerator(mesh)
        configs = gen.generate_all()

        ## Hub connects to spoke-01 and spoke-02 (2 peers)
        hub_conf = configs["hub"]
        self.assertEqual(len(hub_conf.peers), 2)

        ## Spoke-01 connects ONLY to Hub (1 peer)
        spoke1_conf = configs["spoke-01"]
        self.assertEqual(len(spoke1_conf.peers), 1)
        hub_peer = spoke1_conf.peers[0]
        self.assertEqual(hub_peer.public_key, self.pub1)

        ## The hub peer on spoke-01 MUST include spoke-02's IP so it routes through hub!
        self.assertIn("10.100.0.1/32", hub_peer.allowed_ips)
        self.assertIn("10.100.0.3/32", hub_peer.allowed_ips)

    def test_export_configs(self):
        """Tests exporting configurations and systemd units to disk."""
        nodes = [
            Node(
                name="node-a",
                mesh_ips=["10.100.0.1/24"],
                public_key=self.pub1,
                private_key=self.priv1,
                endpoint="node-a.com:51820",
            ),
            Node(
                name="node-b",
                mesh_ips=["10.100.0.2/24"],
                public_key=self.pub2,
                private_key=self.priv2,
                endpoint="node-b.com:51820",
            ),
        ]
        mesh = MeshConfig(network_name="export-mesh", nodes=nodes)
        gen = MeshGenerator(mesh)

        ## Export into temporary directory
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = gen.export_configs(tmpdir, interface_name="wg0", include_systemd_units=True)
            self.assertEqual(len(paths), 2)
            self.assertTrue(paths["node-a"].exists())
            self.assertTrue(paths["node-b"].exists())

            ## Verify systemd service unit and networkd files were created
            node_a_dir = Path(tmpdir) / "node-a"
            self.assertTrue((node_a_dir / "wg-quick@wg0.service").exists())
            self.assertTrue((node_a_dir / "systemd-networkd" / "wg0.netdev").exists())
            self.assertTrue((node_a_dir / "systemd-networkd" / "wg0.network").exists())

    def test_export_secret_files_enforce_0o600_permissions(self):
        """Verifies exported .conf and .netdev files have exact 0o600 POSIX permissions."""
        nodes = [
            Node(
                name="node-sec",
                mesh_ips=["10.100.0.1/24"],
                public_key=self.pub1,
                private_key=self.priv1,
                endpoint="node-sec.example.com:51820",
            ),
        ]
        mesh = MeshConfig(network_name="perm-mesh", nodes=nodes)
        gen = MeshGenerator(mesh)

        with tempfile.TemporaryDirectory() as tmpdir:
            paths = gen.export_configs(tmpdir, interface_name="wg0", include_systemd_units=True)
            conf_path = paths["node-sec"]
            netdev_path = Path(tmpdir) / "node-sec" / "systemd-networkd" / "wg0.netdev"

            self.assertEqual(stat.S_IMODE(conf_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(netdev_path.stat().st_mode), 0o600)

            ## Pre-existing overly permissive files must also be tightened to 0o600 on re-export
            conf_path.chmod(0o644)
            netdev_path.chmod(0o644)
            gen.export_configs(tmpdir, interface_name="wg0", include_systemd_units=True)
            self.assertEqual(stat.S_IMODE(conf_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(netdev_path.stat().st_mode), 0o600)

    def test_export_rejects_path_traversal_node_name(self):
        """Verifies path traversal and unsafe node_name values raise ValueError."""
        bad_names = ["../escape", "..", ".hidden", "", "sub/dir", "sub\\dir", "a..b"]
        for bad_name in bad_names:
            with self.subTest(node_name=bad_name):
                nodes = [
                    Node(
                        name=bad_name,
                        mesh_ips=["10.100.0.1/24"],
                        public_key=self.pub1,
                        private_key=self.priv1,
                    ),
                ]
                mesh = MeshConfig(network_name="traversal-mesh", nodes=nodes)
                gen = MeshGenerator(mesh)
                with tempfile.TemporaryDirectory() as tmpdir:
                    with self.assertRaises(ValueError):
                        gen.export_configs(tmpdir, interface_name="wg0", include_systemd_units=True)

    def test_export_rejects_path_traversal_interface_name(self):
        """Verifies path traversal and unsafe interface_name values raise ValueError."""
        nodes = [
            Node(
                name="node-safe",
                mesh_ips=["10.100.0.1/24"],
                public_key=self.pub1,
                private_key=self.priv1,
            ),
        ]
        mesh = MeshConfig(network_name="traversal-mesh", nodes=nodes)
        gen = MeshGenerator(mesh)

        bad_interfaces = ["../../evil", "..", ".wg0", "", "wg/0", "wg\\0", "wg..0"]
        for bad_iface in bad_interfaces:
            with self.subTest(interface_name=bad_iface):
                with tempfile.TemporaryDirectory() as tmpdir:
                    with self.assertRaises(ValueError):
                        gen.export_configs(tmpdir, interface_name=bad_iface, include_systemd_units=True)
                with self.assertRaises(ValueError):
                    MeshGenerator.generate_systemd_service_unit(bad_iface)


class TestAuditor(unittest.TestCase):
    """Verifies audit checks, collision detection, and MTU verification."""

    def setUp(self):
        """Generate two fresh keypairs before each test."""
        self.priv1, self.pub1 = generate_keypair()
        self.priv2, self.pub2 = generate_keypair()

    def test_allowed_ips_collision_on_interface(self):
        """Detects overlapping AllowedIPs across peers on the same interface."""
        iface = InterfaceConfig(private_key=self.priv1, addresses=["10.100.0.1/24"])
        ## Peer 1 claims 10.0.0.0/24
        p1 = PeerConfig(public_key=self.pub1, allowed_ips=["10.0.0.0/24"])
        ## Peer 2 claims 10.0.0.5/32 (Subnet collision with Peer 1)
        p2 = PeerConfig(public_key=self.pub2, allowed_ips=["10.0.0.5/32"])

        config = WireGuardConfig(interface=iface, peers=[p1, p2])
        auditor = MeshAuditor()
        findings = auditor.audit_wireguard_config(config)

        ## Filter collision findings
        collisions = [f for f in findings if f.rule_id == "COLLISION-001"]
        self.assertEqual(len(collisions), 1)
        self.assertEqual(collisions[0].severity, AuditSeverity.CRITICAL)

    def test_duplicate_mesh_ip_allocation(self):
        """Detects duplicate IP allocation in declarative mesh blueprint."""
        nodes = [
            Node(name="box1", mesh_ips=["10.100.0.1/24"], public_key=self.pub1),
            Node(name="box2", mesh_ips=["10.100.0.1/24"], public_key=self.pub2),  ## Duplicate IP allocation!
        ]
        mesh = MeshConfig(network_name="collision-mesh", nodes=nodes)
        auditor = MeshAuditor()
        findings = auditor.audit_mesh_config(mesh)

        ## Assert duplicate IP error was caught
        dups = [f for f in findings if f.rule_id == "IP-001"]
        self.assertEqual(len(dups), 1)
        self.assertEqual(dups[0].severity, AuditSeverity.CRITICAL)

    def test_mtu_boundaries(self):
        """Verifies MTU < 1280 (ERROR) and MTU == 1500 (WARNING)."""
        auditor = MeshAuditor()

        ## Test MTU < 1280 (RFC 8200 IPv6 violation)
        auditor._audit_mtu(1200, "test-target")
        self.assertTrue(any(f.rule_id == "MTU-001" and f.severity == AuditSeverity.ERROR for f in auditor.findings))

        ## Test MTU == 1500 (High fragmentation warning)
        auditor.findings.clear()
        auditor._audit_mtu(1500, "test-target")
        self.assertTrue(any(f.rule_id == "MTU-002" and f.severity == AuditSeverity.WARNING for f in auditor.findings))

        ## Test MTU == 1420 (Optimal WireGuard standard)
        auditor.findings.clear()
        auditor._audit_mtu(1420, "test-target")
        self.assertEqual(len(auditor.findings), 0)

    def test_key_mismatch_detection(self):
        """Detects when declared public key does not match derived private key."""
        other_priv, other_pub = generate_keypair()
        nodes = [
            Node(
                name="mismatched-node",
                mesh_ips=["10.100.0.1/24"],
                private_key=self.priv1,
                public_key=other_pub,  ## Mismatched key pair!
            )
        ]
        mesh = MeshConfig(network_name="mismatch-mesh", nodes=nodes)
        auditor = MeshAuditor()
        findings = auditor.audit_mesh_config(mesh)

        ## Assert mismatch was flagged as CRITICAL
        mismatches = [f for f in findings if f.rule_id == "KEY-003"]
        self.assertEqual(len(mismatches), 1)
        self.assertEqual(mismatches[0].severity, AuditSeverity.CRITICAL)

    def test_parse_wg_conf(self):
        """Tests parsing raw configuration file string."""
        sample_conf = f"""
# WireGuard Test Conf
[Interface]
PrivateKey = {self.priv1}
Address = 10.100.0.1/24, fd00::1/64
ListenPort = 51820
MTU = 1420
PostUp = iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE

# Node: peer-server
[Peer]
PublicKey = {self.pub2}
AllowedIPs = 10.100.0.2/32, 192.168.50.0/24
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25
"""
        ## Parse configuration string
        config = MeshAuditor.parse_wg_conf(sample_conf)

        ## Verify [Interface] fields
        self.assertEqual(config.interface.private_key, self.priv1)
        self.assertEqual(len(config.interface.addresses), 2)
        self.assertEqual(config.interface.listen_port, 51820)
        self.assertEqual(config.interface.mtu, 1420)

        ## Verify [Peer] fields
        self.assertEqual(len(config.peers), 1)
        peer = config.peers[0]
        self.assertEqual(peer.public_key, self.pub2)
        self.assertEqual(len(peer.allowed_ips), 2)
        self.assertEqual(peer.endpoint, "203.0.113.10:51820")
        self.assertEqual(peer.persistent_keepalive, 25)
        self.assertEqual(peer.comment, "peer-server")

    def test_endpoint_and_port_auditing(self):
        """Checks validation of endpoints and UDP port numbers."""
        auditor = MeshAuditor()

        ## Endpoint missing port component
        auditor._audit_endpoint("vpn.example.com", "test-ep")
        self.assertTrue(any(f.rule_id == "EP-001" for f in auditor.findings))

        ## Endpoint with out-of-range port number (> 65535)
        auditor.findings.clear()
        auditor._audit_endpoint("vpn.example.com:70000", "test-ep")
        self.assertTrue(any(f.rule_id == "EP-004" for f in auditor.findings))

        ## Valid bracketed IPv6 endpoint
        auditor.findings.clear()
        auditor._audit_endpoint("[2001:db8::1]:51820", "test-ep")
        self.assertEqual(len(auditor.findings), 0)

    def test_file_permission_audit(self):
        """Detects insecure (group/world-readable) file permissions."""
        with tempfile.NamedTemporaryFile(suffix=".conf") as tf:
            path = Path(tf.name)
            ## Set world-readable permissions (0644)
            path.chmod(0o644)
            auditor = MeshAuditor()
            auditor._audit_file_permissions(path)
            self.assertTrue(any(f.rule_id == "SEC-001" and f.severity == AuditSeverity.CRITICAL for f in auditor.findings))

            ## Update to secure permissions (0600) and verify clean audit
            path.chmod(0o600)
            auditor.findings.clear()
            auditor._audit_file_permissions(path)
            self.assertEqual(len(auditor.findings), 0)


class TestVisualizer(unittest.TestCase):
    """Verifies ASCII rendering routines."""

    def test_render_all(self):
        """Checks visual output formatting without exceptions."""
        priv1, pub1 = generate_keypair()
        priv2, pub2 = generate_keypair()
        nodes = [
            Node(name="edge-01", mesh_ips=["10.100.0.1/24"], public_key=pub1, endpoint="1.1.1.1:51820", is_hub=True),
            Node(name="edge-02", mesh_ips=["10.100.0.2/24"], public_key=pub2, endpoint=None, is_hub=False),
        ]
        mesh = MeshConfig(network_name="vis-test", topology=TopologyType.HUB_AND_SPOKE, nodes=nodes)
        vis = MeshVisualizer(mesh)
        output = vis.render_all()

        ## Verify visual component sections are rendered
        self.assertIn("WIREGUARD MESH TOPOLOGY", output)
        self.assertIn("NODE INVENTORY", output)
        self.assertIn("CONNECTIVITY DIAGRAM", output)
        self.assertIn("ROUTING PATH MATRIX", output)
        self.assertIn("edge-01", output)
        self.assertIn("edge-02", output)


class TestCLI(unittest.TestCase):
    """Verifies CLI execution pathways."""

    def test_cli_init_and_generate_and_audit(self):
        """End-to-end integration test of init -> visualize -> generate -> audit."""
        with tempfile.TemporaryDirectory() as tmpdir:
            mesh_json = Path(tmpdir) / "mesh.json"
            out_dir = Path(tmpdir) / "configs"

            ## 1. Execute 'init' command
            rc_init = main(["init", "--output", str(mesh_json), "--nodes", "3"])
            self.assertEqual(rc_init, 0)
            self.assertTrue(mesh_json.exists())

            ## 2. Execute 'visualize' command
            rc_vis = main(["visualize", "--config", str(mesh_json)])
            self.assertEqual(rc_vis, 0)

            ## 3. Execute 'generate' command
            rc_gen = main(["generate", "--config", str(mesh_json), "--output-dir", str(out_dir)])
            self.assertEqual(rc_gen, 0)
            self.assertTrue((out_dir / "node-01" / "wg0.conf").exists())

            ## 4. Execute 'audit' command on generated directory
            rc_audit = main(["audit", "--dir", str(out_dir)])
            self.assertEqual(rc_audit, 0)

    def test_cli_keygen(self):
        """Verifies CLI keygen commands."""
        ## Test standard keypair generation
        rc_key = main(["keygen"])
        self.assertEqual(rc_key, 0)

        ## Test symmetric PSK generation
        rc_psk = main(["keygen", "--psk"])
        self.assertEqual(rc_psk, 0)

        ## Test public key derivation from private key
        priv, pub = generate_keypair()
        rc_derive = main(["keygen", "--derive-public", priv])
        self.assertEqual(rc_derive, 0)

    def test_cli_export_systemd(self):
        """Verifies CLI export-systemd command."""
        rc_sysd = main(["export-systemd", "--interface", "wg0"])
        self.assertEqual(rc_sysd, 0)


if __name__ == "__main__":
    ## Run all unit tests with default test runner
    unittest.main()
