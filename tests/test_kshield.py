#!/usr/bin/env python3
"""
Unit and integration test suite for kshield (Project Aegis-Kernel).
Evaluates sysctl generation, modprobe disarm syntax, cryptographic ledger
integrity, snapshot attestation, posture scoring, and seccomp profile validity.

Zero external dependencies: relies exclusively on Python standard library unittest.
"""

import io
import os
import sys
import ssl
import json
import shutil
import tempfile
import hashlib
import unittest
import asyncio
import contextlib
import subprocess
import concurrent.futures
from importlib.machinery import SourceFileLoader
from importlib.util import spec_from_loader, module_from_spec

# Dynamically import bin/kshield CLI core without requiring .py extension
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
KSHIELD_PATH = os.path.join(REPO_ROOT, "bin", "kshield")

loader = SourceFileLoader("kshield", KSHIELD_PATH)
spec = spec_from_loader("kshield", loader)
kshield = module_from_spec(spec)
loader.exec_module(kshield)
sys.modules["kshield"] = kshield

# Dynamically import daemon/kshield_nats.py first so all daemons share one module object
NATS_HELPER_PATH = os.path.join(REPO_ROOT, "daemon", "kshield_nats.py")
nats_loader = SourceFileLoader("kshield_nats", NATS_HELPER_PATH)
nats_spec = spec_from_loader("kshield_nats", nats_loader)
kshield_nats = module_from_spec(nats_spec)
nats_loader.exec_module(kshield_nats)
sys.modules["kshield_nats"] = kshield_nats

# Dynamically import daemon/kshield_soak_monitor.py
SOAK_PATH = os.path.join(REPO_ROOT, "daemon", "kshield_soak_monitor.py")
soak_loader = SourceFileLoader("kshield_soak_monitor", SOAK_PATH)
soak_spec = spec_from_loader("kshield_soak_monitor", soak_loader)
kshield_soak = module_from_spec(soak_spec)
soak_loader.exec_module(kshield_soak)

# Dynamically import daemon/kshield_publisher.py
PUBLISHER_PATH = os.path.join(REPO_ROOT, "daemon", "kshield_publisher.py")
pub_loader = SourceFileLoader("kshield_publisher", PUBLISHER_PATH)
pub_spec = spec_from_loader("kshield_publisher", pub_loader)
kshield_publisher = module_from_spec(pub_spec)
pub_loader.exec_module(kshield_publisher)

# Dynamically import daemon/kshield_witness.py
WITNESS_PATH = os.path.join(REPO_ROOT, "daemon", "kshield_witness.py")
wit_loader = SourceFileLoader("kshield_witness", WITNESS_PATH)
wit_spec = spec_from_loader("kshield_witness", wit_loader)
kshield_witness = module_from_spec(wit_spec)
wit_loader.exec_module(kshield_witness)


class TestSysctlConfiguration(unittest.TestCase):
    """Validates sysctl configuration generator across operational profiles."""

    def test_container_host_profile(self):
        """Verifies default container-host profile enforces baseline sysctls without disabling UserNS."""
        cfg = kshield.KShieldDisarm.generate_sysctl_config(profile="container-host")
        self.assertIn("UKDF / Aegis-Kernel: Automated Sysctl Defense Baseline", cfg)
        self.assertIn("kernel.unprivileged_bpf_disabled = 1", cfg)
        self.assertIn("kernel.kptr_restrict = 2", cfg)
        self.assertIn("kernel.dmesg_restrict = 1", cfg)
        self.assertIn("kernel.yama.ptrace_scope = 2", cfg)
        self.assertIn("kernel.kexec_load_disabled = 1", cfg)
        self.assertIn("vm.unprivileged_userfaultfd = 0", cfg)
        self.assertIn("fs.protected_symlinks = 1", cfg)
        self.assertIn("fs.protected_hardlinks = 1", cfg)
        self.assertIn("fs.protected_fifos = 2", cfg)
        self.assertIn("fs.protected_regular = 2", cfg)
        self.assertIn("kernel.perf_event_paranoid = 2", cfg)
        self.assertIn("net.mptcp.enabled = 0", cfg)
        # Verify user.max_user_namespaces is NOT disabled in container-host mode
        self.assertNotIn("user.max_user_namespaces", cfg)

    def test_strict_host_profile(self):
        """Verifies strict-host profile disables unprivileged user namespaces."""
        cfg = kshield.KShieldDisarm.generate_sysctl_config(profile="strict-host")
        self.assertIn("kernel.unprivileged_bpf_disabled = 1", cfg)
        self.assertIn("net.mptcp.enabled = 0", cfg)
        self.assertIn("user.max_user_namespaces = 0", cfg)
        self.assertIn("# Profile: strict-host", cfg)


class TestModprobeConfiguration(unittest.TestCase):
    """Validates modprobe disarm configuration generator."""

    def test_empty_module_list(self):
        """Verifies empty module list outputs header without install directives."""
        cfg = kshield.KShieldDisarm.generate_modprobe_config([])
        self.assertIn("UKDF / Aegis-Kernel: Automated Universal Modprobe Sealing Configuration", cfg)
        self.assertNotIn("install ", cfg)
        self.assertNotIn("blacklist ", cfg)

    def test_module_disarm_rules(self):
        """Verifies both install /bin/true and blacklist directives are generated."""
        modules = ["dccp", "cramfs", "firewire-core"]
        cfg = kshield.KShieldDisarm.generate_modprobe_config(modules)
        for mod in modules:
            self.assertIn(f"install {mod} /bin/true", cfg)
            self.assertIn(f"blacklist {mod}", cfg)


class TestPostureScoring(unittest.TestCase):
    """Validates posture calculation and scoring engine weighting."""

    def test_perfect_score_container_host(self):
        """Verifies container host with all sysctls active and zero unsealed modules receives high score."""
        sysctl_total = sum(v["weight"] for v in kshield.SYSCTL_TARGETS.values())
        sysctl_earned = sysctl_total
        mod_summary = {"active_risk_modules_in_ram": 0, "dormant_reachable_modules": 0}
        boundaries = {
            "container_runtime_present": True,
            "user_namespaces_enabled": True,
            "seccomp_supported": True,
            "active_lsms": ["bpf", "apparmor"],
            "read_only_root": True
        }

        score = kshield.KShieldAudit.compute_posture_score(
            sysctl_earned, sysctl_total, mod_summary, boundaries
        )
        self.assertGreaterEqual(score, 90)
        self.assertLessEqual(score, 100)

    def test_score_bounds_and_clamping(self):
        """Verifies posture score cannot exceed 100 or fall below 0."""
        score_high = kshield.KShieldAudit.compute_posture_score(
            sysctl_earned=1000,
            sysctl_total=10,
            mod_summary={"unsealed": 0, "sealed": 100, "dormant": 0},
            boundaries={"container_runtime": True, "user_namespaces": True, "lsm": ["SELinux"]}
        )
        self.assertEqual(score_high, 100)

        score_low = kshield.KShieldAudit.compute_posture_score(
            sysctl_earned=0,
            sysctl_total=100,
            mod_summary={"unsealed": 50, "sealed": 0, "dormant": 0},
            boundaries={"container_runtime": False, "user_namespaces": False, "lsm": []}
        )
        self.assertGreaterEqual(score_low, 0)


class TestLedgerIntegrity(unittest.TestCase):
    """Validates cryptographic ledger hash chaining and tamper detection."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="kshield_test_ledger_")
        self.vault_file = os.path.join(self.temp_dir, "test_ledger.jsonl")

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _generate_valid_ledger(self, record_count=10):
        records = []
        prev_hash = "0" * 64
        for idx in range(record_count):
            timestamp = 1727400000.0 + idx
            topic = "test.security.event"
            data = {"action": "probe", "index": idx, "status": "ok"}
            rec_hash = kshield.KShieldLedger.compute_hash(idx, timestamp, topic, data, prev_hash)
            record = {
                "index": idx,
                "timestamp": timestamp,
                "topic": topic,
                "data": data,
                "prev_hash": prev_hash,
                "hash": rec_hash
            }
            records.append(record)
            prev_hash = rec_hash

        with open(self.vault_file, "w", encoding="utf-8") as f:
            for rec in records:
                f.write(json.dumps(rec) + "\n")

    def test_valid_ledger_full_and_tail_verification(self):
        """Verifies unmodified ledger passes full sequential and fast-tail verification."""
        self._generate_valid_ledger(15)

        # Full sequential scan
        res_full = kshield.KShieldLedger.verify_local_vault(self.vault_file, full_scan=True)
        self.assertTrue(res_full["valid"])
        self.assertEqual(res_full["count"], 15)
        self.assertEqual(res_full["head_index"], 14)

        # Fast tail scan
        res_tail = kshield.KShieldLedger.verify_local_vault(self.vault_file, full_scan=False)
        self.assertTrue(res_tail["valid"])
        self.assertEqual(res_tail["head_index"], 14)

    def test_tampered_ledger_detection(self):
        """Verifies full scan flags corrupted record payloads and broken hash chains."""
        self._generate_valid_ledger(10)

        # Tamper with record #5 payload without updating hash
        with open(self.vault_file, "r", encoding="utf-8") as f:
            lines = f.readlines()

        tampered_rec = json.loads(lines[5])
        tampered_rec["data"]["action"] = "malicious_modification"
        lines[5] = json.dumps(tampered_rec) + "\n"

        with open(self.vault_file, "w", encoding="utf-8") as f:
            f.writelines(lines)

        res = kshield.KShieldLedger.verify_local_vault(self.vault_file, full_scan=True)
        self.assertFalse(res["valid"])
        self.assertIn("error", res)

    def test_append_record_lifecycle(self):
        """Verifies native append_record creates valid hash-chained entries from scratch."""
        test_vault = os.path.join(self.temp_dir, "native_appended.jsonl")

        r0 = kshield.KShieldLedger.append_record("system.boot", {"status": "start"}, path=test_vault)
        self.assertEqual(r0["index"], 0)
        self.assertEqual(r0["prev_hash"], "0" * 64)

        r1 = kshield.KShieldLedger.append_record("security.audit", {"score": 90}, path=test_vault)
        self.assertEqual(r1["index"], 1)
        self.assertEqual(r1["prev_hash"], r0["hash"])

        r2 = kshield.KShieldLedger.append_record("security.disarm", {"profile": "container-host"}, path=test_vault)
        self.assertEqual(r2["index"], 2)
        self.assertEqual(r2["prev_hash"], r1["hash"])

        res = kshield.KShieldLedger.verify_local_vault(test_vault, full_scan=True)
        self.assertTrue(res["valid"])
        self.assertEqual(res["count"], 3)
        self.assertEqual(res["head_index"], 2)
        self.assertEqual(res["head_hash"], r2["hash"])

    def test_concurrent_append_serialization(self):
        """Verifies POSIX file locking serializes parallel writes with zero index collisions or chain forks."""
        concurrent_vault = os.path.join(self.temp_dir, "concurrent_vault.jsonl")

        def _worker(worker_id):
            return kshield.KShieldLedger.append_record(
                f"event.worker.{worker_id}",
                {"worker": worker_id},
                path=concurrent_vault
            )

        # 16 concurrent write tasks across 8 worker threads
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            records = list(executor.map(_worker, range(16)))

        self.assertEqual(len(records), 16)
        indices = [r["index"] for r in records]
        # Verify strict uniqueness of indices (zero collisions)
        self.assertEqual(len(set(indices)), 16)
        self.assertEqual(set(indices), set(range(16)))

        # Verify cryptographic chain over entire concurrent vault
        res = kshield.KShieldLedger.verify_local_vault(concurrent_vault, full_scan=True)
        self.assertTrue(res["valid"])
        self.assertEqual(res["count"], 16)
        self.assertEqual(res["head_index"], 15)


class TestSnapshotAttestation(unittest.TestCase):
    """Validates transactional recovery snapshot creation and SHA-256 digest validation."""

    def setUp(self):
        self.temp_root = tempfile.mkdtemp(prefix="kshield_test_snap_")
        self.orig_snapshot_dir = kshield.SNAPSHOT_DIR
        kshield.SNAPSHOT_DIR = os.path.join(self.temp_root, "snapshots")
        os.makedirs(kshield.SNAPSHOT_DIR, exist_ok=True)

    def tearDown(self):
        kshield.SNAPSHOT_DIR = self.orig_snapshot_dir
        shutil.rmtree(self.temp_root, ignore_errors=True)

    def test_snapshot_attestation_metadata(self):
        """Verifies snapshot generation records SHA-256 digests in metadata."""
        snap_id = "test_snap_001"
        target_dir = kshield.KShieldDisarm.create_snapshot(snap_id)

        self.assertTrue(os.path.isdir(target_dir))
        meta_file = os.path.join(target_dir, "metadata.json")
        self.assertTrue(os.path.exists(meta_file))

        with open(meta_file, "r", encoding="utf-8") as f:
            meta = json.load(f)

        self.assertEqual(meta["snapshot_id"], snap_id)
        self.assertIn("file_digests", meta)
        self.assertIsInstance(meta["file_digests"], dict)

        # Verify recorded hashes match actual files
        for rel_path, expected_hash in meta["file_digests"].items():
            full_path = os.path.join(target_dir, rel_path)
            self.assertTrue(os.path.exists(full_path))
            with open(full_path, "rb") as f:
                actual_hash = hashlib.sha256(f.read()).hexdigest()
            self.assertEqual(expected_hash, actual_hash)


class TestSeccompProfileIntegrity(unittest.TestCase):
    """Validates Seccomp profile JSON syntax and security invariants."""

    def setUp(self):
        self.profile_path = os.path.join(REPO_ROOT, "profiles", "seccomp-kshield-default.json")

    def test_profile_exists_and_valid_json(self):
        """Verifies profile file exists and contains valid JSON."""
        self.assertTrue(os.path.isfile(self.profile_path))
        with open(self.profile_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.assertIsInstance(data, dict)

    def test_profile_structure(self):
        """Verifies targeted exploit gating structure, default allow, and blocked syscall rules."""
        with open(self.profile_path, "r", encoding="utf-8") as f:
            profile = json.load(f)

        # Verify defaultAction is SCMP_ACT_ALLOW (surgical deny-list architecture)
        self.assertEqual(profile.get("defaultAction"), "SCMP_ACT_ALLOW")

        # Verify multi-architecture support
        archs = profile.get("architectures", [])
        self.assertIn("SCMP_ARCH_X86_64", archs)
        self.assertIn("SCMP_ARCH_AARCH64", archs)

        # Extract blocked syscall names
        blocked_syscalls = set()
        for rule in profile.get("syscalls", []):
            if rule.get("action") == "SCMP_ACT_ERRNO":
                for name in rule.get("names", []):
                    blocked_syscalls.add(name)

        # Verify critical exploit primitives are blocked
        self.assertIn("io_uring_setup", blocked_syscalls)
        self.assertIn("io_uring_enter", blocked_syscalls)
        self.assertIn("io_uring_register", blocked_syscalls)
        self.assertIn("userfaultfd", blocked_syscalls)
        self.assertIn("kexec_load", blocked_syscalls)
        self.assertIn("reboot", blocked_syscalls)
        self.assertIn("socket", blocked_syscalls)

        # Verify socket syscall has rules for both AF_ALG (domain 38) and MPTCP (proto 262)
        socket_rules = [r for r in profile.get("syscalls", []) if "socket" in r.get("names", [])]
        self.assertGreaterEqual(len(socket_rules), 2)
        args_values = [arg["value"] for r in socket_rules for arg in r.get("args", [])]
        self.assertIn(38, args_values)
        self.assertIn(262, args_values)

        # Verify setsockopt blocks obsolete IPV6_ADDRFORM (level=41, optname=1) with ENOPROTOOPT (92)
        sockopt_rules = [r for r in profile.get("syscalls", []) if "setsockopt" in r.get("names", [])]
        self.assertGreaterEqual(len(sockopt_rules), 1)
        ipv6_af_match = any(
            r.get("errnoRet") == 92
            and any(a.get("index") == 1 and a.get("value") == 41 for a in r.get("args", []))
            and any(a.get("index") == 2 and a.get("value") == 1 for a in r.get("args", []))
            for r in sockopt_rules
        )
        self.assertTrue(ipv6_af_match, "Missing CVE-2026-143466 IPV6_ADDRFORM setsockopt seccomp rule")


class TestSandboxProbing(unittest.TestCase):
    """Validates non-destructive exploit primitive probing logic."""

    def test_mptcp_probe_included(self):
        """Verifies test_blocked_primitives probes MPTCP and IPV6_ADDRFORM and records valid statuses."""
        results = kshield.KShieldSandbox.test_blocked_primitives()
        self.assertIn("mptcp", results)
        self.assertIn(results["mptcp"], ("BLOCKED", "UNPROTECTED", "HOST_PERMITTED"))
        self.assertIn("ipv6_addrform", results)
        self.assertIn(results["ipv6_addrform"], ("BLOCKED", "UNSUPPORTED", "UNPROTECTED", "HOST_PERMITTED"))


class TestIpv6AddrformGuard(unittest.TestCase):
    """Validates CVE-2026-143466 BPF_CGROUP_SETSOCKOPT bytecode generator and behavioral oracle."""

    def test_universal_ebpf_bytecode_invariants(self):
        """Verifies exact 7-instruction BPF_CGROUP_SETSOCKOPT program layout."""
        import struct
        prog = kshield.KShieldCgroupGuard.build_ipv6_addrform_bpf_insns()
        self.assertEqual(len(prog), 7 * 8)
        insns = [struct.unpack_from("<BBhi", prog, i * 8) for i in range(7)]
        self.assertEqual(insns[0], (0xb7, 0x00, 0, 1))    # r0 = 1 (ALLOW)
        self.assertEqual(insns[1], (0x61, 0x12, 24, 0))   # r2 = *(u32 *)(r1 + 24) [level]
        self.assertEqual(insns[2], (0x55, 0x02, 3, 41))   # if r2 != IPPROTO_IPV6(41) goto exit
        self.assertEqual(insns[3], (0x61, 0x12, 28, 0))   # r2 = *(u32 *)(r1 + 28) [optname]
        self.assertEqual(insns[4], (0x55, 0x02, 1, 1))    # if r2 != IPV6_ADDRFORM(1) goto exit
        self.assertEqual(insns[5], (0xb7, 0x00, 0, 0))    # r0 = 0 (DENY -> EPERM)
        self.assertEqual(insns[6], (0x95, 0x00, 0, 0))    # exit

    def test_behavioral_probe_returns_structured_verdict(self):
        """Verifies non-destructive IPV6_ADDRFORM oracle preserves IPV6_V6ONLY control behavior."""
        res = kshield.KShieldCgroupGuard.probe_ipv6_addrform()
        self.assertEqual(res["cve"], "CVE-2026-143466")
        self.assertIn(res["status"], ("BLOCKED", "PATCHED_KERNEL", "VULNERABLE_ACTIVE", "IPV6_DISABLED"))
        if res["status"] != "IPV6_DISABLED":
            self.assertTrue(res["ipv6_v6only_ok"])

    def test_cli_guard_ipv6_addrform_parsing(self):
        """Verifies guard-ipv6-addrform subcommand flags parse cleanly."""
        parser = kshield.build_parser()
        args_default = parser.parse_args(["guard-ipv6-addrform", "--json"])
        self.assertEqual(args_default.command, "guard-ipv6-addrform")
        self.assertTrue(args_default.json)
        self.assertFalse(args_default.apply)
        self.assertFalse(args_default.retire)

        args_apply = parser.parse_args(["guard-ipv6-addrform", "--apply"])
        self.assertTrue(args_apply.apply)

        args_retire = parser.parse_args(["guard-ipv6-addrform", "--retire"])
        self.assertTrue(args_retire.retire)


class TestCliParsing(unittest.TestCase):
    """Validates CLI command and argument parsing logic."""

    def setUp(self):
        self.parser = kshield.build_parser()

    def test_status_command(self):
        """Verifies status command parsing."""
        args = self.parser.parse_args(["status"])
        self.assertEqual(args.command, "status")

    def test_disarm_command_defaults(self):
        """Verifies disarm command defaults to container-host profile and active ICMP checks."""
        args = self.parser.parse_args(["disarm"])
        self.assertEqual(args.command, "disarm")
        self.assertEqual(args.profile, "container-host")
        self.assertFalse(args.dry_run)
        self.assertFalse(args.no_icmp)

    def test_disarm_command_custom_flags(self):
        """Verifies disarm command honors strict-host profile, dry-run, and no-icmp flags."""
        args = self.parser.parse_args(["disarm", "--dry-run", "--profile", "strict-host", "--no-icmp"])
        self.assertEqual(args.command, "disarm")
        self.assertEqual(args.profile, "strict-host")
        self.assertTrue(args.dry_run)
        self.assertTrue(args.no_icmp)

    def test_verify_ledger_full_flag(self):
        """Verifies verify-ledger parses --full flag."""
        args = self.parser.parse_args(["verify-ledger", "--full"])
        self.assertEqual(args.command, "verify-ledger")
        self.assertTrue(args.full)

    def test_install_seccomp_source_flag(self):
        """Verifies install-seccomp parses custom --source path."""
        args = self.parser.parse_args(["install-seccomp", "--source", "/tmp/custom-profile.json"])
        self.assertEqual(args.command, "install-seccomp")
        self.assertEqual(args.source, "/tmp/custom-profile.json")

    def test_record_event_command(self):
        """Verifies record-event parses required topic and data flags."""
        args = self.parser.parse_args(["record-event", "--topic", "sec.alert", "--data", '{"level": "high"}'])
        self.assertEqual(args.command, "record-event")
        self.assertEqual(args.topic, "sec.alert")
        self.assertEqual(args.data, '{"level": "high"}')

    def test_verify_patch_command_defaults_and_flags(self):
        """Verifies verify-patch subcommand defaults and strict/immutable-root flags."""
        defaults = self.parser.parse_args(["verify-patch"])
        self.assertEqual(defaults.command, "verify-patch")
        self.assertFalse(defaults.expect_ro_root)
        self.assertFalse(defaults.strict)
        self.assertEqual(defaults.max_findings, 50)
        self.assertFalse(defaults.json)

        custom = self.parser.parse_args([
            "verify-patch", "--expect-ro-root", "--strict", "--max-findings", "25", "--json"
        ])
        self.assertTrue(custom.expect_ro_root)
        self.assertTrue(custom.strict)
        self.assertEqual(custom.max_findings, 25)
        self.assertTrue(custom.json)


class TestWatchdogNetwork(unittest.TestCase):
    """Validates watchdog Layer 4 link probes and DNS resolution fallbacks."""

    def test_socket_creation(self):
        """Verifies standard socket creation succeeds without restriction."""
        self.assertTrue(kshield.KShieldWatchdog.check_socket_creation())

    def test_dns_resolution_interface(self):
        """Verifies DNS check returns boolean and detailed status."""
        ok = kshield.KShieldWatchdog.check_dns_resolution(detailed=False)
        self.assertIsInstance(ok, bool)

        ok_det, status = kshield.KShieldWatchdog.check_dns_resolution(detailed=True)
        self.assertIsInstance(ok_det, bool)
        self.assertIsInstance(status, str)

    def test_gateway_reachability_no_icmp(self):
        """Verifies gateway reachability executes Layer 4 / routing table fallback when ICMP is disabled."""
        gw_ok = kshield.KShieldWatchdog.check_gateway_reachability(no_icmp=True)
        self.assertIsInstance(gw_ok, bool)


class TestPublisherBridge(unittest.TestCase):
    """Validates publisher daemon tail-seek efficiency, offset backpressure, and at-least-once semantics."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="kshield_pub_test_")
        self.vault_file = os.path.join(self.test_dir, "audit_chain.jsonl")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_sync_tail_empty_and_missing(self):
        """Verifies tail sync handles absent and empty ledger files gracefully."""
        pub = kshield_publisher.KShieldPublisher(vault_path=self.vault_file)
        pub._sync_tail_position()
        self.assertEqual(pub.file_pos, 0)
        self.assertEqual(pub.last_index, 0)

        # Create empty file
        with open(self.vault_file, "w") as f:
            pass
        pub._sync_tail_position()
        self.assertEqual(pub.file_pos, 0)
        self.assertEqual(pub.last_index, 0)

    def test_sync_tail_bounded_window(self):
        """Verifies O(1) tail sync correctly determines head index and file offset without reading full ledger."""
        for i in range(5):
            kshield.KShieldLedger.append_record("sys.event", {"seq": i}, path=self.vault_file)

        file_size = os.path.getsize(self.vault_file)
        pub = kshield_publisher.KShieldPublisher(vault_path=self.vault_file)
        pub._sync_tail_position()

        self.assertEqual(pub.file_pos, file_size)
        self.assertEqual(pub.last_index, 4)
        self.assertEqual(len(pub.last_hash), 64)

    def test_backpressure_on_disconnected_nats(self):
        """Verifies publisher halts offset progression when NATS transport is absent or severed."""
        kshield.KShieldLedger.append_record("sys.event", {"data": "test"}, path=self.vault_file)
        pub = kshield_publisher.KShieldPublisher(vault_path=self.vault_file)
        pub.file_pos = 0
        pub.nc = None
        pub.running = True

        async def run_one_cycle():
            task = asyncio.create_task(pub.tail_ledger_loop())
            await asyncio.sleep(0.05)
            pub.running = False
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

        asyncio.run(run_one_cycle())
        # Offset must NOT advance when disconnected
        self.assertEqual(pub.file_pos, 0)
        self.assertEqual(pub.total_published, 0)

    def test_publish_success_and_backpressure_retry(self):
        """Verifies successful publishing advances offset, while publish failures hold offset for retry."""
        kshield.KShieldLedger.append_record("sys.event", {"item": 1}, path=self.vault_file)
        kshield.KShieldLedger.append_record("sys.event", {"item": 2}, path=self.vault_file)

        pub = kshield_publisher.KShieldPublisher(vault_path=self.vault_file)
        pub.file_pos = 0
        pub.running = True

        published_messages = []

        class MockNcSuccess:
            is_connected = True
            async def publish(self, topic, payload):
                published_messages.append((topic, payload))

        pub.nc = MockNcSuccess()

        async def run_publisher():
            task = asyncio.create_task(pub.tail_ledger_loop())
            await asyncio.sleep(0.05)
            pub.running = False
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

        asyncio.run(run_publisher())
        self.assertEqual(len(published_messages), 2)
        self.assertEqual(pub.total_published, 2)
        self.assertEqual(pub.file_pos, os.path.getsize(self.vault_file))

        # Now append a third record and simulate a publish failure
        kshield.KShieldLedger.append_record("sys.event", {"item": 3}, path=self.vault_file)
        saved_pos = pub.file_pos

        class MockNcFail:
            is_connected = True
            async def publish(self, topic, payload):
                raise ConnectionResetError("Simulated transport drop")

        pub.nc = MockNcFail()
        pub.running = True

        asyncio.run(run_publisher())
        # Offset must NOT advance past the failed third record
        self.assertEqual(pub.file_pos, saved_pos)
        self.assertEqual(pub.total_published, 2)


class TestWitnessNotary(unittest.TestCase):
    """Validates witness notary O(1) tail baseline loading, reorder window, hash continuity, and epoch reset detection."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="kshield_wit_test_")
        self.witness_file = os.path.join(self.test_dir, "audit_chain_witness.jsonl")
        self.status_file = os.path.join(self.test_dir, "witness_status.json")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    @staticmethod
    def _make_block(index: int, prev_hash: str, topic: str = "sys.audit", data: dict = None) -> dict:
        if data is None:
            data = {"seq": index}
        ts = 1727400000.0 + index
        blk_hash = kshield_witness.KShieldWitness.compute_hash(index, ts, topic, data, prev_hash)
        return {
            "index": index,
            "timestamp": ts,
            "topic": topic,
            "data": data,
            "prev_hash": prev_hash,
            "hash": blk_hash,
        }

    def test_o1_tail_seek_baseline_initialization(self):
        """Verifies O(1) reverse tail seek loads head index and hash accurately from existing ledger."""
        prev_hash = kshield_witness.GENESIS_PREV_HASH
        with open(self.witness_file, "w", encoding="utf-8") as f:
            for i in range(25):
                blk = self._make_block(i, prev_hash)
                f.write(json.dumps(blk) + "\n")
                prev_hash = blk["hash"]

        witness = kshield_witness.KShieldWitness(ledger_path=self.witness_file, status_path=self.status_file)
        self.assertEqual(witness.last_index, 24)
        self.assertEqual(witness.last_hash, prev_hash)

    def test_sequential_and_out_of_order_block_commit(self):
        """Verifies 0-indexed genesis ingestion and out-of-order reorder buffer draining."""
        witness = kshield_witness.KShieldWitness(ledger_path=self.witness_file, status_path=self.status_file)
        b0 = self._make_block(0, kshield_witness.GENESIS_PREV_HASH)
        b1 = self._make_block(1, b0["hash"])
        b2 = self._make_block(2, b1["hash"])

        async def run_flow():
            # Process Genesis #0
            ok0 = await witness.process_block(b0)
            self.assertTrue(ok0)
            self.assertEqual(witness.last_index, 0)
            # Duplicate #0 is idempotently ignored
            ok0_dup = await witness.process_block(b0)
            self.assertTrue(ok0_dup)
            # Out-of-order #2 arrives before #1 -> buffered
            ok2_early = await witness.process_block(b2)
            self.assertFalse(ok2_early)
            self.assertIn(2, witness.reorder_buffer)
            # Arrival of #1 commits #1 and automatically drains #2
            ok1 = await witness.process_block(b1)
            self.assertTrue(ok1)
            self.assertEqual(witness.last_index, 2)
            self.assertEqual(witness.last_hash, b2["hash"])
            self.assertEqual(len(witness.reorder_buffer), 0)

        asyncio.run(run_flow())

    def test_epoch_rotation_truncation_detection(self):
        """Verifies cross-epoch primary reset (idx << last_index - REORDER_WINDOW_MAX) triggers EPOCH_ROTATION_DETECTED."""
        witness = kshield_witness.KShieldWitness(ledger_path=self.witness_file, status_path=self.status_file)
        witness.last_index = 5000
        witness.last_hash = "a" * 64

        alerts = []

        class MockNc:
            async def publish(self, topic, payload):
                alerts.append((topic, json.loads(payload.decode("utf-8"))))

        witness.nc = MockNc()
        new_genesis = self._make_block(0, kshield_witness.GENESIS_PREV_HASH)

        res = asyncio.run(witness.process_block(new_genesis))
        self.assertFalse(res)
        self.assertTrue(witness.desynchronized)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][1]["event_type"], "EPOCH_ROTATION_DETECTED")

        with open(self.status_file, "r", encoding="utf-8") as f:
            st = json.load(f)
        self.assertEqual(st["status"], "DESYNCHRONIZED")
        self.assertTrue(st["desynchronized"])

    def test_hash_divergence_and_tampering_mark_desynchronized(self):
        """Verifies hash chain divergence and payload tampering immediately persist DESYNCHRONIZED state."""
        witness = kshield_witness.KShieldWitness(ledger_path=self.witness_file, status_path=self.status_file)
        b0 = self._make_block(0, kshield_witness.GENESIS_PREV_HASH)
        asyncio.run(witness.process_block(b0))

        # 1. Hash chain broken on block #1
        bad_prev = self._make_block(1, "f" * 64)
        res_chain = asyncio.run(witness.process_block(bad_prev))
        self.assertFalse(res_chain)
        self.assertTrue(witness.desynchronized)
        with open(self.status_file, "r", encoding="utf-8") as f:
            self.assertEqual(json.load(f)["status"], "DESYNCHRONIZED")

        # Reset desynchronized flag and test payload tampering
        witness.desynchronized = False
        tampered = self._make_block(1, b0["hash"], data={"seq": 1})
        tampered["data"] = {"seq": 999}
        res_tamper = asyncio.run(witness.process_block(tampered))
        self.assertFalse(res_tamper)
        self.assertTrue(witness.desynchronized)
        with open(self.status_file, "r", encoding="utf-8") as f:
            self.assertEqual(json.load(f)["status"], "DESYNCHRONIZED")


class TestSoakMonitorFailClosed(unittest.TestCase):
    """Validates fail-closed dual-witness consensus gating against vacuous empty-hash equality."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="kshield_soak_test_")
        self.ts_file = os.path.join(self.test_dir, "soak_timeseries.jsonl")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _run_mocked_sample(self, vault_res, witness_res):
        orig_verify = kshield_soak.KShieldLedger.verify_local_vault
        orig_witness = kshield_soak.KShieldLedger.query_remote_witness
        orig_bench = kshield_soak.KShieldSandbox.benchmark_latency
        alerts = []
        mon = kshield_soak.KShieldSoakMonitor(timeseries_path=self.ts_file)
        mon._emit_divergence_alert = lambda s: alerts.append(s)
        try:
            kshield_soak.KShieldLedger.verify_local_vault = classmethod(lambda cls, *a, **kw: vault_res)
            kshield_soak.KShieldLedger.query_remote_witness = classmethod(lambda cls, *a, **kw: witness_res)
            kshield_soak.KShieldSandbox.benchmark_latency = staticmethod(lambda *a, **kw: 950.0)
            sample = mon.record_sample(benchmark_iterations=10)
        finally:
            kshield_soak.KShieldLedger.verify_local_vault = orig_verify
            kshield_soak.KShieldLedger.query_remote_witness = orig_witness
            kshield_soak.KShieldSandbox.benchmark_latency = orig_bench
        return sample, alerts, mon

    def test_dual_unreachable_fails_closed_unverified(self):
        """Verifies empty hashes and unreachable witness never produce vacuous ATTESTED consensus."""
        sample, alerts, _ = self._run_mocked_sample(
            {"valid": False, "error": "Vault missing"},
            {"status": "UNREACHABLE", "error": "SSH timeout"},
        )
        self.assertFalse(sample["primary"]["valid"])
        self.assertFalse(sample["consensus"]["attested"])
        self.assertFalse(sample["consensus"]["hash_match"])
        self.assertEqual(sample["consensus"]["status"], "UNVERIFIED")
        self.assertEqual(sample["consensus"]["index_drift"], -1)
        self.assertEqual(len(alerts), 1)

    def test_valid_matching_quorum_is_attested(self):
        """Verifies valid primary + healthy witness with identical non-empty hashes attests cleanly."""
        h = "a" * 64
        sample, alerts, _ = self._run_mocked_sample(
            {"valid": True, "head_index": 4200000, "head_hash": h, "count": 4200001},
            {"status": "HEALTHY", "head_index": 4200000, "head_hash": h, "dead_man_active": True},
        )
        self.assertTrue(sample["consensus"]["attested"])
        self.assertTrue(sample["consensus"]["hash_match"])
        self.assertEqual(sample["consensus"]["status"], "ATTESTED")
        self.assertEqual(sample["consensus"]["index_drift"], 0)
        self.assertEqual(len(alerts), 0)

    def test_same_index_hash_mismatch_is_divergent(self):
        """Verifies zero index drift with differing SHA-256 hashes triggers DIVERGENT alert."""
        sample, alerts, _ = self._run_mocked_sample(
            {"valid": True, "head_index": 100, "head_hash": "a" * 64, "count": 101},
            {"status": "HEALTHY", "head_index": 100, "head_hash": "b" * 64, "dead_man_active": True},
        )
        self.assertFalse(sample["consensus"]["attested"])
        self.assertFalse(sample["consensus"]["hash_match"])
        self.assertEqual(sample["consensus"]["status"], "DIVERGENT")
        self.assertEqual(len(alerts), 1)

    def test_report_excludes_legacy_vacuous_attested_rows(self):
        """Verifies generate_report discounts legacy invalid rows even if attested was recorded True."""
        h = "c" * 64
        rows = [
            {"timestamp": 1000.0, "iso_time": "2026-01-01T00:00:00Z",
             "primary": {"valid": True, "head_index": 10, "head_hash": h},
             "witness": {"status": "HEALTHY", "head_index": 10, "head_hash": h, "dead_man_active": True},
             "consensus": {"attested": True, "index_drift": 0, "hash_match": True},
             "syscall_latency_ns": 1000.0, "host_metrics": {}},
            {"timestamp": 1300.0, "iso_time": "2026-01-01T00:05:00Z",
             "primary": {"valid": False, "head_index": 0, "head_hash": ""},
             "witness": {"status": "UNREACHABLE", "head_index": 0, "head_hash": "", "dead_man_active": False},
             "consensus": {"attested": True, "index_drift": 0, "hash_match": True},
             "syscall_latency_ns": 1100.0, "host_metrics": {}},
        ]
        with open(self.ts_file, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
        mon = kshield_soak.KShieldSoakMonitor(timeseries_path=self.ts_file)
        rep = mon.generate_report()
        self.assertEqual(rep["consensus_uptime_pct"], 50.0)


class TestBenchmarkHarness(unittest.TestCase):
    """Verifies standalone benchmark harness assets and scripts exist and are structurally valid."""

    def setUp(self):
        self.repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.dockerfile = os.path.join(self.repo_root, "docker", "Dockerfile.benchmark")
        self.script = os.path.join(self.repo_root, "scripts", "reproduce-benchmark.sh")

    def test_dockerfile_benchmark_exists_and_valid(self):
        """Verifies Dockerfile.benchmark exists and configures verify-sandbox execution."""
        self.assertTrue(os.path.isfile(self.dockerfile), f"Missing {self.dockerfile}")
        with open(self.dockerfile, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("verify-sandbox", content)
        self.assertIn("seccomp-kshield-default.json", content)
        self.assertIn("ENTRYPOINT", content)

    def test_reproduce_benchmark_script_executable_and_valid(self):
        """Verifies reproduce-benchmark.sh exists, is executable, and contains seccomp flags."""
        self.assertTrue(os.path.isfile(self.script), f"Missing {self.script}")
        self.assertTrue(os.access(self.script, os.X_OK), f"{self.script} is not executable")
        with open(self.script, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("--security-opt", content)
        self.assertIn("seccomp-kshield-default.json", content)
        self.assertIn("verify-sandbox", content)


class TestKShieldNatsTls(unittest.TestCase):
    """Validates fail-closed NATS TLS 1.3 / mTLS transport helper, daemon wiring, and unit hygiene."""

    _ENV_KEYS = (
        "NATS_URL",
        "NATS_TLS_ENABLED",
        "NATS_TLS_CA",
        "NATS_TLS_CERT",
        "NATS_TLS_KEY",
        "NATS_TLS_SERVER_NAME",
    )

    def setUp(self):
        self._saved_env = {k: os.environ.get(k) for k in self._ENV_KEYS}
        for k in self._ENV_KEYS:
            os.environ.pop(k, None)

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_default_plaintext_without_tls_env(self):
        """Verifies clean environment preserves plaintext default without requiring TLS assets."""
        self.assertIsNone(kshield_nats.build_ssl_context())
        self.assertEqual(kshield_nats.resolve_servers(), ["nats://127.0.0.1:4222"])

    def test_resolve_servers_upgrades_scheme_when_tls_enabled(self):
        """Verifies comma-separated nats:// URLs upgrade cleanly to tls:// when TLS is active."""
        raw = "nats://10.0.0.1:4222, nats://10.0.0.2:4222, tls://10.0.0.3:4222"
        self.assertEqual(
            kshield_nats.resolve_servers(raw, tls_enabled=False),
            ["nats://10.0.0.1:4222", "nats://10.0.0.2:4222", "tls://10.0.0.3:4222"],
        )
        self.assertEqual(
            kshield_nats.resolve_servers(raw, tls_enabled=True),
            ["tls://10.0.0.1:4222", "tls://10.0.0.2:4222", "tls://10.0.0.3:4222"],
        )

    def test_fail_closed_missing_ca_or_nonexistent_path(self):
        """Verifies TLS fails closed when required without CA or with an unreadable CA path."""
        with self.assertRaises(kshield_nats.KShieldNatsTlsError):
            kshield_nats.build_ssl_context(require_tls=True)

        os.environ["NATS_TLS_ENABLED"] = "true"
        with self.assertRaises(kshield_nats.KShieldNatsTlsError):
            kshield_nats.build_ssl_context()

        os.environ.pop("NATS_TLS_ENABLED", None)
        with self.assertRaises(kshield_nats.KShieldNatsTlsError):
            kshield_nats.build_ssl_context(ca_file="/nonexistent/kshield-ca.pem")

    def test_tls13_and_mtls_context_with_ephemeral_ecdsa_p384(self):
        """Verifies real SSLContext enforces TLSv1.3, CERT_REQUIRED, hostname check, and paired mTLS."""
        if not shutil.which("openssl"):
            self.skipTest("openssl binary not available")

        with tempfile.TemporaryDirectory(prefix="kshield_tls_test_") as tmpdir:
            key_path = os.path.join(tmpdir, "ca.key")
            cert_path = os.path.join(tmpdir, "ca.pem")
            bad_ca = os.path.join(tmpdir, "corrupt.pem")
            with open(bad_ca, "w", encoding="utf-8") as f:
                f.write("NOT A VALID PEM CERTIFICATE\n")

            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:secp384r1",
                    "-nodes", "-keyout", key_path, "-out", cert_path,
                    "-days", "1", "-subj", "/CN=kshield-test-ca",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            ctx = kshield_nats.build_ssl_context(ca_file=cert_path)
            self.assertIsInstance(ctx, ssl.SSLContext)
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx.check_hostname)

            mtls_ctx = kshield_nats.build_ssl_context(
                ca_file=cert_path, cert_file=cert_path, key_file=key_path
            )
            self.assertEqual(mtls_ctx.minimum_version, ssl.TLSVersion.TLSv1_3)

            with self.assertRaises(kshield_nats.KShieldNatsTlsError):
                kshield_nats.build_ssl_context(ca_file=cert_path, cert_file=cert_path)
            with self.assertRaises(kshield_nats.KShieldNatsTlsError):
                kshield_nats.build_ssl_context(ca_file=cert_path, key_file=key_path)
            with self.assertRaises(kshield_nats.KShieldNatsTlsError):
                kshield_nats.build_ssl_context(ca_file=bad_ca)

    def test_soak_monitor_alert_uses_direct_nats_helper_not_subprocess(self):
        """Verifies soak monitor publishes divergence alerts via kshield_nats without subprocess injection."""
        with open(SOAK_PATH, "r", encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("subprocess", src)
        self.assertIn("_publish_nats_json", src)

        captured = []
        orig_pub = kshield_soak._publish_nats_json

        async def fake_publish(topic, payload, **kwargs):
            captured.append((topic, payload, kwargs))

        with tempfile.TemporaryDirectory(prefix="kshield_soak_alert_") as tmpdir:
            mon = kshield_soak.KShieldSoakMonitor(timeseries_path=os.path.join(tmpdir, "soak.jsonl"))
            sample = {
                "timestamp": 1766300000.0,
                "consensus": {"index_drift": 12, "hash_match": False, "status": "DIVERGENT"},
            }
            try:
                kshield_soak._publish_nats_json = fake_publish
                os.environ["NATS_URL"] = "nats://10.20.30.40:4222"
                mon._emit_divergence_alert(sample)
            finally:
                kshield_soak._publish_nats_json = orig_pub

        self.assertEqual(len(captured), 1)
        topic, payload, kwargs = captured[0]
        self.assertEqual(topic, "kshield.security.alert")
        self.assertEqual(payload["event_type"], "CONSENSUS_DIVERGENCE")
        self.assertEqual(kwargs["servers"], "nats://10.20.30.40:4222")

    def test_installer_and_systemd_units_wire_tls_helper(self):
        """Verifies install.sh deploys kshield_nats.py and systemd units include TLS docs & hardening."""
        with open(os.path.join(REPO_ROOT, "install.sh"), "r", encoding="utf-8") as f:
            installer = f.read()
        self.assertIn("kshield_nats.py", installer)

        for unit in ("kshield-publisher.service", "kshield-witness.service", "kshield-soak.service"):
            with open(os.path.join(REPO_ROOT, "systemd", unit), "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn("NATS_TLS_ENABLED", content, f"{unit} missing NATS_TLS_ENABLED")
            self.assertIn("NATS_TLS_CA", content, f"{unit} missing NATS_TLS_CA")
            self.assertIn("ProtectSystem=strict", content, f"{unit} missing ProtectSystem=strict")
            self.assertIn("NoNewPrivileges=true", content, f"{unit} missing NoNewPrivileges=true")

        with open(os.path.join(REPO_ROOT, "systemd", "kshield-soak.timer"), "r", encoding="utf-8") as f:
            timer_content = f.read()
        self.assertIn("https://github.com/mc493/kshield", timer_content)


class TestPostPatchVerifier(unittest.TestCase):
    """Validates KShieldPatchVerifier (/proc/*/maps stale VMAs, superblock-vs-VFS ro seal, reboot flag)."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="kshield_verify_patch_")
        self.proc_root = os.path.join(self.tmpdir, "proc")
        os.makedirs(self.proc_root, exist_ok=True)
        self.mountinfo = os.path.join(self.tmpdir, "mountinfo")
        self.reboot_flag = os.path.join(self.tmpdir, "reboot-required")
        self.pkgs_flag = os.path.join(self.tmpdir, "reboot-required.pkgs")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _write_mountinfo(self, text: str):
        with open(self.mountinfo, "w", encoding="utf-8") as f:
            f.write(text)

    def _add_fake_pid(self, pid: int, comm: str, maps_lines: list):
        pdir = os.path.join(self.proc_root, str(pid))
        os.makedirs(pdir, exist_ok=True)
        with open(os.path.join(pdir, "comm"), "w", encoding="utf-8") as f:
            f.write(comm + "\n")
        with open(os.path.join(pdir, "maps"), "w", encoding="utf-8") as f:
            f.write("\n".join(maps_lines) + "\n")

    def test_mountinfo_sealed_ro_last_root_wins(self):
        """Verifies stacked initramfs rootfs + final ro NVMe superblock resolves as SEALED_RO."""
        self._write_mountinfo(
            "2 1 0:2 / / rw - rootfs rootfs rw\n"
            "29 2 259:2 / / ro,relatime shared:1 - ext4 /dev/nvme0n1p2 ro,errors=remount-ro\n"
        )
        res = kshield.KShieldPatchVerifier.verify_post_patch(
            expect_ro_root=True,
            proc_root=self.proc_root,
            mountinfo_path=self.mountinfo,
            reboot_flag=self.reboot_flag,
            pkgs_flag=self.pkgs_flag,
        )
        self.assertTrue(res["clean"])
        self.assertEqual(res["status"], "CLEAN")
        self.assertEqual(res["root_mount"]["status"], "SEALED_RO")
        self.assertTrue(res["root_mount"]["vfs_ro"])
        self.assertTrue(res["root_mount"]["superblock_ro"])
        self.assertEqual(res["root_mount"]["fs_type"], "ext4")

    def test_mountinfo_vfs_only_ro_drift_fails_closed(self):
        """Verifies VFS-only ro over a writable rw superblock is flagged as SUPERBLOCK_RW_DRIFT."""
        self._write_mountinfo(
            "29 1 259:2 / / ro,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro\n"
        )
        res = kshield.KShieldPatchVerifier.verify_post_patch(
            expect_ro_root=False,
            proc_root=self.proc_root,
            mountinfo_path=self.mountinfo,
            reboot_flag=self.reboot_flag,
            pkgs_flag=self.pkgs_flag,
        )
        self.assertFalse(res["clean"])
        self.assertEqual(res["status"], "SUPERBLOCK_RW_DRIFT")
        self.assertEqual(res["root_mount"]["status"], "VFS_ONLY_RO_DRIFT")
        self.assertTrue(res["root_mount"]["vfs_ro"])
        self.assertFalse(res["root_mount"]["superblock_ro"])

    def test_mountinfo_rw_respects_expect_ro_root_flag(self):
        """Verifies standard rw root passes unless --expect-ro-root is asserted."""
        self._write_mountinfo(
            "29 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro\n"
        )
        ok = kshield.KShieldPatchVerifier.verify_post_patch(
            expect_ro_root=False,
            proc_root=self.proc_root,
            mountinfo_path=self.mountinfo,
            reboot_flag=self.reboot_flag,
            pkgs_flag=self.pkgs_flag,
        )
        self.assertTrue(ok["clean"])
        self.assertEqual(ok["root_mount"]["status"], "READ_WRITE")

        strict_ro = kshield.KShieldPatchVerifier.verify_post_patch(
            expect_ro_root=True,
            proc_root=self.proc_root,
            mountinfo_path=self.mountinfo,
            reboot_flag=self.reboot_flag,
            pkgs_flag=self.pkgs_flag,
        )
        self.assertFalse(strict_ro["clean"])
        self.assertEqual(strict_ro["status"], "ROOT_NOT_SEALED_RO:READ_WRITE")

    def test_stale_deleted_vma_scanner_filters_benign_and_catches_security_inodes(self):
        """Verifies deleted .so, hwdb.bin, and immutable binaries are caught while memfd/shm/tmp/mesa are ignored."""
        self._write_mountinfo("29 1 8:2 / / rw,relatime - ext4 /dev/sda2 rw\n")
        self._add_fake_pid(101, "systemd-udevd", [
            "7f0001000000-7f0001010000 r--p 00000000 08:02 100 /etc/udev/hwdb.bin (deleted)",
            "7f0002000000-7f0002010000 r-xp 00001000 08:02 101 /usr/lib/x86_64-linux-gnu/libnss_sss.so.2 (deleted)",
            "7f0002010000-7f0002020000 rw-p 00011000 08:02 101 /usr/lib/x86_64-linux-gnu/libnss_sss.so.2 (deleted)",
        ])
        self._add_fake_pid(202, "sshd", [
            "55a000000000-55a000050000 r-xp 00000000 08:02 102 /usr/sbin/sshd (deleted)",
        ])
        self._add_fake_pid(303, "chromium", [
            "7f0003000000-7f0003010000 rw-s 00000000 00:01 103 /memfd:wayland-shm (deleted)",
            "7f0004000000-7f0004010000 rw-s 00000000 00:18 104 /dev/shm/.org.chromium.abc (deleted)",
            "7f0005000000-7f0005010000 r-xp 00000000 00:20 105 /tmp/ctypes_jit.so (deleted)",
            "7f0006000000-7f0006010000 rw-s 00000000 08:03 106 /var/cache/mesa_shader_cache/index (deleted)",
        ])

        res = kshield.KShieldPatchVerifier.verify_post_patch(
            expect_ro_root=False,
            proc_root=self.proc_root,
            mountinfo_path=self.mountinfo,
            reboot_flag=self.reboot_flag,
            pkgs_flag=self.pkgs_flag,
        )
        self.assertFalse(res["clean"])
        self.assertEqual(res["status"], "STALE_VMAS_DETECTED")
        vma = res["stale_vmas"]
        self.assertEqual(vma["stale_process_count"], 2)
        self.assertEqual(vma["stale_mapping_count"], 3)
        found_pids = {f["pid"] for f in vma["findings"]}
        self.assertEqual(found_pids, {101, 202})

    def test_reboot_required_flag_and_deduplicated_packages(self):
        """Verifies /var/run/reboot-required and deduplicated .pkgs trigger REBOOT_REQUIRED."""
        self._write_mountinfo("29 1 8:2 / / rw,relatime - ext4 /dev/sda2 rw\n")
        with open(self.reboot_flag, "w", encoding="utf-8") as f:
            f.write("*** System restart required ***\n")
        with open(self.pkgs_flag, "w", encoding="utf-8") as f:
            f.write("linux-image-7.0.0-56-generic\nlibc6\nlinux-image-7.0.0-56-generic\n")

        res = kshield.KShieldPatchVerifier.verify_post_patch(
            expect_ro_root=False,
            proc_root=self.proc_root,
            mountinfo_path=self.mountinfo,
            reboot_flag=self.reboot_flag,
            pkgs_flag=self.pkgs_flag,
        )
        self.assertFalse(res["clean"])
        self.assertEqual(res["status"], "REBOOT_REQUIRED")
        self.assertTrue(res["reboot"]["reboot_required"])
        self.assertEqual(res["reboot"]["packages"], ["linux-image-7.0.0-56-generic", "libc6"])

    def test_verify_patch_strict_exit_code(self):
        """Verifies cmd_verify_patch exits with code 2 when --strict is set on non-clean verdict."""
        orig = kshield.KShieldPatchVerifier.verify_post_patch
        fake_res = {
            "status": "STALE_VMAS_DETECTED",
            "clean": False,
            "reasons": ["STALE_VMAS_DETECTED"],
            "expect_ro_root": False,
            "root_mount": {"status": "READ_WRITE", "vfs_ro": False, "superblock_ro": False, "fs_type": "ext4"},
            "stale_vmas": {
                "stale_process_count": 1,
                "stale_mapping_count": 1,
                "permission_skipped_pids": 0,
                "truncated": False,
                "findings": [{"pid": 101, "comm": "sshd", "path": "/usr/sbin/sshd", "perms": "r-xp"}],
            },
            "reboot": {"reboot_required": False, "packages": [], "running_kernel": "7.0.0-test"},
        }
        args = kshield.build_parser().parse_args(["verify-patch", "--strict", "--json"])
        buf = io.StringIO()
        try:
            kshield.KShieldPatchVerifier.verify_post_patch = classmethod(lambda cls, **kw: fake_res)
            with contextlib.redirect_stdout(buf):
                with self.assertRaises(SystemExit) as ctx:
                    kshield.cmd_verify_patch(args)
            self.assertEqual(ctx.exception.code, 2)
            rendered = json.loads(buf.getvalue())
            self.assertEqual(rendered["status"], "STALE_VMAS_DETECTED")
            self.assertFalse(rendered["clean"])
        finally:
            kshield.KShieldPatchVerifier.verify_post_patch = orig


if __name__ == "__main__":
    unittest.main()

