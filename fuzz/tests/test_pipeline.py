#!/usr/bin/env python3
"""Offline unit & QEMU integration tests for the Asterinas fuzzing workflow.

Verifies:
  1. Phase 1 extracted 240+ Asterinas syscalls with 100% Rust source resolution.
  2. Phase 2/3 KernelGPT specs compiled via syz-sysgen and added `listmount`,
     `fchmodat2`, and `ioctl$aster_*` to `enabled_calls.json`.
  3. Phase 4 SyzGPT seed generator produced validated `.syz` seeds in `work/seeds/valid/`.
  4. Phase 6/7 panic detection, signature deduplication, and binary-search culprit
     isolation accurately detect and isolate an injected panic marker inside a real
     Asterinas QEMU batch!
"""
from __future__ import annotations

import json
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import paths  # noqa: E402
from runner import batch as batch_mod  # noqa: E402
from runner import qemu as qemu_mod  # noqa: E402
from triage import triage as triage_mod  # noqa: E402


class PipelineTests(unittest.TestCase):
    def test_01_extracted_syscalls_and_kernelgpt_merge(self) -> None:
        syscalls = json.loads((paths.WORK / "extract" / "syscalls.json").read_text())
        enabled = set(json.loads((paths.WORK / "extract" / "enabled_calls.json").read_text()))
        self.assertGreaterEqual(len(syscalls), 240)
        self.assertTrue(all(r["source"] is not None for r in syscalls))
        for expected in ("listmount", "fchmodat2", "access", "umask", "ioctl$aster_fionbio"):
            self.assertIn(expected, enabled, f"{expected} missing from enabled_calls.json")
        for forbidden in ("reboot", "pause", "exit", "exit_group", "rt_sigreturn"):
            self.assertNotIn(forbidden, enabled)

    def test_02_syzgpt_seeds_validated(self) -> None:
        summary = json.loads((paths.WORK / "seeds" / "summary.json").read_text())
        self.assertGreater(summary["valid_seeds"], 0)
        self.assertGreater(summary["syzgpt_valid"], 0)
        valid_files = list((paths.WORK / "seeds" / "valid").glob("*.syz"))
        self.assertGreaterEqual(len(valid_files), summary["syzgpt_valid"])

    def test_03_injected_panic_detection_and_isolation_in_qemu(self) -> None:
        """Boot Asterinas with 4 programs where p00002 emits a kernel-panic log frame
        and verify Phase 6 detects it and Phase 7 binary-search isolates `p00002`
        and deduplicates two occurrences of the same signature.
        """
        test_root = paths.WORK / "_test_panic_injection"
        if test_root.exists():
            shutil.rmtree(test_root)
        src_dir = test_root / "batch-inj" / "src"
        src_dir.mkdir(parents=True, exist_ok=True)

        benign_c = (
            "#include <unistd.h>\n"
            "int main(void) { (void)getpid(); return 0; }\n"
        )
        injected_c = (
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "int main(void) {\n"
            '  printf("Uncaught panic:\\n\\tsynthetic test panic payload 0xdeadbeef\\n\\tat kernel/core/src/syscall/test_inject.rs:42\\n");\n'
            "  fflush(stdout);\n"
            "  return 0;\n"
            "}\n"
        )
        for idx in range(4):
            name = f"p{idx:05d}"
            (src_dir / f"{name}.c").write_text(injected_c if idx == 2 else benign_c)

        bdir = test_root / "batch-inj"
        batch_mod.build_batch_from_c_dir(src_dir, bdir, prog_timeout=5, jobs=4)
        res = qemu_mod.run_batch(bdir, vm_timeout=45)
        self.assertEqual(res["verdict"], "panic")
        self.assertEqual(res["suspect_program"], "p00002")

        # Triage with binary-search isolation (forcing candidate list to all 4 programs)
        iso_prog, iso_res = triage_mod.isolate_culprit(
            bdir, ["p00000", "p00001", "p00002", "p00003"], test_root / "bisect"
        )
        self.assertEqual(iso_prog, "p00002")
        self.assertIsNotNone(iso_res)

        rep = triage_mod.triage_batches([bdir], test_root / "triage", verify_repro=True, minimize=False)
        self.assertEqual(rep["unique_findings"], 1)
        self.assertEqual(rep["findings"][0]["culprit_program"], "p00002")
        self.assertTrue(rep["findings"][0]["reproduced_standalone"])
        shutil.rmtree(test_root, ignore_errors=True)

    def test_04_preserve_panic_deadlock_and_prune_normal(self) -> None:
        """Verify only genuine kernel panics & unkillable kernel deadlocks are kept,
        while normal pass batches (including killable user-space blocking timeouts)
        are pruned, and default syz-aster-gen seeds vary across runs.
        """
        troot = paths.WORK / "_test_preserve"
        # 4) Signature deduplication ignores preceding ### call=... trace lines and mount prefixes.
        s1, _ = triage_mod.compute_signature({
            "kind": "panic",
            "snippet": "### call=7 errno=14\n[ 5.8] ERROR : Uncaught panic:\n\tCannot handle kernel CPU exception: GeneralProtectionFault(\n\tat /root/asterinas/ostd/src/arch/x86/trap/mod.rs:192\n",
        })
        s2, _ = triage_mod.compute_signature({
            "kind": "panic",
            "snippet": "@@AF START p00006\n### start\n[ 0.6] ERROR : Uncaught panic:\n\tCannot handle kernel CPU exception: GeneralProtectionFault(\n\tat /workspace/asterinas/ostd/src/arch/x86/trap/mod.rs:192\n",
        })
        self.assertEqual(s1, s2, "same kernel panic across host/container & call index must share one signature")
        shutil.rmtree(troot, ignore_errors=True)
        broot = troot / "batches"
        crashes = troot / "crashes"
        pres = troot / "preserved"

        # 1) User-space blocking timeout cleanly killed by SIGKILL -> NOT a kernel deadlock, must be pruned.
        b_user_block = broot / "b-user-block"
        (b_user_block / "src").mkdir(parents=True)
        (b_user_block / "run").mkdir(parents=True)
        (b_user_block / "src" / "p00000.syz").write_text("accept(0xffffffffffffffff, 0x0, 0x0)\n")
        (b_user_block / "run" / "run.json").write_text(json.dumps({
            "verdict": "pass", "panics": [], "unfinished": [],
            "programs": {"p00000": {"status": "timeout", "detail": "timeout ms=6000"}},
        }))

        # 2) Unkillable kernel deadlock (VM hung, PID 1 could not reap p00001) -> MUST be preserved.
        b_kern_deadlock = broot / "b-kern-deadlock"
        (b_kern_deadlock / "src").mkdir(parents=True)
        (b_kern_deadlock / "run").mkdir(parents=True)
        (b_kern_deadlock / "src" / "p00001.syz").write_text("futex(&(0x7f0000000000), 0x0, 0x0, 0x0, 0x0, 0x0)\n")
        (b_kern_deadlock / "src" / "p00001.c").write_text("int main(void){return 0;}\n")
        (b_kern_deadlock / "run" / "run.json").write_text(json.dumps({
            "verdict": "vm_hang", "panics": [], "unfinished": ["p00001"],
            "suspect_program": "p00001",
            "programs": {"p00001": {"status": "running", "detail": ""}},
        }))

        info = triage_mod.preserve_anomaly_tests(broot, crashes, pres, prune_normal_batches=True)
        self.assertFalse(b_user_block.exists(), "user-space blocking timeout batch should be pruned")
        self.assertTrue(b_kern_deadlock.exists(), "kernel deadlock batch must be kept")
        self.assertIn("b-kern-deadlock", info["kept_anomaly_batches"])
        self.assertEqual(len(list((pres / "seeds").glob("preserved_deadlock_*.syz"))), 1)

        # 3) Two unseeded batch generations must choose distinct random seeds.
        en = paths.WORK / "extract" / "enabled_calls.json"
        g1 = batch_mod.generate_batch(troot / "g1", enable_file=en, seeds_dir=None, count=2, seed=-1)
        g2 = batch_mod.generate_batch(troot / "g2", enable_file=en, seeds_dir=None, count=2, seed=-1)
        self.assertNotEqual(g1["generator"]["seed"], g2["generator"]["seed"])
        # 4) Signature deduplication ignores preceding ### call=... trace lines and mount prefixes.
        s1, _ = triage_mod.compute_signature({
            "kind": "panic",
            "snippet": "### call=7 errno=14\n[ 5.8] ERROR : Uncaught panic:\n\tCannot handle kernel CPU exception: GeneralProtectionFault(\n\tat /root/asterinas/ostd/src/arch/x86/trap/mod.rs:192\n",
        })
        s2, _ = triage_mod.compute_signature({
            "kind": "panic",
            "snippet": "@@AF START p00006\n### start\n[ 0.6] ERROR : Uncaught panic:\n\tCannot handle kernel CPU exception: GeneralProtectionFault(\n\tat /workspace/asterinas/ostd/src/arch/x86/trap/mod.rs:192\n",
        })
        self.assertEqual(s1, s2, "same kernel panic across host/container & call index must share one signature")
        shutil.rmtree(troot, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
