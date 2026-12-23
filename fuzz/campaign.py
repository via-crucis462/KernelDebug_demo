#!/usr/bin/env python3
"""End-to-end batch fuzzing campaign runner (Phases 5 -> 6 -> 7, with optional
closed-loop feedback rounds back into SyzGPT seed generation).
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import paths  # noqa: E402
from runner import batch as batch_mod  # noqa: E402
from runner import qemu as qemu_mod  # noqa: E402
from triage import triage as triage_mod  # noqa: E402


def load_simple_toml(path: Path) -> dict[str, dict]:
    """Tiny TOML reader for flat [section] key = value files (Python 3.10 compatible)."""
    data: dict[str, dict] = {}
    sec = ""
    if not path.exists():
        return data
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            data.setdefault(sec, {})
            continue
        if "=" in line:
            k, v = [x.strip() for x in line.split("=", 1)]
            if v.startswith('"') and v.endswith('"'):
                val: object = v[1:-1]
            elif v in ("true", "false"):
                val = v == "true"
            elif "." in v:
                val = float(v)
            else:
                val = int(v)
            data.setdefault(sec, {})[k] = val
    return data


def main() -> int:
    cfg = load_simple_toml(paths.ROOT / "fuzz" / "config.toml").get("fuzz", {})
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--batches", type=int, default=int(cfg.get("batches", 2)))
    ap.add_argument("--batch-size", type=int, default=int(cfg.get("batch_size", 16)))
    ap.add_argument("--len", type=int, default=int(cfg.get("calls_per_prog", 12)))
    ap.add_argument("--mutate", type=float, default=float(cfg.get("mutate_prob", 0.7)))
    ap.add_argument("--prog-timeout", type=int, default=int(cfg.get("prog_timeout_sec", 6)))
    ap.add_argument("--workers", type=int, default=int(cfg.get("vm_workers", 2)))
    ap.add_argument("--vm-timeout", type=int, default=int(cfg.get("vm_timeout_sec", 90)))
    ap.add_argument("--mem", default=str(cfg.get("vm_mem", "2G")))
    ap.add_argument("--smp", type=int, default=int(cfg.get("vm_smp", 2)))
    ap.add_argument("--seed", type=int, default=-1, help="PRNG base seed (-1: fresh OS random every run)")
    ap.add_argument("--prune-normal", action="store_true", help="keep only panic/deadlock batches & tests, delete previous pass-only batches")
    ap.add_argument("--tag", default=time.strftime("run-%Y%m%d-%H%M%S"))
    args = ap.parse_args()

    enable_file = paths.WORK / "extract" / "enabled_calls.json"
    seeds_dir = paths.WORK / "seeds" / "valid"
    batches_root = paths.WORK / "batches"
    batches_root.mkdir(parents=True, exist_ok=True)

    if args.prune_normal:
        pinfo = triage_mod.preserve_anomaly_tests(
            batches_root,
            paths.WORK / "triage" / "crashes",
            paths.WORK / "preserved",
            prune_normal_batches=True,
        )
        print(
            f"[preserve] kept_anomaly_batches={len(pinfo['kept_anomaly_batches'])} "
            f"preserved_seeds={pinfo['preserved_seeds']} "
            f"pruned_pass_batches={len(pinfo['pruned_normal_batches'])}"
        )

    base_seed = args.seed if args.seed >= 0 else secrets.randbits(31)
    print(f"[rng] batch generation base_seed={base_seed}")

    batch_dirs: list[Path] = []
    compile_jobs = max(2, (os.cpu_count() or 4) // max(1, args.batches))
    for i in range(args.batches):
        bdir = batches_root / f"{args.tag}-b{i:03d}"
        meta = batch_mod.generate_batch(
            bdir,
            enable_file=enable_file,
            seeds_dir=seeds_dir if seeds_dir.exists() else None,
            count=args.batch_size,
            calls_len=args.len,
            seed=base_seed + i,
            mutate_prob=args.mutate,
            prog_timeout=args.prog_timeout,
            jobs=compile_jobs,
        )
        print(
            f"[gen] {bdir.name}: compiled={len(meta['programs'])} "
            f"failed={len(meta['compile_failed'])}"
        )
        batch_dirs.append(bdir)

    t0 = time.monotonic()
    results = qemu_mod.run_batches_parallel(
        batch_dirs,
        workers=args.workers,
        vm_timeout=args.vm_timeout,
        mem=args.mem,
        smp=args.smp,
    )
    dt = round(time.monotonic() - t0, 2)
    for bdir, r in zip(batch_dirs, results):
        print(
            f"[vm]  {bdir.name}: verdict={r['verdict']} progs={len(r['programs'])} "
            f"panics={len(r['panics'])} elapsed={r['elapsed_sec']}s"
        )
    print(f"[vm]  wall-clock for {len(batch_dirs)} batch VMs (workers={args.workers}): {dt}s")

    all_ran = sorted(p for p in batches_root.iterdir() if (p / "run" / "run.json").exists())
    rep = triage_mod.triage_batches(all_ran, paths.WORK / "triage")
    # Archive any newly discovered panic / deadlock tests into work/preserved/
    # and prune normal pass-only batches when --prune-normal is active.
    triage_mod.preserve_anomaly_tests(
        batches_root,
        paths.WORK / "triage" / "crashes",
        paths.WORK / "preserved",
        prune_normal_batches=args.prune_normal,
    )
    print(
        f"[triage] progs={rep['programs_executed']} calls={rep['total_syscall_invocations']} "
        f"errno0_distinct={rep['distinct_syscalls_succeeded']} findings={rep['unique_findings']} "
        f"-> {paths.WORK / 'triage' / 'report.md'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
