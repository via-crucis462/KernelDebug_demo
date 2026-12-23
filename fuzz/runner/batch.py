#!/usr/bin/env python3
"""Phase 5: generate a batch of syzkaller programs, compile static C binaries,
and pack them with our PID-1 init into an uncompressed cpio initramfs.

Batch layout under <out>/batch-<id>/:
  src/p00000.syz, src/p00000.c, ..., src/gen.json
  rootfs/init
  rootfs/fuzz/list
  rootfs/fuzz/bin/p00000 ...
  initramfs.cpio
  batch.json
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import paths  # noqa: E402


def compile_init(out_bin: Path, prog_timeout: int = 8) -> None:
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    src = paths.ROOT / "fuzz" / "runner" / "init.c"
    subprocess.run(
        [
            "gcc", "-static", "-O2", "-Wall",
            f"-DPROG_TIMEOUT_SEC={prog_timeout}",
            "-o", str(out_bin), str(src),
        ],
        check=True,
    )
    os.chmod(out_bin, 0o755)


def _compile_one(args: tuple[Path, Path]) -> tuple[str, bool, str]:
    c_file, out_bin = args
    res = subprocess.run(
        ["gcc", "-static", "-O1", "-w", "-o", str(out_bin), str(c_file), "-lpthread"],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        os.chmod(out_bin, 0o755)
        return c_file.stem, True, ""
    return c_file.stem, False, (res.stderr or res.stdout)[-400:]


def pack_cpio(rootfs: Path, cpio_out: Path) -> None:
    entries: list[str] = []
    for p in sorted(rootfs.rglob("*")):
        entries.append(str(p.relative_to(rootfs)))
    listing = "\n".join(entries) + "\n"
    with cpio_out.open("wb") as fp:
        subprocess.run(
            ["cpio", "--quiet", "-o", "-H", "newc"],
            cwd=rootfs,
            input=listing.encode(),
            stdout=fp,
            check=True,
        )


def build_batch_from_c_dir(
    src_dir: Path,
    batch_dir: Path,
    *,
    prog_timeout: int = 8,
    jobs: int = 8,
) -> dict:
    rootfs = batch_dir / "rootfs"
    if rootfs.exists():
        shutil.rmtree(rootfs)
    bin_dir = rootfs / "fuzz" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for d in ("dev", "proc", "sys", "tmp"):
        (rootfs / d).mkdir(exist_ok=True)

    compile_init(rootfs / "init", prog_timeout=prog_timeout)

    c_files = sorted(src_dir.glob("*.c"))
    tasks = [(c, bin_dir / c.stem) for c in c_files]
    compiled, failed = [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        for name, ok, err in pool.map(_compile_one, tasks):
            if ok:
                compiled.append(name)
            else:
                failed.append({"name": name, "error": err})

    compiled.sort()
    (rootfs / "fuzz" / "list").write_text("\n".join(compiled) + ("\n" if compiled else ""))
    cpio_path = batch_dir / "initramfs.cpio"
    pack_cpio(rootfs, cpio_path)

    meta = {
        "batch_dir": str(batch_dir),
        "initramfs": str(cpio_path),
        "prog_timeout": prog_timeout,
        "programs": compiled,
        "compile_failed": failed,
    }
    gen_meta = src_dir / "gen.json"
    if gen_meta.exists():
        meta["generator"] = json.loads(gen_meta.read_text())
    (batch_dir / "batch.json").write_text(json.dumps(meta, indent=1))
    return meta


def generate_batch(
    batch_dir: Path,
    *,
    enable_file: Path,
    seeds_dir: Path | None,
    count: int = 32,
    calls_len: int = 12,
    seed: int = -1,
    mutate_prob: float = 0.7,
    prog_timeout: int = 8,
    jobs: int = 8,
    trace: bool = True,
) -> dict:
    gen_exe = paths.SYZ_BIN / "syz-aster-gen"
    if not gen_exe.exists():
        sys.exit(f"{gen_exe} missing: run fuzz/env/setup.sh syzkaller first")

    src_dir = batch_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(gen_exe),
        "-enable", str(enable_file),
        "-out", str(src_dir),
        "-n", str(count),
        "-len", str(calls_len),
        "-seed", str(seed),
        "-mutate", str(mutate_prob),
        f"-trace={'true' if trace else 'false'}",
    ]
    if seeds_dir and seeds_dir.exists():
        cmd += ["-seeds", str(seeds_dir)]
    subprocess.run(cmd, check=True)
    return build_batch_from_c_dir(src_dir, batch_dir, prog_timeout=prog_timeout, jobs=jobs)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=paths.WORK / "batches" / "batch-0000")
    ap.add_argument("--enable", type=Path, default=paths.WORK / "extract" / "enabled_calls.json")
    ap.add_argument("--seeds", type=Path, default=paths.WORK / "seeds" / "valid")
    ap.add_argument("-n", "--count", type=int, default=32)
    ap.add_argument("--len", type=int, default=12)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--mutate", type=float, default=0.7)
    ap.add_argument("--prog-timeout", type=int, default=6)
    ap.add_argument("--jobs", type=int, default=min(16, os.cpu_count() or 4))
    ap.add_argument("--no-trace", action="store_true")
    args = ap.parse_args()

    meta = generate_batch(
        args.out,
        enable_file=args.enable,
        seeds_dir=args.seeds if args.seeds.exists() else None,
        count=args.count,
        calls_len=args.len,
        seed=args.seed,
        mutate_prob=args.mutate,
        prog_timeout=args.prog_timeout,
        jobs=args.jobs,
        trace=not args.no_trace,
    )
    print(
        f"batch ready: {meta['initramfs']} "
        f"(compiled={len(meta['programs'])}, failed={len(meta['compile_failed'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
