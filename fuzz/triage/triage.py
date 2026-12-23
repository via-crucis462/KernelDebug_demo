#!/usr/bin/env python3
"""Phase 7: Triage, deduplication, binary-search isolation, call minimization,
reporting, and closed-loop feedback to KernelGPT / SyzGPT.

Responsibilities:
  1. Scan all batch `run/run.json` results under `work/batches/` (or specified paths).
  2. Extract normalized panic / oops / hang signatures (source `at file:line` +
     sanitized message + top stack frames) and deduplicate findings.
  3. When a batch crashed/hung without a confirmed single culprit (or `--verify` is set),
     run binary-search isolation in clean QEMU VMs to pinpoint the exact program and
     confirm standalone single-program reproduction.
  4. Minimize confirmed `.syz` reproducers via line-by-line delta-debugging (re-rendering
     C via `syz-prog2c`, compiling static ELF, and re-verifying the panic in QEMU).
  5. Aggregate per-syscall execution & errno statistics from `### call=N errno=E` traces,
     emit `work/feedback/low_hit_syscalls.json` for SyzGPT, and write `work/triage/report.json`
     + `work/triage/report.md`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import paths  # noqa: E402
from runner import batch as batch_mod  # noqa: E402
from runner import qemu as qemu_mod  # noqa: E402

AT_LOC_RE = re.compile(r"\bat\s+([A-Za-z0-9_./-]+:\d+)")
ASTER_PREFIX_RE = re.compile(r"^.*?/asterinas/")
HEX_RE = re.compile(r"0x[0-9a-fA-F]+")
CALL_ERRNO_RE = re.compile(r"### call=(\d+) errno=(\d+)")
SYZ_CALL_RE = re.compile(r"^(?:r\d+\s*=\s*)?([A-Za-z0-9_$]+)\(")
PANIC_HEADERS = (
    "Uncaught panic:",
    "Non-resettable panic!",
    "The panic handler panicked",
    "Panicked in `PanicGuard`",
    "Too many oops. The kernel panics.",
    "Oops! ",
)


def normalize_kernel_loc(raw_loc: str) -> str:
    """Strip host/container mount prefixes (`/root/asterinas/`, `/workspace/asterinas/`)
    so identical kernel source locations hash identically across environments.
    """
    return ASTER_PREFIX_RE.sub("", raw_loc.strip()).lstrip("/")


def compute_signature(panic_item: dict) -> tuple[str, str]:
    snippet = panic_item.get("snippet", "")
    loc_m = AT_LOC_RE.search(snippet)
    loc = normalize_kernel_loc(loc_m.group(1)) if loc_m else "unknown_location"

    raw_lines = [ln.strip() for ln in snippet.splitlines() if ln.strip()]
    msg = ""
    for idx, ln in enumerate(raw_lines):
        matched_hdr = next((h for h in PANIC_HEADERS if h in ln), None)
        if matched_hdr is None:
            continue
        tail = ln.split(matched_hdr, 1)[1].strip()
        if tail:
            msg = tail
        elif idx + 1 < len(raw_lines):
            msg = raw_lines[idx + 1]
        else:
            msg = matched_hdr
        break

    if not msg:
        # Filter out user-space trace lines (`### ...`, `@@AF ...`) if no standard header matched.
        non_trace = [
            ln for ln in raw_lines
            if not ln.startswith("###") and not ln.startswith("@@AF")
        ]
        msg = non_trace[0] if non_trace else panic_item.get("header", "panic")

    # Normalize addresses and batch-specific names so same root cause merges cleanly.
    msg_norm = HEX_RE.sub("0xADDR", msg)
    msg_norm = re.sub(r"\bin\s+\S+-b\d+\b", "in BATCH", msg_norm)
    title = f"{panic_item.get('kind', 'panic')}: {msg_norm} @ {loc}"
    sig_id = hashlib.sha256(f"{panic_item.get('kind', 'panic')}|{loc}|{msg_norm}".encode()).hexdigest()[:12]
    return sig_id, title


def _run_subset_in_vm(src_dir: Path, names: list[str], work_dir: Path, vm_timeout: int = 35) -> dict:
    sub_src = work_dir / "src"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    sub_src.mkdir(parents=True, exist_ok=True)
    for n in names:
        c_path = src_dir / f"{n}.c"
        if c_path.exists():
            shutil.copyfile(c_path, sub_src / f"{n}.c")
        syz_path = src_dir / f"{n}.syz"
        if syz_path.exists():
            shutil.copyfile(syz_path, sub_src / f"{n}.syz")
    batch_mod.build_batch_from_c_dir(sub_src, work_dir, prog_timeout=6, jobs=4)
    return qemu_mod.run_batch(work_dir, vm_timeout=vm_timeout)


def isolate_culprit(batch_dir: Path, candidates: list[str], scratch: Path) -> tuple[str | None, dict | None]:
    """Binary-search over `candidates` in clean VMs to isolate a single crashing program."""
    src_dir = batch_dir / "src"
    step = 0
    cur = list(candidates)
    last_hit: dict | None = None
    while len(cur) > 1:
        mid = len(cur) // 2
        left, right = cur[:mid], cur[mid:]
        step += 1
        res_l = _run_subset_in_vm(src_dir, left, scratch / f"bisect-{step}L")
        if batch_has_anomaly(res_l):
            cur, last_hit = left, res_l
            continue
        res_r = _run_subset_in_vm(src_dir, right, scratch / f"bisect-{step}R")
        if batch_has_anomaly(res_r):
            cur, last_hit = right, res_r
            continue
        return None, None  # non-deterministic / multi-program state interaction

    if len(cur) == 1:
        res = _run_subset_in_vm(src_dir, cur, scratch / "verify-single")
        if batch_has_anomaly(res):
            return cur[0], res
        if last_hit is not None:
            return cur[0], last_hit
    return None, None


def minimize_syz_program(syz_file: Path, scratch: Path) -> Path | None:
    """Delta-debug a `.syz` reproducer line-by-line while preserving the kernel panic."""
    prog2c = paths.SYZ_BIN / "syz-prog2c"
    if not syz_file.exists() or not prog2c.exists():
        return None
    lines = [ln for ln in syz_file.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    if len(lines) <= 1:
        return syz_file

    idx = 0
    trial = 0
    while idx < len(lines) and len(lines) > 1:
        candidate = lines[:idx] + lines[idx + 1 :]
        trial += 1
        tdir = scratch / f"min-{trial:03d}"
        src = tdir / "src"
        src.mkdir(parents=True, exist_ok=True)
        cand_syz = src / "repro.syz"
        cand_syz.write_text("\n".join(candidate) + "\n")
        c_res = subprocess.run(
            [str(prog2c), "-prog", str(cand_syz), "-sandbox", "none", "-segv", "-trace"],
            capture_output=True,
            text=True,
        )
        if c_res.returncode != 0:
            idx += 1
            continue
        (src / "repro.c").write_text(c_res.stdout)
        batch_mod.build_batch_from_c_dir(src, tdir, prog_timeout=6, jobs=1)
        run_res = qemu_mod.run_batch(tdir, vm_timeout=25)
        if run_res["verdict"] in ("panic", "oops"):
            lines = candidate
        else:
            idx += 1

    out = scratch / "minimized.syz"
    out.write_text("\n".join(lines) + "\n")
    return out


def collect_call_coverage(batch_dirs: list[Path]) -> tuple[Counter[str], Counter[str]]:
    """Map `### call=i errno=e` lines back to `.syz` call names to measure syscall hits."""
    attempted: Counter[str] = Counter()
    succeeded: Counter[str] = Counter()
    for bdir in batch_dirs:
        serial = bdir / "run" / "serial.log"
        src_dir = bdir / "src"
        if not serial.exists() or not src_dir.exists():
            continue
        prog_calls: dict[str, list[str]] = {}
        for sf in src_dir.glob("*.syz"):
            calls = []
            for ln in sf.read_text(errors="replace").splitlines():
                m = SYZ_CALL_RE.match(ln.strip())
                if m:
                    calls.append(m.group(1))
            prog_calls[sf.stem] = calls

        cur_prog: str | None = None
        for ln in serial.read_text(errors="replace").splitlines():
            if "@@AF START " in ln:
                cur_prog = ln.split("@@AF START ", 1)[1].strip().split()[0]
            elif "@@AF END " in ln:
                cur_prog = None
            elif cur_prog and cur_prog in prog_calls:
                m = CALL_ERRNO_RE.search(ln)
                if m:
                    cidx, err = int(m.group(1)), int(m.group(2))
                    clist = prog_calls[cur_prog]
                    if 0 <= cidx < len(clist):
                        cname = clist[cidx]
                        attempted[cname] += 1
                        if err == 0:
                            succeeded[cname] += 1
    return attempted, succeeded


def batch_has_anomaly(run: dict) -> bool:
    """Return True only for genuine kernel-level anomalies:
      - Kernel panic or oops (`verdict in ("panic", "oops")` or `panics` non-empty)
      - Kernel deadlock / unkillable hang (`verdict in ("vm_hang", "vm_timeout")` or
        `unfinished` non-empty, meaning guest PID 1 could not SIGKILL + waitpid the
        stuck kernel task before VM timeout).
    User-space blocking syscalls (`status == "timeout"`) that guest PID 1 cleanly
    killed with SIGKILL and reaped are normal POSIX blocking, NOT kernel deadlocks.
    """
    if run.get("verdict") in ("panic", "oops", "vm_hang", "vm_timeout"):
        return True
    if run.get("panics") or run.get("unfinished"):
        return True
    for info in (run.get("programs") or {}).values():
        if info.get("status") in ("crash", "running"):
            return True
    return False


def preserve_anomaly_tests(
    batches_root: Path,
    crashes_dir: Path,
    preserved_dir: Path,
    *,
    prune_normal_batches: bool = False,
) -> dict:
    """Archive every `.syz` / `.c` test that caused a panic, oops, VM hang, or
    per-program deadlock/timeout into `preserved_dir`, and optionally delete
    normal pass-only batch directories.
    """
    seeds_out = preserved_dir / "seeds"
    tests_out = preserved_dir / "tests"
    seeds_out.mkdir(parents=True, exist_ok=True)
    tests_out.mkdir(parents=True, exist_ok=True)

    preserved_names: set[str] = set()
    kept_batches: list[str] = []
    pruned_batches: list[str] = []

    # 1) Preserve confirmed/minimized crash & hang reproducers from work/triage/crashes/*.
    if crashes_dir.exists():
        for sig_dir in sorted(crashes_dir.iterdir()):
            if not sig_dir.is_dir():
                continue
            sig = sig_dir.name
            for fname, tag in (("repro.min.syz", "min"), ("repro.syz", "full")):
                f = sig_dir / fname
                if f.exists():
                    dst_name = f"preserved_crash_{sig}_{tag}.syz"
                    shutil.copyfile(f, seeds_out / dst_name)
                    preserved_names.add(dst_name)
            rc = sig_dir / "repro.c"
            if rc.exists():
                shutil.copyfile(rc, tests_out / f"crash_{sig}.c")

    # 2) Scan batch directories for panic / oops / VM hang / program deadlock-timeout.
    if batches_root.exists():
        for bdir in sorted(batches_root.iterdir()):
            if not bdir.is_dir():
                continue
            run_file = bdir / "run" / "run.json"
            if not run_file.exists():
                continue
            run = json.loads(run_file.read_text())
            if not batch_has_anomaly(run):
                if prune_normal_batches:
                    paths.force_rmtree(bdir)
                    pruned_batches.append(bdir.name)
                continue

            kept_batches.append(bdir.name)
            suspects: set[str] = set()
            if run.get("suspect_program"):
                suspects.add(run["suspect_program"])
            for p in run.get("unfinished") or []:
                suspects.add(p)
            for ev in run.get("panics") or []:
                if ev.get("program"):
                    suspects.add(ev["program"])
            for pname, pinfo in (run.get("programs") or {}).items():
                if pinfo.get("status") in ("crash", "running"):
                    suspects.add(pname)

            is_kernel_deadlock = run.get("verdict") in ("vm_hang", "vm_timeout") or bool(run.get("unfinished"))
            for prog in sorted(suspects):
                kind = "deadlock" if is_kernel_deadlock and not run.get("panics") else "panic"
                syz_src = bdir / "src" / f"{prog}.syz"
                c_src = bdir / "src" / f"{prog}.c"
                if syz_src.exists():
                    digest = hashlib.sha256(syz_src.read_bytes()).hexdigest()[:10]
                    dst_name = f"preserved_{kind}_{digest}.syz"
                    shutil.copyfile(syz_src, seeds_out / dst_name)
                    preserved_names.add(dst_name)
                if c_src.exists():
                    digest_c = hashlib.sha256(c_src.read_bytes()).hexdigest()[:10]
                    shutil.copyfile(c_src, tests_out / f"{kind}_{bdir.name}_{prog}_{digest_c}.c")

    total_preserved_seeds = len(list(seeds_out.glob("*.syz")))
    return {
        "preserved_seeds": total_preserved_seeds,
        "kept_anomaly_batches": kept_batches,
        "pruned_normal_batches": pruned_batches,
    }


def triage_batches(
    batch_dirs: list[Path],
    out_dir: Path,
    *,
    verify_repro: bool = True,
    minimize: bool = True,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    crashes_dir = out_dir / "crashes"
    crashes_dir.mkdir(parents=True, exist_ok=True)

    dedup: dict[str, dict] = {}
    total_programs = 0
    verdict_counts: Counter[str] = Counter()

    for bdir in sorted(batch_dirs):
        run_file = bdir / "run" / "run.json"
        if not run_file.exists():
            continue
        run = json.loads(run_file.read_text())
        verdict = run["verdict"]
        verdict_counts[verdict] += 1
        total_programs += len(run.get("programs", {}))

        events = list(run.get("panics", []))
        if not events and (verdict in ("vm_hang", "vm_timeout") or run.get("unfinished")):
            suspect = run.get("suspect_program") or ((run.get("unfinished") or [None])[0])
            events = [{
                "kind": "kernel_deadlock",
                "marker": verdict,
                "line": 0,
                "program": suspect,
                "header": f"kernel deadlock/hang ({verdict}) while running {suspect}",
                "snippet": f"{verdict} (unkillable by SIGKILL) in {bdir.name} (suspect={suspect})",
            }]

        for ev in events:
            sig_id, title = compute_signature(ev)
            if sig_id in dedup:
                dedup[sig_id]["occurrences"] += 1
                dedup[sig_id]["batches"].append(bdir.name)
                continue

            entry_dir = crashes_dir / sig_id
            entry_dir.mkdir(parents=True, exist_ok=True)
            culprit = ev.get("program") or run.get("suspect_program")
            # Always archive the suspect program's .c / .syz into entry_dir upfront
            # so every crash/deadlock folder is self-contained even before/without isolation.
            if culprit:
                for ext in (".c", ".syz"):
                    src_f = bdir / "src" / f"{culprit}{ext}"
                    dst_f = entry_dir / f"repro{ext}"
                    if src_f.exists() and not dst_f.exists():
                        shutil.copyfile(src_f, dst_f)

            already_verified = (entry_dir / "repro_serial.log").exists()
            reproduced = already_verified
            minimized_path: str | None = (
                str(entry_dir / "repro.min.syz") if (entry_dir / "repro.min.syz").exists() else None
            )

            # Reuse already-verified standalone reproducers instead of re-running QEMU.
            if verify_repro and not already_verified:
                batch_progs = json.loads((bdir / "batch.json").read_text()).get("programs", [])
                candidates = [culprit] if culprit else batch_progs
                iso_prog, iso_res = isolate_culprit(bdir, candidates, entry_dir / "_work")
                if iso_prog and iso_res:
                    culprit = iso_prog
                    reproduced = True
                    for ext in (".c", ".syz"):
                        src_f = bdir / "src" / f"{culprit}{ext}"
                        if src_f.exists():
                            shutil.copyfile(src_f, entry_dir / f"repro{ext}")
                    (entry_dir / "repro_serial.log").write_text(
                        Path(iso_res["serial_log"]).read_text(errors="replace")
                    )
                    # Only delta-minimize fast panics/oopses (deadlock timeouts take 6s per line).
                    if minimize and ev.get("kind") in ("panic", "oops") and (entry_dir / "repro.syz").exists():
                        min_p = minimize_syz_program(entry_dir / "repro.syz", entry_dir / "_min")
                        if min_p:
                            shutil.copyfile(min_p, entry_dir / "repro.min.syz")
                            minimized_path = str(entry_dir / "repro.min.syz")
                paths.force_rmtree(entry_dir / "_work")
                paths.force_rmtree(entry_dir / "_min")

            (entry_dir / "snippet.txt").write_text(ev.get("snippet", ""))
            dedup[sig_id] = {
                "id": sig_id,
                "title": title,
                "kind": ev.get("kind", "panic"),
                "occurrences": 1,
                "batches": [bdir.name],
                "culprit_program": culprit,
                "reproduced_standalone": reproduced,
                "artifact_dir": str(entry_dir),
                "minimized_syz": minimized_path,
                "snippet": ev.get("snippet", ""),
            }

    attempted, succeeded = collect_call_coverage(batch_dirs)

    # Closed-loop feedback for SyzGPT: enabled non-variant calls with 0 successful hits.
    enabled_file = paths.WORK / "extract" / "enabled_calls.json"
    low_hit: list[str] = []
    if enabled_file.exists():
        enabled = json.loads(enabled_file.read_text())
        # Prioritize calls that were attempted but always failed with errno != 0, then untested base calls.
        always_failing = [c for c, n in attempted.most_common() if n >= 2 and succeeded[c] == 0]
        untested_aster = [c for c in enabled if "aster" in c and attempted[c] == 0]
        untested_base = [c for c in enabled if "$" not in c and attempted[c] == 0]
        for c in [*always_failing, *untested_aster, *untested_base]:
            if c not in low_hit:
                low_hit.append(c)
            if len(low_hit) >= 40:
                break

    fb_dir = paths.WORK / "feedback"
    fb_dir.mkdir(parents=True, exist_ok=True)
    (fb_dir / "low_hit_syscalls.json").write_text(json.dumps(low_hit, indent=1))

    report = {
        "batches_scanned": len(batch_dirs),
        "verdict_counts": dict(verdict_counts),
        "programs_executed": total_programs,
        "distinct_syscalls_attempted": len(attempted),
        "distinct_syscalls_succeeded": len(succeeded),
        "total_syscall_invocations": sum(attempted.values()),
        "unique_findings": len(dedup),
        "findings": list(dedup.values()),
        "top_syscalls": [
            {"call": c, "attempted": n, "errno0": succeeded[c]}
            for c, n in attempted.most_common(20)
        ],
        "feedback_low_hit_count": len(low_hit),
    }
    (out_dir / "report.json").write_text(json.dumps(report, indent=1))
    (out_dir / "report.md").write_text(render_markdown(report))
    return report


def render_markdown(rep: dict) -> str:
    lines = [
        "# Asterinas Fuzzing Triage Report",
        "",
        "## Execution Summary",
        "",
        f"- **Batches scanned**: {rep['batches_scanned']} ({rep['verdict_counts']})",
        f"- **Programs executed**: {rep['programs_executed']}",
        f"- **Syscall invocations traced**: {rep['total_syscall_invocations']} "
        f"({rep['distinct_syscalls_attempted']} distinct calls attempted, "
        f"{rep['distinct_syscalls_succeeded']} returned `errno=0`)",
        f"- **Unique findings (deduplicated)**: {rep['unique_findings']}",
        f"- **Feedback targets queued for SyzGPT**: {rep['feedback_low_hit_count']}",
        "",
        "## Findings",
        "",
    ]
    if not rep["findings"]:
        lines.append("No kernel panics, oopses, or VM hangs detected in the scanned batches.")
    else:
        for f in rep["findings"]:
            lines += [
                f"### `{f['id']}` — {f['title']}",
                f"- **Kind**: `{f['kind']}` | **Occurrences**: {f['occurrences']} | "
                f"**Standalone repro**: `{f['reproduced_standalone']}`",
                f"- **Culprit**: `{f['culprit_program']}` | **Artifacts**: `{f['artifact_dir']}`",
                "```text",
                f["snippet"].strip(),
                "```",
                "",
            ]
    lines += [
        "",
        "## Top Exercised Syscalls",
        "",
        "| Syscall | Invocations | `errno == 0` |",
        "|---|---:|---:|",
    ]
    for row in rep["top_syscalls"]:
        lines.append(f"| `{row['call']}` | {row['attempted']} | {row['errno0']} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("batches", nargs="*", type=Path, help="batch dirs (default: all under work/batches)")
    ap.add_argument("--out", type=Path, default=paths.WORK / "triage")
    ap.add_argument("--no-verify", action="store_true")
    ap.add_argument("--no-minimize", action="store_true")
    args = ap.parse_args()

    batches = args.batches
    if not batches:
        broot = paths.WORK / "batches"
        batches = sorted(p for p in broot.iterdir() if (p / "run" / "run.json").exists()) if broot.exists() else []

    rep = triage_batches(
        batches,
        args.out,
        verify_repro=not args.no_verify,
        minimize=not args.no_minimize,
    )
    print(
        f"triage complete: batches={rep['batches_scanned']} progs={rep['programs_executed']} "
        f"calls={rep['total_syscall_invocations']} unique_findings={rep['unique_findings']} "
        f"report={args.out / 'report.md'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
