#!/usr/bin/env python3
"""Phase 6: boot Asterinas in QEMU (via asterinas/dev container with KVM) on a
packed batch initramfs, stream console markers, and detect kernel panics/hangs.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import paths  # noqa: E402

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
START_RE = re.compile(r"@@AF START (\S+)")
END_RE = re.compile(r"@@AF END (\S+)\s*(.*)")
PANIC_PATTERNS = (
    "Uncaught panic:",
    "Non-resettable panic!",
    "The panic handler panicked",
    "Panicked in `PanicGuard`",
    "Too many oops. The kernel panics.",
    "Oops! ",
)


def find_kernel() -> Path:
    osdk_dir = paths.ASTER / "target" / "osdk"
    candidates = [
        osdk_dir / "asterinas" / "asterinas-osdk-bin.elf",
        osdk_dir / "asterinas-osdk-bin.elf",
        *sorted(osdk_dir.rglob("*.elf")),
        *sorted(osdk_dir.rglob("*.qemu_elf")),
    ]
    for c in candidates:
        if c.is_file():
            return c
    raise FileNotFoundError(
        f"No built Asterinas kernel ELF found under {osdk_dir}; run fuzz/env/setup.sh kernel"
    )


def parse_serial_log(raw_text: str, expected_programs: list[str] | None = None) -> dict:
    clean = ANSI_RE.sub("", raw_text).replace("\r\n", "\n").replace("\r", "\n")
    lines = clean.splitlines()

    booted = False
    done = False
    current: str | None = None
    prog_results: dict[str, dict] = {}
    panics: list[dict] = []

    i = 0
    while i < len(lines):
        line = lines[i]
        if "@@AF BOOT" in line:
            booted = True
        elif "@@AF DONE" in line:
            done = True
            current = None
        else:
            m_start = START_RE.search(line)
            m_end = END_RE.search(line)
            if m_start:
                current = m_start.group(1)
                prog_results[current] = {"status": "running", "detail": ""}
            elif m_end:
                name, detail = m_end.group(1), m_end.group(2).strip()
                status = "timeout" if "timeout" in detail else "ok"
                prog_results[name] = {"status": status, "detail": detail}
                if current == name:
                    current = None

        matched_marker = next((p for p in PANIC_PATTERNS if p in line), None)
        if matched_marker:
            snippet = "\n".join(lines[max(0, i - 2) : min(len(lines), i + 35)])
            kind = "oops" if matched_marker == "Oops! " else "panic"
            panics.append({
                "kind": kind,
                "marker": matched_marker,
                "line": i + 1,
                "program": current,
                "header": line.strip(),
                "snippet": snippet,
            })
            if current and current in prog_results and kind == "panic":
                prog_results[current]["status"] = "crash"
        i += 1

    # Any program still marked "running" when QEMU exited without @@AF DONE
    # either crashed or hung the kernel.
    unfinished = [k for k, v in prog_results.items() if v["status"] == "running"]
    not_run = []
    if expected_programs is not None:
        not_run = [p for p in expected_programs if p not in prog_results]

    verdict = "pass"
    if any(p["kind"] == "panic" for p in panics):
        verdict = "panic"
    elif panics:
        verdict = "oops"
    elif not booted:
        verdict = "boot_fail"
    elif not done or unfinished:
        verdict = "vm_hang"

    return {
        "verdict": verdict,
        "booted": booted,
        "done": done,
        "suspect_program": (panics[0]["program"] if panics else (unfinished[0] if unfinished else None)),
        "unfinished": unfinished,
        "not_run": not_run,
        "panics": panics,
        "programs": prog_results,
    }


def run_qemu_initramfs(
    initramfs: Path,
    out_dir: Path,
    *,
    kernel: Path | None = None,
    vm_timeout: int = 90,
    mem: str = "2G",
    smp: int = 2,
    loglevel: str = "error",
    expected_programs: list[str] | None = None,
) -> dict:
    kernel = (kernel or find_kernel()).resolve()
    initramfs = initramfs.resolve()
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    serial_log = out_dir / "serial.log"

    image = os.environ.get("ASTER_IMAGE", "asterinas/dev:0.19.0-20261012")
    use_kvm = Path("/dev/kvm").exists()
    kcmdline = f"loglevel={loglevel} console=hvc0 -- /init"

    qemu_cmd = [
        "/usr/local/qemu/bin/qemu-system-x86_64",
        *(["-accel", "kvm"] if use_kvm else []),
        "-cpu", "Icelake-Server,+x2apic",
        "-smp", str(smp),
        "-m", mem,
        "--no-reboot",
        "-nographic",
        "-monitor", "chardev:mux",
        "-display", "none",
        "-nic", "none",
        "-machine", "q35,kernel-irqchip=split",
        "-object", "rng-random,id=rng0,filename=/dev/urandom",
        "-device", "virtio-rng-pci,bus=pcie.0,addr=0x9,disable-legacy=on,disable-modern=off,rng=rng0",
        "-chardev", "stdio,id=mux,mux=on,signal=off",
        "-device", "virtio-serial-pci,disable-legacy=on,disable-modern=off",
        "-device", "virtconsole,chardev=mux",
        "-serial", f"file:{out_dir / 'uart.log'}",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-kernel", str(kernel),
        "-initrd", str(initramfs),
        "-append", kcmdline,
    ]

    local_qemu = Path("/usr/local/qemu/bin/qemu-system-x86_64")
    run_local = local_qemu.is_file()
    cid_name = f"aster-fuzz-{os.getpid()}-{uuid.uuid4().hex[:10]}"
    if run_local:
        launch_cmd = qemu_cmd
    else:
        launch_cmd = [
            "docker", "run", "--rm", "--name", cid_name,
            "--network", "none",
            *(["--device", "/dev/kvm"] if use_kvm else []),
            "-v", f"{paths.ROOT}:{paths.ROOT}",
            image,
            *qemu_cmd,
        ]

    t0 = time.monotonic()
    timed_out = False
    buf_lines: list[str] = []
    proc = subprocess.Popen(
        launch_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    try:
        assert proc.stdout is not None
        deadline = t0 + vm_timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    break
                time.sleep(0.02)
                continue
            buf_lines.append(line)
            if "@@AF DONE" in line:
                # Give the guest a brief moment to power off cleanly via isa-debug-exit.
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.poll() is None:
            if run_local:
                proc.terminate()
            else:
                subprocess.run(["docker", "kill", cid_name], capture_output=True)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    elapsed = round(time.monotonic() - t0, 3)
    raw = "".join(buf_lines)
    uart_path = out_dir / "uart.log"
    if uart_path.exists():
        uart_txt = uart_path.read_text(errors="replace")
        if uart_txt and uart_txt not in raw:
            raw = raw + "\n--- UART ---\n" + uart_txt
    serial_log.write_text(raw)

    parsed = parse_serial_log(raw, expected_programs=expected_programs)
    if timed_out and parsed["verdict"] == "pass":
        parsed["verdict"] = "vm_timeout"
    result = {
        "initramfs": str(initramfs),
        "kernel": str(kernel),
        "kvm": use_kvm,
        "elapsed_sec": elapsed,
        "qemu_returncode": proc.returncode,
        "timed_out": timed_out,
        "serial_log": str(serial_log),
        **parsed,
    }
    (out_dir / "run.json").write_text(json.dumps(result, indent=1))
    return result


def run_batch(batch_dir: Path, *, vm_timeout: int = 90, mem: str = "2G", smp: int = 2) -> dict:
    batch_meta = json.loads((batch_dir / "batch.json").read_text())
    return run_qemu_initramfs(
        Path(batch_meta["initramfs"]),
        batch_dir / "run",
        vm_timeout=vm_timeout,
        mem=mem,
        smp=smp,
        expected_programs=batch_meta.get("programs"),
    )


def run_batches_parallel(
    batch_dirs: list[Path],
    *,
    workers: int = 2,
    vm_timeout: int = 90,
    mem: str = "2G",
    smp: int = 2,
) -> list[dict]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = [
            pool.submit(run_batch, b, vm_timeout=vm_timeout, mem=mem, smp=smp)
            for b in batch_dirs
        ]
        return [f.result() for f in futs]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("batches", nargs="+", type=Path, help="batch directories containing batch.json")
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--vm-timeout", type=int, default=90)
    ap.add_argument("--mem", default="2G")
    ap.add_argument("--smp", type=int, default=2)
    args = ap.parse_args()

    results = run_batches_parallel(
        args.batches,
        workers=args.workers,
        vm_timeout=args.vm_timeout,
        mem=args.mem,
        smp=args.smp,
    )
    for b, r in zip(args.batches, results):
        print(
            f"{b.name}: verdict={r['verdict']} booted={r['booted']} done={r['done']} "
            f"progs={len(r['programs'])} panics={len(r['panics'])} elapsed={r['elapsed_sec']}s"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
