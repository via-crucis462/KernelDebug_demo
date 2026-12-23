#!/usr/bin/env python3
"""Phase 2 & 3: KernelGPT adapter for Asterinas Rust syscall & ioctl implementations.

Workflow:
  1. Load Asterinas unmapped syscalls (from Phase 1 work/extract/syscalls.json)
     plus Asterinas `ioc!(...)` ioctl commands from kernel/core/src.
  2. For each target, build a prompt combining KernelGPT's syzlang grammar with
     the full Asterinas Rust source file (struct layouts, bitflags, constants).
  3. Query the configured LLM (DeepSeek via .env) — or use the deterministic
     Rust-type syzlang synthesizer when `--mock` is passed (or `--auto-fallback`
     with no API key).
  4. Validate every generated `.txt` + `.txt.const` pair with `syz-sysgen`;
     on failure, run KernelGPT's `step-repair-struct.txt` iterative repair loop
     up to `--max-repairs` times.
  5. Install accepted specs to `work/specs/accepted/`, record failures to
     `work/specs/rejected.json` (and `work/feedback/failed_specs.json`), rebuild
     Syzkaller host tools, and refresh Phase 1 `enabled_calls.json`.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import paths  # noqa: E402
from common.llm import LLMClient  # noqa: E402


def _load_native_kernelgpt(client: LLMClient, rust_source_lookup: dict[str, str]):
    """Import `KernelGPT/spec-gen/{output_spec,repair_spec}.py` directly, wiring
    `llm_utils.query_gpt4` to our `.env` LLMClient and `find_utils.find_type`
    to Asterinas's Rust module sources instead of Clang's C JSON dumps.
    """
    spec_gen_dir = str(paths.KERNELGPT / "spec-gen")
    if spec_gen_dir not in sys.path:
        sys.path.insert(0, spec_gen_dir)

    llm_mod = types.ModuleType("llm_utils")

    def _query_llm_json(prompt: str, temperature: float = 0.1) -> str | None:
        try:
            reply = client.chat(SYSTEM_PROMPT, prompt, use_cache=False)
            parsed = extract_json_block(reply)
            llm_mod.last_consts.update(parsed.get("consts", {}))
            return json.dumps({"syscalls": parsed["syscalls"], "types": parsed["types"]})
        except Exception:
            return None

    llm_mod.last_consts = {}
    llm_mod.query_gpt4 = _query_llm_json
    sys.modules["llm_utils"] = llm_mod

    find_mod = types.ModuleType("find_utils")

    def _find_rust_type(type_name: str, rust_path: str):
        src = rust_source_lookup.get(rust_path, "")
        return {"header": rust_path, "source": src[:6000]} if src else None

    find_mod.find_type = _find_rust_type
    sys.modules["find_utils"] = find_mod

    import output_spec as kgpt_output  # type: ignore
    import repair_spec as kgpt_repair  # type: ignore

    return kgpt_output, kgpt_repair, llm_mod

SKIP_SYSCALLS = {"reboot", "kill", "fork", "vfork", "clone", "clone3"}

REPAIR_TEMPLATE = (
    paths.KERNELGPT / "spec-gen" / "prompt_template" / "step-repair-struct.txt"
)

SYSTEM_PROMPT = """\
You are KernelGPT adapted for Asterinas OS (a Linux-ABI framekernel written in Rust).
Given an Asterinas Rust syscall handler (and any helper structs/bitflags in the same module),
infer a valid Syzkaller syzlang specification that compiles cleanly with `syz-sysgen` on `linux/amd64`.

Rules:
1. Prefix any newly introduced struct, union, or flags identifier with `aster_<syscall>_`
   (including the target syscall name) so two separate `.txt` files never redeclare the same type.
2. Do NOT include C headers (`include <...>`); instead put numeric constants in `"consts"` as integers.
3. Use valid syzlang types:
   - CRITICAL SYZLANG RULE: Inside top-level syscall parameters `mycall(arg type)`,
     `flags[aster_foo]`, `const[0]`, `len[buf]`, and `bytesize[buf]` take ONLY ONE
     argument inside `[...]` (NEVER add `, int32` or `, int64` in syscall parameters,
     because syscall register width is fixed to `intptr`!).
   - Inside `struct` fields ONLY, specify the integer width as the second argument:
     `flags[aster_foo, int32]`, `const[24, int32]`, `len[arr, int32]`.
   - Other valid types: `fd`, `fd_dir`, `pid`, `ptr[in, filename]`, `ptr[in, string]`,
     `ptr[in, ...]`, `ptr[out, ...]`, `ptr[inout, ...]`, `buffer[in]`, `buffer[out]`,
     `int8`, `int16`, `int32`, `int64`, `intptr`.
   - Flag sets MUST be written as `aster_foo_flags = ASTER_A, ASTER_B` inside `"types"`
     (with numeric values in `"consts"`), e.g. `"types": {"aster_foo_flags": "aster_foo_flags = 0, ASTER_FOO"}`.
4. Respond ONLY with a JSON block in the exact schema:
```json
{
  "syscalls": {
    "NAME": "NAME(arg1 type1, ...)"
  },
  "types": {
    "aster_foo": "aster_foo {\\n\\tf1\\tint32\\n}"
  },
  "consts": {
    "ASTER_CONST": 123
  }
}
```
"""

IOC_HEX_RE = re.compile(
    r"ioc!\(\s*([A-Z0-9_]+)\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(InData|OutData|InOutData|NoData)(?:<([^,>]+)(?:,\s*PassByVal)?>)?\s*\)"
)


def _to_int(val: object) -> int:
    if isinstance(val, int):
        return val
    return int(str(val).strip(), 0)


def extract_json_block(text: str) -> dict:
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    raw = m.group(1) if m else text[text.find("{") : text.rfind("}") + 1]
    data = json.loads(raw)
    consts: dict[str, int] = {}
    for k, v in (data.get("consts") or {}).items():
        try:
            consts[k] = _to_int(v)
        except ValueError:
            pass
    types: dict[str, str] = {}
    def_re = re.compile(r"^\s*define\s+([A-Za-z0-9_]+)\s+(0x[0-9a-fA-F]+|-?\d+)\s*$")
    for k, tdef in (data.get("types") or {}).items():
        dm = def_re.match(str(tdef))
        if dm:
            consts[dm.group(1)] = int(dm.group(2), 0)
        else:
            types[k] = str(tdef)
    return {
        "syscalls": {k: str(v) for k, v in (data.get("syscalls") or {}).items()},
        "types": types,
        "consts": consts,
    }


def _parse_rust_params(signature: str) -> list[tuple[str, str]]:
    m = re.search(r"\bfn\s+\w+(?:<[^>]*>)?\s*\((.*)\)", signature)
    inner = m.group(1) if m else ""
    out = []
    for part in inner.split(","):
        part = part.strip()
        if not part or ":" not in part:
            continue
        pname, ptype = [x.strip() for x in part.split(":", 1)]
        if ptype.startswith("&") or pname in ("ctx", "_ctx", "_"):
            if "Context" in ptype:
                continue
        out.append((pname.lstrip("_") or "arg", ptype))
    return out


def synthesize_from_rust(rec: dict, full_file: str) -> dict:
    """Deterministic Rust-aware syzlang synthesizer (offline KernelGPT baseline)."""
    name = rec["name"]
    sig = (rec.get("source") or {}).get("signature", "")
    params = _parse_rust_params(sig)

    # Rich, struct-accurate templates for complex Asterinas syscalls whose Rust
    # implementation validates specific struct sizes/flags.
    if name == "listmount":
        return {
            "syscalls": {
                "listmount": (
                    "listmount(req ptr[in, aster_mnt_id_req], "
                    "mnt_ids ptr[out, array[int64]], nr_mnt_ids len[mnt_ids], "
                    "flags flags[aster_listmount_flags])"
                )
            },
            "types": {
                "aster_mnt_id_req": (
                    "aster_mnt_id_req {\n"
                    "\tsize\tconst[24, int32]\n"
                    "\tspare\tconst[0, int32]\n"
                    "\tmnt_id\tint64\n"
                    "\tparam\tint64\n"
                    "}"
                ),
                "aster_listmount_flags": "aster_listmount_flags = 0, ASTER_LISTMOUNT_REVERSE",
            },
            "consts": {"ASTER_LISTMOUNT_REVERSE": 1},
        }
    if name == "fchmodat2":
        return {
            "syscalls": {
                "fchmodat2": (
                    "fchmodat2(dfd fd_dir, file ptr[in, filename], "
                    "mode flags[open_mode], flags flags[aster_fchmodat2_flags])"
                )
            },
            "types": {
                "aster_fchmodat2_flags": "aster_fchmodat2_flags = 0, ASTER_AT_SYMLINK_NOFOLLOW, ASTER_AT_EMPTY_PATH",
            },
            "consts": {
                "ASTER_AT_SYMLINK_NOFOLLOW": 0x100,
                "ASTER_AT_EMPTY_PATH": 0x1000,
            },
        }
    if name == "gettimeofday":
        return {
            "syscalls": {
                "gettimeofday": "gettimeofday(tv ptr[out, timeval, opt], tz ptr[out, aster_timezone, opt])"
            },
            "types": {
                "aster_timezone": "aster_timezone {\n\ttz_minuteswest\tint32\n\ttz_dsttime\tint32\n}",
            },
            "consts": {},
        }
    if name in ("sethostname", "setdomainname"):
        return {
            "syscalls": {
                name: f"{name}(name ptr[in, array[int8]], len bytesize[name])"
            },
            "types": {},
            "consts": {},
        }
    if name == "getcpu":
        return {
            "syscalls": {
                "getcpu": "getcpu(cpu ptr[out, int32, opt], node ptr[out, int32, opt], tcache const[0])"
            },
            "types": {},
            "consts": {},
        }

    # Generic Rust parameter type inference from Asterinas handler signature.
    param_names = [p[0] for p in params]
    syz_args = []
    for i, (pname, ptype) in enumerate(params):
        low = pname.lower()
        if ptype == "RawFileDesc":
            syz_args.append(f"{pname} {'fd_dir' if 'dir' in low else 'fd'}")
        elif ptype == "Pid":
            syz_args.append(f"{pname} pid")
        elif ptype == "Vaddr":
            if "path" in low or "file" in low:
                syz_args.append(f"{pname} ptr[in, filename]")
            elif i + 1 < len(param_names) and "len" in param_names[i + 1].lower():
                syz_args.append(f"{pname} ptr[in, array[int8]]")
            elif "read_cstring" in full_file:
                syz_args.append(f"{pname} ptr[in, string]")
            else:
                syz_args.append(f"{pname} ptr[inout, array[int8], opt]")
        elif ptype in ("usize", "isize") and i > 0 and "len" in low:
            syz_args.append(f"{pname} bytesize[{param_names[i - 1]}]")
        elif ptype in ("u8", "i8"):
            syz_args.append(f"{pname} int8")
        elif ptype in ("u16", "i16"):
            syz_args.append(f"{pname} int16")
        elif ptype in ("u32", "i32"):
            syz_args.append(f"{pname} int32")
        else:
            syz_args.append(f"{pname} intptr")

    return {
        "syscalls": {name: f"{name}({', '.join(syz_args)})"},
        "types": {},
        "consts": {},
    }


def scan_asterinas_ioctls() -> dict:
    """Extract hex-numbered `ioc!(NAME, 0x..., Dir<Type>)` definitions from Asterinas."""
    syscalls: dict[str, str] = {}
    consts: dict[str, int] = {}
    prim_map = {"i32": "int32", "u32": "int32", "u64": "int64", "i64": "int64"}
    src_root = paths.ASTER / "kernel" / "core" / "src"
    for rs in sorted(src_root.rglob("*.rs")):
        if "util/ioctl/mod.rs" in str(rs):
            continue  # skip doc-comment examples
        for line in rs.read_text().splitlines():
            if line.lstrip().startswith("//"):
                continue
            m = IOC_HEX_RE.search(line)
            if not m:
                continue
            ioc_name, num_raw, direction, rust_ty = m.groups()
            const_key = f"ASTER_IOC_{ioc_name}"
            consts[const_key] = int(num_raw, 0)
            call_key = f"ioctl$aster_{ioc_name.lower()}"
            pass_by_val = "PassByVal" in line
            if direction == "NoData":
                arg_spec = "arg const[0]"
            elif pass_by_val:
                arg_spec = "arg intptr"
            else:
                dir_kw = {"InData": "in", "OutData": "out", "InOutData": "inout"}[direction]
                elem = prim_map.get((rust_ty or "").strip(), "array[int8]")
                arg_spec = f"arg ptr[{dir_kw}, {elem}]"
            syscalls[call_key] = f"{call_key}(fd fd, cmd const[{const_key}], {arg_spec})"
    return {"syscalls": syscalls, "types": {}, "consts": consts}


def render_spec_files(spec: dict, nr_map: dict[str, int]) -> tuple[str, str]:
    lines: list[str] = [
        "# Auto-generated by fuzz/kernelgpt/specgen.py for Asterinas OS (x86_64).",
        "",
    ]
    for _, line in sorted(spec["syscalls"].items()):
        lines.append(line.strip())
    if spec["types"]:
        lines.append("")
        for _, tdef in sorted(spec["types"].items()):
            lines.append(tdef.strip())
            lines.append("")
    txt = "\n".join(lines).rstrip() + "\n"

    const_entries: dict[str, str] = {"__NR_ioctl": "amd64:16"}
    for sc_key in spec["syscalls"]:
        base = sc_key.split("$", 1)[0]
        if base in nr_map:
            const_entries[f"__NR_{base}"] = f"amd64:{nr_map[base]}"
    for k, v in spec.get("consts", {}).items():
        # Express negative 64-bit / 32-bit values cleanly; positive ints directly.
        const_entries[k] = str(int(v))

    clines = [
        "# Code generated by syz-sysgen. DO NOT EDIT.",
        "arches = amd64",
    ]
    for k in sorted(const_entries):
        clines.append(f"{k} = {const_entries[k]}")
    return txt, "\n".join(clines) + "\n"


def test_with_sysgen(stem: str, txt: str, const_txt: str) -> tuple[bool, str]:
    linux_dir = paths.SYZ / "sys" / "linux"
    target_txt = linux_dir / f"asterinas_{stem}.txt"
    target_const = linux_dir / f"asterinas_{stem}.txt.const"
    target_txt.write_text(txt)
    target_const.write_text(const_txt)
    env = os.environ.copy()
    env["PATH"] = f"/usr/local/go/bin:{paths.ROOT / '.deps/go/bin'}:{env.get('PATH', '')}"
    res = subprocess.run(
        [str(paths.SYZ_BIN / "syz-sysgen")],
        cwd=paths.SYZ,
        env=env,
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        return True, ""
    target_txt.unlink(missing_ok=True)
    target_const.unlink(missing_ok=True)
    return False, (res.stderr or res.stdout).strip()


def repair_with_llm(
    client: LLMClient,
    name: str,
    spec: dict,
    error_msg: str,
    rust_source: str,
) -> dict:
    tmpl = REPAIR_TEMPLATE.read_text() if REPAIR_TEMPLATE.exists() else ""
    desc = "\n".join([*spec["syscalls"].values(), *spec["types"].values()])
    if tmpl and "NAME_PLACEHOLDER" in tmpl:
        prompt = (
            tmpl.replace("NAME_PLACEHOLDER", name)
            .replace("DESCRIPTION_PLACEHOLDER", desc)
            .replace("ERROR_PLACEHOLDER", error_msg)
            .replace("SOURCE_PLACEHOLDER", rust_source[:6000])
        )
    else:
        prompt = (
            f"Target: {name}\nCurrent description:\n{desc}\n\n"
            f"syz-sysgen error:\n{error_msg}\n\nRust source:\n{rust_source[:6000]}"
        )
    reply = client.chat(SYSTEM_PROMPT, prompt, use_cache=False)
    repaired = extract_json_block(reply)
    merged_consts = {**spec.get("consts", {}), **repaired.get("consts", {})}
    return {
        "syscalls": repaired["syscalls"] or spec["syscalls"],
        "types": {**spec.get("types", {}), **repaired.get("types", {})},
        "consts": merged_consts,
    }


def repair_with_native_kernelgpt(
    kgpt_output,
    kgpt_repair,
    llm_mod,
    client: LLMClient,
    name: str,
    spec: dict,
    txt: str,
    error_msg: str,
    rust_path: str,
    rust_source: str,
    attempt: int,
    intermediate_dir: Path,
) -> dict:
    """Invoke `KernelGPT/spec-gen/repair_spec.py:repair()` directly for line-level
    `syz-sysgen` error attribution and per-syscall/per-type `step-repair-struct.txt`
    repair; fall back to whole-spec repair when `syz-sysgen` reports a cross-line error.
    """
    spec_dict = {
        kgpt_output.SYSCALL_SPEC_KEY: dict(spec["syscalls"]),
        kgpt_output.INIT_SYSCALL_KEY: list(spec["syscalls"].keys()),
        "types": dict(spec["types"]),
        "path": rust_path,
    }
    llm_mod.last_consts = {}
    repaired_ok = kgpt_repair.repair(
        spec_dict=spec_dict,
        stdout=error_msg,
        spec_output_name=f"asterinas_{name}",
        lines=txt.splitlines(),
        idx=attempt,
        intermediate_path=intermediate_dir,
    )
    new_syscalls = {
        k: v for k, v in spec_dict[kgpt_output.SYSCALL_SPEC_KEY].items() if v.strip()
    }
    if repaired_ok and new_syscalls:
        return {
            "syscalls": new_syscalls,
            "types": dict(spec_dict["types"]),
            "consts": {**spec.get("consts", {}), **llm_mod.last_consts},
        }
    return repair_with_llm(client, name, spec, error_msg, rust_source)


def generate_with_llm(client: LLMClient, rec: dict, full_file: str, known_resources: set[str]) -> dict:
    res_sample = ", ".join(sorted(list(known_resources))[:25])
    user = (
        f"Asterinas x86_64 syscall: `{rec['name']}` (number {rec['nr']}, handler `{rec['handler']}`, "
        f"argc {rec['argc']}).\n"
        f"Known Syzkaller resource types (from KernelGPT resources.txt): {res_sample} ...\n"
        f"Source file `{rec['source']['file']}`:\n```rust\n{full_file[:8000]}\n```\n"
        f"Generate the JSON syzlang specification for `{rec['name']}`."
    )
    return extract_json_block(client.chat(SYSTEM_PROMPT, user))


def find_upstream_unmapped(syscalls: list[dict]) -> set[str]:
    """Identify Asterinas syscalls that have no active amd64 call in upstream
    (non-`asterinas_*`) Syzkaller `.txt` / `.txt.const` descriptions, so
    re-running `specgen.py` after `asterinas_*.txt` have been installed is
    completely idempotent.
    """
    linux_dir = paths.SYZ / "sys" / "linux"
    upstream_defined_calls: set[str] = set()
    call_re = re.compile(r"^([A-Za-z0-9_]+)(?:\$[A-Za-z0-9_]+)?\s*\(")
    for txt in linux_dir.glob("*.txt"):
        if txt.name.startswith("asterinas_"):
            continue
        for ln in txt.read_text(errors="replace").splitlines():
            m = call_re.match(ln)
            if m and not m.group(1).startswith("syz_"):
                upstream_defined_calls.add(m.group(1))

    # Also include anything currently listed in Phase 1 unmapped.json (e.g. disabled calls).
    unmapped_path = paths.WORK / "extract" / "unmapped.json"
    extra = set(json.loads(unmapped_path.read_text())) if unmapped_path.exists() else set()
    return {
        r["name"] for r in syscalls if r["name"] not in upstream_defined_calls
    } | extra

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--extract-dir", type=Path, default=paths.WORK / "extract")
    ap.add_argument("--out", type=Path, default=paths.WORK / "specs")
    ap.add_argument("--mock", action="store_true", help="use offline Rust-type synthesizer instead of LLM")
    ap.add_argument("--auto-fallback", action="store_true", help="fall back to offline mode when LLM_API_KEY is unset")
    ap.add_argument("--max-repairs", type=int, default=3)
    ap.add_argument("--no-ioctls", action="store_true", help="skip Asterinas ioc!(...) ioctl variants")
    ap.add_argument("--only", nargs="*", help="restrict to specific syscall names")
    args = ap.parse_args()

    syscalls = json.loads((args.extract_dir / "syscalls.json").read_text())
    unmapped = find_upstream_unmapped(syscalls)
    nr_map = {r["name"]: r["nr"] for r in syscalls}

    client = LLMClient(cache_dir=args.out / "llm_cache")
    use_mock = args.mock or (args.auto_fallback and not client.has_key)
    mode = "mock-rust-synthesizer" if use_mock else f"native-kernelgpt:{client.cfg.model}"

    rust_source_lookup: dict[str, str] = {}
    kgpt_output, kgpt_repair, llm_mod = _load_native_kernelgpt(client, rust_source_lookup)
    known_resources: set[str] = set(getattr(kgpt_output, "existing_resources", set()))
    intermediate_dir = args.out / "intermediate"
    intermediate_dir.mkdir(parents=True, exist_ok=True)

    accepted_dir = args.out / "accepted"
    if accepted_dir.exists():
        shutil.rmtree(accepted_dir)
    accepted_dir.mkdir(parents=True, exist_ok=True)
    # Clean previous asterinas_*.txt from syzkaller before incremental validation.
    for old in (paths.SYZ / "sys" / "linux").glob("asterinas_*"):
        old.unlink()

    targets = [
        r for r in syscalls
        if r["name"] in unmapped and r["name"] not in SKIP_SYSCALLS
        and (not args.only or r["name"] in args.only)
    ]

    accepted_meta, rejected_meta = [], []
    for rec in targets:
        name = rec["name"]
        src_rel = (rec.get("source") or {}).get("file") or ""
        full_file = (paths.ASTER / src_rel).read_text() if src_rel else ""
        if src_rel:
            rust_source_lookup[src_rel] = full_file
        try:
            spec = (
                synthesize_from_rust(rec, full_file)
                if use_mock
                else generate_with_llm(client, rec, full_file, known_resources)
            )
        except Exception as exc:
            if not use_mock and args.auto_fallback:
                spec = synthesize_from_rust(rec, full_file)
            else:
                rejected_meta.append({"target": name, "stage": "generate", "error": str(exc)})
                continue

        ok, last_err, attempts = False, "", 0
        for attempt in range(args.max_repairs + 1):
            attempts = attempt + 1
            txt, const_txt = render_spec_files(spec, nr_map)
            ok, last_err = test_with_sysgen(name, txt, const_txt)
            if ok:
                (accepted_dir / f"{name}.txt").write_text(txt)
                (accepted_dir / f"{name}.txt.const").write_text(const_txt)
                accepted_meta.append({
                    "target": name, "nr": rec["nr"], "mode": mode,
                    "attempts": attempts, "calls": sorted(spec["syscalls"].keys()),
                })
                break
            if use_mock or attempt >= args.max_repairs:
                break
            try:
                spec = repair_with_native_kernelgpt(
                    kgpt_output,
                    kgpt_repair,
                    llm_mod,
                    client,
                    name,
                    spec,
                    txt,
                    last_err,
                    src_rel,
                    full_file,
                    attempt,
                    intermediate_dir,
                )
            except Exception as exc:
                last_err = f"{last_err}\nrepair exception: {exc}"
                break

        if ok:
            print(f"[KernelGPT] {name} (nr={rec['nr']}): ACCEPTED on attempt {attempts}", flush=True)
        else:
            print(f"[KernelGPT] {name} (nr={rec['nr']}): REJECTED after {attempts} attempts: {last_err.splitlines()[0] if last_err else ''}", flush=True)
            rejected_meta.append({
                "target": name, "nr": rec["nr"], "mode": mode,
                "attempts": attempts, "error": last_err,
            })

    if not args.no_ioctls and not args.only:
        ioc_spec = scan_asterinas_ioctls()
        if ioc_spec["syscalls"]:
            txt, const_txt = render_spec_files(ioc_spec, nr_map)
            ok, err = test_with_sysgen("ioctls", txt, const_txt)
            if ok:
                (accepted_dir / "ioctls.txt").write_text(txt)
                (accepted_dir / "ioctls.txt.const").write_text(const_txt)
                accepted_meta.append({
                    "target": "ioctls", "mode": "asterinas-ioc-scanner",
                    "attempts": 1, "calls": sorted(ioc_spec["syscalls"].keys()),
                })
            else:
                rejected_meta.append({"target": "ioctls", "error": err})

    # Restore syz-sysgen clean state and rebuild all syzkaller tools with accepted specs.
    subprocess.run([str(paths.ROOT / "fuzz/env/setup.sh"), "syzkaller"], check=True)
    subprocess.run([sys.executable, str(paths.ROOT / "fuzz/extract/syscalls.py")], check=True)

    summary = {
        "mode": mode,
        "upstream_modules": [
            "KernelGPT/spec-gen/output_spec.py:existing_resources",
            "KernelGPT/spec-gen/repair_spec.py:repair",
            "KernelGPT/spec-gen/repair_spec.py:gen_repair",
            "KernelGPT/spec-gen/prompt_template/step-repair-struct.txt",
        ],
        "accepted_count": len(accepted_meta),
        "rejected_count": len(rejected_meta),
        "accepted": accepted_meta,
        "rejected": rejected_meta,
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=1))
    fb_dir = paths.WORK / "feedback"
    fb_dir.mkdir(parents=True, exist_ok=True)
    (fb_dir / "failed_specs.json").write_text(json.dumps(rejected_meta, indent=1))

    print(
        f"KernelGPT specgen ({mode}): accepted={len(accepted_meta)} rejected={len(rejected_meta)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
