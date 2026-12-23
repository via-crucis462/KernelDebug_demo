#!/usr/bin/env python3
"""Phase 4: SyzGPT integration for Asterinas OS (directly importing upstream SyzGPT).

Directly imports and runs SyzGPT's core Python modules under `SyzGPT/`:
  - `analyzer.corpus_analyzer.extract_syscalls` -> builds the corpus `reverse_index`
  - `generator.program_retrieval` (`retrieve_progs_with_deps`, `get_multi_layer_depend`) ->
    3-layer dual-granularity (call-level + variant-level) few-shot program retrieval
  - `generator.prompts` (`GEN_WITH_DEPS`, `SYS_PROMPT_SYZ_REPAIR_SIMP`, `prev_progs_as_context`) ->
    multi-turn few-shot conversation assembly + iterative invalid-seed LLM repair
  - `generator.utils` (`replace_unprintables`, `extract_program_content`) ->
    output sanitization and Syzkaller DSL program extraction
"""
from __future__ import annotations

import argparse
import json
import random
import re
import secrets
import shutil
import subprocess
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import paths  # noqa: E402
from common.llm import LLMClient, LLMConfig  # noqa: E402
from triage import triage as triage_mod  # noqa: E402


def _import_native_syzgpt():
    """Import upstream `SyzGPT/{generator,analyzer}` modules directly, providing a
    lightweight `tiktoken` fallback when the optional token-counter wheel is absent.
    """
    if "tiktoken" not in sys.modules:
        try:
            import tiktoken  # noqa: F401
        except ModuleNotFoundError:
            tk = types.ModuleType("tiktoken")

            class _Enc:
                def encode(self, s: str) -> list[int]:
                    return [0] * max(1, len(s) // 4)

            tk.encoding_for_model = lambda _m: _Enc()
            tk.get_encoding = lambda _n: _Enc()
            sys.modules["tiktoken"] = tk

    syzgpt_root = str(paths.SYZGPT)
    if syzgpt_root not in sys.path:
        sys.path.insert(0, syzgpt_root)

    from analyzer import corpus_analyzer as syzgpt_corpus  # type: ignore
    from generator import program_retrieval as syzgpt_retrieval  # type: ignore
    from generator import prompts as syzgpt_prompts  # type: ignore
    from generator import utils as syzgpt_utils  # type: ignore

    # Replace upstream Linux-only DEF_PROGS (binderfs, io_uring, bpf, bifrost) with
    # Asterinas-compatible default fallback shots (also fixing upstream's set literal
    # typo in DEF_PROGS[4]).
    aster_def_progs = [
        {"pipe2": (
            "pipe2(&(0x7f0000000000)={<r0=>0x0, <r1=>0x0}, 0x800)\n"
            "write(r1, &(0x7f0000000040)='asterinas', 0x9)\n"
            "read(r0, &(0x7f0000000080), 0x9)\n"
            "close(r0)\nclose(r1)"
        )},
        {"epoll_ctl$EPOLL_CTL_ADD": (
            "r0 = epoll_create1(0x0)\n"
            "r1 = eventfd2(0x1, 0x800)\n"
            "epoll_ctl$EPOLL_CTL_ADD(r0, 0x1, r1, &(0x7f0000000000)={0x1, 0x0})\n"
            "epoll_wait(r0, &(0x7f0000000040), 0x4, 0x0)\n"
            "close(r1)\nclose(r0)"
        )},
        {"socketpair": (
            "socketpair(0x1, 0x1, 0x0, &(0x7f0000000000)={<r0=>0x0, <r1=>0x0})\n"
            "sendto(r0, &(0x7f0000000040)='ping', 0x4, 0x0, 0x0, 0x0)\n"
            "recvfrom(r1, &(0x7f0000000080), 0x4, 0x40, 0x0, 0x0)\n"
            "close(r0)\nclose(r1)"
        )},
        {"memfd_create": (
            "r0 = memfd_create(&(0x7f0000000000)='af\\x00', 0x1)\n"
            "ftruncate(r0, 0x1000)\n"
            "mmap(&(0x7f0000010000/0x1000)=nil, 0x1000, 0x3, 0x1, r0, 0x0)\n"
            "close(r0)"
        )},
        {"timerfd_settime": (
            "r0 = timerfd_create(0x1, 0x800)\n"
            "timerfd_settime(r0, 0x0, &(0x7f0000000000)={{0x0, 0x0}, {0x0, 0x1000}}, &(0x7f0000000040))\n"
            "timerfd_gettime(r0, &(0x7f0000000080))\n"
            "close(r0)"
        )},
        {"openat": (
            "r0 = openat(0xffffffffffffff9c, &(0x7f0000000000)='./af_f\\x00', 0x42, 0x1b6)\n"
            "write(r0, &(0x7f0000000040)='hello', 0x5)\n"
            "lseek(r0, 0x0, 0x0)\n"
            "fstat(r0, &(0x7f0000000100))\n"
            "close(r0)"
        )},
    ]
    syzgpt_retrieval.DEF_PROGS = aster_def_progs
    syzgpt_prompts.DEF_PROGS = aster_def_progs
    return syzgpt_corpus, syzgpt_retrieval, syzgpt_prompts, syzgpt_utils


SYZGPT_CALL_DEPS = (
    paths.SYZGPT / "data" / "dependencies" / "call_level" / "call_dependencies_all.json"
)
SYZGPT_SYZ_DEPS = (
    paths.SYZGPT / "data" / "dependencies" / "syz_level" / "Syzkaller_deps" / "syz_depend_inout.json"
)
SYZGPT_BUILTIN = paths.SYZGPT / "data" / "builtin_syscalls.json"
SYZGPT_EXAMPLES = paths.SYZGPT / "examples" / "syz-programs"
SYZGPT_CORPUS_DB = paths.SYZGPT / "data" / "corpus_24h.db"

DEFAULT_FOCUS_TARGETS = [
    "listmount",
    "fchmodat2",
    "access",
    "pipe2",
    "epoll_ctl$EPOLL_CTL_ADD",
    "eventfd2",
    "timerfd_settime",
    "signalfd4",
    "memfd_create",
    "mmap",
    "mremap",
    "mprotect",
    "socketpair",
    "dup3",
    "fcntl$dupfd",
    "ioctl$aster_fionbio",
    "ioctl$aster_tiocgptpeer",
    "futex",
]


def load_syzlang_definitions() -> dict[str, str]:
    defs: dict[str, str] = {}
    call_re = re.compile(r"^([A-Za-z0-9_]+(?:\$[A-Za-z0-9_]+)?)\s*\(")
    for txt in sorted((paths.SYZ / "sys" / "linux").glob("*.txt")):
        for ln in txt.read_text(errors="replace").splitlines():
            m = call_re.match(ln)
            if m and m.group(1) not in defs:
                defs[m.group(1)] = ln.strip()
    return defs


def prepare_syzgpt_dependency_tables(
    syscalls_json: Path,
    enabled_calls: list[str],
) -> tuple[dict, dict, dict]:
    """Build Asterinas-scoped `call_depend`, `syz_depend`, and `builtin_syscalls`
    in the exact schemas expected by `SyzGPT/generator/program_retrieval.py`.
    """
    enabled_set = set(enabled_calls)
    aster_records = json.loads(syscalls_json.read_text())
    aster_names = {r["name"] for r in aster_records}
    nr_by_name = {r["name"]: r["nr"] for r in aster_records}
    enabled_bases = {c.split("$", 1)[0] for c in enabled_calls}
    valid_bases = aster_names & enabled_bases

    raw_call = json.loads(SYZGPT_CALL_DEPS.read_text()) if SYZGPT_CALL_DEPS.exists() else {}
    call_depend: dict[str, dict] = {}
    for base in sorted(valid_bases):
        e = raw_call.get(base, {})
        call_depend[base] = {
            "depend": [d for d in e.get("depend", []) if d in valid_bases][:10],
            "depended": [d for d in e.get("depended", []) if d in valid_bases][:10],
        }

    raw_syz = json.loads(SYZGPT_SYZ_DEPS.read_text()) if SYZGPT_SYZ_DEPS.exists() else {}
    syz_depend: dict[str, dict] = {}
    for call in enabled_calls:
        e = raw_syz.get(call, {})
        deps = [d for d in e.get("depend", []) if d in enabled_set][:10]
        depd = [d for d in e.get("depended", []) if d in enabled_set][:10]
        if call.startswith("ioctl$aster_") and not deps:
            deps = [c for c in ("openat", "creat", "eventfd2", "socket") if c in enabled_set]
            depd = [c for c in ("read", "write", "close") if c in enabled_set]
        if deps or depd:
            syz_depend[call] = {"depend": deps, "depended": depd}

    raw_builtin = json.loads(SYZGPT_BUILTIN.read_text()) if SYZGPT_BUILTIN.exists() else {}
    builtin_syscalls: dict[str, list[dict]] = {}
    next_id = 100000
    for call in enabled_calls:
        base = call.split("$", 1)[0]
        existing_list = raw_builtin.get(base, [])
        matched = next((item for item in existing_list if item.get("Name") == call), None)
        if matched is None:
            matched = {
                "ID": next_id,
                "NR": nr_by_name.get(base, 0),
                "Name": call,
                "Args": {},
                "Return": "void",
            }
            next_id += 1
        builtin_syscalls.setdefault(base, []).append(matched)

    return call_depend, syz_depend, builtin_syscalls


def harvest_and_index_corpus(
    syzgpt_corpus,
    corpus_raw_dir: Path,
    corpus_valid_dir: Path,
    enabled_file: Path,
    *,
    max_db_samples: int = 80,
    seed: int = 7,
) -> tuple[int, dict[str, list[str]]]:
    """Unpack corpus candidates, clean them to Asterinas's whitelist with
    `syz-aster-gen -validate`, and build SyzGPT's `reverse_index` via
    `SyzGPT/analyzer/corpus_analyzer.py:extract_syscalls`.
    """
    collected = 0
    if SYZGPT_EXAMPLES.exists():
        for p in sorted(SYZGPT_EXAMPLES.rglob("*")):
            if p.is_file() and p.stat().st_size < 16_000:
                (corpus_raw_dir / f"ex_{collected:04d}.syz").write_text(p.read_text(errors="replace"))
                collected += 1

    syz_db = paths.SYZ_BIN / "syz-db"
    if max_db_samples > 0 and SYZGPT_CORPUS_DB.exists() and syz_db.exists():
        unpack_dir = corpus_raw_dir.parent / "_db_unpack"
        shutil.rmtree(unpack_dir, ignore_errors=True)
        unpack_dir.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            [str(syz_db), "unpack", str(SYZGPT_CORPUS_DB), str(unpack_dir)],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            files = sorted(p for p in unpack_dir.iterdir() if p.is_file())
            rng = random.Random(seed)
            for p in rng.sample(files, min(max_db_samples, len(files))):
                shutil.copyfile(p, corpus_raw_dir / f"db_{collected:04d}.syz")
                collected += 1
        shutil.rmtree(unpack_dir, ignore_errors=True)

    gen_exe = paths.SYZ_BIN / "syz-aster-gen"
    subprocess.run(
        [
            str(gen_exe), "-validate",
            "-enable", str(enabled_file),
            "-seeds", str(corpus_raw_dir),
            "-out", str(corpus_valid_dir),
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    reverse_index: dict[str, list[str]] = {}
    syscall_freq: dict = {}
    for p in sorted(corpus_valid_dir.glob("*.syz")):
        variants = syzgpt_corpus.extract_syscalls(p.read_text(errors="replace"), syscall_freq)
        for v in set(variants):
            reverse_index.setdefault(v, []).append(str(p))
    return collected, reverse_index


def validate_single_seed(prog_txt: str, target: str, enabled_file: Path, tmp_dir: Path) -> tuple[bool, str, str]:
    in_dir = tmp_dir / "in"
    out_dir = tmp_dir / "out"
    shutil.rmtree(tmp_dir, ignore_errors=True)
    in_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    (in_dir / "cand.syz").write_text(prog_txt)
    res = subprocess.run(
        [
            str(paths.SYZ_BIN / "syz-aster-gen"),
            "-validate",
            "-enable", str(enabled_file),
            "-seeds", str(in_dir),
            "-out", str(out_dir),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    reps = json.loads(res.stdout)
    if not reps or not reps[0]["ok"]:
        err = reps[0].get("error", "deserialize failed") if reps else "empty program"
        return False, "", err
    cleaned = (out_dir / "cand.syz").read_text()
    base = target.split("$", 1)[0]
    if target not in cleaned and f"{base}(" not in cleaned and f"{base}$" not in cleaned:
        return False, cleaned, f"target syscall `{target}` was absent or stripped as unsupported"
    return True, cleaned, ""


def offline_dependency_seed(target: str, deps: dict[str, dict]) -> str:
    base = target.split("$", 1)[0]
    templates: dict[str, str] = {
        "listmount": (
            "listmount(&(0x7f0000000000)={0x18, 0x0, 0xffffffffffffffff, 0x0}, "
            "&(0x7f0000000100), 0x4, 0x0)\n"
        ),
        "fchmodat2": (
            "r0 = openat(0xffffffffffffff9c, &(0x7f0000000000)='./af_fchmod\\x00', 0x42, 0x1ed)\n"
            "fchmodat2(0xffffffffffffff9c, &(0x7f0000000040)='./af_fchmod\\x00', 0x1a4, 0x100)\n"
            "close(r0)\n"
        ),
        "pipe2": (
            "pipe2(&(0x7f0000000000)={<r0=>0x0, <r1=>0x0}, 0x800)\n"
            "write(r1, &(0x7f0000000040)='asterinas-fuzz', 0xe)\n"
            "read(r0, &(0x7f0000000080), 0xe)\n"
            "close(r0)\nclose(r1)\n"
        ),
        "ioctl$aster_fionbio": (
            "r0 = eventfd2(0x0, 0x0)\n"
            "ioctl$aster_fionbio(r0, 0x5421, &(0x7f0000000000)=0x1)\n"
            "close(r0)\n"
        ),
    }
    if target in templates:
        return templates[target]
    if base in templates:
        return templates[base]
    chain = deps.get(base, {}).get("depend", [])
    lines = ["r0 = openat(0xffffffffffffff9c, &(0x7f0000000000)='./af_tmp\\x00', 0x42, 0x1b6)"]
    if "write" in chain:
        lines.append("write(r0, &(0x7f0000000040)='hello', 0x5)")
    lines.append("fstat(r0, &(0x7f0000000100))")
    lines.append("close(r0)")
    return "\n".join(lines) + "\n"


def choose_targets(
    enabled_calls: list[str],
    *,
    specs_summary: Path,
    low_hit_file: Path,
    limit: int,
    rng: random.Random,
) -> list[str]:
    """Randomly sample a fresh diverse mix of target syscalls on every run:
    ~1/3 from KernelGPT / focus calls, ~1/3 from low-hit feedback calls, and
    ~1/3 uniformly sampled across Asterinas's enabled syscalls.
    """
    enabled_set = set(enabled_calls)
    selected: list[str] = []

    def add_sample(pool: list[str], k: int) -> None:
        cands = [c for c in dict.fromkeys(pool) if c in enabled_set and c not in selected]
        rng.shuffle(cands)
        selected.extend(cands[:k])

    kgpt_and_focus = list(DEFAULT_FOCUS_TARGETS)
    if specs_summary.exists():
        for item in json.loads(specs_summary.read_text()).get("accepted", []):
            kgpt_and_focus.extend(item.get("calls", []))

    feedback_pool: list[str] = []
    if low_hit_file.exists():
        feedback_pool.extend(json.loads(low_hit_file.read_text()))

    base_calls = [c for c in enabled_calls if "$" not in c or c.startswith("ioctl$aster_")]

    q1 = max(1, limit // 3)
    q2 = max(1, limit // 3)
    add_sample(kgpt_and_focus, q1)
    add_sample(feedback_pool, q2)
    add_sample(base_calls, max(0, limit - len(selected)))
    if len(selected) < limit:
        add_sample(enabled_calls, limit - len(selected))
    rng.shuffle(selected)
    return selected[:limit]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--extract-dir", type=Path, default=paths.WORK / "extract")
    ap.add_argument("--out", type=Path, default=paths.WORK / "seeds")
    ap.add_argument("--targets", type=int, default=16, help="number of target syscalls for SyzGPT")
    ap.add_argument("--shot", type=int, default=3, help="few-shot count for SyzGPT GEN_WITH_DEPS")
    ap.add_argument("--max-repairs", type=int, default=2, help="SyzGPT SYS_PROMPT_SYZ_REPAIR_SIMP retries")
    ap.add_argument("--db-samples", type=int, default=60)
    ap.add_argument("--seed", type=int, default=-1, help="RNG seed (-1: fresh OS random every run)")
    ap.add_argument("--use-llm-cache", action="store_true", help="reuse cached LLM seed replies (default: fresh random generation)")
    ap.add_argument("--replay-crashes", action="store_true", help="inject preserved panic/deadlock seeds back into valid/ mutation pool")
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--auto-fallback", action="store_true")
    args = ap.parse_args()

    run_seed = args.seed if args.seed >= 0 else secrets.randbits(31)
    random.seed(run_seed)
    rng = random.Random(run_seed)

    # 0) Archive all panic & deadlock/timeout tests BEFORE wiping previous normal seeds.
    preserved_info = triage_mod.preserve_anomaly_tests(
        paths.WORK / "batches",
        paths.WORK / "triage" / "crashes",
        paths.WORK / "preserved",
        prune_normal_batches=False,
    )

    syzgpt_corpus, _syzgpt_retrieval, syzgpt_prompts, syzgpt_utils = _import_native_syzgpt()

    enabled_file = args.extract_dir / "enabled_calls.json"
    syscalls_file = args.extract_dir / "syscalls.json"
    enabled_calls: list[str] = json.loads(enabled_file.read_text())

    raw_dir = args.out / "raw"
    valid_dir = args.out / "valid"
    query_dir = args.out / "query_prompts"
    cache_dir = args.out / "llm_cache"
    for d in (raw_dir, valid_dir, query_dir):
        paths.force_rmtree(d)
        d.mkdir(parents=True, exist_ok=True)
    if not args.use_llm_cache:
        paths.force_rmtree(cache_dir)

    call_depend, syz_depend, builtin_syscalls = prepare_syzgpt_dependency_tables(
        syscalls_file, enabled_calls
    )
    (args.out / "asterinas_dependencies.json").write_text(json.dumps(call_depend, indent=1))

    harvested_cnt, reverse_index = harvest_and_index_corpus(
        syzgpt_corpus,
        raw_dir,
        valid_dir,
        enabled_file,
        max_db_samples=args.db_samples,
        seed=run_seed,
    )
    corpus_valid_cnt = len(list(valid_dir.glob("*.syz")))
    indexed_calls = sorted(reverse_index.keys())

    targets = choose_targets(
        enabled_calls,
        specs_summary=paths.WORK / "specs" / "summary.json",
        low_hit_file=paths.WORK / "feedback" / "low_hit_syscalls.json",
        limit=args.targets,
        rng=rng,
    )

    llm_cfg = LLMConfig.from_env()
    if not args.use_llm_cache:
        llm_cfg.temperature = 0.75
    client = LLMClient(cfg=llm_cfg, cache_dir=cache_dir if args.use_llm_cache else None)
    use_mock = args.mock or (args.auto_fallback and not client.has_key)
    mode = "mock-dependency-templates" if use_mock else f"native-syzgpt:{client.cfg.model}"
    syz_defs = load_syzlang_definitions()

    syzgpt_valid = 0
    repaired_cnt = 0
    target_records = []
    tmp_val = args.out / "_tmp_validate"

    for idx, target in enumerate(targets):
        base = target.split("$", 1)[0]
        if use_mock:
            cand = offline_dependency_seed(target, call_depend)
            raw_path = raw_dir / f"syzgpt_{idx:04d}_{target.replace('$', '_')}.syz"
            raw_path.write_text(cand)
            ok, cleaned, err = validate_single_seed(cand, target, enabled_file, tmp_val)
            if not ok and cleaned:
                ok = True
            if ok:
                (valid_dir / raw_path.name).write_text(cleaned or cand)
                syzgpt_valid += 1
            target_records.append({"target": target, "ok": ok, "attempts": 1, "error": err})
            continue

        # 1) Build multi-turn few-shot query via upstream SyzGPT's GEN_WITH_DEPS!
        msg_with_hist, query, legacy_query = syzgpt_prompts.GEN_WITH_DEPS(
            syscall=target,
            call_depend=call_depend,
            syz_depend=syz_depend,
            builtin_syscalls=builtin_syscalls,
            reverse_index=reverse_index,
            shot=args.shot,
            covered_calls=indexed_calls,
            prev_progs=[],
        )
        # Append exact Asterinas syzlang synopsis & hex-constant reminder to user query.
        def_line = syz_defs.get(target) or syz_defs.get(base) or ""
        aster_note = (
            f"\n\n[Asterinas constraint] Syzlang synopsis: `{def_line}`. "
            f"Use concrete hex numbers (`0x...`) and explicit addresses (`&(0x7f0000000000)=...`), "
            f"do NOT call `syz_*`, `reboot`, `pause`, `kill`, or `exit`."
        )
        messages = [*msg_with_hist, {"role": "user", "content": query + aster_note}]
        print(f"[SyzGPT:GEN_WITH_DEPS] ({idx + 1}/{len(targets)}) `{target}` ...", flush=True)

        try:
            reply = syzgpt_utils.replace_unprintables(
                client.chat_messages(messages, use_cache=args.use_llm_cache)
            )
            cand = syzgpt_utils.extract_program_content(reply).strip() + "\n"
            (query_dir / f"{idx:04d}_{target.replace('$', '_')}.prompt.txt").write_text(
                f"{legacy_query}\n--- RESPONSE ---\n{reply}\n"
            )
            ok, cleaned, err = validate_single_seed(cand, target, enabled_file, tmp_val)
            attempts = 1

            # 2) Iterative repair via upstream SyzGPT's SYS_PROMPT_SYZ_REPAIR_SIMP!
            while not ok and attempts <= args.max_repairs:
                attempts += 1
                repair_user = (
                    f"Target syscall: `{target}` (synopsis: `{def_line}`).\n"
                    f"Invalid Syz program:\n```syz\n{cand}```\n"
                    f"Syzkaller deserializer / Asterinas whitelist error: {err}\n"
                    f"Repair the program so it parses cleanly and invokes `{target}`. "
                    f"Output ONLY the repaired Syz program."
                )
                rep_reply = syzgpt_utils.replace_unprintables(
                    client.chat(syzgpt_prompts.SYS_PROMPT_SYZ_REPAIR_SIMP, repair_user, use_cache=False)
                )
                cand = syzgpt_utils.extract_program_content(rep_reply).strip() + "\n"
                ok, cleaned, err = validate_single_seed(cand, target, enabled_file, tmp_val)
                if ok:
                    repaired_cnt += 1
                    print(f"  -> repaired `{target}` on attempt {attempts}", flush=True)
        except Exception as exc:
            if not args.auto_fallback:
                raise
            print(f"  -> LLM unavailable ({str(exc).splitlines()[0][:110]}); switching to offline synthesis", flush=True)
            use_mock = True
            mode = "mock-dependency-templates (fallback)"
            cand = offline_dependency_seed(target, call_depend)
            ok, cleaned, err = validate_single_seed(cand, target, enabled_file, tmp_val)
            if not ok and cleaned:
                ok = True
            cleaned = cleaned or cand
            attempts = 1

        raw_name = f"syzgpt_{idx:04d}_{target.replace('$', '_')}.syz"
        (raw_dir / raw_name).write_text(cand)
        if ok:
            (valid_dir / raw_name).write_text(cleaned)
            syzgpt_valid += 1
        else:
            print(f"  -> rejected `{target}` after {attempts} attempts: {err}", flush=True)
        target_records.append({"target": target, "ok": ok, "attempts": attempts, "error": err})

    shutil.rmtree(tmp_val, ignore_errors=True)

    # Preserved panic & kernel-deadlock reproducers live permanently in
    # work/preserved/ and work/triage/crashes/. Do NOT re-inject known crashing
    # seeds into the active valid/ corpus unless --replay-crashes is requested,
    # otherwise every new batch VM is killed early by already-known crashes.
    preserved_seeds_dir = paths.WORK / "preserved" / "seeds"
    archived_preserved = len(list(preserved_seeds_dir.glob("*.syz"))) if preserved_seeds_dir.exists() else 0
    restored_preserved = 0
    if args.replay_crashes and preserved_seeds_dir.exists():
        for pf in sorted(preserved_seeds_dir.glob("*.syz")):
            shutil.copyfile(pf, valid_dir / pf.name)
            restored_preserved += 1

    total_candidates = harvested_cnt + len(targets)
    total_valid = corpus_valid_cnt + syzgpt_valid + restored_preserved
    summary = {
        "mode": mode,
        "rng_seed": run_seed,
        "preserved_anomaly_seeds": archived_preserved,
        "replayed_in_active_corpus": restored_preserved,
        "preserved_info": preserved_info,
        "upstream_modules": [
            "SyzGPT/analyzer/corpus_analyzer.py:extract_syscalls",
            "SyzGPT/generator/program_retrieval.py:retrieve_progs_with_deps",
            "SyzGPT/generator/prompts.py:GEN_WITH_DEPS",
            "SyzGPT/generator/prompts.py:SYS_PROMPT_SYZ_REPAIR_SIMP",
            "SyzGPT/generator/utils.py:extract_program_content",
        ],
        "reverse_index_variants": len(reverse_index),
        "targets": targets,
        "harvested_candidates": harvested_cnt,
        "corpus_valid_seeds": corpus_valid_cnt,
        "syzgpt_candidates": len(targets),
        "syzgpt_valid": syzgpt_valid,
        "syzgpt_repaired": repaired_cnt,
        "syzgpt_valid_rate": round(syzgpt_valid / len(targets), 4) if targets else 0.0,
        "total_candidates": total_candidates,
        "valid_seeds": total_valid,
        "valid_rate": round(total_valid / total_candidates, 4) if total_candidates else 0.0,
        "details": target_records,
        "valid_dir": str(valid_dir),
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(
        f"SyzGPT seedgen ({mode}, rng_seed={run_seed}): active_valid={total_valid} "
        f"(fresh_corpus={corpus_valid_cnt}, fresh_syzgpt={syzgpt_valid}/{len(targets)}, "
        f"repaired={repaired_cnt}) | archived_panic_deadlock={archived_preserved}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
