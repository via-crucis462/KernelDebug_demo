#!/usr/bin/env python3
"""Phase 1: extract the Asterinas x86_64 syscall table and map it to syzkaller.

Outputs (in work/extract/):
  syscalls.json       one record per Asterinas syscall: number, name, handler,
                      argc, source location, signature, implementation text,
                      and the syzkaller calls (incl. $variants) with that number.
  enabled_calls.json  syzkaller call names usable on Asterinas (for the
                      enable_syscalls whitelist and program generation).
  unmapped.json       Asterinas syscalls syzkaller has no description for
                      (candidates for KernelGPT spec generation).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import paths  # noqa: E402

# Calls excluded from fuzzing batches by default: reboot shuts down the VM,
# kill(-1) can terminate the runner, pause blocks until per-prog timeout,
# exit/exit_group abort remaining calls, and rt_sigreturn triggers a known
# unfixed Ring-0 #GP in Asterinas (_xrstor64) that halts the batch VM immediately
# (archived in work/triage/crashes & work/preserved; pass --allow-disruptive to re-enable).
DEFAULT_DENY_BASES = {"reboot", "kill", "pause", "exit", "exit_group"}

TABLE_RE = re.compile(
    r"^\s*(SYS_[A-Z0-9_]+)\s*=\s*(\d+)\s*=>\s*(sys_\w+)\s*\(\s*args\s*\[\s*\.\.\s*(\d+)\s*\]"
)
FN_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?fn\s+(sys_\w+)\s*(?:<[^>]*>)?\s*\(")


def parse_table(arch_file: Path) -> list[dict]:
    rows, inside = [], False
    for lineno, line in enumerate(arch_file.read_text().splitlines(), 1):
        if "impl_syscall_nums_and_dispatch_fn!" in line and "{" in line:
            inside = True
            continue
        if inside and line.strip() == "}":
            break
        if inside:
            m = TABLE_RE.match(line)
            if m:
                const, nr, handler, argc = m.groups()
                rows.append({
                    "name": const[4:].lower(),
                    "nr": int(nr),
                    "handler": handler,
                    "argc": int(argc),
                    "table_line": lineno,
                })
    return rows


def _strip_code(line: str) -> str:
    """Remove string/char literals and line comments for brace counting."""
    line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
    line = re.sub(r"'(?:\\.|[^'\\])'", "''", line)
    return line.split("//", 1)[0]


def index_handlers(syscall_dir: Path) -> dict[str, dict]:
    found: dict[str, dict] = {}
    for path in sorted(syscall_dir.rglob("*.rs")):
        lines = path.read_text().splitlines()
        i = 0
        while i < len(lines):
            m = FN_RE.match(lines[i])
            if not m:
                i += 1
                continue
            name, start, depth, opened, sig = m.group(1), i, 0, False, []
            j = i
            while j < len(lines):
                code = _strip_code(lines[j])
                if not opened:
                    sig.append(lines[j].strip())
                for ch in code:
                    if ch == "{":
                        depth += 1
                        opened = True
                    elif ch == "}":
                        depth -= 1
                if opened and depth == 0:
                    break
                j += 1
            signature = " ".join(sig)
            signature = signature[: signature.find("{")].strip() if "{" in signature else signature
            if name not in found:  # first definition wins (cfg variants are rare)
                found[name] = {
                    "file": str(path.relative_to(paths.ASTER)),
                    "start_line": start + 1,
                    "end_line": j + 1,
                    "signature": signature,
                    "code": "\n".join(lines[start : j + 1]),
                }
            i = j + 1
    return found


def load_syz_calls() -> list[dict]:
    exe = paths.SYZ / "bin" / "syz-aster-info"
    if not exe.exists():
        sys.exit(f"{exe} missing: run fuzz/env/setup.sh syzkaller first")
    out = subprocess.run([str(exe), "-os", "linux", "-arch", "amd64"],
                         check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def main() -> int:
    # 创建命令行参数解析器：使用模块顶部的文档字符串作为说明，并保留原始换行格式
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    # 添加 --out 参数：指定提取结果 JSON 的输出目录，默认为 work/extract
    ap.add_argument("--out", type=Path, default=paths.WORK / "extract")
    # 添加 --allow-disruptive 开关：默认过滤掉会关机/卡死/提前退出的系统调用，加上此参数则保留
    ap.add_argument("--allow-disruptive", action="store_true", help="keep reboot/kill/pause/exit in enabled_calls")
    # 解析命令行传入的参数
    args = ap.parse_args()

    # 定位星绽内核系统调用源码根目录：asterinas/kernel/core/src/syscall
    syscall_dir = paths.ASTER / "kernel/core/src/syscall"
    # 解析 arch/x86.rs 中的分发表宏，得到列表，每项形如：
    # {"name": "read", "nr": 0, "handler": "sys_read", "argc": 3, "table_line": 189}
    table = parse_table(syscall_dir / "arch/x86.rs")
    # 防御性检查：若分发表为空（例如上游改了宏写法），报错并以非零状态退出
    if not table:
        sys.exit("no syscall table rows parsed; has the dispatch macro changed?")
    # 递归扫描 syscall_dir 下所有 .rs 文件，建立 {处理函数名: 源码位置/签名/完整函数体} 字典
    handlers = index_handlers(syscall_dir)

    # 建立 {x86_64 系统调用号: [Syzkaller 调用元数据列表]} 的反向索引
    # （一个调用号可能对应多个具体化变体，例如 16 号 ioctl 对应 ioctl$FIONBIO、ioctl$TCGETS 等上千个变体）
    by_nr: dict[int, list[dict]] = {}
    # 调用编译好的 Go 工具 syz-aster-info，遍历 Syzkaller linux/amd64 平台的所有已知调用
    for c in load_syz_calls():
        # 跳过 Syzkaller 内部伪系统调用（syz_* 需要客机辅助函数支持）以及被标记为 disabled 的调用
        if c["call_name"].startswith("syz_") or c["attrs"]["disabled"]:
            continue
        # 按系统调用号 nr 归组追加到 by_nr 字典中
        by_nr.setdefault(c["nr"], []).append(c)

    # 初始化四个汇总容器：
    # records: 完整对齐记录；enabled: 可启用的 Syzkaller 调用集合；
    # unmapped: Syzkaller 缺失描述的星绽调用名；missing_src: 没找到 Rust 源码的 handler 名
    records, enabled, unmapped, missing_src = [], set(), [], []
    # 逐条遍历星绽 x86_64 分发表中的 245 个系统调用
    for row in table:
        # 用分发表里的 handler 名（如 "sys_read"）去源码索引字典里查对应的 Rust 实现信息
        src = handlers.get(row["handler"])
        # 如果没查到对应源码定义，记录下来以便最后告警
        if src is None:
            missing_src.append(row["handler"])
        # 通过相同的系统调用号 row["nr"]，取出 Syzkaller 中对应的所有调用/变体名称并排序
        syz = sorted(c["name"] for c in by_nr.get(row["nr"], []))
        # 若开启了 --allow-disruptive，或者当前星绽调用不在黑名单（reboot/kill/pause/exit/exit_group）内：
        if args.allow_disruptive or row["name"] not in DEFAULT_DENY_BASES:
            # 将对应的 Syzkaller 调用加入白名单集合 enabled
            enabled.update(
                s for s in syz
                # 对变体名按 "$" 切取基础调用名（如 "ioctl$FIONBIO" -> "ioctl"）再做一次黑名单校验
                if args.allow_disruptive or s.split("$", 1)[0] not in DEFAULT_DENY_BASES
            )
        # 如果该调用号在 Syzkaller 里没有任何可用描述（syz 为空列表），归入 unmapped 交给后续 KernelGPT 生成
        if not syz:
            unmapped.append(row["name"])
        # 合并分发表信息 row、Rust 源码信息 src 与 Syzkaller 变体列表 syz，存入总表 records
        records.append({**row, "source": src, "syz_calls": syz})

    # 确保输出目录（默认 work/extract）存在，父目录不存在时一并创建
    args.out.mkdir(parents=True, exist_ok=True)
    # 写出完整系统调用对齐表 syscalls.json（供 KernelGPT 和 SyzGPT 读取源码与调用号）
    (args.out / "syscalls.json").write_text(json.dumps(records, indent=1))
    # 写出排序后的启用调用白名单 enabled_calls.json（供 syz-aster-gen 生成/清洗程序时限制范围）
    (args.out / "enabled_calls.json").write_text(json.dumps(sorted(enabled), indent=1))
    # 写出未映射系统调用清单 unmapped.json（供 KernelGPT 补充生成 syzlang 规范）
    (args.out / "unmapped.json").write_text(json.dumps(unmapped, indent=1))

    # 打印统计摘要：星绽总调用数、成功定位到 Rust 源码的处理函数数
    print(f"asterinas syscalls: {len(table)}  handlers located: {len(table) - len(missing_src)}")
    # 打印统计摘要：最终启用的 Syzkaller 调用变体总数、尚无 Syzkaller 描述的星绽调用数
    print(f"syzkaller calls enabled: {len(enabled)}  asterinas syscalls w/o syz description: {len(unmapped)}")
    # 若存在未定位到源码的 handler，打印提示便于排查
    if missing_src:
        print("handlers without source:", ", ".join(missing_src))
    # 打印输出目录路径
    print(f"written to {args.out}")
    # 返回退出码 0 表示执行成功
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
