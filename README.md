# 星绽 OS（Asterinas）自动化内核模糊测试集成（KernelGPT + SyzGPT + Syzkaller）

本项目将 **KernelGPT**（系统调用/驱动 `syzlang` 规范自动推断与编译修复）、**SyzGPT**（系统调用依赖感知与种子程序生成）与 **Syzkaller**（程序生成、语料变异与 C 测试程序转译）整合为面向 **星绽 OS（Asterinas v0.19.0, x86_64）** 的一键自动化内核测试与异常复现工作流。

## 架构设计

由于星绽当前尚未提供 Linux `kcov` 覆盖率接口及客机 `sshd` 服务，标准 `syz-manager` 的“SSH + 覆盖率反馈”模式无法直接挂载。本工作流采用**静态规范推断 + 依赖引导种子合成 + Syzkaller 变异批处理 initramfs + KVM/QEMU 串口监控与二分最小化复现**的闭环流水线：

```mermaid
flowchart TB
  subgraph UP["上游仓库（直接调用 / import）"]
    AST["asterinas v0.19.0<br/>arch/x86.rs · syscall/*.rs · ioc!(...)"]
    KGPT["KernelGPT<br/>spec-gen/{repair_spec,output_spec}.py<br/>step-repair-struct.txt"]
    SGPT["SyzGPT<br/>generator/{program_retrieval,prompts,utils}.py<br/>analyzer/corpus_analyzer.py · corpus_24h.db"]
    SYZK["KernelGPT/syzkaller<br/>syz-sysgen · prog · pkg/csource"]
  end

  subgraph PIPE["fuzz/ 自动化漏洞挖掘闭环流水线"]
    P1["① syscalls.py<br/>245 个系统调用提取与对齐"]
    P2["② specgen.py<br/>Rust→syzlang 生成 + 行级自动修复"]
    P3["③ setup.sh syzkaller<br/>syz-sysgen 重编译 (4070+ 变体)"]
    P4["④ seedgen.py<br/>GEN_WITH_DEPS 多层依赖检索 + 种子修复"]
    P5["⑤ syz-aster-gen + batch.py<br/>加权变异 · C 转译 · initramfs.cpio"]
    P6["⑥ init.c + qemu.py<br/>多台 KVM/QEMU 并行执行与串口监控"]
    P7["⑦ triage.py<br/>签名去重 · 二分单程序定位 · 最小化报告"]
  end

  AST --> P1 --> P2
  KGPT --> P2 --> P3
  SYZK --> P3 --> P4
  SGPT --> P4 --> P5
  SYZK --> P5 --> P6 --> P7
  P7 -- "failed_specs.json" --> P2
  P7 -- "low_hit_syscalls.json" --> P4
```

## 目录结构

| 路径 | 说明 |
|---|---|
| `.devcontainer/` | VS Code / Antigravity Dev Container 配置（预装 Go 1.21、Python 依赖、Rust/QEMU 环境及 Antigravity/Codex 插件） |
| `Makefile` / `fuzz/run.sh` | 顶层一键入口（`setup` / `extract` / `specgen` / `seedgen` / `fuzz` / `triage` / `test` / `all`） |
| `fuzz/config.toml` | LLM 模型、批次大小、每程序调用数、超时时间与并行 QEMU 实例数配置 |
| `fuzz/env/` | Go 1.21 自动安装、Syzkaller 工具链编译、星绽内核（`vmm-direct`）容器化编译 |
| `fuzz/tools/syz-aster-info/` | 导出当前 Syzkaller `linux/amd64` 已编译系统调用元数据的 Go 工具 |
| `fuzz/tools/syz-aster-gen/` | 按星绽白名单过滤/校验种子、变异并批量输出 `.syz` 与独立 `.c` 源码的 Go 工具 |
| `fuzz/extract/syscalls.py` | 星绽 `x86_64` 分发表与 Rust 实现提取器 |
| `fuzz/kernelgpt/specgen.py` | KernelGPT 星绽 Rust 适配层（支持 DeepSeek 在线生成/修复与离线 Rust 类型推断双模式） |
| `fuzz/syzgpt/seedgen.py` | SyzGPT 星绽种子生成与校验适配层（复用 SyzGPT 依赖图与语料库，支持在线/离线双模式） |
| `fuzz/runner/` | 客机 PID 1 执行器 `init.c`、批次编译器 `batch.py` 与并行 KVM/QEMU 监控器 `qemu.py` |
| `fuzz/triage/triage.py` | 崩溃签名去重、二分单程序定位、Delta-Debugging 最小化、报告与反馈生成 |
| `fuzz/tests/test_pipeline.py` | 流水线各阶段校验与 QEMU 客机人工注入 Panic 检测/二分定位回归测试 |
| `KernelGPT/`、`SyzGPT/`、`asterinas/` | 上游组件与星绽 OS 0.19.0 源码树 |
| `work/` | 运行期产物（提取数据、编译规范、合法种子、测试批次、QEMU 串口日志与分类报告） |

## 环境要求与 Dev Container / LLM 配置

- **方式 A · 使用 Dev Container（推荐，开箱即用）**：
  - 在 VS Code / Antigravity 中执行 **`Dev Containers: Reopen in Container`**，容器基于 `asterinas/dev:0.19.0-20261012` 自动构建（[`.devcontainer/Dockerfile`](.devcontainer/Dockerfile)），在构建阶段自动安装 **Go 1.21.13**、`bear`/`jq`/`ripgrep` 及 KernelGPT/SyzGPT 所需的 Python 依赖（`loguru`、`requests`、`openai`、`jsonschema`、`tiktoken`），自动安装 **Google Antigravity**（`google.google-antigravity`）、**Codex**（`openai.chatgpt`）、`rust-analyzer`、`golang.go`、`ms-python.python` 等插件，并在首次创建后通过 [`post-create.sh`](.devcontainer/post-create.sh) 自动编译 Syzkaller 工具链与星绽内核（容器内直接调用本地 `/usr/local/qemu/bin/qemu-system-x86_64` 与 `/dev/kvm`，无需嵌套 Docker）。
- **方式 B · 宿主机直接运行**：Linux `x86_64`、Docker（已存在本地镜像 `asterinas/dev:0.19.0-20261012`）、Python 3.10+、`gcc`（支持 `-static`）、`cpio`，推荐具备 `/dev/kvm`；`make setup` 会自动下载 Go 1.21.13 到 `.deps/go/`。
- **LLM 配置（可选）**：复制 `.env.example` 为 `.env` 并填入密钥（默认兼容 DeepSeek 官方 OpenAI 接口）：

```bash
cp .env.example .env
# 编辑 .env 填入 LLM_API_KEY=sk-...
```

> 若未配置 `LLM_API_KEY`，`specgen` 与 `seedgen` 在 `--auto-fallback`（默认开启）下会自动切换至内置的离线 Rust 签名/结构体合成器与 SyzGPT 依赖图模板合成器，离线即可跑通完整闭环。

## 快速开始

### 1. 克隆仓库与一键运行全流程

本项目包含两层 Git 子模块（顶层 `asterinas`、`KernelGPT`、`SyzGPT`，以及嵌套的 `KernelGPT/syzkaller`；**无需**拉取数 GB 的 `KernelGPT/linux`）：

```bash
# 新克隆仓库后初始化所需子模块（跳过庞大的 KernelGPT/linux），或直接由 setup 自动拉取
git submodule update --init --depth 1 asterinas KernelGPT SyzGPT
git -C KernelGPT submodule update --init --depth 1 syzkaller

make all
# 等价于 ./fuzz/run.sh all
```

### 2. 分阶段执行与常用参数

```bash
# Phase 0: 安装 Go、编译 Syzkaller 宿主工具与星绽内核 ELF
./fuzz/run.sh setup

# Phase 1: 提取星绽 245 个 x86_64 系统调用并与 Syzkaller 对齐
./fuzz/run.sh extract

# Phase 2-3: 运行 KernelGPT 生成星绽缺失系统调用及 ioctl 的 syzlang 规范并重编译 Syzkaller
# （配置了 .env 则调用 LLM + syz-sysgen 自动修复；加 --mock 强制离线合成）
./fuzz/run.sh specgen

# Phase 4: 运行 SyzGPT 提取星绽调用依赖、筛选语料并生成合法种子
./fuzz/run.sh seedgen --targets 20 --db-samples 60

# Phase 5-7: 生成批次并在并行 KVM/QEMU 星绽客机中执行 + 自动分类出报告
./fuzz/run.sh fuzz --batches 4 --batch-size 24 --workers 2

# Phase 7: 单独对已有批次重跑崩溃去重、二分定位、最小化与覆盖统计报告
./fuzz/run.sh triage

# 运行自动化回归测试（含真实 QEMU 客机注入 Panic 检测与二分隔离测试）
./fuzz/run.sh test
```

## 各模块的输入与输出（数据契约表）

各模块之间完全通过 `work/` 下的文件解耦，可以直接对照 `work/` 目录里的实际产物边看代码边核对：

### 0. 环境构建模块：[`fuzz/env/setup.sh`](fuzz/env/setup.sh)
- **输入**：
  - `KernelGPT/syzkaller/` 上游源码 + 两个扩展工具 [`fuzz/tools/syz-aster-info/main.go`](fuzz/tools/syz-aster-info/main.go)、[`fuzz/tools/syz-aster-gen/main.go`](fuzz/tools/syz-aster-gen/main.go)
  - `work/specs/accepted/*.txt(.const)`（若已由 KernelGPT 生成，自动拷入 `sys/linux/asterinas_*.txt` 参与重编译）
  - `asterinas/` 内核源码 + Docker 镜像 `asterinas/dev:0.19.0-20261012`
- **输出**：
  - `.deps/go/`（Go 1.21 工具链）
  - `KernelGPT/syzkaller/bin/{syz-sysgen, syz-mutate, syz-prog2c, syz-db, syz-execprog, syz-aster-info, syz-aster-gen}`
  - `asterinas/target/osdk/asterinas/asterinas-osdk-bin.elf`（可直接传给 QEMU `-kernel` 的星绽内核镜像）

### 1. 系统调用提取模块：[`fuzz/extract/syscalls.py`](fuzz/extract/syscalls.py)
- **输入**：
  - 星绽分发表 [`asterinas/kernel/core/src/syscall/arch/x86.rs`](asterinas/kernel/core/src/syscall/arch/x86.rs)（解析 `SYS_XXX = N => sys_xxx(args[..k])`）
  - 星绽系统调用目录 `asterinas/kernel/core/src/syscall/**/*.rs`（提取每个 `sys_*` 的起止行、Rust 签名与函数体）
  - `syz-aster-info` 输出的当前 Syzkaller `linux/amd64` 全部系统调用 JSON
- **输出**（位于 `work/extract/`）：
  - `syscalls.json`：245 条星绽系统调用完整记录（调用号、参数个数、Rust 源码文本、映射到的 Syzkaller 调用变体）
  - `enabled_calls.json`：星绽支持的 Syzkaller 调用名白名单（自动剔除 `reboot`/`kill`/`pause`/`exit` 等会中断客机批处理的调用）
  - `unmapped.json`：星绽已实现但当前 Syzkaller 尚无描述的系统调用列表

### 2. KernelGPT 规范生成与修复模块：[`fuzz/kernelgpt/specgen.py`](fuzz/kernelgpt/specgen.py)
- **输入**：
  - `work/extract/syscalls.json` 与 `KernelGPT/syzkaller/sys/linux/*.txt`（找出上游缺失描述的系统调用）
  - 星绽对应模块的完整 `.rs` 源码文件（含结构体定义、`bitflags!`、以及全内核 `ioc!(...)` 宏定义）
  - KernelGPT 修复提示词模板 [`KernelGPT/spec-gen/prompt_template/step-repair-struct.txt`](KernelGPT/spec-gen/prompt_template/step-repair-struct.txt) + `.env` 中的 DeepSeek 配置
- **输出**（位于 `work/specs/`）：
  - `accepted/<name>.txt` 与 `<name>.txt.const`：通过 `syz-sysgen` 真实编译校验的 `syzlang` 描述与 `amd64` 常量文件（随后自动触发 `setup.sh syzkaller` 和 `syscalls.py` 刷新白名单）
  - `summary.json`：每个目标采用模式、尝试修复轮数、接受/拒绝列表
  - `work/feedback/failed_specs.json`：多次修复仍未通过 `syz-sysgen` 的报错详情

### 3. SyzGPT 种子生成与清洗模块：[`fuzz/syzgpt/seedgen.py`](fuzz/syzgpt/seedgen.py)
- **输入**：
  - `work/extract/syscalls.json`、`enabled_calls.json`
  - SyzGPT 调用级依赖图 `SyzGPT/data/dependencies/call_level/call_dependencies_all.json`
  - SyzGPT 语法提示词 [`SyzGPT/generator/prompts.py`](SyzGPT/generator/prompts.py)（`SYS_PROMPT_SYZ_SYNTAX`）、示例集 `SyzGPT/examples/syz-programs`、语料库 `SyzGPT/data/corpus_24h.db`
  - 上一轮反馈文件 `work/feedback/low_hit_syscalls.json` 与 `work/specs/summary.json`（优先挑选新规范和低命中调用）
- **输出**（位于 `work/seeds/`）：
  - `asterinas_dependencies.json`：裁剪到星绽 245 个系统调用范围内的前置/后置依赖表
  - `raw/*.syz`：解包语料 + DeepSeek 生成的原始候选 `.syz` 程序
  - `valid/*.syz`：经 `syz-aster-gen -validate` 反序列化校验、并自动删掉非星绽调用后的纯净合法种子
  - `summary.json`：候选总数、合法种子数及有效率统计

### 4. 程序生成、变异与镜像打包模块：[`fuzz/tools/syz-aster-gen/main.go`](fuzz/tools/syz-aster-gen/main.go) + [`fuzz/runner/batch.py`](fuzz/runner/batch.py)
- **输入**：
  - `work/extract/enabled_calls.json`（构建 Syzkaller `ChoiceTable`）
  - `work/seeds/valid/*.syz`（按 `--mutate 0.7` 概率从种子克隆变异，`0.3` 概率全新生成）
  - 客机 PID 1 源码 [`fuzz/runner/init.c`](fuzz/runner/init.c)
- **输出**（位于 `work/batches/<batch-id>/`）：
  - `src/p00000.syz`、`src/p00000.c` … + `src/gen.json`（每个程序的来源 `mutate`/`generate` 与调用数）
  - `rootfs/`（包含静态编译的 `/init`、程序清单 `/fuzz/list`、静态测试二进制 `/fuzz/bin/p00000` …）
  - `initramfs.cpio` + `batch.json`（可直接挂载进 QEMU `-initrd` 的未压缩 `newc` 归档）

### 5. 星绽客机与并行 QEMU 执行模块：[`fuzz/runner/init.c`](fuzz/runner/init.c) + [`fuzz/runner/qemu.py`](fuzz/runner/qemu.py)
- **输入**：
  - 星绽内核 `asterinas-osdk-bin.elf` + 批次 `initramfs.cpio` + `batch.json`
- **内部通信协议**（理解执行器最关键的 5 行串口标记）：
  - 客机 `/init` 挂载 `proc/sysfs/devtmpfs/devpts/tmpfs/cgroup2` 后输出 `@@AF BOOT`；
  - 每个测试程序在独立进程组与临时目录中启动，前后打印 `@@AF START p00000` 与 `@@AF END p00000 exit=0 ms=21`（超时则 `SIGKILL` 整个进程组并打印 `timeout`）；
  - 程序内部由 Syzkaller `Trace` 模式打印每个调用结果 `### call=0 errno=9`；
  - 全部跑完输出 `@@AF DONE` 并关机；若内核崩溃则串口会出现 `Uncaught panic:` 或 `Oops!`。
- **输出**（位于 `work/batches/<batch-id>/run/`）：
  - `serial.log` / `uart.log`：完整控制台与串口原始日志
  - `run.json`：结构化判定结果（`verdict`: `pass` / `panic` / `oops` / `vm_hang` / `vm_timeout` / `boot_fail`，每个程序耗时与状态、怀疑触发崩溃的 `suspect_program`、Panic 堆栈片段）

### 6. 崩溃去重、二分复现、最小化与反馈模块：[`fuzz/triage/triage.py`](fuzz/triage/triage.py)
- **输入**：
  - `work/batches/*/run/run.json`、`serial.log` 及对应的 `src/*.syz`、`src/*.c`
- **处理逻辑**：
  1. 提取 Panic 的源码位置 `at file.rs:line` 与去地址化消息计算 12 位哈希签名去重；
  2. 对触发异常的批次在干净 QEMU 中做二分查找（`isolate_culprit`），确认独立单程序可复现；
  3. 对单程序 `.syz` 逐行删除并重编译进 QEMU 验证（Delta-Debugging `minimize_syz_program`），得到最短复现序列；
  4. 将串口里的 `### call=i errno=e` 对齐回 `pNNNNN.syz` 的第 `i` 条语句，统计所有系统调用的尝试次数与成功（`errno == 0`）次数。
- **输出**：
  - `work/triage/report.md`、`report.json`：人类可读与结构化总报告
  - `work/triage/crashes/<sig_id>/{repro.c, repro.syz, repro.min.syz, repro_serial.log}`：每个独立崩溃的最小复现包
  - `work/feedback/low_hit_syscalls.json`：回传给 [`fuzz/syzgpt/seedgen.py`](fuzz/syzgpt/seedgen.py) 下一轮优先生成种子的低命中/未命中系统调用清单
