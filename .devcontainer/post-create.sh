#!/usr/bin/env bash
# Runs automatically once after the Dev Container is created.
# Builds Syzkaller host tools, Asterinas vmm-direct kernel ELF, and refreshes
# the initial syscall extraction table if not yet built.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

git config --global --add safe.directory '*' || true

echo "[devcontainer] Verifying pre-installed toolchains..."
go version
python3 --version
rustc --version
qemu-system-x86_64 --version | head -1

echo "[devcontainer] Running ./fuzz/run.sh setup ..."
./fuzz/run.sh setup

if [[ ! -f "$ROOT/work/extract/syscalls.json" ]]; then
    echo "[devcontainer] Extracting Asterinas x86_64 syscall table ..."
    ./fuzz/run.sh extract
fi

echo "[devcontainer] Ready. Configure LLM_API_KEY in .env and run: ./fuzz/run.sh all"
