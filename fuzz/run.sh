#!/usr/bin/env bash
# Unified CLI entrypoint for the Asterinas KernelGPT + SyzGPT + Syzkaller workflow.
#
# Usage:
#   ./fuzz/run.sh setup      # Phase 0: Go, Syzkaller tools, Asterinas kernel
#   ./fuzz/run.sh extract    # Phase 1: Extract Asterinas x86_64 syscalls & map to Syzkaller
#   ./fuzz/run.sh specgen    # Phase 2-3: KernelGPT Rust->syzlang generation + syz-sysgen repair
#   ./fuzz/run.sh seedgen    # Phase 4: SyzGPT dependency & seed generation + validation
#   ./fuzz/run.sh fuzz       # Phase 5-7: Generate batches, run parallel QEMU VMs, triage
#   ./fuzz/run.sh triage     # Phase 7: Re-run deduplication, repro isolation & report
#   ./fuzz/run.sh test       # Run offline + QEMU panic-injection verification suite
#   ./fuzz/run.sh all        # Run setup -> extract -> specgen -> seedgen -> fuzz
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

cmd=${1:-all}
shift || true

case "$cmd" in
    setup)
        bash "$ROOT/fuzz/env/setup.sh" "$@"
        ;;
    extract)
        python3 "$ROOT/fuzz/extract/syscalls.py" "$@"
        ;;
    specgen)
        python3 "$ROOT/fuzz/kernelgpt/specgen.py" --auto-fallback "$@"
        ;;
    seedgen)
        python3 "$ROOT/fuzz/syzgpt/seedgen.py" --auto-fallback "$@"
        ;;
    fuzz)
        python3 "$ROOT/fuzz/campaign.py" "$@"
        ;;
    triage)
        python3 "$ROOT/fuzz/triage/triage.py" "$@"
        ;;
    test)
        python3 "$ROOT/fuzz/tests/test_pipeline.py" "$@"
        ;;
    all)
        bash "$ROOT/fuzz/env/setup.sh" all
        python3 "$ROOT/fuzz/extract/syscalls.py"
        python3 "$ROOT/fuzz/kernelgpt/specgen.py" --auto-fallback
        python3 "$ROOT/fuzz/syzgpt/seedgen.py" --auto-fallback
        python3 "$ROOT/fuzz/campaign.py" --prune-normal "$@"
        ;;
    *)
        echo "Usage: $0 {setup|extract|specgen|seedgen|fuzz|triage|test|all} [args...]" >&2
        exit 2
        ;;
esac
