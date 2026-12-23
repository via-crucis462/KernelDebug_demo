#!/usr/bin/env bash
# Phase 0: toolchain setup. Idempotent.
#   - Go toolchain in .deps/go
#   - syzkaller host tools (KernelGPT/syzkaller @ 500bfdc) + our syz-aster-info
#   - Asterinas kernel built inside the asterinas/dev image (vmm-direct boot)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/fuzz/env/common.sh"

step() { printf '\n==> %s\n' "$*"; }

setup_submodules() {
    # Ensure top-level submodules (asterinas, KernelGPT, SyzGPT) and nested
    # KernelGPT/syzkaller are initialized on a fresh `git clone`, while
    # intentionally skipping KernelGPT/linux (multi-GB Linux kernel tree).
    [[ -e "$ROOT/.git" ]] || return 0

    local need_top=0
    for sub_marker in "asterinas/Cargo.toml" "KernelGPT/pyproject.toml" "SyzGPT/config.py"; do
        local sub_dir="${sub_marker%%/*}"
        if [[ ! -f "$ROOT/$sub_marker" ]]; then
            # Remove any untracked files (e.g. tools copied before submodule init)
            # so `git submodule update` does not fail on a non-empty directory.
            [[ ! -e "$ROOT/$sub_dir/.git" ]] && rm -rf "$ROOT/$sub_dir"
            need_top=1
        fi
    done
    if [[ "$need_top" -eq 1 ]]; then
        step "Initializing top-level git submodules (asterinas, KernelGPT, SyzGPT)"
        git -C "$ROOT" submodule update --init --depth 1 asterinas KernelGPT SyzGPT \
            || git -C "$ROOT" submodule update --init asterinas KernelGPT SyzGPT
    fi

    if [[ ! -f "$SYZ/go.mod" ]]; then
        step "Initializing nested submodule KernelGPT/syzkaller (skipping KernelGPT/linux)"
        [[ ! -e "$SYZ/.git" ]] && rm -rf "$SYZ"
        git -C "$ROOT/KernelGPT" submodule update --init --depth 1 syzkaller \
            || git -C "$ROOT/KernelGPT" submodule update --init syzkaller
    fi

    [[ -f "$SYZ/go.mod" ]] || {
        echo "error: $SYZ/go.mod still missing; initialize git submodules first." >&2
        exit 1
    }
}

setup_go() {
    if [[ -x "$GO" ]] && "$GO" version | grep -qE "go1\.(2[1-9]|[3-9][0-9])"; then return; fi
    step "Installing Go $GO_VERSION"
    mkdir -p "$DEPS"
    local tgz="$DEPS/go.tgz"
    curl -fsSL "$GO_MIRROR/go$GO_VERSION.linux-amd64.tar.gz" -o "$tgz"
    rm -rf "$DEPS/go" && tar -C "$DEPS" -xzf "$tgz" && rm "$tgz"
    GO="$DEPS/go/bin/go"
}

build_syzkaller() {
    step "Building syzkaller host tools"
    for tool in syz-aster-info syz-aster-gen; do
        mkdir -p "$SYZ/tools/$tool"
        cp "$ROOT/fuzz/tools/$tool/main.go" "$SYZ/tools/$tool/main.go"
    done
    # Extra syzlang descriptions produced by KernelGPT (phase 2) live here.
    rm -f "$SYZ"/sys/linux/asterinas_*.txt "$SYZ"/sys/linux/asterinas_*.txt.const
    if compgen -G "$WORK/specs/accepted/*.txt" >/dev/null; then
        for f in "$WORK"/specs/accepted/*.txt; do
            cp "$f" "$SYZ/sys/linux/asterinas_$(basename "$f")"
            [[ -f "$f.const" ]] && cp "$f.const" "$SYZ/sys/linux/asterinas_$(basename "$f").const"
        done
    fi
    (
        cd "$SYZ"
        export PATH="$(dirname "$GO"):$DEPS/go/bin:$PATH" GOFLAGS=-buildvcs=false
        go build -o bin/syz-sysgen ./sys/syz-sysgen
        bin/syz-sysgen
        for t in syz-mutate syz-prog2c syz-db syz-execprog syz-aster-info syz-aster-gen; do
            go build -o "bin/$t" "./tools/$t"
        done
    )
}

build_kernel() {
    step "Building Asterinas kernel (docker: $ASTER_IMAGE)"
    mkdir -p "$WORK/logs"
    aster_docker bash -lc '
        set -e
        export PATH=/root/osdk-bin/bin:$PATH
        # OSDK_LOCAL_DEV=1 is required so generated base crates point to local
        # workspace paths (/root/asterinas/ostd) instead of crates.io ostd.
        if [[ ! -x /root/osdk-bin/bin/cargo-osdk || ! -f /root/osdk-bin/.local_dev ]]; then
            OSDK_LOCAL_DEV=1 cargo install --locked --force --path osdk --root /root/osdk-bin
            touch /root/osdk-bin/.local_dev
        fi
        base=target/osdk/asterinas-run-base
        [[ -d $base ]] && cp Cargo.lock $base/Cargo.lock
        osdk_build() {
            (cd kernel && OSDK_LOCAL_DEV=1 cargo osdk build --target-arch x86_64 \
                --boot-method=vmm-direct --kcmd-args="loglevel=error" \
                --kcmd-args="console=hvc0" --init-args="/init")
        }
        if ! osdk_build; then
            # On a clean checkout, the first invocation creates $base and
            # resolves newer crates than the pinned nightly supports; re-seed
            # with the workspace lockfile and build again (OSDK reuses $base).
            cp Cargo.lock $base/Cargo.lock
            osdk_build
        fi
    ' 2>&1 | tee "$WORK/logs/kernel-build.log" | tail -10
    [[ -f "$ASTER_KERNEL" ]] || {
        echo "kernel image missing: $ASTER_KERNEL" >&2
        exit 1
    }
}

case "${1:-all}" in
    submodules) setup_submodules ;;
    go) setup_go ;;
    syzkaller) setup_submodules; setup_go; build_syzkaller ;;
    kernel) setup_submodules; build_kernel ;;
    all) setup_submodules; setup_go; build_syzkaller; build_kernel ;;
    *) echo "usage: $0 [submodules|go|syzkaller|kernel|all]" >&2; exit 2 ;;
esac
