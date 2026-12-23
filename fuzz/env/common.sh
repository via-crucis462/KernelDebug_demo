# Shared paths for all fuzz/ scripts. Source this file; do not execute it.
ROOT=${ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}
DEPS="$ROOT/.deps"
WORK="${WORK:-$ROOT/work}"
SYZ="$ROOT/KernelGPT/syzkaller"
ASTER="$ROOT/asterinas"
GO_VERSION=1.21.13
GO_MIRROR=${GO_MIRROR:-https://golang.google.cn/dl}
if command -v go >/dev/null 2>&1; then
    GO=$(command -v go)
else
    GO="$DEPS/go/bin/go"
fi
ASTER_IMAGE=${ASTER_IMAGE:-asterinas/dev:0.19.0-20261012}
ASTER_KERNEL="$ASTER/target/osdk/asterinas/asterinas-osdk-bin.elf"

# True when already executing inside the asterinas/dev (or devcontainer) environment.
in_aster_container() {
    [[ -x /usr/local/qemu/bin/qemu-system-x86_64 && -d "${VDSO_LIBRARY_DIR:-/root/linux_vdso}" ]]
}

# Run a command in the Asterinas dev environment: directly when already inside
# the Dev Container, or via `docker run` when invoked from the host.
aster_docker() {
    if in_aster_container; then
        mkdir -p "$DEPS/cargo-osdk-bin"
        if [[ ! -L /root/osdk-bin && ! -e /root/osdk-bin ]]; then
            ln -s "$DEPS/cargo-osdk-bin" /root/osdk-bin
        fi
        (
            cd "$ASTER"
            export RUSTUP_TOOLCHAIN=nightly-2026-07-21
            export VDSO_LIBRARY_DIR="${VDSO_LIBRARY_DIR:-/root/linux_vdso}"
            export PATH="$DEPS/cargo-osdk-bin/bin:/root/osdk-bin/bin:$PATH"
            "$@"
        )
        return
    fi
    local kvm=() proxy=() cache=()
    [[ -e /dev/kvm ]] && kvm=(--device /dev/kvm)
    # Forward the host proxy (network is shared with --network host).
    for v in http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY; do
        [[ -n "${!v:-}" ]] && proxy+=(-e "$v=${!v}")
    done
    # Dedicated cargo git cache (seeded from the host's on first use) so the
    # root-owned files written by the container stay out of ~/.cargo.
    if [[ ! -d "$DEPS/cargo-git" ]]; then
        mkdir -p "$DEPS/cargo-git"
        [[ -d "$HOME/.cargo/git" ]] && cp -a "$HOME/.cargo/git/." "$DEPS/cargo-git/"
    fi
    cache=(-v "$DEPS/cargo-git:/root/.cargo/git")
    docker run --rm --network host "${kvm[@]}" "${proxy[@]}" "${cache[@]}" \
        -e RUSTUP_TOOLCHAIN=nightly-2026-07-21 \
        -v "$ASTER:/root/asterinas" \
        -v "$DEPS/cargo-osdk-bin:/root/osdk-bin" \
        -v "$ROOT:$ROOT" \
        -w /root/asterinas "$ASTER_IMAGE" "$@"
}
