# SPDX-License-Identifier: MPL-2.0
# Dev Container for Asterinas OS + KernelGPT + SyzGPT + Syzkaller Fuzzing Integration.
# Extends the official Asterinas dev image (Rust nightly-2026-07-21, QEMU 10.2.1,
# Linux vDSO, OVMF, gcc -static, clang, cpio) with Go 1.21 and Python dependencies
# required by Syzkaller, KernelGPT, and SyzGPT.
FROM asterinas/dev:0.19.0-20261012

ARG GO_VERSION=1.21.13
ARG GO_MIRROR=https://golang.google.cn/dl
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
ARG DEBIAN_FRONTEND=noninteractive

# Switch APT to domestic HTTPS mirror for reliable, proxy-free container builds,
# and install Python pip + build/analysis utilities.
RUN if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then \
        sed -i 's|http://archive.ubuntu.com/ubuntu/|https://mirrors.tuna.tsinghua.edu.cn/ubuntu/|g; s|http://security.ubuntu.com/ubuntu/|https://mirrors.tuna.tsinghua.edu.cn/ubuntu/|g' /etc/apt/sources.list.d/ubuntu.sources; \
    fi \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        bear \
        jq \
        less \
        procps \
        psmisc \
        python3-pip \
        python3-venv \
        ripgrep \
    && rm -rf /var/lib/apt/lists/*

# Install Go toolchain globally for building Syzkaller and custom fuzz/tools/*.
RUN curl -fsSL "${GO_MIRROR}/go${GO_VERSION}.linux-amd64.tar.gz" -o /tmp/go.tgz \
    && rm -rf /usr/local/go \
    && tar -C /usr/local -xzf /tmp/go.tgz \
    && rm -f /tmp/go.tgz

# Install Python packages used by KernelGPT, SyzGPT, and fuzz/ modules.
RUN python3 -m pip install --no-cache-dir --break-system-packages \
        -i "${PIP_INDEX_URL}" \
        jsonschema \
        loguru \
        openai \
        requests \
        tiktoken

ENV RUSTUP_TOOLCHAIN=nightly-2026-07-21 \
    OSDK_LOCAL_DEV=1 \
    VDSO_LIBRARY_DIR=/root/linux_vdso \
    GOPROXY=https://goproxy.cn,direct \
    GOFLAGS=-buildvcs=false \
    PATH="/usr/local/go/bin:/root/.cargo/bin:/usr/local/qemu/bin:${PATH}"

# Avoid git "dubious ownership" errors when container root accesses bind-mounted host repos.
RUN git config --system --add safe.directory '*'

WORKDIR /workspace
