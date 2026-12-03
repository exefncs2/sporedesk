# SporeDesk Host — Fedora 45 Rust Builder（主機零 Rust 依賴，與 Bazzite 45 同源 glibc）
# 標準 Dockerfile（與 Containerfile 同步）
FROM registry.fedoraproject.org/fedora:45 AS builder

RUN dnf install -y --setopt=install_weak_deps=False \
        rust \
        cargo \
        gcc \
        glibc-devel \
    && dnf clean all

WORKDIR /build
COPY Cargo.toml ./
COPY src ./src

RUN cargo build --release --locked 2>/dev/null || cargo build --release
RUN strip /build/target/release/sporedesk-host

FROM scratch AS export
COPY --from=builder /build/target/release/sporedesk-host /sporedesk-host
