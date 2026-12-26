# syntax=docker/dockerfile:1
#
# Evaluation container for Ordinality (early developer preview).
# Builds `ord` (pqvcs-cli) and `pqvcs-sign` with the pinned Rust 1.100.1
# toolchain from rust-toolchain.toml and packages them into a minimal Debian
# runtime image with git, bash, and python3 for disposable-repository evaluation.

FROM docker.io/library/rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo ./.cargo
COPY crates ./crates

RUN CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-Wl,-z,pack-relative-relocs" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-Wl,-z,pack-relative-relocs" \
    cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign \
    && for bin in target/release-dist/ord target/release-dist/pqvcs-sign; do \
        dyn="$(readelf -d "$bin")"; \
        printf '%s\n' "$dyn" | grep -Fq '(RELR)' || { echo "Missing DT_RELR (RELR) in $bin" >&2; printf '%s\n' "$dyn" >&2; exit 1; }; \
        printf '%s\n' "$dyn" | grep -Fq '(RELRSZ)' || { echo "Missing DT_RELR (RELRSZ) in $bin" >&2; printf '%s\n' "$dyn" >&2; exit 1; }; \
    done

FROM docker.io/library/debian:12.11-slim@sha256:b1a741487078b369e78119849663d7f1a5341ef2768798f7b7406c4240f86aef AS runtime

LABEL org.opencontainers.image.title="Ordinality Evaluation Container" \
      org.opencontainers.image.description="Local-first early developer preview of Ordinality (ord and pqvcs-sign). No server, no numbered release, no frozen file format, and no cryptographic certification." \
      org.opencontainers.image.source="https://github.com/Ordinality-Labs/ordinality" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        git \
        python3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash dev \
    && mkdir -p /workspace \
    && chown dev:dev /workspace

COPY --from=builder /src/target/release-dist/ord /usr/local/bin/ord
COPY --from=builder /src/target/release-dist/ord /usr/local/bin/ordinality
COPY --from=builder /src/target/release-dist/pqvcs-sign /usr/local/bin/pqvcs-sign

COPY scripts/m5-demo-contract.sh /opt/ordinality/scripts/m5-demo-contract.sh
COPY docs/harness_common.py /opt/ordinality/docs/harness_common.py
COPY docs/m5/demo_contract.py /opt/ordinality/docs/m5/demo_contract.py
COPY docs/m5/demo-contract-manifest.json /opt/ordinality/docs/m5/demo-contract-manifest.json

RUN printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' 'exec /opt/ordinality/scripts/m5-demo-contract.sh "$@"' > /usr/local/bin/ord-demo \
    && chmod 0755 \
        /usr/local/bin/ord \
        /usr/local/bin/ordinality \
        /usr/local/bin/pqvcs-sign \
        /usr/local/bin/ord-demo \
        /opt/ordinality/scripts/m5-demo-contract.sh \
    && printf '%s\n' \
      'case $- in *i*)' \
      '  printf "\nOrdinality Evaluation Container (early developer preview)\n"' \
      '  printf "Local-first preview only: no server, draft unfrozen file formats, no CNSA 2.0/FIPS certification.\n"' \
      '  printf "Try: ord --version | pqvcs-sign --version | ord-demo | ord init\n\n"' \
      ';; esac' \
      >> /home/dev/.bashrc \
    && chown dev:dev /home/dev/.bashrc

USER dev
WORKDIR /workspace

CMD ["/bin/bash"]
