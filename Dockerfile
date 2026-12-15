# syntax=docker/dockerfile:1.7

# Image Rust épinglée (version + digest multi-arch reproductible — D009/D015).
ARG RUST_IMAGE=rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85
# Runtime Debian 13 « trixie » épinglé : OpenPencil v0.9.x exige glibc >= 2.39 (bookworm = 2.36).
ARG RUNTIME_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# D014 : feature `onnx-embed` désactivée par défaut pour conserver une image minimale.
ARG CARGO_FEATURES=""

# Studio design headless : OpenPencil (ZSeven-W/openpencil, MIT) embarqué par défaut.
# `--build-arg WITH_OPENPENCIL=false` construit l'image sans OpenPencil ni bibliothèques GL.
# Montée de version : changer les 3 ARG ci-dessous (empreintes SHA-256 des archives publiées), reconstruire.
ARG WITH_OPENPENCIL=true
ARG OPENPENCIL_VERSION=0.9.3
ARG OPENPENCIL_DESKTOP_SHA256=1fd0578b0affc019af207d10b20ab0f8ce18bb0e76c57b06ec62d0153839d002
ARG OPENPENCIL_CLI_SHA256=66c6098f38f5fe79f06cdaf5994f82bd3ad3733b88a6b1a8c582b043601dac0b

FROM ${RUST_IMAGE} AS dev
WORKDIR /app
RUN rustup component add clippy rustfmt
ENV CARGO_TERM_COLOR=always

FROM dev AS builder
ARG CARGO_FEATURES
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY migrations ./migrations
COPY packs ./packs
COPY templates ./templates
COPY src ./src
COPY tests ./tests
RUN if [ -n "${CARGO_FEATURES}" ]; then \
      cargo build --release --locked --features "${CARGO_FEATURES}"; \
    else \
      cargo build --release --locked; \
    fi

# Téléchargement vérifié d'OpenPencil : le build échoue si une empreinte SHA-256 diverge.
FROM ${RUNTIME_IMAGE} AS openpencil
ARG WITH_OPENPENCIL
ARG OPENPENCIL_VERSION
ARG OPENPENCIL_DESKTOP_SHA256
ARG OPENPENCIL_CLI_SHA256
RUN set -eu; \
    mkdir -p /out/bin /out/doc; \
    if [ "${WITH_OPENPENCIL}" = "true" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends ca-certificates curl; \
      cd /tmp; \
      base="https://github.com/ZSeven-W/openpencil/releases/download/v${OPENPENCIL_VERSION}"; \
      curl -fsSLo openpencil-desktop-linux-x86_64.tar.gz "${base}/openpencil-desktop-linux-x86_64.tar.gz"; \
      curl -fsSLo op-cli-linux-x86_64.tar.gz "${base}/op-cli-linux-x86_64.tar.gz"; \
      printf '%s  %s\n%s  %s\n' \
        "${OPENPENCIL_DESKTOP_SHA256}" openpencil-desktop-linux-x86_64.tar.gz \
        "${OPENPENCIL_CLI_SHA256}" op-cli-linux-x86_64.tar.gz > SHA256SUMS; \
      sha256sum -c SHA256SUMS; \
      mkdir desktop cli; \
      tar -xzf openpencil-desktop-linux-x86_64.tar.gz -C desktop; \
      tar -xzf op-cli-linux-x86_64.tar.gz -C cli; \
      install -m 0755 desktop/openpencil-desktop /out/bin/openpencil-desktop; \
      install -m 0755 cli/op /out/bin/op; \
      cp -r desktop/font-notices /out/doc/font-notices; \
      cp SHA256SUMS /out/doc/SHA256SUMS; \
      echo "${OPENPENCIL_VERSION}" > /out/doc/VERSION; \
    fi

FROM ${RUNTIME_IMAGE} AS runtime
ARG WITH_OPENPENCIL
# Rendu GL logiciel sans GPU ni écran pour `design_screenshot` (Mesa llvmpipe via EGL surfaceless),
# fontconfig et polices de base : installés uniquement avec OpenPencil.
RUN set -eu; \
    extra=""; \
    if [ "${WITH_OPENPENCIL}" = "true" ]; then \
      extra="libfontconfig1 fonts-dejavu-core libegl1 libgl1-mesa-dri"; \
    fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl git openssh-client ${extra}; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd --system --gid 10001 trimtab; \
    useradd --system --create-home --home-dir /home/trimtab --uid 10001 --gid 10001 trimtab

WORKDIR /app
COPY --from=builder /app/target/release/trimtab /usr/local/bin/trimtab
COPY --from=openpencil /out/bin/ /usr/local/bin/
COPY --from=openpencil /out/doc/ /usr/share/doc/openpencil/
COPY --chmod=0644 docs/third-party/openpencil-LICENSE.txt /usr/share/doc/openpencil/LICENSE
COPY packs /config/packs

# Garde-fou : aucune bibliothèque manquante pour les binaires OpenPencil embarqués.
RUN if [ "${WITH_OPENPENCIL}" = "true" ]; then \
      ! ldd /usr/local/bin/openpencil-desktop /usr/local/bin/op | grep -F "not found"; \
    else \
      rm -rf /usr/share/doc/openpencil; \
    fi

RUN mkdir -p /data /data/packs /models /vault /design /run/secrets /tmp/trimtab-work \
    && chown -R trimtab:trimtab /data /models /config /vault /design /tmp/trimtab-work

USER trimtab
EXPOSE 7420

ENV TRIMTAB_BIND="0.0.0.0:7420" \
    TRIMTAB_DB_PATH="/data/trimtab.db" \
    TRIMTAB_PACKS_DIR="/config/packs" \
    TRIMTAB_DATA_PACKS_DIR="/data/packs" \
    TRIMTAB_WORK_DIR="/tmp/trimtab-work" \
    TRIMTAB_QDRANT_URL="http://qdrant:6333" \
    TRIMTAB_LLM_MODE="off" \
    TRIMTAB_REPLICATION_POLL_SECS="30" \
    TRIMTAB_VAULT_ROOT="/vault" \
    TRIMTAB_DESIGN_ROOT="/design"

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:7420/healthz >/dev/null || exit 1

ENTRYPOINT ["trimtab"]
CMD ["serve"]

# Essai réel du studio headless dans l'environnement du runtime (CI, jamais publié) :
# `docker build --target openpencil-check .` exécute le lot 16 avec le vrai binaire et Mesa,
# sous l'utilisateur trimtab (uid 10001).
FROM builder AS openpencil-test-build
RUN cargo test --release --locked --test lot16_v1_8_openpencil_headless --no-run \
    && find target/release -type f -executable \
         -name 'lot16_v1_8_openpencil_headless-*' -exec cp {} /lot16 \; \
    && test -x /lot16

FROM runtime AS openpencil-check
COPY --from=openpencil-test-build /lot16 /usr/local/bin/lot16-openpencil
ENV TRIMTAB_TEST_OPENPENCIL=1
WORKDIR /tmp
RUN lot16-openpencil --test-threads=1
