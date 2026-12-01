# syntax=docker/dockerfile:1
# check=skip=InvalidDefaultArgInFrom
# the machine sync and scan run in: the elaine binary with every tool its scanners call.
# the versions are in the Makefile, which builds it
ARG MACHINES_VERSION NODE_VERSION GO_VERSION RUST_VERSION GRYPE_VERSION DOCKER_VERSION

FROM node:${NODE_VERSION}-trixie-slim AS node
FROM golang:${GO_VERSION}-trixie AS go
FROM rust:${RUST_VERSION}-slim-trixie AS rust
FROM anchore/grype:v${GRYPE_VERSION} AS grype
FROM docker:${DOCKER_VERSION}-cli AS docker

FROM rust AS cargo-outdated
ARG CARGO_OUTDATED_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev
RUN cargo install --locked cargo-outdated@${CARGO_OUTDATED_VERSION}

# Debian 13, the JDK, Maven and git come from docker-machines
FROM optionfactory/debian13-jdk25-builder:${MACHINES_VERSION}
LABEL org.opencontainers.image.source=https://github.com/optionfactory/elaine

USER root
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
# node needs it and the base does not have it
COPY --from=node /usr/lib/x86_64-linux-gnu/libatomic.so.1* /usr/lib/x86_64-linux-gnu/
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm
COPY --from=go /usr/local/go /usr/local/go
# owned by the user of the scan: a repository that pins its toolchain makes rustup download it
COPY --from=rust --chown=builder:docker-machines /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo/bin /usr/local/cargo/bin
COPY --from=cargo-outdated /usr/local/cargo/bin/cargo-outdated /usr/local/bin/cargo-outdated
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=docker /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx
COPY target/x86_64-unknown-linux-musl/release/elaine /usr/local/bin/elaine
RUN install -d -o builder -g docker-machines /scan /scan/data

ENV PATH=/usr/local/go/bin:/usr/local/cargo/bin:$PATH RUSTUP_HOME=/usr/local/rustup
USER builder
# elaine.conf.json and the data directory are here; the caches of the tools are in /home/builder
WORKDIR /scan
CMD ["sh", "-c", "elaine sync && elaine scan"]
