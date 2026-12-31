# Build environment: Debian <DIST> + the build deps of debian/control.
ARG DIST=trixie
FROM debian:${DIST}
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential debhelper git ca-certificates xz-utils lintian fakeroot \
        libcurl4-openssl-dev pkgconf python3 \
    && rm -rf /var/lib/apt/lists/*
