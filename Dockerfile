# PayCrypto Lab - multi-stage image: build the release bundle with Trunk, serve it with nginx.
#
# Stage 1 compiles the Leptos/WASM app and runs the postbuild hook (precache list, BUILD_ID,
# sw.js, inline-script and style-attribute checks). Trunk downloads wasm-bindgen and wasm-opt
# itself at build time, so the build stage needs network access.
# Stage 2 is a minimal, non-root nginx image that serves the finished dist/ directory.

FROM rust:1.99.1-slim-bookworm AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates build-essential pkg-config libssl-dev cmake \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add wasm32-unknown-unknown
RUN cargo install trunk --locked --version 0.22.2

# Trunk's own downloader gives up on large downloads after about 30 s, and the Binaryen archive
# that contains wasm-opt is about 104 MB, so on a slow connection the Trunk build fails while
# fetching it. wasm-opt is therefore installed here with a patient curl download instead.
# The SHA-256 below was computed from a first download of this release (trust on first use);
# it detects a corrupted or changed archive, but it is not an independent publisher checksum.
# This is a separate step so that the cached Trunk compilation layer above stays valid.
# The final wasm-opt --version makes a wrong archive layout fail in seconds.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL --retry 3 --retry-all-errors --connect-timeout 30 --max-time 900 \
        -o /tmp/binaryen.tar.gz \
        https://github.com/WebAssembly/binaryen/releases/download/version_131/binaryen-version_131-x86_64-linux.tar.gz \
    && echo "b5bf1f0eaf17c63ee588ff7a5954dc8f6ce2c26989051c66f24dfe9ece3e46db  /tmp/binaryen.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/binaryen.tar.gz --strip-components=1 -C /usr/local \
    && rm /tmp/binaryen.tar.gz \
    && wasm-opt --version

# Trunk's downloader also times out on the wasm-bindgen release archive (about 12 MB) when the
# connection is slow, so the prebuilt binary is installed here with curl as well. Trunk uses an
# installed wasm-bindgen only if its version matches the one pinned in Cargo.lock (0.2.130);
# if Cargo.lock moves to another version, update this step too.
# The SHA-256 below was computed from a first download of this release (trust on first use).
# Separate step, so the cached layers above stay valid.
RUN curl -fsSL --retry 3 --retry-all-errors --connect-timeout 30 --max-time 900 \
        -o /tmp/wasm-bindgen.tar.gz \
        https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.130/wasm-bindgen-0.2.130-x86_64-unknown-linux-musl.tar.gz \
    && echo "9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f  /tmp/wasm-bindgen.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/wasm-bindgen.tar.gz --strip-components=1 -C /usr/local/bin \
        wasm-bindgen-0.2.130-x86_64-unknown-linux-musl/wasm-bindgen \
    && rm /tmp/wasm-bindgen.tar.gz \
    && wasm-bindgen --version

WORKDIR /app
COPY . .

# dist/.trunk-lock is an empty Trunk bookkeeping file; it is removed here so it never ships.
RUN trunk build --release --locked && rm -f dist/.trunk-lock

FROM nginxinc/nginx-unprivileged:stable-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03

COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/nginx.conf

EXPOSE 8080
