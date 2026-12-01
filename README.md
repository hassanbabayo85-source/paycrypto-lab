# PayCrypto Lab

**Payment cryptography you can see, one step at a time: an offline-first card-verification and HSM sandbox written in Rust and WebAssembly. Synthetic test data only.**

*Local Cryptographic Sandbox — Synthetic Test Data Only.*

PayCrypto Lab turns the hidden machinery behind card security (Luhn check digits, CVV derivation with DES and 3DES, bit-level diffusion, and issuer-side verification) into something you can inspect, poke and break safely. It runs 100% in the browser as an installable PWA: no backend, no network requests, nothing stored.

## At a glance

| | |
|---|---|
| **Language and UI** | Rust (edition 2024), Leptos 0.8 client-side rendering, compiled to WebAssembly with Trunk 0.22 |
| **Cryptography** | Single DES and 2-key 3DES (RustCrypto `des` 0.9), implemented against a written byte-level spec |
| **Tests** | 87 native tests plus 8 for the build hook; golden vectors cross-checked with an independent Python implementation |
| **Bundle** | WASM 303,426 B raw / 124,577 B gzip, inside an enforced budget of 360,000 / 148,000 B |
| **Delivery** | Hardened Docker image: unprivileged nginx, read-only filesystem, all capabilities dropped |
| **Runtime network use** | None, by design and by Content Security Policy |

## The four modules

- **Luhn Inspector.** Step through the Luhn algorithm digit by digit. One click builds a **Synthetic Test Card**: a valid PAN from a sandbox test BIN, an expiry 1 to 5 years ahead, and CVV1 and CVV2 computed with a public test key. The card is clearly labelled synthetic and has no network logos, bank names or chip art.
- **CVV / HSM Simulator.** Watch a CVV being derived stage by stage: padded data block, single-DES encryption, XOR, 3DES-EDE2 encryption, decimalisation. Every intermediate value is shown in hex. Only the four test BINs are accepted.
- **Avalanche Lab.** Flip one bit of the key or the card number and see how many of the 64 output bits change. DES parity bits are highlighted, and the lab explains why flipping one changes nothing.
- **Mock Payment Oracle.** A closed simulation of an issuer with three synthetic records. In *Vulnerable* mode, distinct error messages leak which cards exist and attempts are unlimited. In *Hardened* mode, every failure looks identical and a token bucket limits attempts. The limiter is labelled demonstration-only, because client code is attacker-controlled.

## What this repository demonstrates

- **Cryptography done carefully.** A byte-level specification (`CRYPTO_SPEC.md`) came first, with a verification legend that marks what was reproduced in Python and in Rust. Random digits come from rejection sampling, so there is no modulo bias. Inputs are validated into typed newtypes, and errors never contain key or card text.
- **It caught a flaw in its own brief.** The original acceptance check (change the last hex digit of the key from 0 to 1 and expect a different CVV) cannot work, because that bit is a DES parity bit. The spec documents the correct check (bit 126) and keeps bit 127 as the explicit "no effect" counter-example.
- **Security by construction.** Strict CSP (`default-src 'none'`, no inline scripts or styles, `connect-src 'self'`), plus `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` and COOP/CORP headers. SRI on built assets. The build fails if the built page contains an inline script, style or event handler.
- **A pure, testable core.** `crypto_core` has no browser, clock or entropy dependencies, because those are injected from a small `platform` layer. `unsafe` is forbidden. Clippy denies `unwrap`, `expect`, `panic`, `todo` and unchecked indexing outside tests.
- **Reproducible and supply-chain aware.** Exact dependency pins, a committed lockfile and locked builds. In the Docker build, `wasm-opt` and `wasm-bindgen` are pre-installed with SHA-256 checks.
- **Hardened delivery.** The nginx container runs as a non-root user with a read-only root filesystem, `no-new-privileges` and no capabilities. Security headers also appear on 404 and 405 responses.
- **Offline-first PWA.** A build-stamped service worker precaches exactly the files in the bundle. Old caches are removed on activation, and a new build activates on the next full launch.
- **Honest about limits.** Single DES and 2-key 3DES are legacy, memory cannot be wiped in a browser, and a client-side limiter proves nothing about a real server. The docs say so, and the threat model is written down.

## Try it

**With Docker.** Requires Docker with Compose. The first build compiles Trunk and the app from source and takes a long time; later builds reuse cached layers.

```bash
docker compose up --build
```

Then open http://localhost:4173/.

**Without Docker.** Requires Rust 1.88 or newer, the `wasm32-unknown-unknown` target and Trunk 0.22.

```bash
trunk serve --locked
```

Then open http://127.0.0.1:8080/. A production bundle comes from `trunk build --release --locked`, which writes `dist/`.

## Tests and quality gates

```bash
cargo test --locked
cargo fmt --check
cargo clippy --all-targets --locked
cargo clippy --all-targets --locked --target wasm32-unknown-unknown
cargo test --locked --manifest-path tools/postbuild/Cargo.toml
```

The first command runs the 87 tests (golden vectors, Luhn, avalanche, oracle, platform, test card, error paths). The last one runs the 8 tests of the build hook.

## Project layout

- `src/crypto_core/`: pure cryptography and validation
- `src/platform/`: the only code that touches entropy, clock and date
- `src/ui/`: Leptos components
- `tests/`: golden-vector, property and error-path tests
- `tools/postbuild/`: build hook (precache list, build id, service worker, CSP regression checks)
- `Dockerfile`, `nginx.conf`, `docker-compose.yml`: the hardened delivery

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): design, module boundaries, threat model, PWA and Docker/nginx setup
- [CRYPTO_SPEC.md](CRYPTO_SPEC.md): algorithms, validation rules and reference vectors
- [ROADMAP.md](ROADMAP.md): phases, milestones and progress

## Status

Phases 0 to 2 (design, core, UI) are complete. In Phase 3, offline behaviour is verified on the Docker image. A public HTTPS deployment, the Lighthouse installability check and a phone install test are pending.

## Responsible use

This is an educational project. It handles no real card data, produces nothing usable as a real card, and must not be used to test or attack real systems.
