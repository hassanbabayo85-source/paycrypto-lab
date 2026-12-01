# PayCrypto Lab — Implementation Roadmap

Working agreement for every phase (from your standing workflow):

- Terminal-first and iterative: each step is a small set of commands you run, with full output (`2>&1`) pasted back before the next step. A result is "passed" only when its actual output has been seen.
- Each completed milestone ends with a Git commit authored as **Abubakar Hassan Babayo `<hassanbabayo85@gmail.com>`** (repository-local config, verified from the recorded commit before the milestone is closed), using a descriptive conventional-commit message.
- Destructive operations are explained and approved first.

---

## Phase 0 — Documentation and invariants (this deliverable)

- [x] `ARCHITECTURE.md`, `CRYPTO_SPEC.md`, `ROADMAP.md`
- [x] `Cargo.toml`, `clippy.toml`, `Trunk.toml`, `netlify.toml`
- [x] Independent verification of golden CVV2 vectors (Python + native Rust with the pinned crates)
- [x] Dependency resolution and native build/test with the pinned versions; Trunk config accepted by `trunk config show`; `netlify.toml` parses
- Note: `netlify.toml` was removed in `b2b0286`; deployment now uses Docker and nginx (see Phase 3).
- [x] **Your review** (approved with the 3 adjustments + D6 change, 2026-11-29): findings F1–F6, decisions D1–D6 (ARCHITECTURE.md §0), the corrected avalanche vector (CRYPTO_SPEC.md §6.4), and the locked invariants below. Originally: findings F1–F6 and decisions D1–D6 (ARCHITECTURE.md §0), the corrected avalanche vector (CRYPTO_SPEC.md §6.4), and the locked invariants below.

**Locked invariants (change only by explicit agreement):** test BINs only · 100 % client-side, zero network, zero persistence · `crypto_core` pure and free of browser/entropy/clock dependencies · no `unwrap`/panic in library or UI input paths (lint-enforced) · no inline scripts or inline styles (CSP-enforced) · exact dependency pins · every golden vector and error path covered by native tests.

---

## Gate G1 — Toolchain and bundler smoke test — **PASSED 2026-11-29**

Run on your machine (Ubuntu; rustc 1.99.1, Trunk 0.22.2, wasm-opt 131) in a scratch project:

- [x] `rustup target add wasm32-unknown-unknown` succeeds
- [x] Trunk 0.22.x installed; `trunk config show` prints no warnings with the delivered `Trunk.toml`
- [x] A Leptos hello-world (CSR) builds with the delivered `Cargo.toml` and `trunk build --release --locked` (after fixing `strip = true` → `strip = "debuginfo"`, finding G1-a)
- [x] `dist/index.html` has the external `boot.js` module tag and no inline script (the script's regex reported FAIL only because minify unquotes/reorders attributes, finding G1-b; the browser test confirmed it)
- [x] `boot.js`'s dynamic `import()` + `init({ module_or_path })` works against the generated JS module; page rendered, 0 console errors, 0 CSP violations
- [x] Release `.wasm` size recorded: **50,091 B raw / 21,051 B gzip** (hello-world)
- [x] Native `cargo clippy --all-targets -- -D warnings` clean with a `#[component]`

### Size budget (ratcheted at the end of Phase 2, enforced in Phase 3)

Measured on the `.wasm` only (`dist/*_bg.wasm`, `trunk build --release`):

| | Baseline (hello-world) | Budget (full app) |
|---|---|---|
| raw | 50,091 B | **≤ 360 KB** (360,000 B) |
| gzip -9 | 21,051 B | **≤ 148 KB** (148,000 B) |

The Phase 2 measurement of the finished app was 286,621 B raw / 118,177 B gzip -9 (release build, all four modules). The budget is that size times about 1.25, rounded up, as a guard against accidental bloat. The original provisional limits (250,000 B raw / 100,000 B gzip) were a guess of about 5× the hello-world baseline and were exceeded by the real app.

---

## Phase 1 — `crypto_core` + native unit tests (no UI)

Milestones, each verified in your terminal and committed:

1. [x] Repository bootstrap: `git init`, local Git identity configured and verified, Phase 0 files committed, `src/lib.rs` + empty module skeleton compiling.
2. [x] `error.rs` (`CryptoError`) and the validated newtypes with the §2 check order — error-path tests (spec §9 items 6–9).
3. [x] `luhn.rs`: check, trace, check digit, sandbox PAN generation with rejection sampling — Luhn worked examples and properties (items 10–11).
4. [x] `cvv.rs` + `decimalize.rs`: `compute_cvv` → `CvvTrace` — golden vectors 1–3, every stage asserted against §5.4.
5. [x] `avalanche.rs`: mutations, Hamming distance, parity helpers — vectors 4–5, property 12.
6. [x] `oracle.rs`: mock issuer, modes, token bucket — property 13.
7. [x] `tests/` integration tests against the public library API; `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` all clean in your terminal.

**Exit criteria:** all golden vectors and the §9 matrix pass natively; no lint suppressions in `crypto_core`; `crypto_core` imports nothing outside `core`/`alloc`/`des`/`cipher`/`hex`.

---

## Phase 2 — Leptos mobile UI

1. [x] `platform/entropy.rs` and `platform/clock.rs` thin adapters (the only code touching `getrandom` / time).
2. [x] App shell, tab navigation, persistent banner *"Local Cryptographic Sandbox — Synthetic Test Data Only."*
3. [x] Luhn Inspector with the step-by-step table (digit positions, doubled values, `-9` adjustments, sum, check digit). The sandbox PAN generator later became the Synthetic Test Card Builder (see "Feature work before deployment").
4. [x] CVV / HSM Simulator showing every stage (data block, Block 1/2, Steps 1–4), D2 test-BIN allowlist on the base PAN.
5. [x] Avalanche Lab: bit grid with parity bits marked, side-by-side Step 3, Hamming bits and %, CVV2 shift, and the parity-bit explanation.
6. [x] Mock Payment Oracle: Vulnerable vs Hardened modes, attacker view vs instructor/metrics view, limiter shown as demonstration-only.
7. [x] Accessibility and mobile pass: labels, `aria-live`, `role="alert"`, ≥ 44 px targets, reduced motion; tested on a real phone via `trunk serve --address 0.0.0.0`.
8. [x] Guardrail grep clean: no "Card Generator", "Free Trial Bypass" or "ATM Hack" anywhere (source, HTML, manifest, strings, filenames); no `style="` and no `inner_html` in `src/`.

**Exit criteria:** dev build works; every UI error path shows an inline typed error; native tests and clippy still clean.

---

## Feature work before deployment

1. [x] Pure core `build_test_card` with the shared public test CVK (`2d145f0`).
2. [x] UTC current-year adapter `platform::date` (`f05f75b`).
3. [x] Synthetic Test Card Builder preview in the Luhn tab (`63f171c`).
4. [x] "Open in CVV tab" (`4ecccc1`).
5. [x] App and card visual polish (`8815767`).
6. [x] Wrap-up: favicon link [x] (`2bcf14e`), manifest `lang` [x] (`35c0020`), docs alignment [x] (`e2362be`), real-phone layout check skipped for now (to be done on an HTTPS host), release build and size re-measure [x] (303,426 B raw / 124,577 B gzip -9 from the Docker image), offline test part 2 [x] (Phase 3 item 4).

---

## Phase 3 — PWA, production build, Docker and nginx

1. [x] `public/manifest.json`, icons (192, 512, maskable 512, apple-touch), `public/register-sw.js`, `public/boot.js`; `index.html` links the manifest, a favicon (`icon-192.png`) and the apple-touch icon.
2. [x] `tools/postbuild` standalone package with an empty `[workspace]` table (std + `sha2`): reads `TRUNK_STAGING_DIR`, builds the precache manifest and `BUILD_ID`, renders `sw.js` from `sw.template.js`, and **fails the build** on an inline `<script>` body, a `style="` attribute, or a missing precache file. The `[[hooks]]` block in `Trunk.toml` is enabled.
3. [x] `trunk build --release --locked` clean; `dist/` inspected (hashed names present, `sw.js` stamped, no inline script).
4. [x] Offline test: serve `dist/` locally, load once online, then DevTools → Offline → reload; confirm the shell, WASM and all four modules work. Deploy a second build and confirm the old cache is removed and the new build activates on next launch (D3). Verified on the Docker image served at http://localhost:4173 (build `12a176aee86e22ab`): 11-entry cache, old cache removed, new build active, shell, WASM and all four modules (including the test card and Open in CVV tab) work offline, no console errors or CSP violations. Not observed: the new worker waiting while an old tab stays open, because no tab of that origin was open.
5. [ ] Lighthouse PWA/installability check; install the app on a phone and confirm standalone launch. (Waits for an HTTPS host.)
6. [ ] Public deployment of the Docker image behind HTTPS (host not decided; for example a VPS behind a TLS reverse proxy). Check the headers match `nginx.conf`, there are no CSP violations, and `.wasm` is served as `application/wasm`. Local container checks (headers, MIME, 404/405/400, gzip, no `.trunk-lock`) already passed on 127.0.0.1:4173.
7. [ ] Final review against the locked invariants; tag `v0.1.0`.

**Exit criteria:** works fully offline after first load; no CSP violations; golden vectors still pass; size within the budget in "Size budget" above.
