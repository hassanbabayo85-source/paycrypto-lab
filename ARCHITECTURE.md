# PayCrypto Lab — Architecture Blueprint (Phase 0)

**PayCrypto Lab — Payment Cryptography & HSM Sandbox**
Crate / project name: `paycrypto-lab`. Pure Rust + Leptos 0.8 (CSR/WASM), bundled with Trunk 0.22, deployed as static `dist/` to Netlify.

Status: **Phase 0 — documentation only. No application source exists yet.** Nothing in this file is implemented; it is the contract Phase 1–3 will be built against.

---

## 0. Phase 0 review findings and open decisions

These came out of independently checking the brief against real tooling on 2026-11-29 (cargo/rustc 1.97.0, native Linux). The wasm32 / Trunk pieces were later proven at Gate G1 on your machine; see §0.2.

### 0.1 Findings that change the brief

| # | Finding | Effect |
|---|---------|--------|
| F1 | **The avalanche vector in the brief cannot pass.** Changing the last hex digit of `TEST_CVK` from `0` to `1` flips the least-significant bit of the last key byte. In DES that bit is a *parity bit* and is ignored by the cipher, so the ciphertext and CVV2 are **identical**. Reproduced in Python (pycryptodome) and in Rust with the pinned crates. All 16 per-byte parity bits behave this way. | Replaced in `CRYPTO_SPEC.md` §6.4: flip key bit 126 (last hex digit `0`→`2`) → ciphertext `FA3B3DAB43296CDF`, CVV2 `334`, Hamming distance 30/64. The parity behaviour becomes a first-class teaching feature and its own test (`...3211` ⇒ distance 0). |
| F2 | Golden CVV2 values **`947`** (PAN `4242424242424242`) and **`398`** (PAN `5555555555554444`) are correct for the algorithm as specified. Reproduced in Python and in a native Rust test using the exact pinned `des`/`cipher` versions. | Kept unchanged. Intermediate stage values are now recorded in `CRYPTO_SPEC.md` §5.4 for UI/test assertions. |
| F3 | `des 0.9.0` is built on `cipher 0.5.x`, where the encrypt trait is **`BlockCipherEncrypt`** (not `BlockEncrypt` as in the brief). `Des` and `TdesEde2` exist and work as the brief assumes. | `Cargo.toml` pins `des =0.9.0`, `cipher =0.5.2`. Trait name corrected. |
| F4 | `leptos 0.9.0` is still a release candidate (`0.9.0-rc1`). Latest stable is **0.8.23**. | Pinned `=0.8.23`. |
| F5 | `getrandom 0.4.3` needs only the `wasm_js` Cargo feature for `wasm32-unknown-unknown` (no `--cfg getrandom_backend=...` RUSTFLAGS, which 0.3 required). The resolved tree contains a single `getrandom` version. | Feature declared per-target in `Cargo.toml`. No `.cargo/config.toml` needed. |
| F6 | **Trunk injects an inline `<script type="module">` bootstrap** containing the content-hashed JS/WASM URLs. A strict CSP would block it, and its hash changes on every build. A per-request nonce is impossible on static hosting. | `Trunk.toml` sets `pattern_script` (supported placeholders `{base}`, `{js}`, `{wasm}`) to load an external `boot.js` instead. See §7. |

### 0.2 Gate G1 — passed 2026-11-29 on your machine (originally "unverified")

Run on your machine (rustc 1.99.1, Trunk 0.22.2, binaryen/wasm-opt 131) with a scratch Leptos hello-world built from the delivered `Cargo.toml` / `Trunk.toml`:

- **Verified:** `wasm32-unknown-unknown` check; `trunk build --release --locked`; `pattern_script` applied (Trunk emits an external `boot.js` tag, no inline script); `boot.js` dynamic `import()` + `init({ module_or_path })` works; page renders under the strict CSP served by `g1_serve.py` with 0 console errors and 0 CSP violations (one benign Chromium warning about `integrity` on Trunk's `rel=preload as=fetch`, crbug.com/981419); native clippy `-D warnings` clean; `trunk config show` clean.
- **Finding G1-a (fixed):** `strip = true` removed the wasm `target_features` section, so `wasm-opt` rejected rustc's bulk-memory output. `Cargo.toml` now uses `strip = "debuginfo"`.
- **Finding G1-b (constraint for Phase 3):** `minify = "on_release"` emits unquoted, reordered attributes (`<script data-js=/... data-wasm=/... src=/boot.js type=module>`). The `tools/postbuild` HTML checks must parse tolerantly and must not rely on quoted `style="` or attribute order.
- **Measured baseline:** hello-world release `.wasm` = 50,091 bytes raw / 21,051 bytes gzip. Budget: see ROADMAP.md "Size budget".
- **Still unverified:** Netlify serving the header set exactly as written (checked only at first deploy); service worker and offline behaviour (Phase 3).

### 0.3 Decisions I need from you at review

| # | Decision | Recommendation |
|---|----------|----------------|
| D1 | `compute_cvv` validates PAN **format** (16 digits) but not the Luhn check, because the Avalanche Lab mutates PAN digits and must still compute. Luhn status is shown separately in the UI. | Accept. |
| D2 | Add a **test-BIN allowlist** to the CVV simulator's *base* PAN input (`400000`, `424242`, `555555`, `408408`); non-test BINs get a blocking notice. Avalanche-mutated variants are exempt. The Luhn Inspector stays unrestricted (it is only arithmetic). | Accept — it reinforces the "synthetic data only" identity beyond the banner. |
| D3 | Service-worker update policy: **no `skipWaiting()`**; a new build activates on the next full app launch. | Accept (no mid-session breakage). Alternative: an "update available" prompt. |
| D4 | Service worker is registered by a tiny external `register-sw.js` (CSP-clean, no extra Rust dependency) rather than `web-sys` calls. | Accept. |
| D5 | PAN mutation in the Avalanche Lab is **digit substitution** and BCD bit-flips that stay within `0–9`; flips that would produce a non-decimal nibble are rejected as out of domain. CVK supports any single-bit flip (0–127) or hex-digit substitution. | Accept. |
| D6 | `tools/postbuild` is a **standalone package** (own `Cargo.toml` with an empty `[workspace]` table, not a root workspace member) so `sha2` never enters the root `Cargo.lock`. | Accept. |

---

## 1. Identity and compliance guardrails (non-negotiable)

- **Names.** Project `paycrypto-lab`; UI/manifest title *PayCrypto Lab*; `short_name` *PayCrypto*.
- **Forbidden phrasing** anywhere in code, comments shipped to users, `index.html`, `manifest.json`, UI strings, file names: "Card Generator", "Free Trial Bypass", "ATM Hack". Enforced by a grep check over `src/`, `public/`, `style/` and `index.html` (the Phase 0 `.md` documents are excluded because they necessarily name the phrases they forbid), run at the end of Phase 2 and in Phase 3 CI/pre-commit (ROADMAP.md).
- **Test BINs only** for built-in presets: `400000`, `424242`, `555555`, `408408`.
- **Banner**, always visible, non-intrusive: *"Local Cryptographic Sandbox — Synthetic Test Data Only."*
- **100% client-side:** no backend, no external requests, no analytics, no telemetry. `connect-src 'self'` in the CSP makes any accidental outbound request fail loudly.
- **No persistence of user-entered data:** no `localStorage`, `sessionStorage`, `IndexedDB`, cookies, or Cache Storage entries other than the build's own static assets. All user input lives in in-memory signals and vanishes on reload.

---

## 2. Folder tree

```
paycrypto-lab/
├── Cargo.toml                 # pinned deps, lints, release profile (Phase 0 deliverable)
├── Cargo.lock                 # committed (application, not a library)
├── clippy.toml                # test-only allowances for unwrap/panic/indexing
├── Trunk.toml                 # (Phase 0 deliverable)
├── netlify.toml               # (Phase 0 deliverable)
├── index.html                 # Trunk entry (manifest, favicon, apple-touch-icon); see §7.1
├── ARCHITECTURE.md  CRYPTO_SPEC.md  ROADMAP.md
├── public/
│   ├── boot.js                # external WASM bootstrap (copied, unhashed)
│   ├── register-sw.js         # registers /sw.js (copied, unhashed)
│   ├── manifest.json          # PWA manifest (copied, unhashed)
│   └── icons/                 # icon-192.png icon-512.png icon-maskable-512.png apple-touch-icon.png
├── style/
│   └── main.css               # mobile-first dark and light themes; classes only, no inline styles
├── src/
│   ├── lib.rs                 # pub mod crypto_core; pub mod platform; pub mod ui;
│   ├── main.rs                # mounts <App/>; the only place with a mount call
│   ├── crypto_core/           # PURE. No leptos, web-sys, js-sys, getrandom, clocks.
│   │   ├── mod.rs
│   │   ├── error.rs           # CryptoError
│   │   ├── types.rs           # validated newtypes: Pan16, LuhnPan, Expiry, ServiceCode, Cvk, TestBin
│   │   ├── luhn.rs            # parse, trace, check digit, sandbox PAN generation
│   │   ├── cvv.rs             # newtypes + compute_cvv -> CvvTrace
│   │   ├── decimalize.rs      # Step 4
│   │   ├── avalanche.rs       # mutations, Hamming distance, DES parity info
│   │   ├── testcard.rs        # synthetic test card assembly, shared public test CVK
│   │   └── oracle.rs          # mock issuer + token bucket (time injected)
│   ├── platform/              # the ONLY code touching browser/OS facilities
│   │   ├── mod.rs
│   │   ├── entropy.rs         # getrandom -> bytes handed to crypto_core
│   │   ├── date.rs            # UTC current year handed to the test card builder
│   │   └── clock.rs           # monotonic now_ms handed to oracle
│   └── ui/                    # Leptos components; consumes crypto_core + platform
│       ├── mod.rs
│       ├── app.rs             # shell, tab navigation, banner
│       ├── banner.rs
│       ├── luhn_view.rs
│       ├── testcard_builder.rs # synthetic test card builder, shown in the Luhn tab
│       ├── cvv_view.rs
│       ├── avalanche_view.rs
│       └── oracle_view.rs
├── tests/                     # native integration tests against the public lib API
│   ├── golden_vectors.rs
│   ├── error_paths.rs
│   ├── luhn.rs
│   ├── avalanche.rs
│   ├── oracle.rs
│   ├── platform.rs
│   └── testcard.rs
├── tools/make_icons.py        # generates the PWA icons in public/icons
└── tools/postbuild/           # Phase 3 standalone package (std + sha2 only; empty [workspace])
    ├── Cargo.toml
    ├── src/main.rs            # stamps sw.js, lints staged HTML
    └── sw.template.js
```

---

## 3. Module boundaries and dependency rules

| Module | May depend on | Must not depend on |
|--------|---------------|--------------------|
| `crypto_core` | `core`, `alloc`, `des`, `cipher`, `hex` | `std` paths, `leptos`, `web-sys`, `js-sys`, `wasm-bindgen`, `getrandom`, any clock |
| `platform` | `getrandom`, browser APIs, `crypto_core` types | `ui` |
| `ui` | `leptos`, `crypto_core`, `platform` | direct `getrandom`, direct clock access |

Rules and how they are enforced:

1. **Determinism.** Everything in `crypto_core` is a pure function of its arguments. Randomness arrives as an `&[u8]` entropy buffer; time arrives as a `u64` millisecond value, and the current year arrives as a `u16`. This is what lets every invariant run under plain native `cargo test`.
2. **`no_std`-friendly.** `crypto_core` imports from `core`/`alloc` only. Enforced by `#![deny(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]` in `crypto_core/mod.rs` (the lint keys were confirmed accepted by clippy on 1.97.0). The crate as a whole is a normal `std` crate; this is a module-level discipline, not a `#![no_std]` crate.
3. **No panics.** `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `unreachable`, `indexing_slicing` are `deny` in `Cargo.toml`; `unsafe_code` is `forbid`. Tests are exempted via `clippy.toml`. A minimal Leptos `view!` expansion was checked natively against these lints and produced no violations; `#[component]` expansions are not yet checked and are re-verified when Phase 2 starts (if a macro expansion trips a lint, the fix is a narrowly scoped `#[allow]` on that component, never a relaxed global lint).
4. **Parse, don't validate.** Raw user strings are converted once, at the UI boundary, into validated newtypes (`Pan16`, `Expiry`, `ServiceCode`, `Cvk`); every later function takes only validated types. Invalid text is a `CryptoError`, never a panic.
5. **No secrets in messages.** `CryptoError` carries lengths, positions and categories only — never the key or PAN text.

---

## 4. State flow (Leptos CSR)

One-directional: **inputs (signals) → validation → pure function → typed result → view.**

```
RwSignal<String> (pan, expiry, svc, cvk)         <- bound to inputs, strings only
        │
        ▼
Memo<Result<CvkInputs, CryptoError>>             parse into newtypes (single boundary)
        │
        ▼
Memo<Result<CvvTrace, CryptoError>>              crypto_core::compute_cvv
        │                                         (trace holds every stage, §CRYPTO_SPEC 5)
        ├──► <StageCards/>                        Block1, Block2, Step1..Step4
        └──► Avalanche: RwSignal<Option<Mutation>>
                    │
                    ▼
             Memo<Result<AvalancheReport, CryptoError>>   original vs mutated Step 3,
                                                          Hamming bits, CVV2 shift
Oracle: RwSignal<OracleMode>, StoredValue<TokenBucket>   clock::now_ms() injected per attempt
Luhn:   RwSignal<String> -> Memo<LuhnTrace>              inspector
Card:   RwSignal<Option<TestCard>>                       entropy::fill() + date::current_year() only on "Build test card" click
```

- Errors render through `CryptoError`'s `Display` into an inline `role="alert"` region next to the offending field.
- `entropy::fill`, `date::current_year` and `clock::now_ms` are the only effects, and are called from event handlers, never from memos.
- The test card builder lives in the Luhn tab. "Send to inspector" writes the card's PAN into the inspector's signal.
- "Open in CVV tab" passes PAN and expiry through a one-time `RwSignal<Option<CvvPrefill>>` owned by `App`. A callback stores the value, activates the CVV tab, then focuses its tab button. `CvvView` takes the value once on creation, so a later manual visit starts from the defaults. Props and a callback are used instead of context so the order of those three steps is deterministic.
- No router: a single page with a tab bar (`Luhn`, `CVV`, `Avalanche`, `Oracle`). This removes any need for Netlify redirect rules.

---

## 5. Threat model and misuse analysis

| Area | Risk | Mitigation |
|------|------|------------|
| Real card data typed in | User pastes a live PAN/CVK | Banner; D2 test-BIN allowlist for the CVV simulator; nothing persisted or transmitted (`connect-src 'self'`, no storage APIs). |
| Misuse as a fraud tool | Someone treats output as valid card data | Real CVVs depend on an issuer's secret CVK, which this app never has; with a user-supplied or test key the output proves nothing about any real card. Wording and UI never frame outputs as usable cards. The Oracle is a closed local simulation of three synthetic records. |
| Test card builder | Output mistaken for a usable card | The card carries no network logo, bank name or chip art and always shows *SYNTHETIC TEST CARD* and *Synthetic test data only — not a real card*; it uses only the four test BINs and the public test CVK, and is never persisted. |
| XSS | Script injection via inputs | Leptos escapes text nodes; no `inner_html`; CSP `script-src 'self' 'wasm-unsafe-eval'` with no inline scripts; `base-uri 'none'`, `form-action 'none'`. |
| Supply chain | Malicious crate update | Exact `=` pins, committed `Cargo.lock`, `trunk build --locked`; review diffs on any bump and re-run golden vectors. |
| Service-worker cache poisoning / stale shell | Old or tampered assets served offline | SW caches only same-origin GETs enumerated at build time; per-build cache name; old caches deleted on activate; SRI on Trunk-injected assets. |
| Key material in memory | WASM linear memory / JS heap cannot be reliably wiped | Accepted and stated: only test keys are in scope. Not a hardware boundary; the UI says "HSM *simulator*". |
| Weak primitives | Single DES / 2-key 3DES are legacy | Intentional: they are what the scheme being taught uses. The UI labels them legacy. |
| Client-side rate limiting | Trivially bypassed by an attacker | The Hardened-mode limiter is explicitly labeled *demonstration only*: real velocity limiting is server-side because client code is attacker-controlled. |

---

## 6. UI invariants

- **No inline styles.** Never emit `style="..."` or `setAttribute("style")`; use CSS classes in `style/main.css`. (Required by `style-src 'self'`.)
- **No inline scripts, no `eval`, no `inner_html`.**
- External CSS only: no external fonts, CDNs or images, so styling adds nothing to the WASM size.
- The test card has no network logos, bank names or chip art, and always shows *SYNTHETIC TEST CARD* and *Synthetic test data only — not a real card*.
- Mobile-first UI with dark and light themes (`prefers-color-scheme`), tap targets ≥ 44 px, `prefers-reduced-motion` respected, all inputs labeled, results in `aria-live="polite"` regions, errors in `role="alert"`.
- Intermediate cryptographic values are shown in uppercase hex grouped per byte.
- Hex-nibble and bit mutations in the Avalanche Lab highlight DES **parity bits** and explain why flipping one changes nothing (finding F1).

---

## 7. PWA and offline strategy

### 7.1 `index.html` (as built)

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <title>PayCrypto Lab</title>
  <link data-trunk rel="rust" data-bin="paycrypto-lab" data-wasm-opt="z" />
  <link data-trunk rel="copy-file" href="public/boot.js" />
  <link data-trunk rel="css" href="style/main.css" />
  <link data-trunk rel="copy-file" href="public/manifest.json" />
  <link data-trunk rel="copy-dir" href="public/icons" />
  <link data-trunk rel="copy-file" href="public/register-sw.js" />
  <link rel="manifest" href="/manifest.json" />
  <link rel="icon" type="image/png" sizes="192x192" href="/icons/icon-192.png" />
  <link rel="apple-touch-icon" href="/icons/apple-touch-icon.png" />
  <meta name="theme-color" content="#0b0f14" />
  <script src="/register-sw.js" defer></script>
</head>
<body></body>
</html>
```

The favicon is the already-copied, already-precached 192 px icon, so it needs no extra file.

`rel="copy-file"` / `rel="copy-dir"` outputs are **not** hashed (documented Trunk behaviour), which is why `manifest.json`, `boot.js`, `register-sw.js` and `icons/` have stable URLs. The Rust JS/WASM output and `rel="css"` output **are** hashed (`filehash = true`).

### 7.2 External bootstrap (no inline script)

`Trunk.toml` sets `pattern_script`, so Trunk emits, instead of its inline module script:

```html
<script type="module" src="/boot.js" data-js="/<hashed>.js" data-wasm="/<hashed>_bg.wasm"></script>
```

`public/boot.js` (static, ~5 lines) finds that tag, `import()`s `data-js`, calls the module's default `init({ module_or_path: data-wasm })`, and dispatches `TrunkApplicationStarted`. It never changes between builds; only the data attributes do. This is what lets `netlify.toml` carry a fixed, strict CSP. Gate G1 confirms the emitted tag and the bindgen module shape; if `pattern_script` misbehaves, the fallback is a `post_build` tool that writes `boot.js` with the names baked in (same CSP outcome).

### 7.3 Service worker and content-hashed filenames

**Problem.** Hashed names (`<name>-<hash>.js`, `..._bg.wasm`, `<name>-<hash>.css`) change every build, so `sw.js` cannot hard-code them. Also, a browser only installs a new service worker when `sw.js` itself changes byte-for-byte, so a static `sw.js` would never update.

**Design (primary): build-time stamping.** A `post_build` hook (`tools/postbuild`, Phase 3) runs after Trunk writes the HTML to staging and before staging replaces `dist/`, so it operates on `TRUNK_STAGING_DIR`. The hook runs it with `cargo run --locked`. In a **debug** build it only writes an inert `sw.js` that caches nothing, and skips every check below, so a dev server does not serve stale cached builds. In a **release** build it:

1. Enumerates every staged file except `sw.js` and hidden entries (names starting with `.`, such as `.trunk-lock`), and URL-encodes the list as the **precache manifest** — hashed JS/WASM/CSS, `index.html`, `boot.js`, `manifest.json`, `register-sw.js`, icons. Nothing is guessed from a filename pattern.
2. Computes `BUILD_ID` = SHA-256 over the `(path, file-hash)` pairs of those files in sorted order, followed by `tools/postbuild/sw.template.js` and `netlify.toml`, truncated for readability. A change to the worker logic or the response headers therefore creates a new cache.
3. Renders `sw.js` from `sw.template.js` with the manifest and `BUILD_ID` substituted, so `sw.js` differs on every real change and the browser detects the update.
4. **Fails the build** (a hard CSP regression check) if staged `index.html` contains an inline script, an inline `<style>` element, a `style` attribute (quoted or not) or an inline event handler (an attribute starting with `on`), or has unterminated markup. It also fails if a required file or a file referenced by `index.html` is missing.

**`sw.js` behaviour:**

- `install`: open cache `paycrypto-lab-<BUILD_ID>` and `addAll` the manifest using `cache: "reload"` requests (bypass HTTP cache). No `skipWaiting()` (D3).
- `activate`: delete every cache whose name starts with `paycrypto-lab-` and is not the current one.
- `fetch`: handle same-origin `GET` only. Navigations → cached `/index.html` (single-page app, so this is also the offline fallback). Everything else → cache-first from the build cache; on a miss, try the network and **do not** add it to the cache (no runtime caching). Cross-origin requests are not intercepted (there are none by design).
- Result: after the first online visit the app launches fully offline, and each deploy atomically replaces one self-consistent set of hashed files with the next.

**Fallback (if you prefer no tooling): runtime discovery.** At `install`, `sw.js` fetches `/index.html` (`cache: "reload"`), extracts `href`/`src`/`data-js`/`data-wasm` URLs, and caches them; the cache name is a SHA-256 of that HTML via `crypto.subtle`. Trade-off: `sw.js` stays byte-identical across builds, so the browser will not auto-detect updates and you need a revalidating navigation handler to compensate. Not recommended.

### 7.4 Manifest fields

`name` *PayCrypto Lab*; `short_name` *PayCrypto*; `description` stating educational/synthetic-data purpose; `start_url` `/`; `scope` `/`; `display` `standalone`; `background_color`/`theme_color` `#0b0f14`; `lang` `en`; icons 192, 512, and a maskable 512 (plus `apple-touch-icon` for iOS). The short names keep the home-screen label readable on phones. No forbidden phrasing.

### 7.5 Netlify

`netlify.toml` publishes `dist/` with no build command and sets: a strict CSP (`default-src 'none'`, `script-src 'self' 'wasm-unsafe-eval'`, `style-src 'self'`, `connect-src 'self'`, `manifest-src 'self'`, `worker-src 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'none'`, `object-src 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, plus `Permissions-Policy` and `Cross-Origin-Opener-Policy`/`Cross-Origin-Resource-Policy: same-origin`. All headers live in one `[[headers]]` rule for `/*` because Netlify's docs do not say how overlapping rules for the same header combine. `sw.js` gets its own `[[headers]]` rule with `Cache-Control: no-cache`; `index.html` keeps Netlify's default `max-age=0, must-revalidate`; immutable caching of hashed assets is deliberately omitted until real filenames are known (G1), since the service worker already serves them from cache.

---

## 8. Build and test commands (reference)

- Library tests: `cargo test` (native; no browser needed). Optional: `cargo nextest run`.
- Lint: `cargo clippy --all-targets -- -D warnings`; format: `cargo fmt --check`.
- Dev server: `trunk serve`. Production: `trunk build --release --locked` → `dist/`.
- Size budget: baseline measured at G1 (50,091 B raw / 21,051 B gzip); limits in ROADMAP.md, enforced in Phase 3.
