# PayCrypto Lab — Cryptographic Specification (Phase 0)

Byte-level specification for `src/crypto_core/`. All algorithms are pure and deterministic. Randomness and time are passed in by the caller. Everything here is **synthetic test-data educational material**; see `ARCHITECTURE.md` §1 and §5.

Verification legend used in this file: **[P]** reproduced with an independent Python implementation (pycryptodome); **[R]** reproduced in a native Rust test using the exact pinned crates (`des =0.9.0`, `cipher =0.5.2`, `hex =0.4.3`). Anything not tagged is specified but not yet executed — Phase 1 turns every item into a test.

---

## 1. Conventions

- **Digits** are ASCII `'0'..='9'` only. Implementations must use `char::is_ascii_digit`, never `char::is_numeric` (which accepts non-ASCII digits).
- **Hex** is `[0-9A-Fa-f]`, normalised to uppercase for display. Hex input is never trimmed: whitespace, `0x` prefixes and separators are errors in the core (the UI may strip display formatting *before* calling the core).
- **Byte order** is big-endian; byte 0 is the leftmost hex pair.
- **Bit numbering** for mutations: bit index `i` counts from the **most significant bit of byte 0**. Byte = `i / 8`; mask = `0x80 >> (i % 8)`. For a 128-bit key, `i ∈ 0..=127`.
- **DES parity bits:** the least-significant bit of every key byte, i.e. bit indices `i` with `i % 8 == 7`. DES ignores them. Flipping one never changes any output.
- **Algorithms:** `DES` = single DES (`des::Des`, 8-byte key, 8-byte block, ECB, one block). `3DES-EDE2` = `des::TdesEde2`, 16-byte key `K1‖K2`, computing `E_K1( D_K2( E_K1(x) ) )`. In `cipher 0.5` the encrypt trait is `BlockCipherEncrypt`.

---

## 2. Input types and validation

All raw text is converted once into validated newtypes; later functions accept only these types.

| Type | Definition | Valid when |
|------|------------|-----------|
| `Pan16` | 16 ASCII digits | exactly 16 characters, all ASCII digits |
| `LuhnPan` | 12–19 ASCII digits | 12 ≤ length ≤ 19, all ASCII digits (Luhn Inspector only) |
| `Expiry` | `YYMM` | exactly 4 ASCII digits; `MM` ∈ `01..=12`; `YY` ∈ `00..=99` |
| `ServiceCode` | 3 digits | exactly 3 ASCII digits (`000` = CVV2, `101` = CVV1 are the presets) |
| `Cvk` | 16 bytes | exactly 32 hex characters; `CVK_A` = bytes `0..8`, `CVK_B` = bytes `8..16` |
| `TestBin` | 6 digits | one of `400000`, `424242`, `555555`, `408408` |

**Check order (deterministic, so error tests are unambiguous):** length → character class → range (month). The first failing check wins; a 31-character non-hex key is `InvalidKeyLength`, not `NonHexKey`.

Decision D1: constructing `Pan16` does **not** check Luhn. `luhn_valid(&Pan16)` is a separate query. Decision D2: the *UI* additionally requires the base PAN of the CVV simulator to start with a `TestBin`; the core does not.

---

## 3. Luhn

### 3.1 Check (ISO/IEC 7812-1)

For a digit string `d[0..n)` (left to right):

1. Position-from-right `p(i) = n - i` (so the rightmost digit, the check digit, has `p = 1`).
2. If `p(i)` is **even**, `v(i) = 2·d[i]`, and if `v(i) > 9` then `v(i) = v(i) - 9`. Otherwise `v(i) = d[i]`.
3. `sum = Σ v(i)`. The number is **valid** iff `sum mod 10 == 0`.

`LuhnTrace` (for the step-by-step UI) holds, per digit: index, position-from-right, digit, `doubled: bool`, value after doubling, value after `-9` adjustment; plus `sum` and `sum mod 10`.

Worked examples **[P]**:

| PAN | Doubled positions (from left, idx) | Adjusted values (left→right) | Sum | mod 10 |
|-----|------------------------------------|------------------------------|-----|--------|
| `4242424242424242` | 0,2,4,…,14 | `8 2 8 2 8 2 8 2 8 2 8 2 8 2 8 2` | 80 | 0 → VALID |
| `5555555555554444` | 0,2,4,…,14 | `1 5 1 5 1 5 1 5 1 5 1 5 8 4 8 4` (the `5`s double to `10` → `1`) | 60 | 0 → VALID |

### 3.2 Check digit computation

Given a payload of `n-1` digits, compute the sum as in 3.1 treating the (absent) check digit as position 1, so the payload's rightmost digit has position 2 (doubled). `check = (10 - (sum mod 10)) mod 10`. Example **[P]**: payload `424242424242424` → check digit `2` → `4242424242424242`.

### 3.3 Sandbox PAN generation

`generate_sandbox_pan(bin: TestBin, entropy: &[u8]) -> Result<Pan16, CryptoError>`

1. Need 9 random digits. For each entropy byte `b` in order: **accept iff `b < 250`**, then digit = `b % 10`. (Rejection sampling removes modulo bias: 250 is the largest multiple of 10 ≤ 256.)
2. Stop after 9 accepted digits. If the buffer runs out first → `InsufficientEntropy`. Callers supply ≥ 64 bytes; the chance that 64 bytes yield fewer than 9 accepted digits is negligible but the case is still handled, never panicked on.
3. Payload = `bin ‖ 9 digits` (15 digits); append the 3.2 check digit.

`platform::entropy::fill` supplies the bytes; `crypto_core` never calls `getrandom`.

### 3.4 Synthetic test card assembly

`build_test_card(bin: TestBin, pan_entropy: &[u8], expiry_entropy: &[u8], current_year: u16) -> Result<TestCard, CryptoError>` is pure.

1. The PAN comes from `generate_sandbox_pan` (3.3) with `pan_entropy`.
2. The expiry uses a separate `expiry_entropy` buffer. Month: the first byte `< 252` (the largest multiple of 12 in a byte), month = `b % 12 + 1`. Year: the next byte `< 255` (the largest multiple of 5), `ahead = b % 5 + 1`, so the year is 1 to 5 years after `current_year`, never the current one. The expiry is `YYMM` with year = `(current_year + ahead) % 100`. Too few accepted bytes → `InsufficientEntropy { needed: 2, .. }`.
3. CVV2 (service `000`) and CVV1 (service `101`) come from the real `compute_cvv` with the public test key `PUBLIC_TEST_CVK_HEX`; the Luhn status comes from `luhn_valid`.

`platform::date::current_year` (UTC; an unusable date is an error, never a guess) supplies the year, and `crypto_core` never reads a clock.

---

## 4. Data model for the CVV simulator

`compute_cvv(pan: &Pan16, expiry: &Expiry, svc: &ServiceCode, cvk: &Cvk) -> Result<CvvTrace, CryptoError>` — total over validated inputs; any internal cipher-construction failure maps to `CryptoError::CipherInit` (never a panic).

`CvvTrace` exposes every stage so the UI and tests can assert each one:

| Field | Type | Meaning |
|-------|------|---------|
| `data_block_hex` | 32 hex chars | padded input block (§5.1) |
| `block1`, `block2` | `[u8; 8]` | halves of the block |
| `step1` | `[u8; 8]` | `DES_Encrypt(Block1, CVK_A)` |
| `step2` | `[u8; 8]` | `step1 XOR block2` |
| `step3` | `[u8; 8]` | `3DES_EDE2_Encrypt(step2, CVK_A‖CVK_B)` |
| `step3_hex` | 16 hex chars | uppercase hex of `step3` |
| `decimal_digits` | string | decimal digits of `step3_hex` in order of appearance |
| `mapped_letters` | string | `A..F` of `step3_hex` in order of appearance, mapped to `0..5` |
| `decimalized` | string (16 digits) | `decimal_digits ‖ mapped_letters` |
| `cvv` | string (3 digits) | first 3 characters of `decimalized` |

---

## 5. 3DES CVV algorithm

### 5.1 Padded data block (32 hex characters = 16 bytes)

```
data_block_hex = PAN(16) ‖ EXPIRY_YYMM(4) ‖ SERVICE_CODE(3) ‖ "0" × 9
```

Length check: 16 + 4 + 3 + 9 = 32. Decode to 16 bytes. `Block 1` = bytes `0..8`, `Block 2` = bytes `8..16`. (Decimal digits are used as hex nibbles directly — the string is hex-decoded, not BCD-converted separately; for digit-only input these are the same bytes.)

### 5.2 Stages

1. `step1 = DES_Encrypt(block1, CVK_A)` — single DES, ECB, one block.
2. `step2 = step1 XOR block2` — byte-wise.
3. `step3 = 3DES_EDE2_Encrypt(step2, CVK_A ‖ CVK_B)` — equivalent to `E_A(D_B(E_A(step2)))`. **[P]** cross-checked as a 24-byte 3DES key `A‖B‖A`; **[R]** with `TdesEde2`.
4. Decimalisation (Visa/MasterCard rule): scan the 16 uppercase hex characters of `step3_hex` left to right and collect the characters `0–9` in order → `decimal_digits`. Scan again and collect `A–F`, mapping `A→0, B→1, C→2, D→3, E→4, F→5`, in order → `mapped_letters`. `decimalized = decimal_digits ‖ mapped_letters` (always exactly 16 characters, so the step cannot fail). `cvv` = first 3 characters.

### 5.3 Parity-bit invariance (property)

`compute_cvv` output is invariant under flipping any of the 16 parity bits (bit indices `7, 15, …, 127`) of the CVK. **[P]** all 16 individually; **[R]** bit 127. A non-parity single-bit flip is *expected* to change `step3` in about half its bits (see §6); this is a statistical property of the cipher, not a mathematical guarantee, so tests assert the specific vectors in §6.4 rather than "always differs".

### 5.4 Reference stage values

CVK `0123456789ABCDEFFEDCBA9876543210`, expiry `2812`:

**PAN `4242424242424242`, service code `000` — CVV2 `947`** (**[P] [R]**)

| Stage | Value |
|-------|-------|
| data block | `42424242424242422812000000000000` |
| Block 1 / Block 2 | `4242424242424242` / `2812000000000000` |
| Step 1 | `2572AF1B044D1C79` |
| Step 2 | `0D60AF1B044D1C79` |
| Step 3 | `B9FB4F711F1B6560` |
| decimal digits / mapped letters | `9471116560` / `151551` |
| decimalized | `9471116560151551` → CVV2 **`947`** |

**PAN `5555555555554444`, service code `000` — CVV2 `398`** (**[P] [R]**)

| Stage | Value |
|-------|-------|
| data block | `55555555555544442812000000000000` |
| Block 1 / Block 2 | `5555555555554444` / `2812000000000000` |
| Step 1 | `C9F6AB867EBDA5DD` |
| Step 2 | `E1E4AB867EBDA5DD` |
| Step 3 | `F39865E70E6E372C` |
| decimalized (first 3) | CVV2 **`398`** |

**Service code `101` (CVV1) regression vectors — [P] only, become [R] in Phase 1:**

| PAN | Step 3 | CVV1 |
|-----|--------|------|
| `4242424242424242` | `87F514DA8CD669BC` | `875` |
| `5555555555554444` | `20C406680DA1088A` | `204` |

---

## 6. Hamming distance and the Avalanche Lab

### 6.1 Hamming distance

`hamming_bits(a: &[u8; 8], b: &[u8; 8]) -> u32 = Σ popcount(a[i] XOR b[i])`, range `0..=64`. The core returns the integer bit count only (no floating point in `crypto_core`); the UI shows `bits / 64 × 100` to one decimal place. For a good cipher, expected ≈ 32 bits (50 %).

### 6.2 Mutations

| Operation | Target | Domain | Out-of-domain result |
|-----------|--------|--------|---------------------|
| `flip_cvk_bit(cvk, i)` | CVK | `i ∈ 0..=127` | `InvalidMutation` |
| `set_cvk_hex_digit(cvk, pos, d)` | CVK | `pos ∈ 0..=31`, `d` a hex digit differing from the current one | `InvalidMutation` / `NonHexKey` |
| `set_pan_digit(pan, pos, d)` | PAN | `pos ∈ 0..=15`, `d ∈ 0..=9` differing from the current digit | `InvalidMutation` |
| `flip_pan_bit(pan, pos, b)` | PAN | `pos ∈ 0..=15`, `b ∈ 0..=3` (bit of the digit's nibble); allowed only if the flipped nibble is ≤ 9 | `MutationOutOfDomain` (D5) |

`is_des_parity_bit(i) = (i % 8 == 7)` is exposed so the UI can mark parity bits and explain the result when the distance is 0.

### 6.3 `AvalancheReport`

`original: CvvTrace`, `mutated: CvvTrace`, `step3_original`, `step3_mutated`, `xor` (8 bytes), `hamming_bits`, `cvv_original`, `cvv_mutated`, `cvv_changed: bool`, `mutation_was_parity_bit: bool`. A mutated PAN is not required to be Luhn-valid (D1); the UI shows its Luhn status separately.

### 6.4 Reference avalanche vectors

Base: PAN `4242424242424242`, expiry `2812`, service `000`, CVK `0123456789ABCDEFFEDCBA9876543210`; base Step 3 `B9FB4F711F1B6560`, CVV2 `947`.

| Mutation | Mutated Step 3 | CVV2 | Hamming bits (%) | Status |
|----------|----------------|------|------------------|--------|
| **CVK bit 126** (last hex digit `0`→`2`, key `…76543212`) | `FA3B3DAB43296CDF` | `334` | **30 / 64 (46.875 %)** | **[P] [R]** |
| CVK bit 127 (last hex digit `0`→`1`, key `…76543211`) | `B9FB4F711F1B6560` | `947` | **0 / 64 (0 %)** | **[P] [R]** — parity bit, no effect |
| All 16 CVK parity bits, one at a time | unchanged | `947` | 0 | **[P]** |
| PAN last digit `2`→`3` (`4242424242424243`, not Luhn-valid) | `FFFEBE48BC3E4F6C` | `483` | 26 / 64 (40.625 %) | **[P] [R]** |

> **Correction to the brief.** The brief's avalanche check ("last hex digit of `TEST_CVK` from `0` to `1` must mutate the ciphertext and produce a different CVV2") **fails by design of DES**: that change flips a parity bit. The mutation to assert instead is bit 126 above (`0`→`2`), with bit 127 as the explicit "no effect" counter-example.

---

## 7. Mock Payment Oracle and token bucket

A local, closed simulation of an issuer verifier over **three hard-coded synthetic records** (test PANs from the allowed BINs, a fixed test CVK, `2812`, `000`). No network, no persistence.

### 7.1 Responses

`verify(mode, request, now_ms) -> OracleOutcome` where `request = (pan_text, expiry, cvv_text)` and the response shown to the *attacker view* is:

| Mode | Unknown PAN | Known PAN, wrong CVV | Correct | Throttling |
|------|-------------|----------------------|---------|-----------|
| **Vulnerable** | `Card Not Found` | `Invalid CVV` | `Approved` | none |
| **Hardened** | `Transaction Declined` | `Transaction Declined` | `Approved` | token bucket |

In Hardened mode a request refused by the limiter *also* returns the same `Transaction Declined` text and shape. The internal reason (`NotFound` / `BadCvv` / `RateLimited`) is returned separately for the *instructor/metrics panel* only. Teaching point: distinct messages leak which PANs exist (an enumeration oracle), and unthrottled `Invalid CVV` lets an attacker walk the 1000 possible CVVs; the uniform response plus velocity limiting removes both leaks. The UI states that a client-side limiter is demonstration-only (client code is attacker-controlled).

### 7.2 Token bucket (integer, deterministic, time injected)

State: `capacity: u32`, `refill_interval_ms: u32` (> 0), `tokens: u32`, `last_refill_ms: u64`. Defaults for the demo: `capacity = 5`, `refill_interval_ms = 12_000`.

`try_acquire(now_ms: u64) -> bool`:

1. `elapsed = now_ms.saturating_sub(last_refill_ms)` (a clock that moves backwards counts as 0 elapsed).
2. `n = elapsed / refill_interval_ms`; `tokens = min(capacity, tokens.saturating_add(n))`.
3. If `tokens == capacity`, set `last_refill_ms = now_ms`; else `last_refill_ms += n · refill_interval_ms` (saturating).
4. If `tokens > 0`: `tokens -= 1`, return `true`. Else return `false`.

Constructing a bucket with `capacity == 0` or `refill_interval_ms == 0` returns `InvalidBucketConfig`.

---

## 8. Error type

`#[non_exhaustive] pub enum CryptoError` implementing `core::fmt::Display` and `core::error::Error`. Messages contain lengths, positions and categories only — **never key or PAN text**.

| Variant | Raised when |
|---------|-------------|
| `InvalidKeyLength { expected_hex: 32, actual }` | CVK is not exactly 32 characters |
| `NonHexKey { position }` | a CVK character is not `[0-9A-Fa-f]` (first offender) |
| `InvalidPanLength { min, max, actual }` | PAN length wrong (16 for `Pan16`, 12–19 for `LuhnPan`) |
| `NonNumericPan { position }` | a PAN character is not an ASCII digit |
| `InvalidExpiryLength { actual }` / `NonNumericExpiry { position }` / `InvalidExpiryMonth` | expiry is not 4 digits / has a non-digit / month outside 01–12 |
| `InvalidServiceCode` | not exactly 3 ASCII digits |
| `InvalidBin` | not one of the four `TestBin` prefixes |
| `InsufficientEntropy { needed, available }` | fewer than 9 accepted digits in the entropy buffer |
| `InvalidMutation` / `MutationOutOfDomain` | bit/position out of range, no-op substitution, or non-decimal PAN nibble |
| `InvalidBucketConfig` | zero capacity or zero refill interval |
| `CipherInit` | the cipher crate rejected a key (not expected for 8/16-byte keys; reported, never `unwrap`ped) |

---

## 9. Test matrix (Phase 1 exit criteria)

**Golden (must pass exactly)**

1. `4242424242424242`, `2812`, `000`, `TEST_CVK` → Luhn VALID, every stage in §5.4, CVV2 `947`.
2. `5555555555554444`, same inputs → Luhn VALID, CVV2 `398`.
3. Service code `101` vectors in §5.4 (`875`, `204`).
4. Avalanche: CVK bit 126 → Step 3 `FA3B3DAB43296CDF`, CVV2 `334`, Hamming 30; the mutated Step 3 differs from the original.
5. Parity invariance: CVK bit 127 → identical Step 3 and CVV2, Hamming 0; and all 16 parity bits individually.

**Error paths** (each a typed `Err`, none a panic)

6. CVK: 31 chars → `InvalidKeyLength`; 33 chars → `InvalidKeyLength`; 32 chars with `G`/space/`0x` → `NonHexKey`; empty → `InvalidKeyLength`.
7. PAN: 15 digits, 17 digits, letters, full-width/Arabic-Indic digits (must be rejected, ASCII only) → typed errors.
8. Expiry: `281` (length), `28A2` (non-digit), `2813` and `2800` (month) → typed errors. Service code `00`, `0000`, `00A` → `InvalidServiceCode`.
9. Check-order determinism: 31-char non-hex key → `InvalidKeyLength`.

**Properties**

10. For every generated sandbox PAN: `luhn_valid` is true and the 6-digit prefix equals the chosen `TestBin`; all four BINs covered.
11. Entropy handling: a 64-byte buffer of all `0xFF` (all rejected) → `InsufficientEntropy`, no panic; an exact-fit buffer succeeds; accepted digits are uniform-by-construction (bytes ≥ 250 skipped).
12. Hamming: `d(x,x) = 0`, `d(x,y) = d(y,x)`, `d(x, !x) = 64`.
13. Token bucket: capacity 5 → first 5 calls at `t=0` succeed, 6th fails; one token returns after `refill_interval_ms`; clock moving backwards never panics or refunds; `Hardened` returns an identical outward response for unknown-PAN and wrong-CVV.
14. Test card assembly (added with the test card builder, `tests/testcard.rs`): reference vector (BIN `424242`, PAN digits 4,2,4,2,4,2,4,2,4, expiry bytes `[11, 1]`, year 2026 → `4242424242424242`, `2812`, CVV2 `947`, CVV1 `875`); rejected bytes are skipped; month (21 each) and year (51 each) counts are exactly uniform over all accepted bytes; every BIN's CVVs match `compute_cvv`; the year wraps at the century (2099 → `0001`); short entropy is a typed `InsufficientEntropy`. The three `platform::date` unit tests cover year boundaries, rejection of implausible years and a usable system year.

**Quality gates:** `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` — all run in the user's terminal with output reviewed before a milestone is called done.
