//! CVV / HSM Simulator (CRYPTO_SPEC.md section 5, decisions D1 and D2).
//!
//! Raw text lives in signals. One memo parses every field once, applies the D2 test-BIN
//! allowlist, runs the pure `compute_cvv`, and hands the view plain values. No entropy
//! or clock is touched here. Luhn status is shown separately and never blocks the CVV.

use leptos::prelude::*;

use crate::crypto_core::{
    CryptoError, Cvk, CvvTrace, Expiry, Pan16, ServiceCode, TestBin, compute_cvv, luhn_valid,
};

/// Published public test key from the spec. Never a real key.
const DEFAULT_CVK: &str = crate::crypto_core::types::PUBLIC_TEST_CVK_HEX;

/// PAN and expiry handed over by the test card builder. Consumed once by `CvvView`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CvvPrefill {
    pub pan: String,
    pub expiry: String,
}

/// Remove display formatting (whitespace and hyphens). The core itself never trims.
fn strip_display(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

/// Uppercase hex of the bytes, grouped per byte.
pub(crate) fn group_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Group an already-hex string two characters at a time.
fn group_str(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    chars
        .chunks(2)
        .map(|pair| pair.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

fn err_text<T>(r: &Result<T, CryptoError>) -> Option<String> {
    r.as_ref().err().map(ToString::to_string)
}

fn bin_message() -> String {
    let list = TestBin::ALL.map(TestBin::as_str).join(", ");
    format!("Base PAN must start with a sandbox test BIN ({list}).")
}

/// Everything the view needs, computed in one place.
#[derive(Clone, PartialEq)]
struct Outcome {
    pan_err: Option<String>,
    expiry_err: Option<String>,
    svc_err: Option<String>,
    cvk_err: Option<String>,
    bin_err: Option<String>,
    luhn: Option<bool>,
    compute_err: Option<String>,
    trace: Option<CvvTrace>,
}

fn evaluate(pan_text: &str, expiry_text: &str, svc_text: &str, cvk_text: &str) -> Outcome {
    let pan = Pan16::parse(&strip_display(pan_text));
    let expiry = Expiry::parse(expiry_text);
    let svc = ServiceCode::parse(svc_text);
    let cvk = Cvk::parse(&strip_display(cvk_text));

    // Decision D2: the base PAN must start with one of the test BINs.
    let bin_ok = pan.as_ref().is_ok_and(|p| {
        TestBin::ALL
            .into_iter()
            .any(|b| p.as_str().starts_with(b.as_str()))
    });
    let bin_err = match &pan {
        Ok(_) if !bin_ok => Some(bin_message()),
        _ => None,
    };

    let (trace, compute_err) = match (&pan, &expiry, &svc, &cvk) {
        (Ok(p), Ok(e), Ok(s), Ok(k)) if bin_ok => match compute_cvv(p, e, s, k) {
            Ok(t) => (Some(t), None),
            Err(err) => (None, Some(err.to_string())),
        },
        _ => (None, None),
    };

    Outcome {
        pan_err: err_text(&pan),
        expiry_err: err_text(&expiry),
        svc_err: err_text(&svc),
        cvk_err: err_text(&cvk),
        bin_err,
        luhn: pan.as_ref().ok().map(luhn_valid),
        compute_err,
        trace,
    }
}

/// One labelled stage card.
fn stage(title: &'static str, formula: &'static str, value: String) -> AnyView {
    view! {
        <div class="stage">
            <h3>{title}</h3>
            <p class="formula">{formula}</p>
            <p class="hexval mono">{value}</p>
        </div>
    }
    .into_any()
}

/// All stage cards plus the final CVV for a successful trace.
fn trace_view(t: &CvvTrace) -> AnyView {
    let cards = vec![
        stage(
            "Data block",
            "PAN (16) || EXPIRY (4) || SERVICE (3) || nine 0 digits",
            group_str(&t.data_block_hex),
        ),
        stage(
            "Block 1",
            "Bytes 0 to 7 of the data block",
            group_hex(&t.block1),
        ),
        stage(
            "Block 2",
            "Bytes 8 to 15 of the data block",
            group_hex(&t.block2),
        ),
        stage(
            "Step 1",
            "DES encrypt Block 1 with CVK A",
            group_hex(&t.step1),
        ),
        stage("Step 2", "Step 1 XOR Block 2", group_hex(&t.step2)),
        stage(
            "Step 3",
            "3DES (EDE2) encrypt Step 2 with CVK A || CVK B",
            group_hex(&t.step3),
        ),
        stage(
            "Decimal digits",
            "The characters 0 to 9 of Step 3, in order",
            t.decimal_digits.clone(),
        ),
        stage(
            "Mapped letters",
            "The letters A to F of Step 3, mapped to 0 to 5, in order",
            t.mapped_letters.clone(),
        ),
        stage(
            "Decimalized",
            "Decimal digits || mapped letters (16 digits)",
            t.decimalized.clone(),
        ),
    ];
    let cvv = t.cvv.clone();

    view! {
        <div class="stages">{cards}</div>
        <div class="stage">
            <h3>"CVV"</h3>
            <p class="formula">"First 3 digits of the decimalized value"</p>
            <p class="cvv-final mono">{cvv}</p>
        </div>
    }
    .into_any()
}

#[component]
pub fn CvvView(prefill: RwSignal<Option<CvvPrefill>>) -> impl IntoView {
    // Take the one-time handover value; a later manual visit starts from the defaults.
    let (start_pan, start_expiry) = match prefill.try_update(Option::take).flatten() {
        Some(p) => (p.pan, p.expiry),
        None => (String::from("4242424242424242"), String::from("2812")),
    };
    let pan_text = RwSignal::new(start_pan);
    let expiry_text = RwSignal::new(start_expiry);
    let svc_text = RwSignal::new(String::from("000"));
    let cvk_text = RwSignal::new(String::from(DEFAULT_CVK));

    let outcome = Memo::new(move |_| {
        evaluate(
            &pan_text.get(),
            &expiry_text.get(),
            &svc_text.get(),
            &cvk_text.get(),
        )
    });

    let pan_msg = move || {
        outcome.with(|o| {
            o.pan_err
                .clone()
                .or_else(|| o.bin_err.clone())
                .unwrap_or_default()
        })
    };
    let expiry_msg = move || outcome.with(|o| o.expiry_err.clone().unwrap_or_default());
    let svc_msg = move || outcome.with(|o| o.svc_err.clone().unwrap_or_default());
    let cvk_msg = move || outcome.with(|o| o.cvk_err.clone().unwrap_or_default());
    let compute_msg = move || outcome.with(|o| o.compute_err.clone().unwrap_or_default());
    let luhn_msg = move || {
        outcome.with(|o| match o.luhn {
            Some(true) => "Luhn: valid.",
            Some(false) => "Luhn: not valid (the CVV is still computed).",
            None => "",
        })
    };

    view! {
        <h2>"CVV / HSM Simulator"</h2>
        <p class="muted">
            "Step through a CVV computation with a public test key. Synthetic test data only."
        </p>

        <div class="module-section">
            <label class="field-label" for="cvv-pan">"PAN (16 digits, test BIN)"</label>
            <input
                id="cvv-pan"
                class="field mono"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                spellcheck="false"
                aria-describedby="cvv-pan-error"
                prop:value=move || pan_text.get()
                on:input=move |ev| pan_text.set(event_target_value(&ev))
            />
            <div id="cvv-pan-error" class="error" role="alert">{pan_msg}</div>
            <p class="muted" aria-live="polite">{luhn_msg}</p>
        </div>

        <div class="module-section">
            <label class="field-label" for="cvv-expiry">"Expiry (YYMM)"</label>
            <input
                id="cvv-expiry"
                class="field mono"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                spellcheck="false"
                aria-describedby="cvv-expiry-error"
                prop:value=move || expiry_text.get()
                on:input=move |ev| expiry_text.set(event_target_value(&ev))
            />
            <div id="cvv-expiry-error" class="error" role="alert">{expiry_msg}</div>
        </div>

        <div class="module-section">
            <label class="field-label" for="cvv-svc">"Service code"</label>
            <input
                id="cvv-svc"
                class="field mono"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                spellcheck="false"
                aria-describedby="cvv-svc-error"
                prop:value=move || svc_text.get()
                on:input=move |ev| svc_text.set(event_target_value(&ev))
            />
            <div class="button-row">
                <button
                    type="button"
                    class="button secondary"
                    on:click=move |_| svc_text.set(String::from("000"))
                >
                    "CVV2 (000)"
                </button>
                <button
                    type="button"
                    class="button secondary"
                    on:click=move |_| svc_text.set(String::from("101"))
                >
                    "CVV1 (101)"
                </button>
            </div>
            <div id="cvv-svc-error" class="error" role="alert">{svc_msg}</div>
        </div>

        <div class="module-section">
            <label class="field-label" for="cvv-cvk">
                "CVK (32 hex characters). Public test key. Never enter real HSM keys."
            </label>
            <input
                id="cvv-cvk"
                class="field mono"
                type="text"
                autocomplete="off"
                spellcheck="false"
                aria-describedby="cvv-cvk-error"
                prop:value=move || cvk_text.get()
                on:input=move |ev| cvk_text.set(event_target_value(&ev))
            />
            <div id="cvv-cvk-error" class="error" role="alert">{cvk_msg}</div>
        </div>

        <div class="module-section">
            <div class="error" role="alert">{compute_msg}</div>
            <div aria-live="polite">
                {move || match outcome.with(|o| o.trace.clone()) {
                    Some(t) => trace_view(&t),
                    None => {
                        view! {
                            <p class="muted">"Fix the fields above to see every stage."</p>
                        }
                            .into_any()
                    }
                }}
            </div>
        </div>
    }
}
