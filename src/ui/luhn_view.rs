//! Luhn Inspector and Sandbox PAN Generator (CRYPTO_SPEC.md section 3).
//!
//! Raw text lives in signals; a memo parses it once into `LuhnPan` and runs the pure
//! `luhn_trace`. The only effect, `entropy::fill`, runs in the Generate click handler and
//! never in a memo. A failed fill is shown as a typed error; there is no weaker fallback.

use leptos::prelude::*;

use crate::crypto_core::{LuhnPan, LuhnTrace, TestBin, generate_sandbox_pan, luhn_trace};
use crate::platform::entropy;

/// Entropy bytes requested per generation (CRYPTO_SPEC.md section 3.3 recommends 64).
const ENTROPY_BYTES: usize = 64;

/// Verdict line plus the step-by-step table for a valid-format PAN.
fn trace_result(trace: &LuhnTrace) -> AnyView {
    let valid = trace.is_valid();
    let verdict = if valid { "VALID" } else { "INVALID" };
    let verdict_class = if valid { "verdict ok" } else { "verdict bad" };
    let summary = format!(" Sum = {}, sum mod 10 = {}.", trace.sum, trace.sum_mod_10);

    let rows = trace
        .digits
        .iter()
        .map(|d| {
            let row_class = if d.doubled { "doubled" } else { "" };
            let doubled = if d.doubled { "yes" } else { "no" };
            let note = if d.position_from_right == 1 {
                "check digit"
            } else {
                ""
            };
            view! {
                <tr class=row_class>
                    <td>{d.index + 1}</td>
                    <td>{d.position_from_right}</td>
                    <td>{d.digit}</td>
                    <td>{doubled}</td>
                    <td>{d.after_doubling}</td>
                    <td>{d.after_adjust}</td>
                    <td>{note}</td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <p class="result-line">
            <span class=verdict_class>{verdict}</span>
            {summary}
        </p>
        <div class="table-wrap" role="region" aria-label="Luhn step-by-step table" tabindex="0">
            <table class="steps">
                <thead>
                    <tr>
                        <th scope="col">"Pos (left)"</th>
                        <th scope="col">"Pos (right)"</th>
                        <th scope="col">"Digit"</th>
                        <th scope="col">"Doubled"</th>
                        <th scope="col">"After x2"</th>
                        <th scope="col">"After -9"</th>
                        <th scope="col">"Note"</th>
                    </tr>
                </thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
    .into_any()
}

#[component]
pub fn LuhnView() -> impl IntoView {
    let pan_text = RwSignal::new(String::new());
    let bin = RwSignal::new(TestBin::Bin400000);
    let generated = RwSignal::new(None::<String>);
    let gen_error = RwSignal::new(String::new());

    // None = empty field; Some(Err) = format error; Some(Ok) = trace.
    let parsed = Memo::new(move |_| {
        let text = pan_text.get();
        if text.is_empty() {
            None
        } else {
            Some(LuhnPan::parse(&text).map(|pan| luhn_trace(&pan)))
        }
    });

    view! {
        <h2>"Luhn Inspector"</h2>
        <p class="muted">
            "Check any 12 to 19 digit number with the Luhn algorithm. Synthetic test data only."
        </p>

        <div class="module-section">
            <label class="field-label" for="luhn-input">"PAN to inspect"</label>
            <input
                id="luhn-input"
                class="field mono"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                spellcheck="false"
                aria-describedby="luhn-error"
                prop:value=move || pan_text.get()
                on:input=move |ev| pan_text.set(event_target_value(&ev))
            />
            <div id="luhn-error" class="error" role="alert">
                {move || match parsed.get() {
                    Some(Err(e)) => e.to_string(),
                    _ => String::new(),
                }}
            </div>
            <div aria-live="polite">
                {move || match parsed.get() {
                    Some(Ok(trace)) => trace_result(&trace),
                    _ => {
                        view! {
                            <p class="muted">"Enter 12 to 19 digits to see the Luhn steps."</p>
                        }
                            .into_any()
                    }
                }}
            </div>
        </div>

        <div class="module-section">
            <h3>"Sandbox PAN Generator"</h3>
            <label class="field-label" for="bin-select">"Test BIN"</label>
            <select
                id="bin-select"
                class="field mono"
                on:change=move |ev| {
                    if let Ok(chosen) = TestBin::parse(&event_target_value(&ev)) {
                        bin.set(chosen);
                    }
                }
            >
                {TestBin::ALL
                    .into_iter()
                    .map(|b| view! { <option value=b.as_str()>{b.as_str()}</option> })
                    .collect_view()}
            </select>
            <div class="button-row">
                <button
                    type="button"
                    class="button"
                    on:click=move |_| {
                        let mut buf = [0u8; ENTROPY_BYTES];
                        let result = entropy::fill(&mut buf)
                            .map_err(|e| e.to_string())
                            .and_then(|()| {
                                generate_sandbox_pan(bin.get_untracked(), &buf)
                                    .map_err(|e| e.to_string())
                            });
                        match result {
                            Ok(pan) => {
                                generated.set(Some(pan.as_str().to_owned()));
                                gen_error.set(String::new());
                            }
                            Err(message) => {
                                generated.set(None);
                                gen_error.set(message);
                            }
                        }
                    }
                >
                    "Generate"
                </button>
                {move || {
                    generated
                        .get()
                        .map(|pan| {
                            view! {
                                <button
                                    type="button"
                                    class="button secondary"
                                    on:click=move |_| pan_text.set(pan.clone())
                                >
                                    "Send to inspector"
                                </button>
                            }
                        })
                }}
            </div>
            <div class="error" role="alert">{move || gen_error.get()}</div>
            <p class="generated mono" aria-live="polite">
                {move || {
                    generated.get().unwrap_or_else(|| String::from("No PAN generated yet."))
                }}
            </p>
            <p class="muted">"Synthetic number from a test BIN. It is not a real card."</p>
        </div>
    }
}
