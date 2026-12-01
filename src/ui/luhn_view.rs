//! Luhn Inspector (CRYPTO_SPEC.md section 3), followed by the test card builder.
//!
//! Raw text lives in signals; a memo parses it once into `LuhnPan` and runs the pure
//! `luhn_trace`. This view has no effects; they live in `testcard_builder`.

use leptos::prelude::*;

use crate::crypto_core::{LuhnPan, LuhnTrace, luhn_trace};
use crate::ui::cvv_view::CvvPrefill;
use crate::ui::testcard_builder::TestCardBuilder;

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
pub fn LuhnView(on_open_cvv: Callback<CvvPrefill>) -> impl IntoView {
    let pan_text = RwSignal::new(String::new());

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

        <TestCardBuilder pan_text=pan_text on_open_cvv=on_open_cvv />
    }
}
