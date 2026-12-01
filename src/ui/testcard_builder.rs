//! Synthetic Test Card Builder, shown inside the Luhn tab.
//!
//! Entropy and the date are read in the click handler only. Card assembly is the pure
//! `build_test_card`. A failure clears the old card and shows a typed error.

use leptos::prelude::*;

use crate::crypto_core::testcard::{CVV1_SERVICE_CODE, CVV2_SERVICE_CODE};
use crate::crypto_core::{PUBLIC_TEST_CVK_HEX, TestBin, TestCard, build_test_card};
use crate::platform::{date, entropy};
use crate::ui::cvv_view::CvvPrefill;

/// Entropy bytes for the PAN digits (CRYPTO_SPEC.md section 3.3 recommends 64).
const PAN_ENTROPY_BYTES: usize = 64;
/// Separate entropy bytes for the expiry month and year.
const EXPIRY_ENTROPY_BYTES: usize = 16;

fn build(bin: TestBin) -> Result<TestCard, String> {
    let mut pan_bytes = [0u8; PAN_ENTROPY_BYTES];
    let mut expiry_bytes = [0u8; EXPIRY_ENTROPY_BYTES];
    entropy::fill(&mut pan_bytes).map_err(|e| e.to_string())?;
    entropy::fill(&mut expiry_bytes).map_err(|e| e.to_string())?;
    let year = date::current_year().map_err(|e| e.to_string())?;
    build_test_card(bin, &pan_bytes, &expiry_bytes, year).map_err(|e| e.to_string())
}

/// The PAN as separate 4-digit groups, so it can wrap on narrow screens.
fn pan_groups(pan: &str) -> AnyView {
    let chars: Vec<char> = pan.chars().collect();
    chars
        .chunks(4)
        .map(|group| view! { <span>{group.iter().collect::<String>()}</span> })
        .collect_view()
        .into_any()
}

fn field(label: String, value: String) -> AnyView {
    view! {
        <div>
            <dt>{label}</dt>
            <dd class="mono">{value}</dd>
        </div>
    }
    .into_any()
}

fn card_view(card: &TestCard) -> AnyView {
    let (luhn, pill_class) = if card.luhn_valid {
        ("Valid", "testcard-pill ok")
    } else {
        ("Not valid", "testcard-pill bad")
    };
    view! {
        <article class="testcard" aria-label="Synthetic test card preview">
            <p class="testcard-name">"SYNTHETIC TEST CARD"</p>
            <p class="testcard-pan mono">{pan_groups(card.pan.as_str())}</p>
            <dl class="testcard-fields">
                {field(String::from("Expiry (YYMM)"), card.expiry.as_str().to_owned())}
                <div>
                    <dt>"Luhn check"</dt>
                    <dd>
                        <span class=pill_class>{luhn}</span>
                    </dd>
                </div>
                {field(format!("CVV2 (service {CVV2_SERVICE_CODE})"), card.cvv2.clone())}
                {field(format!("CVV1 (service {CVV1_SERVICE_CODE})"), card.cvv1.clone())}
                <div class="testcard-wide">
                    <dt>"Public test CVK (never a real key)"</dt>
                    <dd class="mono">{PUBLIC_TEST_CVK_HEX}</dd>
                </div>
            </dl>
            <p class="testcard-holder">"TEST CARDHOLDER"</p>
            <p class="testcard-notice">"Synthetic test data only \u{2014} not a real card"</p>
        </article>
    }
    .into_any()
}

/// `pan_text` is the Luhn Inspector's input, filled by "Send to inspector".
#[component]
pub fn TestCardBuilder(
    pan_text: RwSignal<String>,
    on_open_cvv: Callback<CvvPrefill>,
) -> impl IntoView {
    let bin = RwSignal::new(TestBin::Bin400000);
    let card = RwSignal::new(None::<TestCard>);
    let error = RwSignal::new(String::new());

    let status = move || {
        card.with(|c| match c {
            Some(c) => {
                let last: String = c.pan.as_str().chars().skip(12).collect();
                format!("Test card built, PAN ending {last}.")
            }
            None => String::from("No test card built yet."),
        })
    };

    view! {
        <div class="module-section">
            <h3>"Synthetic Test Card Builder"</h3>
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
                        match build(bin.get_untracked()) {
                            Ok(built) => {
                                card.set(Some(built));
                                error.set(String::new());
                            }
                            Err(message) => {
                                card.set(None);
                                error.set(message);
                            }
                        }
                    }
                >
                    "Build test card"
                </button>
                {move || {
                    card.get()
                        .map(|c| {
                            let pan = c.pan.as_str().to_owned();
                            let expiry = c.expiry.as_str().to_owned();
                            let inspector_pan = pan.clone();
                            view! {
                                <button
                                    type="button"
                                    class="button secondary"
                                    on:click=move |_| pan_text.set(inspector_pan.clone())
                                >
                                    "Send to inspector"
                                </button>
                                <button
                                    type="button"
                                    class="button secondary"
                                    on:click=move |_| {
                                        on_open_cvv
                                            .run(CvvPrefill {
                                                pan: pan.clone(),
                                                expiry: expiry.clone(),
                                            });
                                    }
                                >
                                    "Open in CVV tab"
                                </button>
                            }
                        })
                }}
            </div>
            <div class="error" role="alert">{move || error.get()}</div>
            <p class="muted" aria-live="polite">{status}</p>
            {move || card.with(|c| c.as_ref().map(card_view))}
        </div>
    }
}
