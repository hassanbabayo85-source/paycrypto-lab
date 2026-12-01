//! Avalanche Lab (CRYPTO_SPEC.md section 6, decisions D1 and D5).
//!
//! The base inputs are fixed to the reference vector. One `RwSignal<Option<Mutation>>`
//! feeds a memo that runs the pure `avalanche_report`. No entropy and no clock are used.
//! CVK bit numbering counts from the most significant bit of byte 0; DES parity bits are
//! the last bit of every key byte. PAN bit 0 is the least significant bit of the digit.

use leptos::prelude::*;

use crate::crypto_core::{
    AvalancheReport, Cvk, Expiry, Mutation, Pan16, ServiceCode, avalanche_report, luhn_valid,
};
use crate::ui::cvv_view::group_hex;

const BASE_PAN: &str = "4242424242424242";
const BASE_EXPIRY: &str = "2812";
const BASE_SERVICE: &str = "000";
/// Published public test key from the spec. Never a real key.
const BASE_CVK: &str = crate::crypto_core::types::PUBLIC_TEST_CVK_HEX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    CvkBit,
    CvkHex,
    PanDigit,
    PanBit,
}

fn run(mutation: Mutation) -> Result<AvalancheReport, String> {
    let pan = Pan16::parse(BASE_PAN).map_err(|e| e.to_string())?;
    let expiry = Expiry::parse(BASE_EXPIRY).map_err(|e| e.to_string())?;
    let svc = ServiceCode::parse(BASE_SERVICE).map_err(|e| e.to_string())?;
    let cvk = Cvk::parse(BASE_CVK).map_err(|e| e.to_string())?;
    avalanche_report(&pan, &expiry, &svc, &cvk, &mutation).map_err(|e| e.to_string())
}

fn describe(m: &Mutation) -> String {
    match *m {
        Mutation::CvkBit { index } => format!(
            "CVK bit {index} flipped (byte {}, bit {} counted from the most significant end).",
            index / 8,
            index % 8
        ),
        Mutation::CvkHexDigit { position, digit } => {
            format!("CVK hex digit {position} set to {digit}.")
        }
        Mutation::PanDigit { position, digit } => {
            format!("PAN digit {position} set to {digit}.")
        }
        Mutation::PanBit { position, bit } => {
            format!("Bit {bit} (0 = least significant) of PAN digit {position} flipped.")
        }
    }
}

/// Hamming percentage to one decimal place, integer arithmetic only.
fn percent_tenths(bits: u32) -> String {
    let tenths = (bits * 1000 + 32) / 64;
    format!("{}.{}", tenths / 10, tenths % 10)
}

fn report_view(m: &Mutation, r: &AvalancheReport) -> AnyView {
    let description = describe(m);
    let original = group_hex(&r.step3_original);
    let mutated = group_hex(&r.step3_mutated);
    let xor = group_hex(&r.xor);
    let hamming = format!(
        "Hamming distance: {} / 64 bits ({} %).",
        r.hamming_bits,
        percent_tenths(r.hamming_bits)
    );
    let cvv_shift = format!("{} \u{2192} {}", r.cvv_original, r.cvv_mutated);
    let cvv_word = if r.cvv_changed {
        "The CVV changed."
    } else {
        "The CVV is unchanged."
    };

    let pan_info = if matches!(m, Mutation::PanDigit { .. } | Mutation::PanBit { .. }) {
        let pan_text: String = r.mutated.data_block_hex.chars().take(16).collect();
        let luhn = match Pan16::parse(&pan_text) {
            Ok(p) if luhn_valid(&p) => "Luhn: valid.",
            Ok(_) => "Luhn: not valid (the CVV is still computed).",
            Err(_) => "",
        };
        let block = group_hex_str(&r.mutated.data_block_hex);
        Some(view! {
            <div class="stage">
                <h3>"Mutated PAN"</h3>
                <p class="hexval mono">{pan_text}</p>
                <p class="muted">{luhn}</p>
                <p class="formula">"Mutated data block"</p>
                <p class="hexval mono">{block}</p>
            </div>
        })
    } else {
        None
    };

    let explanation = if r.mutation_was_parity_bit {
        "This was a DES parity bit. Each DES key byte has 7 key bits and 1 parity bit, and DES ignores the parity bit. So Step 3 and the CVV are unchanged."
    } else {
        "A tiny input change flips many output bits (the avalanche effect). An ideal result is about 32 of 64 bits."
    };

    view! {
        <p class="muted">{description}</p>
        <div class="stage">
            <h3>"Step 3, original"</h3>
            <p class="hexval mono">{original}</p>
        </div>
        <div class="stage">
            <h3>"Step 3, mutated"</h3>
            <p class="hexval mono">{mutated}</p>
        </div>
        <div class="stage">
            <h3>"XOR of the two"</h3>
            <p class="hexval mono">{xor}</p>
        </div>
        <p class="result-line">{hamming}</p>
        <p class="result-line">
            "CVV: " <span class="mono">{cvv_shift}</span> " " {cvv_word}
        </p>
        <p class="muted">{explanation}</p>
        {pan_info}
    }
    .into_any()
}

/// Group an uppercase hex string two characters at a time.
fn group_hex_str(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    chars
        .chunks(2)
        .map(|pair| pair.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

fn number_options(count: usize) -> AnyView {
    (0..count)
        .map(|i| view! { <option value=i.to_string()>{i.to_string()}</option> })
        .collect_view()
        .into_any()
}

fn hex_options() -> AnyView {
    "0123456789ABCDEF"
        .chars()
        .map(|c| view! { <option value=c.to_string()>{c.to_string()}</option> })
        .collect_view()
        .into_any()
}

fn select_field(
    id: &'static str,
    label: &'static str,
    value: RwSignal<String>,
    options: AnyView,
) -> AnyView {
    view! {
        <label class="field-label" for=id>{label}</label>
        <select
            id=id
            class="field mono"
            on:change=move |ev| value.set(event_target_value(&ev))
        >
            {options}
        </select>
    }
    .into_any()
}

#[component]
pub fn AvalancheView() -> impl IntoView {
    let mode = RwSignal::new(Mode::CvkBit);
    let mutation = RwSignal::new(None::<Mutation>);

    let hex_pos = RwSignal::new(String::from("0"));
    let hex_digit = RwSignal::new(String::from("0"));
    let pan_pos = RwSignal::new(String::from("0"));
    let pan_digit = RwSignal::new(String::from("0"));
    let bit_pos = RwSignal::new(String::from("0"));
    let bit_idx = RwSignal::new(String::from("0"));

    let outcome = Memo::new(move |_| mutation.get().map(|m| (m, run(m))));

    let error_msg = move || match outcome.get() {
        Some((_, Err(e))) => e,
        _ => String::new(),
    };

    let cvk_bytes = Cvk::parse(BASE_CVK)
        .map(|c| c.to_bytes())
        .unwrap_or([0u8; 16]);

    let grid = (0..16usize)
        .map(|byte| {
            let value_byte = cvk_bytes.get(byte).copied().unwrap_or(0);
            let buttons = (0..8usize)
                .map(|bit| {
                    let index = byte * 8 + bit;
                    let parity = bit == 7;
                    let one = (value_byte & (0x80u8 >> bit)) != 0;
                    let value = if one { "1" } else { "0" };
                    let selected = move || mutation.get() == Some(Mutation::CvkBit { index });
                    let label = format!(
                        "CVK bit {index}, value {value}{}",
                        if parity { ", DES parity bit" } else { "" }
                    );
                    let text = format!("{value}{}", if parity { "P" } else { "" });
                    view! {
                        <button
                            type="button"
                            aria-label=label
                            aria-pressed=move || if selected() { "true" } else { "false" }
                            class=move || {
                                let mut c = String::from("bit");
                                if parity {
                                    c.push_str(" parity");
                                }
                                if selected() {
                                    c.push_str(" selected");
                                }
                                c
                            }
                            on:click=move |_| mutation.set(Some(Mutation::CvkBit { index }))
                        >
                            {text}
                        </button>
                    }
                })
                .collect_view();
            view! {
                <div class="bit-row">
                    <span class="bit-label muted">{format!("B{byte}")}</span>
                    {buttons}
                </div>
            }
        })
        .collect_view();

    let reset_selectors = move || {
        for s in [hex_pos, hex_digit, pan_pos, pan_digit, bit_pos, bit_idx] {
            s.set(String::from("0"));
        }
    };

    view! {
        <h2>"Avalanche Lab"</h2>
        <p class="muted">
            "Change one input bit and watch Step 3 and the CVV. Synthetic test data only."
        </p>

        <div class="module-section">
            <h3>"Base inputs (fixed)"</h3>
            <p class="mono">"PAN " {BASE_PAN}</p>
            <p class="mono">"Expiry (YYMM) " {BASE_EXPIRY}</p>
            <p class="mono">"Service code " {BASE_SERVICE}</p>
            <p class="mono">"CVK (public test key) " {BASE_CVK}</p>
        </div>

        <div class="module-section">
            <label class="field-label" for="mutation-mode">"Mutation type"</label>
            <select
                id="mutation-mode"
                class="field"
                on:change=move |ev| {
                    let chosen = match event_target_value(&ev).as_str() {
                        "cvk-hex" => Mode::CvkHex,
                        "pan-digit" => Mode::PanDigit,
                        "pan-bit" => Mode::PanBit,
                        _ => Mode::CvkBit,
                    };
                    reset_selectors();
                    mutation.set(None);
                    mode.set(chosen);
                }
            >
                <option value="cvk-bit">"CVK bit flip"</option>
                <option value="cvk-hex">"CVK hex digit"</option>
                <option value="pan-digit">"PAN digit"</option>
                <option value="pan-bit">"PAN bit flip"</option>
            </select>
        </div>

        <div class="module-section">
            {move || match mode.get() {
                Mode::CvkBit => {
                    view! {
                        <p class="muted">
                            "Tap a bit to flip it. Bit 0 is the most significant bit of byte 0. P marks a DES parity bit."
                        </p>
                        <div class="bitgrid" role="group" aria-label="CVK bits, one byte per row">
                            {grid.clone()}
                        </div>
                    }
                        .into_any()
                }
                Mode::CvkHex => {
                    view! {
                        {select_field("hex-pos", "CVK hex digit position (0 to 31)", hex_pos, number_options(32))}
                        {select_field("hex-digit", "New hex digit", hex_digit, hex_options())}
                        <div class="button-row">
                            <button
                                type="button"
                                class="button"
                                on:click=move |_| {
                                    mutation
                                        .set(
                                            Some(Mutation::CvkHexDigit {
                                                position: hex_pos.get_untracked().parse::<usize>().unwrap_or(0),
                                                digit: hex_digit.get_untracked().chars().next().unwrap_or('0'),
                                            }),
                                        );
                                }
                            >
                                "Apply"
                            </button>
                        </div>
                    }
                        .into_any()
                }
                Mode::PanDigit => {
                    view! {
                        {select_field("pan-pos", "PAN digit position (0 to 15)", pan_pos, number_options(16))}
                        {select_field("pan-digit", "New digit (0 to 9)", pan_digit, number_options(10))}
                        <div class="button-row">
                            <button
                                type="button"
                                class="button"
                                on:click=move |_| {
                                    mutation
                                        .set(
                                            Some(Mutation::PanDigit {
                                                position: pan_pos.get_untracked().parse::<usize>().unwrap_or(0),
                                                digit: pan_digit.get_untracked().parse::<u8>().unwrap_or(0),
                                            }),
                                        );
                                }
                            >
                                "Apply"
                            </button>
                        </div>
                    }
                        .into_any()
                }
                Mode::PanBit => {
                    view! {
                        {select_field("bit-pos", "PAN digit position (0 to 15)", bit_pos, number_options(16))}
                        {select_field("bit-idx", "Bit to flip (0 = least significant bit of the digit)", bit_idx, number_options(4))}
                        <div class="button-row">
                            <button
                                type="button"
                                class="button"
                                on:click=move |_| {
                                    mutation
                                        .set(
                                            Some(Mutation::PanBit {
                                                position: bit_pos.get_untracked().parse::<usize>().unwrap_or(0),
                                                bit: bit_idx.get_untracked().parse::<u8>().unwrap_or(0),
                                            }),
                                        );
                                }
                            >
                                "Apply"
                            </button>
                        </div>
                    }
                        .into_any()
                }
            }}
            <div class="button-row">
                <button
                    type="button"
                    class="button secondary"
                    on:click=move |_| mutation.set(None)
                >
                    "Reset"
                </button>
            </div>
            <div class="error" role="alert">{error_msg}</div>
        </div>

        <div class="module-section" aria-live="polite">
            {move || match outcome.get() {
                Some((m, Ok(report))) => report_view(&m, &report),
                Some((_, Err(_))) => {
                    view! { <p class="muted">"No comparison for this choice."</p> }.into_any()
                }
                None => {
                    view! { <p class="muted">"Pick a mutation to compare the results."</p> }
                        .into_any()
                }
            }}
        </div>
    }
}
