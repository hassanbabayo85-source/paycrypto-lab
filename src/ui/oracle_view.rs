//! Mock Payment Oracle (CRYPTO_SPEC.md section 7, property 13).
//!
//! The oracle lives in a `StoredValue`. `clock::now_ms()` is read inside click handlers
//! only, once per attempt, and passed to `verify`. Results are copied into signals after
//! each action. The attacker view shows `OracleResponse::message()` only; the instructor
//! view shows the internal reason and the limiter state.

use leptos::prelude::*;

use crate::crypto_core::oracle::{DEFAULT_REFILL_INTERVAL_MS, OracleOutcome};
use crate::crypto_core::{Expiry, MockOracle, ORACLE_RECORD_PANS, OracleMode, OracleReason, Pan16};
use crate::platform::clock;

const LOG_LIMIT: usize = 10;
const WALK_ATTEMPTS: u32 = 1000;
const UNKNOWN_PAN: &str = "4242424242424241";

/// Remove display formatting (whitespace and hyphens). The core itself never trims.
fn strip_display(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

fn reason_label(reason: OracleReason) -> &'static str {
    match reason {
        OracleReason::NotFound => "Not found (unknown PAN)",
        OracleReason::BadCvv => "Bad CVV",
        OracleReason::RateLimited => "Rate limited",
        OracleReason::Approved => "Approved",
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Stats {
    total: u32,
    processed: u32,
    approved: u32,
    rate_limited: u32,
}

impl Stats {
    fn add(&mut self, reason: OracleReason) {
        self.total += 1;
        match reason {
            OracleReason::RateLimited => self.rate_limited += 1,
            OracleReason::Approved => {
                self.processed += 1;
                self.approved += 1;
            }
            OracleReason::NotFound | OracleReason::BadCvv => self.processed += 1,
        }
    }

    fn merge(&mut self, other: Self) {
        self.total += other.total;
        self.processed += other.processed;
        self.approved += other.approved;
        self.rate_limited += other.rate_limited;
    }
}

#[derive(Clone)]
struct LogEntry {
    guess: String,
    message: &'static str,
    reason: OracleReason,
}

impl LogEntry {
    fn new(guess: &str, outcome: OracleOutcome) -> Self {
        Self {
            guess: guess.to_owned(),
            message: outcome.response.message(),
            reason: outcome.reason,
        }
    }
}

#[derive(Clone, Copy)]
struct State {
    mode: RwSignal<OracleMode>,
    oracle: StoredValue<Option<MockOracle>>,
    pan_text: RwSignal<String>,
    expiry_text: RwSignal<String>,
    guess_text: RwSignal<String>,
    last: RwSignal<Option<OracleOutcome>>,
    stats: RwSignal<Stats>,
    tokens: RwSignal<Option<(u32, u32)>>,
    log: RwSignal<Vec<LogEntry>>,
    error: RwSignal<String>,
    walk_note: RwSignal<String>,
}

impl State {
    fn tokens_now(self) {
        let t = self.oracle.with_value(|o| {
            o.as_ref()
                .map(|o| (o.bucket().tokens(), o.bucket().capacity()))
        });
        self.tokens.set(t);
    }

    /// A fresh oracle with a full limiter, and all counters cleared.
    fn reset(self) {
        match MockOracle::new(clock::now_ms()) {
            Ok(o) => {
                self.oracle.set_value(Some(o));
                self.error.set(String::new());
            }
            Err(e) => {
                self.oracle.set_value(None);
                self.error.set(e.to_string());
            }
        }
        self.stats.set(Stats::default());
        self.log.set(Vec::new());
        self.last.set(None);
        self.walk_note.set(String::new());
        self.tokens_now();
    }

    /// Create the oracle on first use. False if it could not be created.
    fn ensure(self) -> bool {
        if self.oracle.with_value(Option::is_none) {
            match MockOracle::new(clock::now_ms()) {
                Ok(o) => {
                    self.oracle.set_value(Some(o));
                    true
                }
                Err(e) => {
                    self.error.set(e.to_string());
                    false
                }
            }
        } else {
            true
        }
    }

    fn verify_once(
        self,
        pan: &Pan16,
        expiry: &Expiry,
        guess: &str,
    ) -> Result<OracleOutcome, String> {
        let mode = self.mode.get_untracked();
        let now = clock::now_ms();
        let mut result = None;
        self.oracle.update_value(|slot| {
            if let Some(o) = slot {
                result = Some(o.verify(mode, pan, expiry, guess, now));
            }
        });
        match result {
            Some(Ok(out)) => Ok(out),
            Some(Err(e)) => Err(e.to_string()),
            None => Err(String::from("The oracle is not started.")),
        }
    }

    fn commit(self, stats: Stats, entries: Vec<LogEntry>) {
        self.stats.update(|s| s.merge(stats));
        self.log.update(|l| {
            l.extend(entries);
            if l.len() > LOG_LIMIT {
                let keep_from = l.len() - LOG_LIMIT;
                *l = l.split_off(keep_from);
            }
        });
        self.tokens_now();
    }

    fn submit(self) {
        let Ok(pan) = Pan16::parse(&strip_display(&self.pan_text.get_untracked())) else {
            return;
        };
        let Ok(expiry) = Expiry::parse(&self.expiry_text.get_untracked()) else {
            return;
        };
        if !self.ensure() {
            return;
        }
        let guess = self.guess_text.get_untracked();
        match self.verify_once(&pan, &expiry, &guess) {
            Ok(out) => {
                self.error.set(String::new());
                self.walk_note.set(String::new());
                let mut stats = Stats::default();
                stats.add(out.reason);
                self.last.set(Some(out));
                self.commit(stats, vec![LogEntry::new(&guess, out)]);
            }
            Err(e) => self.error.set(e),
        }
    }

    fn walk_all(self) {
        let Ok(pan) = Pan16::parse(&strip_display(&self.pan_text.get_untracked())) else {
            return;
        };
        let Ok(expiry) = Expiry::parse(&self.expiry_text.get_untracked()) else {
            return;
        };
        if !self.ensure() {
            return;
        }
        self.error.set(String::new());

        let mut stats = Stats::default();
        let mut entries = Vec::new();
        let mut seen: Vec<(&'static str, u32)> = Vec::new();
        let mut found: Option<String> = None;
        let mut last = None;

        for i in 0..WALK_ATTEMPTS {
            let guess = format!("{i:03}");
            match self.verify_once(&pan, &expiry, &guess) {
                Ok(out) => {
                    stats.add(out.reason);
                    let message = out.response.message();
                    match seen.iter_mut().find(|(m, _)| *m == message) {
                        Some(entry) => entry.1 += 1,
                        None => seen.push((message, 1)),
                    }
                    if out.reason == OracleReason::Approved && found.is_none() {
                        found = Some(guess.clone());
                    }
                    entries.push(LogEntry::new(&guess, out));
                    last = Some(out);
                }
                Err(e) => {
                    self.error.set(e);
                    break;
                }
            }
        }

        let seen_text = seen
            .iter()
            .map(|(m, c)| format!("{m}: {c}"))
            .collect::<Vec<_>>()
            .join(", ");
        let found_text = match &found {
            Some(g) => format!(" The attacker found the CVV: {g}."),
            None => String::from(" The attacker did not find the CVV."),
        };
        self.walk_note.set(format!(
            "Walk sent {} attempts. Responses seen: {seen_text}.{found_text}",
            stats.total
        ));
        self.last.set(last);
        self.commit(stats, entries);
    }
}

#[component]
pub fn OracleView() -> impl IntoView {
    let st = State {
        mode: RwSignal::new(OracleMode::Vulnerable),
        oracle: StoredValue::new(None::<MockOracle>),
        pan_text: RwSignal::new(String::from(ORACLE_RECORD_PANS[0])),
        expiry_text: RwSignal::new(String::from("2812")),
        guess_text: RwSignal::new(String::from("000")),
        last: RwSignal::new(None),
        stats: RwSignal::new(Stats::default()),
        tokens: RwSignal::new(None),
        log: RwSignal::new(Vec::new()),
        error: RwSignal::new(String::new()),
        walk_note: RwSignal::new(String::new()),
    };

    let pan_err = Memo::new(move |_| {
        Pan16::parse(&strip_display(&st.pan_text.get()))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    });
    let expiry_err = Memo::new(move |_| {
        Expiry::parse(&st.expiry_text.get())
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    });

    let presets = ORACLE_RECORD_PANS
        .into_iter()
        .map(|p| {
            view! {
                <button
                    type="button"
                    class="button secondary"
                    on:click=move |_| st.pan_text.set(String::from(p))
                >
                    {p}
                </button>
            }
        })
        .collect_view();

    let mode_text = move || match st.mode.get() {
        OracleMode::Vulnerable => {
            "Vulnerable: distinct messages and no throttling. Every attempt is answered."
        }
        OracleMode::Hardened => {
            "Hardened: one uniform decline message, and a token-bucket limiter on every request."
        }
    };

    let tokens_text = move || match st.tokens.get() {
        Some((t, c)) => {
            let used = if st.mode.get() == OracleMode::Hardened {
                ""
            } else {
                " The limiter is not used in Vulnerable mode."
            };
            format!(
                "Limiter tokens: {t} of {c} (before any refill). One token returns every {} seconds.{used}",
                DEFAULT_REFILL_INTERVAL_MS / 1000
            )
        }
        None => String::from("Oracle not started yet. It is created on the first attempt."),
    };

    let counters_text = move || {
        let s = st.stats.get();
        format!(
            "Attempts: {}. Processed: {}. Approved: {}. Rate limited: {}.",
            s.total, s.processed, s.approved, s.rate_limited
        )
    };

    let rows = move || {
        st.log
            .get()
            .into_iter()
            .rev()
            .map(|e| {
                view! {
                    <tr>
                        <td>{e.guess}</td>
                        <td>{e.message}</td>
                        <td>{reason_label(e.reason)}</td>
                    </tr>
                }
            })
            .collect_view()
    };

    view! {
        <h2>"Mock Payment Oracle"</h2>
        <p class="muted">
            "A local simulation of an issuer verifier with three synthetic records. Synthetic test data only."
        </p>
        <p class="notice">
            "The limiter here is a demonstration only. Client-side code is attacker-controlled, so a real limiter must run on the server."
        </p>

        <div class="module-section">
            <label class="field-label" for="oracle-mode">"Oracle mode"</label>
            <select
                id="oracle-mode"
                class="field"
                on:change=move |ev| {
                    let chosen = if event_target_value(&ev) == "hardened" {
                        OracleMode::Hardened
                    } else {
                        OracleMode::Vulnerable
                    };
                    st.mode.set(chosen);
                    st.reset();
                }
            >
                <option value="vulnerable">"Vulnerable"</option>
                <option value="hardened">"Hardened"</option>
            </select>
            <p class="muted">{mode_text}</p>
        </div>

        <div class="module-section">
            <label class="field-label" for="oracle-pan">"PAN (16 digits)"</label>
            <input
                id="oracle-pan"
                class="field mono"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                spellcheck="false"
                aria-describedby="oracle-pan-error"
                prop:value=move || st.pan_text.get()
                on:input=move |ev| st.pan_text.set(event_target_value(&ev))
            />
            <div id="oracle-pan-error" class="error" role="alert">{move || pan_err.get()}</div>
            <div class="button-row">
                {presets}
                <button
                    type="button"
                    class="button secondary"
                    on:click=move |_| st.pan_text.set(String::from(UNKNOWN_PAN))
                >
                    "Unknown PAN"
                </button>
            </div>
        </div>

        <div class="module-section">
            <label class="field-label" for="oracle-expiry">"Expiry (YYMM)"</label>
            <input
                id="oracle-expiry"
                class="field mono"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                spellcheck="false"
                aria-describedby="oracle-expiry-error"
                prop:value=move || st.expiry_text.get()
                on:input=move |ev| st.expiry_text.set(event_target_value(&ev))
            />
            <div id="oracle-expiry-error" class="error" role="alert">
                {move || expiry_err.get()}
            </div>
        </div>

        <div class="module-section">
            <label class="field-label" for="oracle-guess">
                "Guessed CVV (sent to the oracle exactly as typed)"
            </label>
            <input
                id="oracle-guess"
                class="field mono"
                type="text"
                inputmode="numeric"
                autocomplete="off"
                spellcheck="false"
                prop:value=move || st.guess_text.get()
                on:input=move |ev| st.guess_text.set(event_target_value(&ev))
            />
            <div class="button-row">
                <button type="button" class="button" on:click=move |_| st.submit()>
                    "Submit attempt"
                </button>
                <button type="button" class="button secondary" on:click=move |_| st.walk_all()>
                    "Walk all 1000 CVVs"
                </button>
                <button type="button" class="button secondary" on:click=move |_| st.reset()>
                    "Reset oracle"
                </button>
            </div>
            <div class="error" role="alert">{move || st.error.get()}</div>
        </div>

        <div class="module-section" aria-live="polite">
            <h3>"Attacker view"</h3>
            <p class="response mono">
                {move || st.last.get().map_or("No attempt yet.", |o| o.response.message())}
            </p>
            <p class="muted">{move || st.walk_note.get()}</p>
        </div>

        <section class="module-section instructor" aria-label="Instructor view">
            <h3>"Instructor view"</h3>
            <p>
                {move || {
                    st.last
                        .get()
                        .map_or(
                            String::from("Internal reason: no attempt yet."),
                            |o| format!("Internal reason: {}.", reason_label(o.reason)),
                        )
                }}
            </p>
            <p>{tokens_text}</p>
            <p>{counters_text}</p>
            <div class="table-wrap" role="region" aria-label="Last attempts" tabindex="0">
                <table class="steps">
                    <thead>
                        <tr>
                            <th scope="col">"Guess"</th>
                            <th scope="col">"Attacker saw"</th>
                            <th scope="col">"Internal reason"</th>
                        </tr>
                    </thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
            <p class="muted">"Showing the last 10 attempts, newest first."</p>
        </section>

        <div class="module-section">
            <h3>"What this teaches"</h3>
            <p class="muted">
                "Distinct messages leak which PANs exist: this is an enumeration oracle."
            </p>
            <p class="muted">
                "Without throttling, an attacker can walk all 1000 CVVs and find the right one."
            </p>
        </div>
    }
}
