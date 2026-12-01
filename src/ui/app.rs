//! Application shell: banner, tab bar and the active module panel.
//!
//! Tabs follow the WAI-ARIA tabs pattern with manual activation: a roving `tabindex`,
//! Left/Right/Home/End move focus only, and Enter or Space (the button's native click)
//! activates. Arrowing across tabs therefore never rebuilds a module or resets its state.

use leptos::html::Button;
use leptos::prelude::*;

use crate::ui::avalanche_view::AvalancheView;
use crate::ui::banner::Banner;
use crate::ui::cvv_view::{CvvPrefill, CvvView};
use crate::ui::luhn_view::LuhnView;
use crate::ui::oracle_view::OracleView;

/// The four sandbox modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Luhn,
    Cvv,
    Avalanche,
    Oracle,
}

impl Tab {
    pub const ALL: [Self; 4] = [Self::Luhn, Self::Cvv, Self::Avalanche, Self::Oracle];

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Luhn => "Luhn",
            Self::Cvv => "CVV",
            Self::Avalanche => "Avalanche",
            Self::Oracle => "Oracle",
        }
    }

    /// DOM id of this tab's button, referenced by the panel's `aria-labelledby`.
    #[must_use]
    pub fn dom_id(self) -> &'static str {
        match self {
            Self::Luhn => "tab-luhn",
            Self::Cvv => "tab-cvv",
            Self::Avalanche => "tab-avalanche",
            Self::Oracle => "tab-oracle",
        }
    }

    /// Position of this tab in `Tab::ALL`.
    fn position(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

/// Index of the tab to focus for a key press on tab `here`, or `None` for other keys.
fn target_index(key: &str, here: usize) -> Option<usize> {
    let last = Tab::ALL.len().saturating_sub(1);
    match key {
        "ArrowRight" => Some(if here >= last { 0 } else { here + 1 }),
        "ArrowLeft" => Some(if here == 0 { last } else { here - 1 }),
        "Home" => Some(0),
        "End" => Some(last),
        _ => None,
    }
}

#[component]
pub fn App() -> impl IntoView {
    let active = RwSignal::new(Tab::Luhn);
    let refs: [NodeRef<Button>; 4] = core::array::from_fn(|_| NodeRef::new());
    let prefill = RwSignal::new(None::<CvvPrefill>);
    // Order matters: store the value, activate the CVV tab, then move focus to its button.
    let open_cvv = Callback::new(move |handover: CvvPrefill| {
        prefill.set(Some(handover));
        active.set(Tab::Cvv);
        if let Some(el) = refs.get(Tab::Cvv.position()).and_then(|n| n.get()) {
            let _ = el.focus();
        }
    });

    view! {
        <Banner />
        <main class="app">
            <h1 class="app-title">"PayCrypto Lab"</h1>
            <div class="tabbar" role="tablist" aria-label="Sandbox modules">
                {Tab::ALL
                    .into_iter()
                    .enumerate()
                    .map(|(i, tab)| {
                        let node = refs.get(i).copied().unwrap_or_else(NodeRef::new);
                        view! {
                            <button
                                type="button"
                                role="tab"
                                class="tab"
                                id=tab.dom_id()
                                node_ref=node
                                aria-controls="panel"
                                aria-selected=move || {
                                    if active.get() == tab { "true" } else { "false" }
                                }
                                tabindex=move || if active.get() == tab { "0" } else { "-1" }
                                on:click=move |_| active.set(tab)
                                on:keydown=move |ev| {
                                    let Some(target) = target_index(&ev.key(), tab.position())
                                    else {
                                        return;
                                    };
                                    ev.prevent_default();
                                    if let Some(el) = refs.get(target).and_then(|n| n.get()) {
                                        let _ = el.focus();
                                    }
                                }
                            >
                                {tab.label()}
                            </button>
                        }
                    })
                    .collect_view()}
            </div>
            <section
                id="panel"
                class="panel"
                role="tabpanel"
                aria-labelledby=move || active.get().dom_id()
            >
                {move || match active.get() {
                    Tab::Luhn => view! { <LuhnView on_open_cvv=open_cvv /> }.into_any(),
                    Tab::Cvv => view! { <CvvView prefill=prefill /> }.into_any(),
                    Tab::Avalanche => view! { <AvalancheView /> }.into_any(),
                    Tab::Oracle => view! { <OracleView /> }.into_any(),
                }}
            </section>
        </main>
    }
}
