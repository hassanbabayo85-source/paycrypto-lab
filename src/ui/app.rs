//! Application shell: banner, tab bar and the active module panel.

use leptos::prelude::*;

use crate::ui::avalanche_view::AvalancheView;
use crate::ui::banner::Banner;
use crate::ui::cvv_view::CvvView;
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
}

#[component]
pub fn App() -> impl IntoView {
    let active = RwSignal::new(Tab::Luhn);

    view! {
        <Banner />
        <main class="app">
            <h1 class="app-title">"PayCrypto Lab"</h1>
            <div class="tabbar" role="tablist" aria-label="Sandbox modules">
                {Tab::ALL
                    .into_iter()
                    .map(|tab| {
                        view! {
                            <button
                                type="button"
                                role="tab"
                                class="tab"
                                id=tab.dom_id()
                                aria-controls="panel"
                                aria-selected=move || {
                                    if active.get() == tab { "true" } else { "false" }
                                }
                                on:click=move |_| active.set(tab)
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
                    Tab::Luhn => view! { <LuhnView /> }.into_any(),
                    Tab::Cvv => view! { <CvvView /> }.into_any(),
                    Tab::Avalanche => view! { <AvalancheView /> }.into_any(),
                    Tab::Oracle => view! { <OracleView /> }.into_any(),
                }}
            </section>
        </main>
    }
}
