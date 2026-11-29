//! Persistent sandbox banner, shown above every module.

use leptos::prelude::*;

#[component]
pub fn Banner() -> impl IntoView {
    view! {
        <div class="banner" role="note">
            "Local Cryptographic Sandbox — Synthetic Test Data Only."
        </div>
    }
}
