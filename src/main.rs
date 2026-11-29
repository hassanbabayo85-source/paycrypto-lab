//! Entry point: the only place that mounts the UI.

use leptos::prelude::*;
use paycrypto_lab::ui::app::App;

fn main() {
    mount_to_body(App);
}
