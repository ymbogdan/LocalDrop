#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod assets;
mod bundle;
mod bus;
mod controller;
mod crypto_id;
mod diary;
mod discovery;
mod guard;
mod identity;
mod install;
mod lan;
mod names;
mod peer;
mod phone;
mod platform;
mod protocol;
mod runtime;
mod secure;
mod settings;
mod text;
mod trust;
mod util;
mod window;

fn main() {
    diary::init();
    diary::info("LocalDrop started");
    platform::set_app_id();
    if let Err(message) = runtime::prepare() {
        diary::warn(&message);
        platform::notice("LocalDrop", &message);
        return;
    }
    if !cfg!(debug_assertions) && install::maybe_offer() {
        return;
    }
    if let Err(message) = window::run_app() {
        diary::warn(&message);
    }
}
