#![windows_subsystem = "windows"]

#[macro_use]
extern crate umbra_lang;

mod entry_kind;
mod export;
mod gui;
mod key_file;
mod places;
mod tools;
mod vault_backup;
mod vault_session;
mod vault_v2;
mod versions;
mod wipe_alloc;

/// Freed heap memory is wiped (see `wipe_alloc`).
#[global_allocator]
static ALLOCATOR: wipe_alloc::WipingAllocator = wipe_alloc::WipingAllocator;

fn main() {
    gui::choose_language();
    if let Err(err) = gui::run_gui() {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title(t!("Umbra Vault nu a pornit"))
            .set_description(err)
            .show();
        std::process::exit(1);
    }
}
