#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // Panic-hook failsafe: always restore OS system proxy before aborting on panic.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        glass_proxy_lib::proxy_guard::restore_global_on_panic_best_effort();
        default_hook(panic_info);
    }));

    glass_proxy_lib::run();
}
