//! `tai-system` — Bloques E y F de TAI Booster v3.0:
//! Privacidad y Tweaks reversibles, Benchmark DNS UDP, Kit de Red, Reparación SO (DISM/SFC/WinSxS/IconCache) y Puntos VSS.

pub mod dns;
pub mod network;
pub mod repair;
pub mod tweaks;
pub mod vss;

pub use dns::{
    apply_dns_for_adapter, benchmark_dns_providers, list_network_adapters, restore_dns_dhcp,
    DnsBenchResult, NetworkAdapterInfo,
};
pub use network::{
    flush_dns_cache, get_nagle_disabled, reset_winsock_and_ip, set_nagle_disabled,
};
pub use repair::{
    check_windows_old_size, clean_windows_old, rebuild_icon_cache_and_restart_explorer,
    run_dism_analyze_store, run_dism_cleanup_winsxs, run_dism_restore_health, run_sfc_scannow,
    RepairProgressEvent,
};
pub use tweaks::{
    apply_tweak, inspect_all_tweaks, restore_all_tweaks_snapshot, TweakCategory, TweakState,
};
pub use vss::{
    create_restore_point, delete_oldest_restore_shadow, enable_system_restore_c,
    list_restore_points, RestorePointInfo,
};
