//! `tai-apps` — Bloque C de TAI Booster v3.0: Software, Restos, Winget, Menú Contextual, Servicios Sleep y Extensiones.

pub mod browser_ext;
pub mod context_menu;
pub mod leftovers;
pub mod services_mgr;
pub mod uninstaller;
pub mod winget;

pub use browser_ext::{scan_browser_extensions, BrowserExtensionInfo};
pub use context_menu::{scan_context_menu_handlers, set_context_menu_enabled, ContextMenuHandler};
pub use leftovers::{clean_leftovers, scan_leftovers_for_app, LeftoverItem, LeftoverKind};
pub use services_mgr::{
    restore_all_slept_services, scan_third_party_services, set_service_sleep_mode,
    ThirdPartyServiceInfo,
};
pub use uninstaller::{
    is_protected_uwp_package, scan_installed_apps, uninstall_app, InstalledApp,
};
pub use winget::{
    check_winget_available, run_winget_upgrade_streaming, scan_winget_upgrades, WingetUpgradeItem,
};
