//! `tai-drivers` — Asistente de Drivers Viudos (Bloque B de TAI Booster v2.0).
//!
//! 100% offline por defecto: enumera dispositivos PnP sin controlador (Código 28) o con error,
//! decodifica `PCI\VEN_...`, `USB\VID_...`, `SUBSYS`, clase PCI y `ACPI\*` sin conexión a Internet.
//! Solo consulta Windows Update Agent (`IUpdateSearcher`) o abre Microsoft Update Catalog
//! cuando el usuario pulsa explícitamente el botón correspondiente.

pub mod driverstore;
pub mod pnp;
pub mod pnputil;
pub mod vendor_db;
pub mod wua;

pub use driverstore::{
    delete_driverstore_package, scan_driverstore_packages, DriverStorePackage, DriverStoreReport,
};
pub use pnp::{scan_pnp_devices, PnpDeviceInfo, PnpProblemKind, PnpScanReport};
pub use pnputil::{
    backup_all_drivers, install_local_driver, pick_backup_folder, pick_driver_file,
    DriverBackupResult, DriverInstallResult,
};
pub use vendor_db::{decode_hardware_ids, percent_encode_query, DecodedHardware};
pub use wua::{
    check_wua_service_status, install_wua_driver, search_wua_drivers, WuaDriverMatch,
    WuaSearchOutcome, WuaServiceState,
};

/// Opens Microsoft Update Catalog in the default browser WITHOUT Administrator privileges.
#[cfg(windows)]
pub fn open_catalog_for_device(catalog_url: &str) -> Result<(), String> {
    tai_core::uac::open_url_unelevated(catalog_url)
}

#[cfg(not(windows))]
pub fn open_catalog_for_device(_catalog_url: &str) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}
