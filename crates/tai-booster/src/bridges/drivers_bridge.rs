use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use slint::{Color, ComponentHandle, ModelRc, SharedString, VecModel};
use tai_core::format_bytes;
use tai_core::uac::open_in_explorer_unelevated;
use tai_diag::copy_text_to_clipboard;
use tai_drivers::{
    backup_all_drivers, delete_driverstore_package, install_local_driver, install_wua_driver,
    open_catalog_for_device, pick_backup_folder, pick_driver_file, scan_driverstore_packages,
    scan_pnp_devices, search_wua_drivers, DriverStoreReport, PnpDeviceInfo, PnpProblemKind,
    PnpScanReport, WuaDriverMatch, WuaSearchOutcome,
};

use crate::bridges::feedback_bridge::FeedbackHub;
use crate::{DriverDeviceRow, DriverStoreRow, DriversProBridge, MainWindow, WuaDriverRow};

struct DriversState {
    report: PnpScanReport,
    wua_matches: Vec<WuaDriverMatch>,
    wua_cancel: Arc<AtomicBool>,
    last_backup_dir: String,
    store_report: DriverStoreReport,
}

fn set_drv_toast(ui: &MainWindow, msg: impl Into<String>, level: i32) {
    ui.set_drv_toast(SharedString::from(msg.into()));
    ui.set_drv_toast_level(level);
}

fn to_device_row(d: &PnpDeviceInfo) -> DriverDeviceRow {
    DriverDeviceRow {
        instance_id: SharedString::from(d.instance_id.as_str()),
        display_name: SharedString::from(d.display_name.as_str()),
        manufacturer: SharedString::from(d.manufacturer.as_str()),
        oem_name: SharedString::from(d.decoded.oem_name.as_str()),
        bus_type: SharedString::from(d.decoded.bus_type.as_str()),
        category_hint: SharedString::from(d.decoded.category_hint.as_str()),
        problem_code: d.problem_code as i32,
        problem_summary: SharedString::from(d.problem_summary.as_str()),
        is_missing_driver: d.problem_kind == PnpProblemKind::MissingDriver,
        short_hwid: SharedString::from(d.decoded.short_catalog_hwid.as_str()),
        catalog_url: SharedString::from(d.decoded.catalog_url.as_str()),
    }
}

fn sync_driverstore_ui(ui: &MainWindow, rep: &DriverStoreReport) {
    let g = ui.global::<DriversProBridge>();
    g.set_store_summary(SharedString::from(format!(
        "{} paquetes de terceros en DriverStore ({}) · {} versión(es) antigua(s) sin uso ({} recuperables).",
        rep.packages.len(),
        format_bytes(rep.total_bytes),
        rep.old_count,
        format_bytes(rep.reclaimable_old_bytes)
    )));
    let rows: Vec<DriverStoreRow> = rep
        .packages
        .iter()
        .map(|p| DriverStoreRow {
            published_name: SharedString::from(p.published_name.as_str()),
            original_name: SharedString::from(p.original_name.as_str()),
            provider: SharedString::from(p.provider.as_str()),
            class_name: SharedString::from(p.class_name.as_str()),
            version_date: SharedString::from(p.version_date.as_str()),
            size_text: SharedString::from(format_bytes(p.size_bytes)),
            in_use: p.in_use,
            is_old: p.is_old_version,
            can_delete: p.can_delete,
        })
        .collect();
    g.set_store_rows(ModelRc::new(VecModel::from(rows)));
}

fn sync_drivers_ui(ui: &MainWindow, dst: &DriversState) {
    let orphans = dst.report.orphan_devices.len();
    let errors = dst.report.error_devices.len();
    let problems = orphans + errors;

    if problems == 0 {
        ui.set_badge_drivers(SharedString::from("OK"));
        ui.set_badge_drivers_color(Color::from_rgb_u8(52, 211, 153));
    } else {
        ui.set_badge_drivers(SharedString::from(format!("{}", problems)));
        ui.set_badge_drivers_color(Color::from_rgb_u8(251, 191, 36));
    }

    ui.set_drv_disabled_count(dst.report.disabled_devices.len() as i32);
    ui.set_drv_last_backup_dir(SharedString::from(dst.last_backup_dir.as_str()));
    ui.set_drv_summary(SharedString::from(format!(
        "{} dispositivos analizados offline · {} sin driver (Cód. 28) · {} con error · {} deshabilitados manualmente (Cód. 22).",
        dst.report.total_devices,
        orphans,
        errors,
        dst.report.disabled_devices.len()
    )));

    let mut rows: Vec<DriverDeviceRow> = dst
        .report
        .orphan_devices
        .iter()
        .chain(dst.report.error_devices.iter())
        .map(to_device_row)
        .collect();
    rows.sort_by_key(|r| !r.is_missing_driver);
    ui.set_drv_problem_rows(ModelRc::new(VecModel::from(rows)));

    let wua_rows: Vec<WuaDriverRow> = dst
        .wua_matches
        .iter()
        .map(|w| WuaDriverRow {
            update_id: SharedString::from(w.update_id.as_str()),
            title: SharedString::from(w.title.as_str()),
            hwid: SharedString::from(w.driver_hwid.as_str()),
            manufacturer: SharedString::from(w.manufacturer.as_str()),
            size_text: SharedString::from(if w.size_bytes > 0 {
                format_bytes(w.size_bytes)
            } else {
                "Tamaño automático".to_string()
            }),
            matched_orphan: w.matched_device_instance.is_some(),
        })
        .collect();
    ui.set_drv_wua_rows(ModelRc::new(VecModel::from(wua_rows)));
}

pub fn wire_drivers_bridge(ui: &MainWindow, hub: Arc<FeedbackHub>) {
    let dstate = Arc::new(Mutex::new(DriversState {
        report: PnpScanReport::default(),
        wua_matches: Vec::new(),
        wua_cancel: Arc::new(AtomicBool::new(false)),
        last_backup_dir: String::new(),
        store_report: DriverStoreReport::default(),
    }));

    // Initial offline PnP scan in background
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        std::thread::spawn(move || {
            if let Ok(rep) = scan_pnp_devices() {
                ds.lock().unwrap().report = rep;
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    let st = ds.lock().unwrap();
                    sync_drivers_ui(&ui, &st);
                }
            });
        });
    }

    // Offline Rescan
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h = Arc::clone(&hub);
        ui.on_drv_rescan_offline(move || {
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = scan_pnp_devices();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        match res {
                            Ok(rep) => {
                                let mut st = ds_th.lock().unwrap();
                                st.report = rep;
                                set_drv_toast(
                                    &ui,
                                    "Hardware Plug & Play re-escaneado 100% offline.",
                                    0,
                                );
                                h_th.push_log(&ui_th, 1, "DRIVERS", "PnP re-escaneado offline.", "");
                                sync_drivers_ui(&ui, &st);
                            }
                            Err(e) => set_drv_toast(&ui, e, 2),
                        }
                    }
                });
            });
        });
    }

    // Explicit-click Windows Update Agent driver search
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h = Arc::clone(&hub);
        ui.on_drv_search_wua_clicked(move || {
            let (orphan_hwids, cancel) = {
                let mut st = ds.lock().unwrap();
                st.wua_cancel = Arc::new(AtomicBool::new(false));
                let list: Vec<(String, Vec<String>)> = st
                    .report
                    .orphan_devices
                    .iter()
                    .chain(st.report.error_devices.iter())
                    .map(|d| {
                        let mut all = d.hardware_ids.clone();
                        all.extend(d.compatible_ids.iter().cloned());
                        (d.instance_id.clone(), all)
                    })
                    .collect();
                (list, Arc::clone(&st.wua_cancel))
            };

            if let Some(ui) = ui_weak.upgrade() {
                ui.set_drv_wua_searching(true);
                ui.set_drv_busy(true);
                set_drv_toast(
                    &ui,
                    "Consultando catálogo oficial de drivers en Windows Update (máx. 60s)...",
                    0,
                );
            }
            h.push_log(&ui_weak, 0, "WUA", "Consultando catálogo oficial de drivers...", "");

            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let outcome = search_wua_drivers(&orphan_hwids, &cancel);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_drv_wua_searching(false);
                        ui.set_drv_busy(false);
                        let mut st = ds_th.lock().unwrap();
                        match outcome {
                            WuaSearchOutcome::Completed(mut list) => {
                                list.sort_by_key(|m| m.matched_device_instance.is_none());
                                let n = list.len();
                                st.wua_matches = list;
                                let msg = if n == 0 {
                                    "Windows Update no reportó drivers pendientes.".to_string()
                                } else {
                                    format!("Windows Update encontró {} driver(s) oficial(es).", n)
                                };
                                set_drv_toast(&ui, msg.clone(), 0);
                                h_th.push_log(&ui_th, 1, "WUA", msg, "");
                                sync_drivers_ui(&ui, &st);
                            }
                            WuaSearchOutcome::ServiceDisabled(msg) => set_drv_toast(&ui, msg, 1),
                            WuaSearchOutcome::Cancelled => set_drv_toast(&ui, "Búsqueda WUA cancelada.", 1),
                            WuaSearchOutcome::TimedOut => set_drv_toast(&ui, "Tiempo agotado (60s). Usa Catalog o .cab/.inf.", 1),
                            WuaSearchOutcome::Error(e) => set_drv_toast(&ui, e, 2),
                        }
                    }
                });
            });
        });
    }

    // Cancel WUA search
    {
        let ds = Arc::clone(&dstate);
        ui.on_drv_cancel_wua_clicked(move || {
            ds.lock().unwrap().wua_cancel.store(true, Ordering::Relaxed);
        });
    }

    // Install WUA driver
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h = Arc::clone(&hub);
        ui.on_drv_install_wua_clicked(move |update_id| {
            let uid = update_id.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_drv_busy(true);
                set_drv_toast(&ui, "Descargando e instalando driver oficial firmado...", 0);
            }
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = install_wua_driver(&uid);
                let new_pnp = scan_pnp_devices().ok();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_drv_busy(false);
                        let mut st = ds_th.lock().unwrap();
                        if let Some(rep) = new_pnp {
                            st.report = rep;
                        }
                        match res {
                            Ok(msg) => {
                                st.wua_matches.retain(|m| m.update_id != uid);
                                set_drv_toast(&ui, msg.clone(), 0);
                                h_th.push_log(&ui_th, 1, "WUA", msg, "");
                            }
                            Err(e) => {
                                set_drv_toast(&ui, e.clone(), 2);
                                h_th.push_log(&ui_th, 3, "WUA", e, "");
                            }
                        }
                        sync_drivers_ui(&ui, &st);
                    }
                });
            });
        });
    }

    // Open Microsoft Update Catalog unelevated
    {
        let ui_weak = ui.as_weak();
        ui.on_drv_open_catalog_clicked(move |url| {
            if let Some(ui) = ui_weak.upgrade() {
                match open_catalog_for_device(url.as_str()) {
                    Ok(()) => set_drv_toast(&ui, "Microsoft Update Catalog abierto (sin Admin).", 0),
                    Err(e) => set_drv_toast(&ui, e, 2),
                }
            }
        });
    }

    // Copy VID:PID
    {
        let ui_weak = ui.as_weak();
        ui.on_drv_copy_hwid_clicked(move |hwid| {
            if let Some(ui) = ui_weak.upgrade() {
                match copy_text_to_clipboard(hwid.as_str()) {
                    Ok(()) => set_drv_toast(&ui, format!("ID de Hardware copiado: {}", hwid), 0),
                    Err(e) => set_drv_toast(&ui, format!("Error al copiar: {e}"), 2),
                }
            }
        });
    }

    // Install local .cab / .inf / .zip
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h = Arc::clone(&hub);
        ui.on_drv_install_local_clicked(move || {
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let Some(file) = pick_driver_file() else {
                    return;
                };
                let ui_start = ui_th.clone();
                let start_msg = format!("Instalando paquete {} con pnputil...", file.display());
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_start.upgrade() {
                        ui.set_drv_busy(true);
                        set_drv_toast(&ui, start_msg, 0);
                    }
                });

                let res = install_local_driver(&file);
                let new_pnp = scan_pnp_devices().ok();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_drv_busy(false);
                        let mut st = ds_th.lock().unwrap();
                        if let Some(rep) = new_pnp {
                            st.report = rep;
                        }
                        match res {
                            Ok(r) => {
                                let lvl = if r.success { 0 } else if r.exit_code == 259 { 1 } else { 2 };
                                set_drv_toast(&ui, r.message.clone(), lvl);
                                ui.set_drv_tech_log(SharedString::from(r.details));
                                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 2 }, "PNPUTIL", r.message, "");
                            }
                            Err(e) => set_drv_toast(&ui, e, 2),
                        }
                        sync_drivers_ui(&ui, &st);
                    }
                });
            });
        });
    }

    // Backup all 3rd-party drivers
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h = Arc::clone(&hub);
        ui.on_drv_backup_all_clicked(move || {
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let Some(folder) = pick_backup_folder() else {
                    return;
                };
                let ui_start = ui_th.clone();
                let start_msg = format!("Exportando drivers de terceros a {} ...", folder.display());
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_start.upgrade() {
                        ui.set_drv_busy(true);
                        set_drv_toast(&ui, start_msg, 0);
                    }
                });

                let res = backup_all_drivers(&folder);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_drv_busy(false);
                        match res {
                            Ok(b) => {
                                let dir_s = b.folder.to_string_lossy().to_string();
                                ds_th.lock().unwrap().last_backup_dir = dir_s.clone();
                                ui.set_drv_last_backup_dir(SharedString::from(dir_s));
                                set_drv_toast(&ui, b.message.clone(), 0);
                                h_th.push_log(&ui_th, 1, "DRIVERS", b.message, "");
                            }
                            Err(e) => set_drv_toast(&ui, e, 2),
                        }
                    }
                });
            });
        });
    }

    // Open last backup folder
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_drv_open_backup_folder(move || {
            let dir = ds.lock().unwrap().last_backup_dir.clone();
            if !dir.is_empty() {
                if let Err(e) = open_in_explorer_unelevated(&dir, false) {
                    if let Some(ui) = ui_weak.upgrade() {
                        set_drv_toast(&ui, e, 2);
                    }
                }
            }
        });
    }

    // ===== DriversProBridge v3.0: RAPR-STYLE DRIVERSTORE CLEANER =====
    let dp = ui.global::<DriversProBridge>();

    // Scan DriverStore
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h = Arc::clone(&hub);
        dp.on_scan_driverstore(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let g = ui.global::<DriversProBridge>();
                g.set_store_busy(true);
                g.set_store_summary(SharedString::from(
                    "Analizando DriverStore\\FileRepository y cruzando con SetupAPI...",
                ));
            }
            h.set_busy(&ui_weak, true, -1.0, "Escaneando DriverStore (RAPR)...", "FileRepository", "", false);
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = scan_driverstore_packages();
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.global::<DriversProBridge>().set_store_busy(false);
                        match res {
                            Ok(rep) => {
                                h_th.push_log(
                                    &ui_th,
                                    1,
                                    "DRIVERSTORE",
                                    format!(
                                        "{} paquetes ({}) · {} antiguos recuperables ({}).",
                                        rep.packages.len(),
                                        format_bytes(rep.total_bytes),
                                        rep.old_count,
                                        format_bytes(rep.reclaimable_old_bytes)
                                    ),
                                    "",
                                );
                                sync_driverstore_ui(&ui, &rep);
                                ds_th.lock().unwrap().store_report = rep;
                            }
                            Err(e) => {
                                ui.global::<DriversProBridge>()
                                    .set_store_summary(SharedString::from(e.clone()));
                                h_th.push_log(&ui_th, 3, "DRIVERSTORE", e, "");
                            }
                        }
                    }
                });
            });
        });
    }

    // Delete single unused DriverStore package (NO /force!)
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h = Arc::clone(&hub);
        dp.on_delete_driverstore_one(move |pub_name| {
            let oem = pub_name.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<DriversProBridge>().set_store_busy(true);
            }
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                match delete_driverstore_package(&oem) {
                    Ok(m) => h_th.push_log(&ui_th, 1, "DRIVERSTORE", m, ""),
                    Err(e) => h_th.push_log(&ui_th, 3, "DRIVERSTORE", e, ""),
                }
                let res = scan_driverstore_packages();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.global::<DriversProBridge>().set_store_busy(false);
                        if let Ok(rep) = res {
                            sync_driverstore_ui(&ui, &rep);
                            ds_th.lock().unwrap().store_report = rep;
                        }
                    }
                });
            });
        });
    }

    // Clean ALL old unused DriverStore packages (NO /force!)
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h = Arc::clone(&hub);
        dp.on_clean_all_old_driverstore(move || {
            let targets: Vec<(String, u64)> = ds
                .lock()
                .unwrap()
                .store_report
                .packages
                .iter()
                .filter(|p| p.can_delete && p.is_old_version && !p.in_use)
                .map(|p| (p.published_name.clone(), p.size_bytes))
                .collect();
            if targets.is_empty() {
                h.push_log(&ui_weak, 0, "DRIVERSTORE", "No hay drivers antiguos duplicados sin uso para eliminar.", "");
                return;
            }
            let cancel = h.new_cancel_token();
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<DriversProBridge>().set_store_busy(true);
            }
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let total = targets.len();
                let mut deleted = 0usize;
                let mut freed = 0u64;
                for (i, (oem, sz)) in targets.iter().enumerate() {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    h_th.set_busy(
                        &ui_th,
                        true,
                        i as f32 / total.max(1) as f32,
                        format!("Eliminando driver obsoleto {} ({}/{})...", oem, i + 1, total),
                        oem.clone(),
                        format!("+{} liberados", format_bytes(freed)),
                        true,
                    );
                    match delete_driverstore_package(oem) {
                        Ok(m) => {
                            deleted += 1;
                            freed = freed.saturating_add(*sz);
                            h_th.push_log(&ui_th, 1, "DRIVERSTORE", m, "");
                        }
                        Err(e) => h_th.push_log(&ui_th, 2, "DRIVERSTORE", e, ""),
                    }
                }
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                h_th.set_summary(
                    &ui_th,
                    "Limpieza de DriverStore completada",
                    format!("{} paquetes antiguos candidatos", total),
                    format!("{} eliminados sin /force", deleted),
                    format!("+{} liberados", format_bytes(freed)),
                    format!("DriverStore: {} paquetes antiguos eliminados ({} liberados).", deleted, format_bytes(freed)),
                );
                let fresh = scan_driverstore_packages();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.global::<DriversProBridge>().set_store_busy(false);
                        if let Ok(rep) = fresh {
                            sync_driverstore_ui(&ui, &rep);
                            ds_th.lock().unwrap().store_report = rep;
                        }
                    }
                });
            });
        });
    }
}
