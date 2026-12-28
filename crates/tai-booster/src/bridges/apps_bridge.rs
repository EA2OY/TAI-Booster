use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use tai_apps::{
    clean_leftovers, restore_all_slept_services, run_winget_upgrade_streaming,
    scan_browser_extensions, scan_context_menu_handlers, scan_installed_apps,
    scan_leftovers_for_app, scan_third_party_services, scan_winget_upgrades,
    set_context_menu_enabled, set_service_sleep_mode, uninstall_app, InstalledApp, LeftoverItem,
    WingetUpgradeItem,
};
use tai_core::format_bytes;

use crate::bridges::feedback_bridge::FeedbackHub;
use crate::{
    AppsBridge, BrowserExtRow, ContextMenuRow, InstalledAppRow, LeftoverRow, MainWindow,
    ServiceSleepRow, WingetRow,
};

struct AppsState {
    installed: Vec<InstalledApp>,
    filter: String,
    leftovers: Vec<LeftoverItem>,
    leftover_checked: HashSet<String>,
    winget_items: Vec<WingetUpgradeItem>,
}

fn sync_apps_list(ui: &MainWindow, st: &AppsState) {
    let q = st.filter.trim().to_ascii_lowercase();
    let rows: Vec<InstalledAppRow> = st
        .installed
        .iter()
        .filter(|a| {
            q.is_empty()
                || a.display_name.to_ascii_lowercase().contains(&q)
                || a.publisher.to_ascii_lowercase().contains(&q)
        })
        .map(|a| InstalledAppRow {
            id: SharedString::from(a.id.as_str()),
            display_name: SharedString::from(a.display_name.as_str()),
            publisher: SharedString::from(a.publisher.as_str()),
            version: SharedString::from(a.version.as_str()),
            size_text: SharedString::from(if a.estimated_size_bytes > 0 {
                format_bytes(a.estimated_size_bytes)
            } else {
                String::new()
            }),
            source_label: SharedString::from(a.source_label.as_str()),
            is_uwp: a.is_uwp,
        })
        .collect();
    ui.global::<AppsBridge>()
        .set_installed_apps(ModelRc::new(VecModel::from(rows)));
}

fn sync_leftovers_ui(ui: &MainWindow, st: &AppsState) {
    let rows: Vec<LeftoverRow> = st
        .leftovers
        .iter()
        .map(|l| LeftoverRow {
            path: SharedString::from(l.path.as_str()),
            size_text: SharedString::from(format_bytes(l.size_bytes)),
            checked: st.leftover_checked.contains(&l.path),
        })
        .collect();
    ui.global::<AppsBridge>()
        .set_leftover_rows(ModelRc::new(VecModel::from(rows)));
}

fn sync_winget_ui(ui: &MainWindow, items: &[WingetUpgradeItem]) {
    let rows: Vec<WingetRow> = items
        .iter()
        .map(|w| WingetRow {
            name: SharedString::from(w.name.as_str()),
            id: SharedString::from(w.id.as_str()),
            current_ver: SharedString::from(w.current_version.as_str()),
            avail_ver: SharedString::from(w.available_version.as_str()),
            source: SharedString::from(w.source.as_str()),
        })
        .collect();
    ui.global::<AppsBridge>()
        .set_winget_rows(ModelRc::new(VecModel::from(rows)));
}

pub fn wire_apps_bridge(ui: &MainWindow, hub: Arc<FeedbackHub>) {
    let astate = Arc::new(Mutex::new(AppsState {
        installed: Vec::new(),
        filter: String::new(),
        leftovers: Vec::new(),
        leftover_checked: HashSet::new(),
        winget_items: Vec::new(),
    }));

    let ab = ui.global::<AppsBridge>();

    // Refresh installed Win32 + UWP apps
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&astate);
        let h = Arc::clone(&hub);
        ab.on_refresh_installed_apps(move |include_uwp| {
            if let Some(ui) = ui_weak.upgrade() {
                let g = ui.global::<AppsBridge>();
                g.set_apps_busy(true);
                g.set_apps_status(SharedString::from("Escaneando programas Win32 y paquetes UWP..."));
            }
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let apps = scan_installed_apps(include_uwp);
                let total = apps.len();
                st_th.lock().unwrap().installed = apps;
                h_th.push_log(
                    &ui_th,
                    1,
                    "SOFTWARE",
                    format!("Inventario completado: {} programas instalados.", total),
                    "",
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_apps_busy(false);
                        g.set_apps_status(SharedString::from(format!(
                            "{} programas listos. Puedes desinstalar o buscar restos estilo Revo.",
                            total
                        )));
                        let guard = st_th.lock().unwrap();
                        sync_apps_list(&ui, &guard);
                    }
                });
            });
        });
    }

    // Filter installed apps
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&astate);
        ab.on_app_filter_changed(move |q| {
            let mut guard = st.lock().unwrap();
            guard.filter = q.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                sync_apps_list(&ui, &guard);
            }
        });
    }

    // Uninstall selected app + auto scan leftovers
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&astate);
        let h = Arc::clone(&hub);
        ab.on_uninstall_app_clicked(move |app_id| {
            let app_opt = st
                .lock()
                .unwrap()
                .installed
                .iter()
                .find(|a| a.id == app_id.as_str())
                .cloned();
            let Some(app) = app_opt else {
                return;
            };
            let include_uwp = ui_weak
                .upgrade()
                .map(|ui| ui.global::<AppsBridge>().get_show_uwp())
                .unwrap_or(true);
            if let Some(ui) = ui_weak.upgrade() {
                let g = ui.global::<AppsBridge>();
                g.set_apps_busy(true);
                g.set_apps_status(SharedString::from(format!(
                    "Desinstalando '{}'...",
                    app.display_name
                )));
            }
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                h_th.push_log(
                    &ui_th,
                    0,
                    "DESINSTALAR",
                    format!("Iniciando desinstalador de '{}'...", app.display_name),
                    "",
                );
                let res = uninstall_app(&app);
                let leftovers = scan_leftovers_for_app(&app.display_name, &app.install_location);
                let refreshed = scan_installed_apps(include_uwp);
                let (msg, lvl) = match res {
                    Ok(m) => (m, 1),
                    Err(e) => (e, 3),
                };
                h_th.push_log(&ui_th, lvl, "DESINSTALAR", msg.clone(), "");
                let has_lf = !leftovers.is_empty();
                {
                    let mut guard = st_th.lock().unwrap();
                    guard.installed = refreshed;
                    guard.leftover_checked = leftovers.iter().map(|l| l.path.clone()).collect();
                    guard.leftovers = leftovers;
                }
                let app_name = app.display_name.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_apps_busy(false);
                        g.set_apps_status(SharedString::from(msg));
                        if has_lf {
                            g.set_leftover_app_name(SharedString::from(app_name));
                            g.set_has_leftovers(true);
                        }
                        let guard = st_th.lock().unwrap();
                        sync_apps_list(&ui, &guard);
                        sync_leftovers_ui(&ui, &guard);
                    }
                });
            });
        });
    }

    // Scan leftovers explicitly for any app
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&astate);
        let h = Arc::clone(&hub);
        ab.on_scan_leftovers_clicked(move |app_id| {
            let app_opt = st
                .lock()
                .unwrap()
                .installed
                .iter()
                .find(|a| a.id == app_id.as_str())
                .cloned();
            let Some(app) = app_opt else {
                return;
            };
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let leftovers = scan_leftovers_for_app(&app.display_name, &app.install_location);
                let n = leftovers.len();
                {
                    let mut guard = st_th.lock().unwrap();
                    guard.leftover_checked = leftovers.iter().map(|l| l.path.clone()).collect();
                    guard.leftovers = leftovers;
                }
                h_th.push_log(
                    &ui_th,
                    0,
                    "RESTOS",
                    format!("{} carpetas residuales encontradas para '{}'.", n, app.display_name),
                    "",
                );
                let name = app.display_name.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_leftover_app_name(SharedString::from(name));
                        g.set_has_leftovers(true);
                        let guard = st_th.lock().unwrap();
                        sync_leftovers_ui(&ui, &guard);
                    }
                });
            });
        });
    }

    // Toggle leftover selection
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&astate);
        ab.on_toggle_leftover_checked(move |path, checked| {
            let mut guard = st.lock().unwrap();
            if checked {
                guard.leftover_checked.insert(path.to_string());
            } else {
                guard.leftover_checked.remove(path.as_str());
            }
            if let Some(ui) = ui_weak.upgrade() {
                sync_leftovers_ui(&ui, &guard);
            }
        });
    }

    // Clean selected leftovers (to Recycle Bin)
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&astate);
        let h = Arc::clone(&hub);
        ab.on_clean_selected_leftovers(move || {
            let items: Vec<LeftoverItem> = {
                let guard = st.lock().unwrap();
                guard
                    .leftovers
                    .iter()
                    .filter(|l| guard.leftover_checked.contains(&l.path))
                    .cloned()
                    .collect()
            };
            if items.is_empty() {
                return;
            }
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let (removed, failed, freed) = clean_leftovers(&items);
                let msg = format!(
                    "Restos enviados a Papelera: {} elementos ({} liberados){}",
                    removed,
                    format_bytes(freed),
                    if failed == 0 {
                        String::new()
                    } else {
                        format!(" · {} avisos", failed)
                    }
                );
                h_th.push_log(&ui_th, if failed == 0 { 1 } else { 2 }, "RESTOS", msg.clone(), "");
                {
                    let mut guard = st_th.lock().unwrap();
                    guard.leftovers.clear();
                    guard.leftover_checked.clear();
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_apps_status(SharedString::from(msg));
                        g.set_has_leftovers(false);
                        g.set_leftover_rows(ModelRc::new(VecModel::<LeftoverRow>::default()));
                    }
                });
            });
        });
    }

    // Close leftovers panel
    {
        let ui_weak = ui.as_weak();
        ab.on_close_leftovers_panel(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<AppsBridge>().set_has_leftovers(false);
            }
        });
    }

    // Scan winget updates (100% on-demand)
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&astate);
        let h = Arc::clone(&hub);
        ab.on_scan_winget_clicked(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let g = ui.global::<AppsBridge>();
                g.set_winget_busy(true);
                g.set_winget_status(SharedString::from("Consultando catálogo oficial winget..."));
            }
            h.set_busy(&ui_weak, true, -1.0, "Consultando actualizaciones en winget...", "", "", false);
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = scan_winget_upgrades();
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_winget_busy(false);
                        match res {
                            Ok(items) => {
                                let n = items.len();
                                sync_winget_ui(&ui, &items);
                                st_th.lock().unwrap().winget_items = items;
                                let msg = if n == 0 {
                                    "Todas tus aplicaciones están al día según winget.".to_string()
                                } else {
                                    format!("{} aplicación(es) con actualización disponible.", n)
                                };
                                g.set_winget_status(SharedString::from(msg.clone()));
                                h_th.push_log(&ui_th, 1, "WINGET", msg, "");
                            }
                            Err(e) => {
                                g.set_winget_status(SharedString::from(e.clone()));
                                h_th.push_log(&ui_th, 2, "WINGET", e, "");
                            }
                        }
                    }
                });
            });
        });
    }

    // Upgrade one winget package (streaming to LiveActivityConsole!)
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&astate);
        let h = Arc::clone(&hub);
        ab.on_upgrade_winget_one(move |pkg_id| {
            let id = pkg_id.to_string();
            let cancel = h.new_cancel_token();
            h.expand_console(&ui_weak);
            h.set_busy(&ui_weak, true, -1.0, format!("Actualizando {} (winget)...", id), "", "", true);
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<AppsBridge>().set_winget_busy(true);
            }
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let ui_line = ui_th.clone();
                let h_line = Arc::clone(&h_th);
                let res = run_winget_upgrade_streaming(&id, &cancel, move |line| {
                    h_line.push_log(&ui_line, 4, "WINGET", line, "");
                });
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                let (msg, ok) = match res {
                    Ok(m) => (m, true),
                    Err(e) => (e, false),
                };
                h_th.push_log(&ui_th, if ok { 1 } else { 3 }, "WINGET", msg.clone(), "");
                if ok {
                    st_th.lock().unwrap().winget_items.retain(|w| w.id != id);
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_winget_busy(false);
                        g.set_winget_status(SharedString::from(msg));
                        let items = st_th.lock().unwrap().winget_items.clone();
                        sync_winget_ui(&ui, &items);
                    }
                });
            });
        });
    }

    // Upgrade ALL winget packages sequentially with live progress & Cancel
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&astate);
        let h = Arc::clone(&hub);
        ab.on_upgrade_winget_all(move || {
            let ids: Vec<String> = st
                .lock()
                .unwrap()
                .winget_items
                .iter()
                .map(|w| w.id.clone())
                .collect();
            if ids.is_empty() {
                return;
            }
            let cancel = h.new_cancel_token();
            h.expand_console(&ui_weak);
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<AppsBridge>().set_winget_busy(true);
            }
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let total = ids.len();
                let mut ok_cnt = 0usize;
                for (i, id) in ids.iter().enumerate() {
                    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    h_th.set_busy(
                        &ui_th,
                        true,
                        (i as f32) / (total.max(1) as f32),
                        format!("Actualizando {} ({}/{})...", id, i + 1, total),
                        id.clone(),
                        format!("{}/{}", i + 1, total),
                        true,
                    );
                    let ui_l = ui_th.clone();
                    let h_l = Arc::clone(&h_th);
                    match run_winget_upgrade_streaming(id, &cancel, move |line| {
                        h_l.push_log(&ui_l, 4, "WINGET", line, "");
                    }) {
                        Ok(m) => {
                            ok_cnt += 1;
                            h_th.push_log(&ui_th, 1, "WINGET", m, "");
                            st_th.lock().unwrap().winget_items.retain(|w| &w.id != id);
                        }
                        Err(e) => h_th.push_log(&ui_th, 2, "WINGET", e, ""),
                    }
                }
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                let summary = format!("Actualización masiva completada: {}/{} paquetes actualizados.", ok_cnt, total);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_winget_busy(false);
                        g.set_winget_status(SharedString::from(summary));
                        let items = st_th.lock().unwrap().winget_items.clone();
                        sync_winget_ui(&ui, &items);
                    }
                });
            });
        });
    }

    // Refresh Context Menu Shell Extensions & Third-Party Services Sleep Mode
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        ab.on_refresh_context_and_services(move || {
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let ctx = scan_context_menu_handlers();
                let svcs = scan_third_party_services();
                let nc = ctx.len();
                let ns = svcs.len();
                h_th.push_log(
                    &ui_th,
                    0,
                    "SHELL/SCM",
                    format!("Detectados {} menús contextuales y {} servicios de terceros.", nc, ns),
                    "",
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        let cm_rows: Vec<ContextMenuRow> = ctx
                            .into_iter()
                            .map(|c| ContextMenuRow {
                                name: SharedString::from(c.name),
                                clsid: SharedString::from(c.clsid),
                                scope: SharedString::from(c.scope),
                                dll_path: SharedString::from(c.dll_path),
                                enabled: c.enabled,
                            })
                            .collect();
                        let sv_rows: Vec<ServiceSleepRow> = svcs
                            .into_iter()
                            .map(|s| ServiceSleepRow {
                                service_name: SharedString::from(s.service_name),
                                display_name: SharedString::from(s.display_name),
                                binary_short: SharedString::from(s.binary_path),
                                is_running: s.is_running,
                                is_slept: s.is_slept,
                            })
                            .collect();
                        g.set_ctx_menu_rows(ModelRc::new(VecModel::from(cm_rows)));
                        g.set_service_sleep_rows(ModelRc::new(VecModel::from(sv_rows)));
                    }
                });
            });
        });
    }

    // Toggle Context Menu handler via official Shell Extensions\Blocked key
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        ab.on_toggle_context_menu(move |clsid, enabled| {
            let c = clsid.to_string();
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = set_context_menu_enabled(&c, enabled);
                let ctx = scan_context_menu_handlers();
                let msg = match res {
                    Ok(()) => format!(
                        "Menú contextual {} {}.",
                        c,
                        if enabled { "habilitado" } else { "bloqueado (reversible)" }
                    ),
                    Err(e) => e,
                };
                h_th.push_log(&ui_th, 1, "MENÚ CTX", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_ctx_svc_status(SharedString::from(msg));
                        let cm_rows: Vec<ContextMenuRow> = ctx
                            .into_iter()
                            .map(|x| ContextMenuRow {
                                name: SharedString::from(x.name),
                                clsid: SharedString::from(x.clsid),
                                scope: SharedString::from(x.scope),
                                dll_path: SharedString::from(x.dll_path),
                                enabled: x.enabled,
                            })
                            .collect();
                        g.set_ctx_menu_rows(ModelRc::new(VecModel::from(cm_rows)));
                    }
                });
            });
        });
    }

    // Toggle Service Sleep Mode (Auto <-> Manual)
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        ab.on_toggle_service_sleep(move |svc_name, sleep| {
            let sname = svc_name.to_string();
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = set_service_sleep_mode(&sname, sleep);
                let svcs = scan_third_party_services();
                let (msg, lvl) = match res {
                    Ok(m) => (m, 1),
                    Err(e) => (e, 3),
                };
                h_th.push_log(&ui_th, lvl, "SLEEP SCM", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_ctx_svc_status(SharedString::from(msg));
                        let sv_rows: Vec<ServiceSleepRow> = svcs
                            .into_iter()
                            .map(|s| ServiceSleepRow {
                                service_name: SharedString::from(s.service_name),
                                display_name: SharedString::from(s.display_name),
                                binary_short: SharedString::from(s.binary_path),
                                is_running: s.is_running,
                                is_slept: s.is_slept,
                            })
                            .collect();
                        g.set_service_sleep_rows(ModelRc::new(VecModel::from(sv_rows)));
                    }
                });
            });
        });
    }

    // Restore all Slept services from snapshot
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        ab.on_restore_all_services_clicked(move || {
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = restore_all_slept_services();
                let svcs = scan_third_party_services();
                let msg = match res {
                    Ok(n) => format!("{} servicio(s) restaurados a su inicio original.", n),
                    Err(e) => e,
                };
                h_th.push_log(&ui_th, 1, "SLEEP SCM", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<AppsBridge>();
                        g.set_ctx_svc_status(SharedString::from(msg));
                        let sv_rows: Vec<ServiceSleepRow> = svcs
                            .into_iter()
                            .map(|s| ServiceSleepRow {
                                service_name: SharedString::from(s.service_name),
                                display_name: SharedString::from(s.display_name),
                                binary_short: SharedString::from(s.binary_path),
                                is_running: s.is_running,
                                is_slept: s.is_slept,
                            })
                            .collect();
                        g.set_service_sleep_rows(ModelRc::new(VecModel::from(sv_rows)));
                    }
                });
            });
        });
    }

    // Scan Browser Extensions (Chromium + Firefox read-only)
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        ab.on_refresh_browser_exts(move || {
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let exts = scan_browser_extensions();
                let n = exts.len();
                h_th.push_log(&ui_th, 0, "EXTENSIONES", format!("{} extensiones de navegador encontradas.", n), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let rows: Vec<BrowserExtRow> = exts
                            .into_iter()
                            .map(|e| BrowserExtRow {
                                browser: SharedString::from(e.browser),
                                profile: SharedString::from(e.profile),
                                name: SharedString::from(e.name),
                                version: SharedString::from(e.version),
                                folder_path: SharedString::from(e.folder_path),
                                permissions: SharedString::from(e.permissions_summary),
                            })
                            .collect();
                        ui.global::<AppsBridge>()
                            .set_browser_ext_rows(ModelRc::new(VecModel::from(rows)));
                    }
                });
            });
        });
    }
}
