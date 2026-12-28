use std::sync::{Arc, Mutex};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use tai_core::format_bytes;
use tai_system::{
    apply_dns_for_adapter, apply_tweak, benchmark_dns_providers, check_windows_old_size,
    clean_windows_old, create_restore_point, delete_oldest_restore_shadow, enable_system_restore_c,
    flush_dns_cache, get_nagle_disabled, inspect_all_tweaks, list_network_adapters,
    list_restore_points, rebuild_icon_cache_and_restart_explorer, reset_winsock_and_ip,
    restore_all_tweaks_snapshot, restore_dns_dhcp, run_dism_analyze_store,
    run_dism_cleanup_winsxs, run_dism_restore_health, run_sfc_scannow, set_nagle_disabled,
    NetworkAdapterInfo, RestorePointInfo, TweakState,
};

use crate::bridges::feedback_bridge::FeedbackHub;
use crate::{DnsResultRow, MainWindow, RestorePointRow, SystemBridge, TweakRow};

struct SystemState {
    adapters: Vec<NetworkAdapterInfo>,
    adapter_idx: usize,
}

fn sync_tweaks_ui(ui: &MainWindow, list: &[TweakState]) {
    let rows: Vec<TweakRow> = list
        .iter()
        .map(|t| TweakRow {
            id: SharedString::from(t.id.as_str()),
            category_label: SharedString::from(t.category.label()),
            title: SharedString::from(t.title.as_str()),
            description: SharedString::from(t.description.as_str()),
            badge: SharedString::from(t.badge.as_str()),
            enabled: t.enabled,
            requires_reboot: t.requires_reboot,
        })
        .collect();
    ui.global::<SystemBridge>()
        .set_tweak_rows(ModelRc::new(VecModel::from(rows)));
}

fn sync_vss_ui(ui: &MainWindow, pts: &[RestorePointInfo], win_old_bytes: Option<u64>) {
    let g = ui.global::<SystemBridge>();
    let rows: Vec<RestorePointRow> = pts
        .iter()
        .map(|p| RestorePointRow {
            seq: p.sequence_number as i32,
            description: SharedString::from(p.description.as_str()),
            created_at: SharedString::from(p.creation_time.as_str()),
        })
        .collect();
    g.set_vss_rows(ModelRc::new(VecModel::from(rows)));
    match win_old_bytes {
        Some(b) => {
            g.set_has_windows_old(true);
            g.set_windows_old_label(SharedString::from(format!(
                "Detectado C:\\Windows.old ({})",
                format_bytes(b)
            )));
        }
        None => {
            g.set_has_windows_old(false);
            g.set_windows_old_label(SharedString::from("No existe C:\\Windows.old en este equipo."));
        }
    }
}

fn set_sys_status(ui: &MainWindow, msg: impl Into<String>, level: i32) {
    let g = ui.global::<SystemBridge>();
    g.set_sys_status(SharedString::from(msg.into()));
    g.set_sys_status_level(level);
}

pub fn wire_system_bridge(ui: &MainWindow, hub: Arc<FeedbackHub>) {
    let sstate = Arc::new(Mutex::new(SystemState {
        adapters: Vec::new(),
        adapter_idx: 0,
    }));

    // Initial lightweight inspection of adapters, Nagle & Tweaks in background
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&sstate);
        std::thread::spawn(move || {
            let adapters = list_network_adapters();
            let active_name = adapters
                .first()
                .map(|a| a.friendly_name.clone())
                .unwrap_or_else(|| "Ethernet / Wi-Fi".into());
            st.lock().unwrap().adapters = adapters;
            let nagle = get_nagle_disabled();
            let tweaks = inspect_all_tweaks();
            let win_old = check_windows_old_size();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    let g = ui.global::<SystemBridge>();
                    g.set_active_adapter_name(SharedString::from(active_name));
                    g.set_nagle_disabled(nagle);
                    sync_tweaks_ui(&ui, &tweaks);
                    sync_vss_ui(&ui, &[], win_old);
                }
            });
        });
    }

    let sb = ui.global::<SystemBridge>();

    // Refresh Tweaks
    {
        let ui_weak = ui.as_weak();
        sb.on_refresh_tweaks(move || {
            let ui_th = ui_weak.clone();
            std::thread::spawn(move || {
                let tweaks = inspect_all_tweaks();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        sync_tweaks_ui(&ui, &tweaks);
                    }
                });
            });
        });
    }

    // Toggle individual Tweak
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_toggle_tweak(move |id, enable| {
            let tid = id.to_string();
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = apply_tweak(&tid, enable);
                let tweaks = inspect_all_tweaks();
                let (msg, lvl) = match res {
                    Ok(m) => (m, 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "TWEAKS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        set_sys_status(&ui, msg, lvl);
                        sync_tweaks_ui(&ui, &tweaks);
                    }
                });
            });
        });
    }

    // Restore all Tweaks snapshot
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_restore_all_tweaks(move || {
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = restore_all_tweaks_snapshot();
                let tweaks = inspect_all_tweaks();
                let (msg, lvl) = match res {
                    Ok(n) => (format!("{} ajustes restaurados a su valor original.", n), 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "TWEAKS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        set_sys_status(&ui, msg, lvl);
                        sync_tweaks_ui(&ui, &tweaks);
                    }
                });
            });
        });
    }

    // Cycle active network adapter
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&sstate);
        sb.on_cycle_network_adapter(move || {
            let mut guard = st.lock().unwrap();
            if guard.adapters.is_empty() {
                guard.adapters = list_network_adapters();
            }
            if !guard.adapters.is_empty() {
                guard.adapter_idx = (guard.adapter_idx + 1) % guard.adapters.len();
                let name = guard.adapters[guard.adapter_idx].friendly_name.clone();
                if let Some(ui) = ui_weak.upgrade() {
                    ui.global::<SystemBridge>()
                        .set_active_adapter_name(SharedString::from(name));
                }
            }
        });
    }

    // Run real UDP RFC 1035 DNS Benchmark
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_run_dns_benchmark(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<SystemBridge>().set_sys_busy(true);
                set_sys_status(&ui, "Midiendo latencia UDP real a 5 servidores DNS públicos...", 0);
            }
            h.set_busy(&ui_weak, true, -1.0, "Benchmark DNS UDP (RFC 1035)...", "", "", false);
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let results = benchmark_dns_providers();
                let max_ms = results
                    .iter()
                    .filter_map(|r| r.avg_ms)
                    .fold(40.0f64, f64::max)
                    .max(10.0);
                let best = results
                    .first()
                    .and_then(|r| r.avg_ms.map(|ms| format!("Más rápido: {} ({:.1} ms)", r.name, ms)))
                    .unwrap_or_else(|| "No se pudo contactar ningún DNS (¿sin conexión?).".into());
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                h_th.push_log(&ui_th, 1, "DNS BENCH", best.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<SystemBridge>();
                        g.set_sys_busy(false);
                        set_sys_status(&ui, best, 0);
                        let rows: Vec<DnsResultRow> = results
                            .into_iter()
                            .map(|r| DnsResultRow {
                                id: SharedString::from(r.id),
                                name: SharedString::from(r.name),
                                primary_ip: SharedString::from(r.primary_ip),
                                secondary_ip: SharedString::from(r.secondary_ip),
                                verdict: SharedString::from(r.verdict),
                                ms_ratio: r.avg_ms.map(|m| (m / max_ms) as f32).unwrap_or(1.0),
                                reachable: r.avg_ms.is_some(),
                            })
                            .collect();
                        g.set_dns_rows(ModelRc::new(VecModel::from(rows)));
                    }
                });
            });
        });
    }

    // Apply chosen DNS to active adapter
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&sstate);
        let h = Arc::clone(&hub);
        sb.on_apply_dns(move |primary, secondary| {
            let adapter = {
                let guard = st.lock().unwrap();
                guard
                    .adapters
                    .get(guard.adapter_idx)
                    .map(|a| a.friendly_name.clone())
                    .unwrap_or_default()
            };
            if adapter.is_empty() {
                return;
            }
            let p = primary.to_string();
            let s = secondary.to_string();
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = apply_dns_for_adapter(&adapter, &p, &s);
                let (msg, lvl) = match res {
                    Ok(m) => (m, 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "RED DNS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        set_sys_status(&ui, msg, lvl);
                    }
                });
            });
        });
    }

    // Restore DHCP DNS
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&sstate);
        let h = Arc::clone(&hub);
        sb.on_restore_dns_dhcp(move || {
            let adapter = {
                let guard = st.lock().unwrap();
                guard
                    .adapters
                    .get(guard.adapter_idx)
                    .map(|a| a.friendly_name.clone())
                    .unwrap_or_default()
            };
            if adapter.is_empty() {
                return;
            }
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = restore_dns_dhcp(&adapter);
                let (msg, lvl) = match res {
                    Ok(m) => (m, 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "RED DNS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        set_sys_status(&ui, msg, lvl);
                    }
                });
            });
        });
    }

    // Flush DNS
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_flush_dns_clicked(move || {
            let (msg, lvl) = match flush_dns_cache() {
                Ok(m) => (m, 0),
                Err(e) => (e, 2),
            };
            h.push_log(&ui_weak, if lvl == 0 { 1 } else { 3 }, "RED", msg.clone(), "");
            if let Some(ui) = ui_weak.upgrade() {
                set_sys_status(&ui, msg, lvl);
            }
        });
    }

    // Reset Winsock/IP
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_reset_winsock_clicked(move || {
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let (msg, lvl) = match reset_winsock_and_ip() {
                    Ok(m) => (m, 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "RED", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        set_sys_status(&ui, msg, lvl);
                    }
                });
            });
        });
    }

    // Toggle Nagle's algorithm
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_toggle_nagle(move |disable| {
            let (msg, lvl) = match set_nagle_disabled(disable) {
                Ok(m) => (m, 0),
                Err(e) => (e, 2),
            };
            let current = get_nagle_disabled();
            h.push_log(&ui_weak, if lvl == 0 { 1 } else { 3 }, "RED NAGLE", msg.clone(), "");
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<SystemBridge>().set_nagle_disabled(current);
                set_sys_status(&ui, msg, lvl);
            }
        });
    }

    // OS Repair Actions (DISM/SFC/IconCache/Windows.old) streaming live to Activity Console!
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_run_repair_action(move |action_id| {
            let label = match action_id {
                0 => "DISM /AnalyzeComponentStore",
                1 => "DISM /StartComponentCleanup",
                2 => "DISM /RestoreHealth",
                3 => "sfc /scannow",
                4 => "Reconstruir Caché de Iconos",
                5 => "Eliminar C:\\Windows.old",
                _ => return,
            };
            let cancel = h.new_cancel_token();
            h.expand_console(&ui_weak);
            h.set_busy(&ui_weak, true, -1.0, format!("Ejecutando {}...", label), "", "", true);
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<SystemBridge>().set_sys_busy(true);
                set_sys_status(&ui, format!("Ejecutando {} (observa la consola inferior)...", label), 0);
            }

            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let ui_ev = ui_th.clone();
                let h_ev = Arc::clone(&h_th);
                let on_ev = move |ev: tai_system::RepairProgressEvent| {
                    if let Some(p) = ev.progress {
                        h_ev.set_busy(&ui_ev, true, p, format!("{}...", label), ev.line.clone(), "", true);
                    }
                    h_ev.push_log(&ui_ev, 4, "REPARAR SO", ev.line, "");
                };
                let res = match action_id {
                    0 => run_dism_analyze_store(&cancel, on_ev),
                    1 => run_dism_cleanup_winsxs(&cancel, on_ev),
                    2 => run_dism_restore_health(&cancel, on_ev),
                    3 => run_sfc_scannow(&cancel, on_ev),
                    4 => rebuild_icon_cache_and_restart_explorer(),
                    5 => clean_windows_old(),
                    _ => Err("Acción desconocida".into()),
                };
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                let win_old = check_windows_old_size();
                let (msg, lvl) = match res {
                    Ok(m) => (m, 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "REPARAR SO", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<SystemBridge>();
                        g.set_sys_busy(false);
                        set_sys_status(&ui, msg, lvl);
                        match win_old {
                            Some(b) => {
                                g.set_has_windows_old(true);
                                g.set_windows_old_label(SharedString::from(format!(
                                    "Detectado C:\\Windows.old ({})",
                                    format_bytes(b)
                                )));
                            }
                            None => {
                                g.set_has_windows_old(false);
                                g.set_windows_old_label(SharedString::from(
                                    "No existe C:\\Windows.old en este equipo.",
                                ));
                            }
                        }
                    }
                });
            });
        });
    }

    // Refresh VSS restore points
    {
        let ui_weak = ui.as_weak();
        sb.on_refresh_vss_points(move || {
            let ui_th = ui_weak.clone();
            std::thread::spawn(move || {
                let pts = list_restore_points();
                let win_old = check_windows_old_size();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        sync_vss_ui(&ui, &pts, win_old);
                    }
                });
            });
        });
    }

    // Create VSS restore point
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_create_vss_point(move |desc| {
            let d = if desc.trim().is_empty() {
                "TAI Booster - Punto de seguridad".to_string()
            } else {
                desc.to_string()
            };
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<SystemBridge>().set_sys_busy(true);
                set_sys_status(&ui, "Creando punto de restauración VSS...", 0);
            }
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = create_restore_point(&d);
                let pts = list_restore_points();
                let win_old = check_windows_old_size();
                let (msg, lvl) = match res {
                    Ok(m) => (m, 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "VSS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.global::<SystemBridge>().set_sys_busy(false);
                        set_sys_status(&ui, msg, lvl);
                        sync_vss_ui(&ui, &pts, win_old);
                    }
                });
            });
        });
    }

    // Enable System Restore on C:
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_enable_vss_c(move || {
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let (msg, lvl) = match enable_system_restore_c() {
                    Ok(m) => (m, 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "VSS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        set_sys_status(&ui, msg, lvl);
                    }
                });
            });
        });
    }

    // Delete oldest VSS shadow copy
    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        sb.on_delete_oldest_vss(move || {
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = delete_oldest_restore_shadow();
                let pts = list_restore_points();
                let win_old = check_windows_old_size();
                let (msg, lvl) = match res {
                    Ok(m) => (m, 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "VSS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        set_sys_status(&ui, msg, lvl);
                        sync_vss_ui(&ui, &pts, win_old);
                    }
                });
            });
        });
    }
}
