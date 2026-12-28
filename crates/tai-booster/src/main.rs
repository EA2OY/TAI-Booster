#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bridges;

use slint::{ModelRc, SharedString, VecModel};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tai_core::cleaner::{
    capture_memory_snapshot, init_privileges, is_elevated, purge_single_memory_list,
    query_commit_charge, restore_session, resume_all_suspended_uwp_by_name, resume_suspended_pids,
    run_clean, run_clean_with_exclusions, MemoryListKind,
};
use tai_core::config::LauncherPreset;
use tai_core::cpu_sets::{apply_cpu_policy_to_pid, inspect_cpu_sets, CpuPolicy};
use tai_core::guardian::{acquire_half_ms_timer, release_half_ms_timer, GuardianController};
use tai_core::launcher::browse_executable_file;
use tai_core::notable::{detect_running_notable, safe_daily_zone1_exclusions, NotableItem};
use tai_core::process::{estimate_reclaim, is_protected_by_profile, scan_app_groups};
use tai_core::services::resume_paused_services;
use tai_core::uac::{launch_in_job_cancellable, open_notepad_unelevated, relaunch_as_admin};
use tai_core::{format_bytes, AppConfig, AppGroup, Profile, SavedApp, UiMode};
use tai_diag::{
    activate_high_performance_plan, copy_text_to_clipboard, restore_power_plan,
    run_full_diagnostic, run_storage_benchmark, DiagReport, Severity,
};

use crate::bridges::feedback_bridge::FeedbackHub;

slint::include_modules!();

fn profile_to_idx(p: Profile) -> i32 {
    match p {
        Profile::AiLocal => 0,
        Profile::Gaming => 1,
        Profile::QuickClean => 2,
        Profile::CleanTest => 3,
    }
}

fn idx_to_profile(idx: i32) -> Profile {
    match idx {
        0 => Profile::AiLocal,
        1 => Profile::Gaming,
        2 => Profile::QuickClean,
        _ => Profile::CleanTest,
    }
}

fn severity_to_int(s: Severity) -> i32 {
    match s {
        Severity::Ok => 0,
        Severity::Warn => 1,
        Severity::Critical => 2,
    }
}

pub(crate) struct AppState {
    pub config: AppConfig,
    pub groups: Vec<AppGroup>,
    pub filter_query: String,
    pub sort_col: i32,
    pub diag: DiagReport,
    pub selected_drive_idx: usize,
    pub suspended_uwp_pids: Vec<u32>,
    pub last_log_path: String,
    pub pending_notable: Vec<NotableItem>,
}

fn sync_launcher_presets_ui(ui: &MainWindow, cfg: &AppConfig) {
    let rows: Vec<LauncherPresetRow> = cfg
        .launcher_presets
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let short = std::path::Path::new(&p.exe_path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| p.exe_path.clone());
            let short_pol = match p.cpu_policy {
                1 => "P-Cores",
                2 => "CCD0",
                3 => "Eco",
                _ => "Auto",
            };
            LauncherPresetRow {
                index: i as i32,
                name: SharedString::from(p.name.as_str()),
                exe_short: SharedString::from(short),
                policy_label: SharedString::from(short_pol),
            }
        })
        .collect();
    ui.global::<PerfProBridge>()
        .set_launcher_presets(ModelRc::new(VecModel::from(rows)));
}

fn sync_notable_modal(ui: &MainWindow, items: &[NotableItem]) {
    let to_row = |it: &NotableItem| NotableRowData {
        id: SharedString::from(it.id.as_str()),
        label: SharedString::from(it.label.as_str()),
        category: SharedString::from(it.category.label()),
        ram_text: SharedString::from(format_bytes(it.ram_bytes)),
        vram_text: SharedString::from(if it.vram_bytes > 0 {
            format_bytes(it.vram_bytes)
        } else {
            "—".to_string()
        }),
        keep: it.keep,
    };

    let service_rows: Vec<NotableRowData> = items
        .iter()
        .filter(|it| !it.category.is_communication())
        .map(to_row)
        .collect();
    let comm_rows: Vec<NotableRowData> = items
        .iter()
        .filter(|it| it.category.is_communication())
        .map(to_row)
        .collect();

    ui.set_notable_service_rows(ModelRc::new(VecModel::from(service_rows)));
    ui.set_notable_comm_rows(ModelRc::new(VecModel::from(comm_rows)));
}

fn persist_notable_preferences(config: &mut AppConfig, items: &[NotableItem]) {
    for item in items {
        if item.keep {
            config.max_release_auto_close_ids.retain(|id| id != &item.id);
            for exe in &item.exe_names {
                config.set_whitelisted(exe, true);
            }
        } else {
            for exe in &item.exe_names {
                config.set_whitelisted(exe, false);
            }
            if !config
                .max_release_auto_close_ids
                .iter()
                .any(|id| id == &item.id)
            {
                config.max_release_auto_close_ids.push(item.id.clone());
            }
        }
    }
    let _ = config.save();
}

fn merge_saved_apps(dst: &mut Vec<SavedApp>, incoming: &[SavedApp]) {
    for app in incoming {
        let exists = dst
            .iter()
            .any(|e| e.exe_path.eq_ignore_ascii_case(&app.exe_path));
        if !exists {
            dst.push(app.clone());
        }
    }
}

fn merge_strings(dst: &mut Vec<String>, incoming: &[String]) {
    for item in incoming {
        if !dst.iter().any(|e| e.eq_ignore_ascii_case(item)) {
            dst.push(item.clone());
        }
    }
}

fn spawn_optimize_worker(
    ui_weak: slint::Weak<MainWindow>,
    state: Arc<Mutex<AppState>>,
    hub: Arc<FeedbackHub>,
    dry_run: bool,
    max_release: bool,
    extra_keep_exes: HashSet<String>,
    extra_skip_services: HashSet<String>,
) {
    let mut cfg_clone = state.lock().unwrap().config.clone();
    let profile = if max_release && matches!(cfg_clone.active_profile, Profile::QuickClean) {
        Profile::AiLocal
    } else {
        cfg_clone.active_profile
    };

    if max_release {
        cfg_clone.pause_background_services = true;
        cfg_clone.restart_explorer = true;
        cfg_clone.trim_working_sets = true;
        cfg_clone.purge_standby_list = true;
    }

    if let Some(ui) = ui_weak.upgrade() {
        ui.set_is_optimizing(true);
    }
    hub.set_busy(
        &ui_weak,
        true,
        -1.0,
        if dry_run {
            "Simulando optimización RAM/VRAM..."
        } else if max_release {
            "Ejecutando Liberación Máxima (Apps + Servicios + Explorer + Kernel)..."
        } else {
            "Optimizando memoria RAM y VRAM..."
        },
        "",
        "",
        false,
    );

    std::thread::spawn(move || {
        let report = run_clean_with_exclusions(
            &cfg_clone,
            profile,
            dry_run,
            &extra_keep_exes,
            &extra_skip_services,
        );
        let new_groups = scan_app_groups(&cfg_clone);

        {
            let mut st = state.lock().unwrap();
            if !report.dry_run {
                merge_saved_apps(&mut st.config.last_session_apps, &report.saved_apps);
                merge_strings(&mut st.config.paused_services, &report.paused_services);
                st.suspended_uwp_pids.extend(&report.uwp_suspended_pids);
                if !report.log_path.is_empty() {
                    st.last_log_path = report.log_path.clone();
                }
                let _ = st.config.save();
            }
            st.groups = new_groups;
        }

        hub.set_busy(&ui_weak, false, 1.0, "", "", "", false);
        let ram_before = format_bytes(report.before.ram_used_bytes);
        let ram_after = format_bytes(report.after.ram_used_bytes);
        let ram_freed = format_bytes(report.ram_freed_bytes());
        let summary_md = format!(
            "TAI Booster 3.0 — {}\nRAM: {} -> {} (+{})\nVRAM: {} -> {}\nApps cerradas: {} ({} procesos)",
            report.profile.label(),
            ram_before,
            ram_after,
            ram_freed,
            format_bytes(report.before.vram_used_bytes),
            format_bytes(report.after.vram_used_bytes),
            report.apps_closed,
            report.processes_closed
        );
        if !report.dry_run {
            hub.set_summary(
                &ui_weak,
                if max_release {
                    "Liberación Máxima completada"
                } else {
                    "Optimización RAM/VRAM completada"
                },
                format!("RAM usada: {}", ram_before),
                format!("RAM usada: {} ({} apps cerradas)", ram_after, report.apps_closed),
                format!("+{} RAM", ram_freed),
                summary_md,
            );
        }
        hub.push_log(
            &ui_weak,
            1,
            "OPTIMIZADOR",
            format!(
                "{}: RAM {} → {} (+{}) · {} apps ({} procesos).",
                if report.dry_run { "Simulación" } else { "Optimizado" },
                ram_before,
                ram_after,
                ram_freed,
                report.apps_closed,
                report.processes_closed
            ),
            "",
        );

        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_is_optimizing(false);
                ui.set_has_report(true);
                ui.set_report_is_dry_run(report.dry_run);
                ui.set_report_headline(SharedString::from(if report.dry_run {
                    format!("Simulación · {}", report.profile.label())
                } else if max_release {
                    format!("Liberación Máxima · {}", report.profile.label())
                } else {
                    format!("Optimización completada · {}", report.profile.label())
                }));

                let pct_drop = if !report.dry_run && report.before.ram_used_bytes > 0 {
                    let drop = report
                        .before
                        .ram_used_bytes
                        .saturating_sub(report.after.ram_used_bytes);
                    let pct = (drop as f64 / report.before.ram_used_bytes as f64) * 100.0;
                    if pct >= 1.0 {
                        format!("-{:.0}% RAM", pct)
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                ui.set_report_reduction_badge(SharedString::from(pct_drop));

                ui.set_report_ram_freed(SharedString::from(if report.dry_run {
                    format!("+{}", format_bytes(report.ram_freed_bytes()))
                } else {
                    format!(
                        "{} → {} (+{})",
                        format_bytes(report.before.ram_used_bytes),
                        format_bytes(report.after.ram_used_bytes),
                        format_bytes(report.ram_freed_bytes())
                    )
                }));
                ui.set_report_vram_freed(SharedString::from(if report.dry_run {
                    format!("+{}", format_bytes(report.vram_freed_bytes()))
                } else {
                    format!(
                        "{} → {}",
                        format_bytes(report.before.vram_used_bytes),
                        format_bytes(report.after.vram_used_bytes)
                    )
                }));
                ui.set_report_processes_closed(SharedString::from(format!(
                    "{} apps ({} procesos)",
                    report.apps_closed, report.processes_closed
                )));

                let mut note_parts = report.notes.clone();
                if !report.dry_run {
                    note_parts.push(format!(
                        "Kernel WS: {} · SysCache: {} · Standby: {} · Explorer: {} · Servicios SCM: {}",
                        if report.kernel_ws_emptied { "Sí" } else { "No" },
                        if report.system_cache_flushed { "Sí" } else { "No" },
                        if report.standby_purged { "Sí" } else { "No" },
                        if report.explorer_restarted { "Reiniciado" } else { "No" },
                        report.paused_services.len()
                    ));
                }
                ui.set_report_note(SharedString::from(note_parts.join(" | ")));
                ui.set_report_has_log(!report.log_path.is_empty());
                sync_telemetry_bars(&ui);
                let st = state.lock().unwrap();
                sync_process_table_and_estimate(&ui, &st);
            }
        });
    });
}

fn sync_telemetry_bars(ui: &MainWindow) {
    let snap = capture_memory_snapshot();
    let commit = query_commit_charge();
    apply_telemetry_snapshot(ui, &snap, &commit);
}

fn apply_telemetry_snapshot(
    ui: &MainWindow,
    snap: &tai_core::MemorySnapshot,
    commit: &tai_core::cleaner::CommitChargeInfo,
) {
    let total_f = snap.ram_total_bytes.max(1) as f32;
    let active_ratio = (snap.ram_used_bytes as f32 / total_f).clamp(0.0, 1.0);
    let standby_ratio = (snap.standby_bytes as f32 / total_f).clamp(0.0, 1.0 - active_ratio);

    ui.set_ram_active_ratio(active_ratio);
    ui.set_ram_standby_ratio(standby_ratio);
    ui.set_ram_used_big(SharedString::from(format_bytes(snap.ram_used_bytes)));
    ui.set_ram_total_sub(SharedString::from(format!(
        "/ {}",
        format_bytes(snap.ram_total_bytes)
    )));
    ui.set_ram_legend(SharedString::from(format!(
        "Libre: {} · Standby: {}",
        format_bytes(snap.ram_available_bytes),
        format_bytes(snap.standby_bytes)
    )));

    let perf = ui.global::<PerfProBridge>();
    if commit.commit_limit_bytes > 0 {
        perf.set_commit_text(SharedString::from(format!(
            "Commit: {} / {} ({:.0}%)",
            format_bytes(commit.commit_used_bytes),
            format_bytes(commit.commit_limit_bytes),
            commit.commit_pct
        )));
        perf.set_commit_ratio((commit.commit_pct / 100.0).clamp(0.0, 1.0));
        perf.set_syscache_text(SharedString::from(format!(
            "SysCache: {}",
            format_bytes(commit.system_cache_bytes)
        )));
    }

    let vram_ratio = if snap.vram_total_bytes > 0 {
        (snap.vram_used_bytes as f32 / snap.vram_total_bytes as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    ui.set_vram_ratio(vram_ratio);
    ui.set_vram_gpu_name(SharedString::from(if snap.gpu_name.is_empty() {
        "GPU".to_string()
    } else {
        snap.gpu_name.clone()
    }));
    ui.set_vram_used_big(SharedString::from(format_bytes(snap.vram_used_bytes)));
    ui.set_vram_total_sub(SharedString::from(if snap.vram_total_bytes > 0 {
        format!("/ {}", format_bytes(snap.vram_total_bytes))
    } else {
        "/ N/D".to_string()
    }));

    let free_vram_gb = snap.vram_total_bytes.saturating_sub(snap.vram_used_bytes) as f64
        / (1024.0 * 1024.0 * 1024.0);
    let llm_fit = if snap.vram_total_bytes > 0 {
        let usable = (free_vram_gb - 0.6).max(0.0);
        let max_b = (usable / 0.65).floor() as u32;
        format!(
            "VRAM libre ahora: {:.2} GB  →  cabe modelo Q4 hasta ~{}B 100% en GPU",
            free_vram_gb, max_b
        )
    } else {
        "GPU dedicada no detectada (modo inferencia CPU + RAM)".to_string()
    };
    ui.set_vram_llm_fit(SharedString::from(llm_fit));
}

fn sync_process_table_and_estimate(ui: &MainWindow, state: &AppState) {
    let profile = state.config.active_profile;
    ui.set_active_profile(profile_to_idx(profile));
    ui.set_profile_description(SharedString::from(profile.description()));
    ui.set_saved_session_count(state.config.last_session_apps.len() as i32);

    let est_text = if profile.closes_processes() {
        let est = estimate_reclaim(&state.groups, profile);
        format!(
            "Liberarías: {} RAM · {} VRAM ({} apps · {} procesos)",
            format_bytes(est.ram_bytes),
            format_bytes(est.vram_bytes),
            est.app_count,
            est.process_count
        )
    } else {
        "Limpieza Rápida: 0 apps cerradas · purga profunda de kernel (Working Sets + Cache + Standby)".to_string()
    };
    ui.set_estimate_summary(SharedString::from(est_text));

    let max_hog_bytes = state
        .groups
        .iter()
        .filter(|g| !g.is_system_protected())
        .map(|g| g.total_ram_bytes + g.total_vram_bytes)
        .max()
        .unwrap_or(1)
        .max(1);

    let to_row = |g: &AppGroup| {
        let status = if g.is_system_protected() {
            g.protection.label()
        } else if is_protected_by_profile(&g.exe_name, profile) {
            "Protegido (Perfil)"
        } else if profile.ignores_user_whitelist() {
            "Se cerrará (Prueba)"
        } else if g.is_user_whitelisted {
            "En lista blanca"
        } else if !profile.closes_processes() {
            "Sin cerrar"
        } else {
            "Se cerrará"
        };
        let combined = g.total_ram_bytes + g.total_vram_bytes;
        AppRowData {
            display_name: SharedString::from(g.display_name.as_str()),
            exe_name: SharedString::from(g.exe_name.as_str()),
            process_count: g.pids.len() as i32,
            is_session_zero: g.session_id == 0,
            ram_text: SharedString::from(format_bytes(g.total_ram_bytes)),
            vram_text: SharedString::from(if g.total_vram_bytes > 0 {
                format_bytes(g.total_vram_bytes)
            } else {
                "—".to_string()
            }),
            ram_ratio: (combined as f32 / max_hog_bytes as f32).clamp(0.04, 1.0),
            status_label: SharedString::from(status),
            is_system_protected: g.is_system_protected(),
            is_whitelisted: g.is_user_whitelisted,
        }
    };

    let top_hogs: Vec<AppRowData> = state
        .groups
        .iter()
        .filter(|g| !g.is_system_protected() && (g.total_ram_bytes + g.total_vram_bytes) >= 15 * 1024 * 1024)
        .take(5)
        .map(to_row)
        .collect();
    ui.set_top_hogs(ModelRc::new(VecModel::from(top_hogs)));

    let q = state.filter_query.trim().to_ascii_lowercase();
    let mut filtered: Vec<&AppGroup> = state
        .groups
        .iter()
        .filter(|g| {
            q.is_empty()
                || g.display_name.to_ascii_lowercase().contains(&q)
                || g.exe_name.to_ascii_lowercase().contains(&q)
        })
        .collect();
    match state.sort_col {
        1 => filtered.sort_by(|a, b| {
            b.total_vram_bytes
                .cmp(&a.total_vram_bytes)
                .then_with(|| b.total_ram_bytes.cmp(&a.total_ram_bytes))
        }),
        2 => filtered.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
        }),
        _ => filtered.sort_by(|a, b| {
            b.total_ram_bytes
                .cmp(&a.total_ram_bytes)
                .then_with(|| b.total_vram_bytes.cmp(&a.total_vram_bytes))
        }),
    }
    let rows: Vec<AppRowData> = filtered.into_iter().map(to_row).collect();

    ui.set_sort_col(state.sort_col);
    ui.set_app_rows(ModelRc::new(VecModel::from(rows)));
}

fn sync_diag_ui(ui: &MainWindow, diag: &DiagReport, selected_drive_idx: usize) {
    ui.set_diag_score(diag.score as i32);
    ui.set_diag_severity(severity_to_int(diag.overall_severity));

    let crit = diag
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let warn = diag
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Warn)
        .count();

    let summary = if crit > 0 {
        format!(
            "Se detectaron {} cuello(s) de botella críticos y {} punto(s) mejorables.",
            crit, warn
        )
    } else if warn > 0 {
        format!(
            "Hardware sano en general, con {} punto(s) mejorables para sacar más rendimiento.",
            warn
        )
    } else {
        "Tu PC está en estado óptimo para IA local y gaming exigente.".to_string()
    };
    ui.set_diag_summary(SharedString::from(summary));

    ui.set_hw_cpu_primary(SharedString::from(if diag.cpu.cpu_name.is_empty() {
        "CPU".to_string()
    } else {
        diag.cpu
            .cpu_name
            .replace("(R)", "")
            .replace("(TM)", "")
            .replace("CPU ", "")
            .trim()
            .to_string()
    }));
    ui.set_hw_cpu_secondary(SharedString::from(format!(
        "{}F/{}H · {} {}",
        diag.cpu.physical_cores,
        diag.cpu.logical_cores,
        diag.cpu.active_power_plan_name,
        if diag.cpu.on_battery_dc { "(Batería)" } else { "" }
    )));

    ui.set_hw_ram_primary(SharedString::from(format!(
        "{:.0} GB {} @ {} MT/s",
        diag.memory.total_ram_gb, diag.memory.mem_type, diag.memory.effective_mts
    )));
    ui.set_hw_ram_secondary(SharedString::from(format!(
        "{}/{} slots · {}",
        diag.memory.populated_slots,
        diag.memory.total_slots,
        if diag.memory.is_laptop { "Portátil" } else { "Sobremesa" }
    )));

    ui.set_hw_gpu_primary(SharedString::from(if diag.gpu.adapter_name.is_empty() {
        "GPU".to_string()
    } else {
        diag.gpu
            .adapter_name
            .replace("NVIDIA GeForce ", "")
            .replace(" with Max-Q Design", " Max-Q")
    }));
    let gpu_pcie_short = match (
        diag.gpu.root_port_max_gen.or(diag.gpu.max_pcie_gen),
        diag.gpu.current_pcie_lanes,
    ) {
        (Some(g), Some(w)) => format!("{:.1} GB · PCIe {}.0 x{}", diag.gpu.vram_total_gb, g, w),
        _ => format!("{:.1} GB VRAM", diag.gpu.vram_total_gb),
    };
    ui.set_hw_gpu_secondary(SharedString::from(gpu_pcie_short));

    if let Some(d) = diag
        .storage
        .disks
        .get(selected_drive_idx)
        .or_else(|| diag.storage.disks.first())
    {
        ui.set_hw_disk_primary(SharedString::from(format!(
            "{} {} ({:.0} GB lib.)",
            d.drive_letter, d.bus_type, d.free_gb
        )));
        let temp_txt = d
            .smart_temp_c
            .map(|t| format!("{}°C · ", t))
            .unwrap_or_default();
        ui.set_hw_disk_secondary(SharedString::from(format!(
            "{}{:.0}% usado · {} disco(s)",
            temp_txt,
            d.used_pct,
            diag.storage.disks.len()
        )));
    }

    let rows: Vec<DiagRowData> = diag
        .findings
        .iter()
        .map(|f| DiagRowData {
            severity_level: severity_to_int(f.severity),
            severity_label: SharedString::from(f.severity.label()),
            category: SharedString::from(f.category.as_str()),
            title: SharedString::from(f.title.as_str()),
            simple_advice: SharedString::from(f.simple_advice.as_str()),
            tech_detail: SharedString::from(f.tech_detail.as_str()),
        })
        .collect();
    ui.set_diag_rows(ModelRc::new(VecModel::from(rows)));
}

fn main() -> Result<(), slint::PlatformError> {
    let _ = init_privileges();
    let _ = resume_all_suspended_uwp_by_name();

    let config = AppConfig::load();
    let ui = MainWindow::new()?;
    ui.set_is_elevated(is_elevated());
    ui.set_is_technical_mode(config.ui_mode == UiMode::Technical);
    ui.set_opt_graceful_close(config.graceful_close_first);
    ui.set_opt_trim_ws(config.trim_working_sets);
    ui.set_opt_purge_standby(config.purge_standby_list);
    ui.set_opt_pause_services(config.pause_background_services);
    ui.set_opt_restart_explorer(config.restart_explorer);

    ui.set_launcher_exe_path(SharedString::from(config.launcher.target_exe_path.as_str()));
    ui.set_launcher_args(SharedString::from(config.launcher.target_args.as_str()));
    ui.set_launcher_boost_power(config.launcher.boost_power_plan);
    ui.set_launcher_pause_services(config.launcher.pause_services);
    ui.set_launcher_restore_on_exit(config.launcher.restore_on_exit);

    // Populate CPU Sets topology + Launcher presets
    {
        let topo = inspect_cpu_sets();
        let topo_str = if topo.is_hybrid {
            format!(
                "CPU Híbrida: {} P-hilos + {} E-hilos",
                topo.p_core_ids.len(),
                topo.e_core_ids.len()
            )
        } else if topo.has_multi_l3 {
            format!(
                "Multi-CCD: {} hilos totales ({} en CCD0)",
                topo.total_logical,
                topo.ccd0_ids.len()
            )
        } else {
            format!("{} hilos lógicos simétricos", topo.total_logical)
        };
        let perf = ui.global::<PerfProBridge>();
        perf.set_cpu_topo_summary(SharedString::from(topo_str));
        perf.set_launcher_cpu_policy(config.launcher.cpu_policy as i32);
        sync_launcher_presets_ui(&ui, &config);
    }

    let state = Arc::new(Mutex::new(AppState {
        config,
        groups: Vec::new(),
        filter_query: String::new(),
        sort_col: 0,
        diag: DiagReport::default(),
        selected_drive_idx: 0,
        suspended_uwp_pids: Vec::new(),
        last_log_path: String::new(),
        pending_notable: Vec::new(),
    }));
    let guardian = Arc::new(GuardianController::new());
    let hub = FeedbackHub::new();
    let launcher_cancel_wait = Arc::new(Mutex::new(Arc::new(AtomicBool::new(false))));

    // Wire central Feedback Hub FIRST so all bridges can stream logs/progress/locksmith!
    bridges::feedback_bridge::wire_feedback_bridge(&ui, Arc::clone(&hub));

    // Startup background scan (instant <50ms window display)
    {
        let ui_weak = ui.as_weak();
        let st_init = Arc::clone(&state);
        std::thread::spawn(move || {
            let cfg_clone = st_init.lock().unwrap().config.clone();
            let groups = scan_app_groups(&cfg_clone);
            let diag = run_full_diagnostic();
            {
                let mut st = st_init.lock().unwrap();
                st.groups = groups;
                st.diag = diag;
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    sync_telemetry_bars(&ui);
                    let st = st_init.lock().unwrap();
                    sync_process_table_and_estimate(&ui, &st);
                    sync_diag_ui(&ui, &st.diag, st.selected_drive_idx);
                    ui.set_diag_has_multi_drives(st.diag.storage.disks.len() > 1);
                    if let Some(d) = st.diag.storage.disks.first() {
                        ui.set_diag_selected_drive(SharedString::from(d.drive_letter.as_str()));
                    }
                }
            });
        });
    }

    // Live 2.5s telemetry polling (RAM + Standby + Commit Charge + SysCache + VRAM)
    let telemetry_stop = Arc::new(AtomicBool::new(false));
    {
        let ui_weak = ui.as_weak();
        let guardian_t = Arc::clone(&guardian);
        let stop_t = Arc::clone(&telemetry_stop);
        std::thread::spawn(move || {
            while !stop_t.load(Ordering::Relaxed) {
                let snap = capture_memory_snapshot();
                let commit = query_commit_charge();
                let ui_c = ui_weak.clone();
                let g_running = guardian_t.is_running();
                let g_purges = guardian_t.purge_count();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_c.upgrade() {
                        if !ui.get_is_optimizing() {
                            apply_telemetry_snapshot(&ui, &snap, &commit);
                        }
                        if g_running {
                            let label = if g_purges > 0 {
                                format!("Guardián ON · 0.5ms ({})", g_purges)
                            } else {
                                "Guardián ON · 0.5ms".to_string()
                            };
                            ui.set_guardian_label(SharedString::from(label));
                        }
                    }
                });
                std::thread::sleep(Duration::from_millis(2500));
            }
        });
    }

    // ===== PerfProBridge v3.0 CALLBACKS =====
    {
        let perf = ui.global::<PerfProBridge>();

        // 4 Granular Kernel Memory List Purges (Mem Reduct Pro style)
        {
            let ui_weak = ui.as_weak();
            let h = Arc::clone(&hub);
            perf.on_purge_memory_list(move |kind_idx| {
                let kind = match kind_idx {
                    0 => MemoryListKind::WorkingSets,
                    1 => MemoryListKind::SystemFileCache,
                    2 => MemoryListKind::ModifiedList,
                    _ => MemoryListKind::StandbyList,
                };
                let ui_th = ui_weak.clone();
                let h_th = Arc::clone(&h);
                std::thread::spawn(move || {
                    let res = purge_single_memory_list(kind);
                    let snap = capture_memory_snapshot();
                    let commit = query_commit_charge();
                    h_th.push_log(
                        &ui_th,
                        if res.success { 1 } else { 2 },
                        "KERNEL RAM",
                        res.message.clone(),
                        "",
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_th.upgrade() {
                            apply_telemetry_snapshot(&ui, &snap, &commit);
                            ui.global::<PerfProBridge>()
                                .set_granular_toast(SharedString::from(res.message));
                        }
                    });
                });
            });
        }

        // EcoQoS / Efficiency Cores mode per app in Technical Table
        {
            let ui_weak = ui.as_weak();
            let st_cb = Arc::clone(&state);
            let h = Arc::clone(&hub);
            perf.on_apply_eco_mode_app(move |exe_name| {
                let pids: Vec<u32> = st_cb
                    .lock()
                    .unwrap()
                    .groups
                    .iter()
                    .find(|g| g.exe_name.eq_ignore_ascii_case(exe_name.as_str()))
                    .map(|g| g.pids.clone())
                    .unwrap_or_default();
                let mut ok = 0usize;
                for pid in &pids {
                    if apply_cpu_policy_to_pid(*pid, CpuPolicy::EfficiencyCores).is_ok() {
                        ok += 1;
                    }
                }
                let msg = format!(
                    "Modo Eco (E-Cores + Prioridad Baja) aplicado a {} ({}/{} procesos).",
                    exe_name,
                    ok,
                    pids.len()
                );
                h.push_log(&ui_weak, 1, "ECO CPU", msg.clone(), "");
                if let Some(ui) = ui_weak.upgrade() {
                    ui.global::<PerfProBridge>()
                        .set_granular_toast(SharedString::from(msg));
                }
            });
        }

        // Launcher CPU Policy changed
        {
            let st_cb = Arc::clone(&state);
            perf.on_launcher_cpu_policy_changed(move |pol| {
                let mut st = st_cb.lock().unwrap();
                st.config.launcher.cpu_policy = pol.clamp(0, 3) as u8;
                let _ = st.config.save();
            });
        }

        // Save current launcher setup as Quick Preset
        {
            let ui_weak = ui.as_weak();
            let st_cb = Arc::clone(&state);
            let h = Arc::clone(&hub);
            perf.on_launcher_save_preset_clicked(move || {
                let mut st = st_cb.lock().unwrap();
                let exe = st.config.launcher.target_exe_path.trim().to_string();
                if exe.is_empty() {
                    return;
                }
                let name = std::path::Path::new(&exe)
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "Preset".into());
                let preset = LauncherPreset {
                    name: name.clone(),
                    exe_path: exe,
                    args: st.config.launcher.target_args.clone(),
                    cpu_policy: st.config.launcher.cpu_policy,
                    boost_power_plan: st.config.launcher.boost_power_plan,
                };
                if st.config.launcher_presets.len() >= 8 {
                    h.push_log(&ui_weak, 2, "LANZADOR", "Máximo de 8 presets alcanzado (elimina alguno para guardar otro).", "");
                    return;
                }
                st.config.launcher_presets.push(preset);
                let _ = st.config.save();
                h.push_log(&ui_weak, 1, "LANZADOR", format!("Preset '{}' guardado.", name), "");
                if let Some(ui) = ui_weak.upgrade() {
                    sync_launcher_presets_ui(&ui, &st.config);
                }
            });
        }

        // Apply saved preset
        {
            let ui_weak = ui.as_weak();
            let st_cb = Arc::clone(&state);
            perf.on_launcher_apply_preset(move |idx| {
                let mut st = st_cb.lock().unwrap();
                let Some(pr) = st.config.launcher_presets.get(idx as usize).cloned() else {
                    return;
                };
                st.config.launcher.target_exe_path = pr.exe_path.clone();
                st.config.launcher.target_args = pr.args.clone();
                st.config.launcher.cpu_policy = pr.cpu_policy;
                st.config.launcher.boost_power_plan = pr.boost_power_plan;
                let _ = st.config.save();
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_launcher_exe_path(SharedString::from(pr.exe_path));
                    ui.set_launcher_args(SharedString::from(pr.args));
                    ui.set_launcher_boost_power(pr.boost_power_plan);
                    ui.global::<PerfProBridge>()
                        .set_launcher_cpu_policy(pr.cpu_policy as i32);
                }
            });
        }

        // Delete preset
        {
            let ui_weak = ui.as_weak();
            let st_cb = Arc::clone(&state);
            perf.on_launcher_delete_preset(move |idx| {
                let mut st = st_cb.lock().unwrap();
                if (idx as usize) < st.config.launcher_presets.len() {
                    st.config.launcher_presets.remove(idx as usize);
                    let _ = st.config.save();
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_launcher_presets_ui(&ui, &st.config);
                }
            });
        }

        // Stop waiting for Launcher Job Object & restore session now
        {
            let cancel_ref = Arc::clone(&launcher_cancel_wait);
            let h = Arc::clone(&hub);
            let ui_weak = ui.as_weak();
            perf.on_launcher_stop_waiting_clicked(move || {
                cancel_ref.lock().unwrap().store(true, Ordering::Relaxed);
                h.push_log(&ui_weak, 2, "LANZADOR", "Finalizando espera y restaurando sesión...", "");
            });
        }
    }

    // Live ISLC Guardian toggle
    {
        let ui_weak = ui.as_weak();
        let guardian_cb = Arc::clone(&guardian);
        let h = Arc::clone(&hub);
        ui.on_toggle_guardian_clicked(move || {
            if guardian_cb.is_running() {
                guardian_cb.stop();
                h.push_log(&ui_weak, 0, "GUARDIÁN", "Guardián ISLC desactivado.", "");
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_guardian_active(false);
                    ui.set_guardian_label(SharedString::from("Guardián: OFF"));
                }
            } else {
                guardian_cb.start(true);
                h.push_log(&ui_weak, 1, "GUARDIÁN", "Guardián ISLC + Timer 0.5 ms activado.", "");
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_guardian_active(true);
                    ui.set_guardian_label(SharedString::from("Guardián ON · 0.5ms"));
                }
            }
        });
    }

    // ===== OPTIMIZER CALLBACKS =====
    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_select_profile(move |idx| {
            let mut st = state.lock().unwrap();
            st.config.active_profile = idx_to_profile(idx);
            let _ = st.config.save();
            if let Some(ui) = ui_weak.upgrade() {
                sync_process_table_and_estimate(&ui, &st);
            }
        });
    }

    {
        let state = Arc::clone(&state);
        ui.on_toggle_mode(move |tech| {
            let mut st = state.lock().unwrap();
            st.config.ui_mode = if tech { UiMode::Technical } else { UiMode::Simple };
            let _ = st.config.save();
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_filter_changed(move |query| {
            let mut st = state.lock().unwrap();
            st.filter_query = query.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                sync_process_table_and_estimate(&ui, &st);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_sort_col_changed(move |col| {
            let mut st = state.lock().unwrap();
            st.sort_col = col;
            if let Some(ui) = ui_weak.upgrade() {
                sync_process_table_and_estimate(&ui, &st);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_toggle_whitelist(move |exe_name, checked| {
            let mut st = state.lock().unwrap();
            st.config.set_whitelisted(exe_name.as_str(), checked);
            let _ = st.config.save();
            for g in &mut st.groups {
                if g.exe_name.eq_ignore_ascii_case(exe_name.as_str()) {
                    g.is_user_whitelisted = checked;
                }
            }
            if let Some(ui) = ui_weak.upgrade() {
                sync_process_table_and_estimate(&ui, &st);
            }
        });
    }

    {
        let state = Arc::clone(&state);
        ui.on_options_changed(move |graceful, trim_ws, purge_standby, pause_svc, restart_exp| {
            let mut st = state.lock().unwrap();
            st.config.graceful_close_first = graceful;
            st.config.trim_working_sets = trim_ws;
            st.config.purge_standby_list = purge_standby;
            st.config.pause_background_services = pause_svc;
            st.config.restart_explorer = restart_exp;
            let _ = st.config.save();
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_refresh_clicked(move || {
            let cfg_clone = state.lock().unwrap().config.clone();
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&state);
            std::thread::spawn(move || {
                let new_groups = scan_app_groups(&cfg_clone);
                st_th.lock().unwrap().groups = new_groups;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        sync_telemetry_bars(&ui);
                        let st = st_th.lock().unwrap();
                        sync_process_table_and_estimate(&ui, &st);
                    }
                });
            });
        });
    }

    {
        let state = Arc::clone(&state);
        ui.on_open_log_clicked(move || {
            let path = state.lock().unwrap().last_log_path.clone();
            if !path.is_empty() && std::path::Path::new(&path).exists() {
                let _ = open_notepad_unelevated(&path);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        let h_cb = Arc::clone(&hub);
        ui.on_run_optimize(move |dry_run, max_release| {
            let cfg_clone = state.lock().unwrap().config.clone();
            let profile = if max_release && matches!(cfg_clone.active_profile, Profile::QuickClean)
            {
                Profile::AiLocal
            } else {
                cfg_clone.active_profile
            };

            if max_release && !dry_run {
                let fresh_groups = scan_app_groups(&cfg_clone);
                let detected = detect_running_notable(
                    &fresh_groups,
                    profile,
                    &cfg_clone.max_release_auto_close_ids,
                );

                let mut st = state.lock().unwrap();
                st.groups = fresh_groups;
                if !detected.is_empty() {
                    st.pending_notable = detected;
                    if let Some(ui) = ui_weak.upgrade() {
                        sync_notable_modal(&ui, &st.pending_notable);
                        ui.set_show_max_modal(true);
                    }
                    return;
                }
            }

            let (keep_exes, skip_svcs) =
                if !max_release && !matches!(profile, Profile::CleanTest) {
                    let st = state.lock().unwrap();
                    safe_daily_zone1_exclusions(&st.groups, profile)
                } else {
                    (HashSet::new(), HashSet::new())
                };

            spawn_optimize_worker(
                ui_weak.clone(),
                Arc::clone(&state),
                Arc::clone(&h_cb),
                dry_run,
                max_release,
                keep_exes,
                skip_svcs,
            );
        });
    }

    // Notable-services confirmation modal callbacks
    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_toggle_notable_keep(move |id, keep| {
            let mut st = state.lock().unwrap();
            for item in &mut st.pending_notable {
                if item.id == id.as_str() {
                    item.keep = keep;
                }
            }
            if let Some(ui) = ui_weak.upgrade() {
                sync_notable_modal(&ui, &st.pending_notable);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_set_all_notable_keep(move |keep| {
            let mut st = state.lock().unwrap();
            for item in &mut st.pending_notable {
                item.keep = keep;
            }
            if let Some(ui) = ui_weak.upgrade() {
                sync_notable_modal(&ui, &st.pending_notable);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_cancel_max_modal(move || {
            state.lock().unwrap().pending_notable.clear();
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_show_max_modal(false);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_save_notable_prefs_only(move || {
            let mut st_guard = state.lock().unwrap();
            let st = &mut *st_guard;
            let items = st.pending_notable.clone();
            persist_notable_preferences(&mut st.config, &items);
            for g in &mut st.groups {
                g.is_user_whitelisted = st.config.is_whitelisted(&g.exe_name);
            }
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_has_report(true);
                ui.set_report_is_dry_run(false);
                ui.set_report_headline(SharedString::from("Preferencias guardadas en config.toml"));
                ui.set_report_note(SharedString::from(
                    "Tus elecciones de Mantener/Cerrar se recordarán automáticamente en futuras aperturas.",
                ));
                sync_process_table_and_estimate(&ui, st);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_reset_max_prefs_clicked(move || {
            let mut st = state.lock().unwrap();
            st.config.max_release_auto_close_ids.clear();
            let _ = st.config.save();
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_has_report(true);
                ui.set_report_is_dry_run(true);
                ui.set_report_headline(SharedString::from(
                    "Preferencias de Liberación Máxima restablecidas",
                ));
                ui.set_report_note(SharedString::from(
                    "La próxima vez que pulses Liberación Máxima volverá a preguntarte por los servicios y apps detectados.",
                ));
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        let h_cb = Arc::clone(&hub);
        ui.on_confirm_max_release(move |remember_preferences| {
            let mut extra_keep_exes = HashSet::new();
            let mut extra_skip_services = HashSet::new();
            {
                let mut st = state.lock().unwrap();
                let items = std::mem::take(&mut st.pending_notable);
                if remember_preferences {
                    persist_notable_preferences(&mut st.config, &items);
                }
                for item in &items {
                    if item.keep {
                        for exe in &item.exe_names {
                            extra_keep_exes.insert(exe.to_ascii_lowercase());
                        }
                        for svc in &item.service_names {
                            extra_skip_services.insert(svc.to_ascii_lowercase());
                        }
                    }
                }
            }

            if let Some(ui) = ui_weak.upgrade() {
                ui.set_show_max_modal(false);
            }

            spawn_optimize_worker(
                ui_weak.clone(),
                Arc::clone(&state),
                Arc::clone(&h_cb),
                false,
                true,
                extra_keep_exes,
                extra_skip_services,
            );
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        let h = Arc::clone(&hub);
        ui.on_restore_session_clicked(move || {
            let (apps, svcs, uwp_pids, cfg_clone) = {
                let mut st = state.lock().unwrap();
                let a = std::mem::take(&mut st.config.last_session_apps);
                let s = std::mem::take(&mut st.config.paused_services);
                let u = std::mem::take(&mut st.suspended_uwp_pids);
                let _ = st.config.save();
                (a, s, u, st.config.clone())
            };
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_is_optimizing(true);
            }
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&state);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let launched = restore_session(&apps);
                let resumed = resume_paused_services(&svcs);
                let _ = resume_suspended_pids(&uwp_pids);
                let _ = resume_all_suspended_uwp_by_name();
                let new_groups = scan_app_groups(&cfg_clone);

                st_th.lock().unwrap().groups = new_groups;
                h_th.push_log(
                    &ui_th,
                    1,
                    "SESIÓN",
                    format!("Sesión restaurada: {} apps · {} servicios.", launched, resumed),
                    "",
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_is_optimizing(false);
                        ui.set_has_report(true);
                        ui.set_report_is_dry_run(false);
                        ui.set_report_headline(SharedString::from(format!(
                            "Sesión restaurada: {} apps · {} servicios",
                            launched, resumed
                        )));
                        ui.set_report_reduction_badge(SharedString::from(""));
                        ui.set_report_note(SharedString::from(
                            "Apps relanzadas con token normal de usuario y procesos UWP reanudados.",
                        ));
                        sync_telemetry_bars(&ui);
                        let st = st_th.lock().unwrap();
                        sync_process_table_and_estimate(&ui, &st);
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_elevate_admin_clicked(move || match relaunch_as_admin() {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_has_report(true);
                    ui.set_report_is_dry_run(true);
                    ui.set_report_headline(SharedString::from("Elevación UAC"));
                    ui.set_report_note(SharedString::from(err));
                }
            }
        });
    }

    // ===== DIAGNOSTICS CALLBACKS =====
    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_diag_refresh_clicked(move || {
            let drive = {
                let st = state.lock().unwrap();
                st.diag
                    .storage
                    .disks
                    .get(st.selected_drive_idx)
                    .map(|d| d.drive_letter.clone())
                    .unwrap_or_else(|| "C:".into())
            };
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_diag_toast(SharedString::from("Re-escaneando hardware..."));
            }
            bridges::diag_bridge::refresh_nvme_smart_card(ui_weak.clone(), &drive);
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&state);
            std::thread::spawn(move || {
                let new_diag = run_full_diagnostic();
                let sel_idx = {
                    let mut st = st_th.lock().unwrap();
                    st.diag = new_diag.clone();
                    st.selected_drive_idx
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_diag_toast(SharedString::from(
                            "Hardware re-escaneado correctamente.",
                        ));
                        sync_diag_ui(&ui, &new_diag, sel_idx);
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_diag_high_perf_clicked(move || {
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&state);
            std::thread::spawn(move || {
                let msg = match activate_high_performance_plan() {
                    Ok(_) => "Plan «Alto / Máximo Rendimiento» activado.".to_string(),
                    Err(e) => e,
                };
                let new_diag = run_full_diagnostic();
                let sel_idx = {
                    let mut st = st_th.lock().unwrap();
                    st.diag = new_diag.clone();
                    st.selected_drive_idx
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_diag_toast(SharedString::from(msg));
                        sync_diag_ui(&ui, &new_diag, sel_idx);
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_diag_copy_markdown_clicked(move || {
            let md = state.lock().unwrap().diag.to_markdown();
            let msg = match copy_text_to_clipboard(&md) {
                Ok(()) => "Informe Markdown copiado al portapapeles.".to_string(),
                Err(e) => format!("No se pudo copiar: {e}"),
            };
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_diag_toast(SharedString::from(msg));
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_diag_cycle_drive_clicked(move || {
            let mut st = state.lock().unwrap();
            let n = st.diag.storage.disks.len();
            if n > 1 {
                st.selected_drive_idx = (st.selected_drive_idx + 1) % n;
                let letter = st.diag.storage.disks[st.selected_drive_idx]
                    .drive_letter
                    .clone();
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_diag_selected_drive(SharedString::from(letter.as_str()));
                    sync_diag_ui(&ui, &st.diag, st.selected_drive_idx);
                    bridges::diag_bridge::refresh_nvme_smart_card(ui_weak.clone(), &letter);
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        let h_cb = Arc::clone(&hub);
        ui.on_diag_run_bench_clicked(move || {
            let (drive, bus, is_ssd) = {
                let st = state.lock().unwrap();
                let idx = st
                    .selected_drive_idx
                    .min(st.diag.storage.disks.len().saturating_sub(1));
                if let Some(d) = st.diag.storage.disks.get(idx) {
                    (d.drive_letter.clone(), d.bus_type.clone(), d.is_ssd)
                } else {
                    ("C:".to_string(), "NVMe".to_string(), true)
                }
            };

            if let Some(ui) = ui_weak.upgrade() {
                ui.set_diag_bench_running(true);
                ui.set_diag_toast(SharedString::from(format!(
                    "Midiendo velocidad real sin caché en {} (64 MB + 4K)...",
                    drive
                )));
            }
            h_cb.push_log(&ui_weak, 0, "TEST SSD", format!("Ejecutando benchmark sin caché en {}...", drive), "");

            let ui_thread = ui_weak.clone();
            let state_thread = Arc::clone(&state);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let bench_res = run_storage_benchmark(&drive, &bus, is_ssd);
                let cpu = tai_diag::cpu::inspect_cpu_and_power();
                let mem = tai_diag::memory::inspect_memory();
                let gpu = tai_diag::gpu::inspect_gpu(mem.is_laptop);
                let storage = tai_diag::storage::inspect_storage();
                let (bench_opt, toast) = match bench_res {
                    Ok(b) => {
                        let msg = format!(
                            "Test {} completado: {:.0} MB/s lec · {:.0} MB/s esc · {:.1} MB/s 4K.",
                            b.drive_letter, b.seq_read_mbs, b.seq_write_mbs, b.rand_4k_read_mbs
                        );
                        (Some(b), msg)
                    }
                    Err(e) => (None, format!("Error en test de disco: {e}")),
                };
                h_th.push_log(&ui_thread, if bench_opt.is_some() { 1 } else { 3 }, "TEST SSD", toast.clone(), "");
                let new_report = tai_diag::report::build_report(cpu, mem, gpu, storage, bench_opt);
                let sel_idx = {
                    let mut st = state_thread.lock().unwrap();
                    st.diag = new_report.clone();
                    st.selected_drive_idx
                };

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_thread.upgrade() {
                        ui.set_diag_bench_running(false);
                        ui.set_diag_toast(SharedString::from(toast));
                        sync_diag_ui(&ui, &new_report, sel_idx);
                    }
                });
            });
        });
    }

    // ===== AUTO-BOOST LAUNCHER PRO CALLBACKS =====
    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        ui.on_launcher_browse_clicked(move || {
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&state);
            std::thread::spawn(move || {
                let Some(path) = browse_executable_file() else {
                    return;
                };
                {
                    let mut st = st_th.lock().unwrap();
                    st.config.launcher.target_exe_path = path.clone();
                    let _ = st.config.save();
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_launcher_exe_path(SharedString::from(path));
                    }
                });
            });
        });
    }

    {
        let state = Arc::clone(&state);
        ui.on_launcher_config_changed(move |path, args, boost_power, pause_svc, restore| {
            let mut st = state.lock().unwrap();
            st.config.launcher.target_exe_path = path.to_string();
            st.config.launcher.target_args = args.to_string();
            st.config.launcher.boost_power_plan = boost_power;
            st.config.launcher.pause_services = pause_svc;
            st.config.launcher.restore_on_exit = restore;
            let _ = st.config.save();
        });
    }

    {
        let ui_weak = ui.as_weak();
        let state = Arc::clone(&state);
        let h_cb = Arc::clone(&hub);
        let cancel_holder = Arc::clone(&launcher_cancel_wait);
        ui.on_launcher_start_clicked(move || {
            let mut cfg_clone = state.lock().unwrap().config.clone();
            let target = cfg_clone.launcher.target_exe_path.trim().to_string();
            let args = cfg_clone.launcher.target_args.trim().to_string();
            let cpu_policy = CpuPolicy::from_u8(cfg_clone.launcher.cpu_policy);
            if target.is_empty() || !std::path::Path::new(&target).exists() {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_launcher_status(SharedString::from(
                        "Selecciona una ruta válida de un archivo .exe/.bat/.cmd antes de lanzar.",
                    ));
                }
                return;
            }

            let cancel_tok = Arc::new(AtomicBool::new(false));
            *cancel_holder.lock().unwrap() = Arc::clone(&cancel_tok);

            if let Some(ui) = ui_weak.upgrade() {
                ui.set_launcher_running(true);
                ui.set_launcher_status(SharedString::from(format!(
                    "Aplicando perfil «{}» + {} y lanzando {}...",
                    cfg_clone.active_profile.label(),
                    cpu_policy.label(),
                    target
                )));
            }
            h_cb.push_log(&ui_weak, 0, "LANZADOR", format!("Auto-Boost lanzando {} ({})...", target, cpu_policy.label()), "");

            cfg_clone.pause_background_services = cfg_clone.launcher.pause_services;

            let ui_thread = ui_weak.clone();
            let state_thread = Arc::clone(&state);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let report = run_clean(&cfg_clone, cfg_clone.active_profile, false);

                let prev_plan = if cfg_clone.launcher.boost_power_plan {
                    activate_high_performance_plan().ok()
                } else {
                    None
                };

                let running_msg = format!(
                    "Boost aplicado (+{} RAM, +{} VRAM · {}). Ejecutando {} (Job Object · Timer 0.5 ms)...",
                    format_bytes(report.ram_freed_bytes()),
                    format_bytes(report.vram_freed_bytes()),
                    cpu_policy.label(),
                    target
                );
                let ui_mid = ui_thread.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_mid.upgrade() {
                        ui.set_launcher_status(SharedString::from(running_msg));
                    }
                });

                let timer_held = acquire_half_ms_timer();
                let mut final_msg = match launch_in_job_cancellable(
                    &target,
                    &args,
                    true,
                    cpu_policy,
                    &cancel_tok,
                ) {
                    Ok(true) => "Espera finalizada manualmente (app sigue abierta si no la cerraste).".to_string(),
                    Ok(false) => "Aplicación (y árbol de procesos) finalizada correctamente.".to_string(),
                    Err(e) => format!("Error al lanzar el ejecutable: {e}"),
                };
                if timer_held {
                    release_half_ms_timer();
                }

                if cfg_clone.launcher.restore_on_exit {
                    let apps_n = restore_session(&report.saved_apps);
                    let svcs_n = resume_paused_services(&report.paused_services);
                    let _ = resume_suspended_pids(&report.uwp_suspended_pids);
                    let _ = resume_all_suspended_uwp_by_name();
                    let plan_restored = prev_plan
                        .as_deref()
                        .map(restore_power_plan)
                        .unwrap_or(false);
                    final_msg.push_str(&format!(
                        " Restaurado: {} apps, {} servicios, plan energía: {}.",
                        apps_n,
                        svcs_n,
                        if plan_restored { "Sí" } else { "Sin cambios" }
                    ));
                }

                h_th.push_log(&ui_thread, 1, "LANZADOR", final_msg.clone(), "");
                let refreshed_groups = scan_app_groups(&cfg_clone);
                {
                    state_thread.lock().unwrap().groups = refreshed_groups;
                }

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_thread.upgrade() {
                        ui.set_launcher_running(false);
                        ui.set_launcher_status(SharedString::from(final_msg));
                        sync_telemetry_bars(&ui);
                        let st = state_thread.lock().unwrap();
                        sync_process_table_and_estimate(&ui, &st);
                    }
                });
            });
        });
    }

    // Wire ALL v3.0 feature bridges
    bridges::clean_bridge::wire_clean_bridge(&ui, Arc::clone(&state), Arc::clone(&hub));
    bridges::diskmap_bridge::wire_diskmap_bridge(&ui, Arc::clone(&hub));
    bridges::startup_bridge::wire_startup_bridge(&ui);
    bridges::drivers_bridge::wire_drivers_bridge(&ui, Arc::clone(&hub));
    bridges::apps_bridge::wire_apps_bridge(&ui, Arc::clone(&hub));
    bridges::system_bridge::wire_system_bridge(&ui, Arc::clone(&hub));
    bridges::diag_bridge::wire_diag_bridge(&ui, Arc::clone(&hub));
    bridges::photos_bridge::wire_photos_bridge(&ui, Arc::clone(&hub));

    {
        let ui_weak = ui.as_weak();
        ui.on_tab_changed(move |_idx| {
            if let Some(ui) = ui_weak.upgrade() {
                sync_telemetry_bars(&ui);
            }
        });
    }

    let res = ui.run();
    telemetry_stop.store(true, Ordering::Relaxed);
    guardian.stop();
    let _ = resume_all_suspended_uwp_by_name();
    res
}
