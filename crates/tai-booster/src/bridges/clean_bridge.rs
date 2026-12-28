use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use tai_clean::{
    build_preview_for_target, clean_junk_targets_with_progress, clean_registry_issues,
    delete_registry_backup, is_safe_custom_include, list_registry_backups, restore_registry_backup,
    scan_broken_shortcuts, scan_junk_targets_with_progress, scan_registry_issues_filtered,
    BrokenShortcut, JunkGroup, JunkTargetResult, RegIssue, SafeRegRule,
};
use tai_core::config::CustomCleanInclude;
use tai_core::format_bytes;
use tai_core::uac::open_in_explorer_unelevated;
use tai_diskmap::move_to_recycle_bin;
use tai_drivers::pick_backup_folder;

use crate::bridges::feedback_bridge::FeedbackHub;
use crate::{
    AppState, BrokenShortcutRow, CleanCategoryReportRow, CleanProBridge, CustomRuleRow,
    JunkPreviewFileRow, JunkRowData, MainWindow, RegBackupRow, RegRowData, RegRuleRow,
};

struct CleanState {
    targets: Vec<JunkTargetResult>,
    checked_ids: HashSet<String>,
    macro_prefs: [bool; 4],
    selected_preview_id: Option<String>,
    preview_filter: String,
    reg_issues: Vec<RegIssue>,
    enabled_reg_rules: HashSet<SafeRegRule>,
    reg_enabled: bool,
    analyzed: bool,
    broken_shortcuts: Vec<BrokenShortcut>,
}

fn backup_dir() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("TaiSoluciones")
        .join("TAI-Booster")
        .join("reg-backups")
}

fn set_clean_toast(ui: &MainWindow, msg: impl Into<String>, level: i32) {
    ui.set_clean_toast(SharedString::from(msg.into()));
    ui.set_clean_toast_level(level);
}

fn sync_preview_panel(ui: &MainWindow, cst: &CleanState) {
    let g = ui.global::<CleanProBridge>();
    let Some(ref sel_id) = cst.selected_preview_id else {
        g.set_preview_title(SharedString::from(
            "Haz clic en una categoría para ver los archivos exactos antes de limpiar",
        ));
        g.set_preview_files(ModelRc::new(VecModel::<JunkPreviewFileRow>::default()));
        return;
    };
    let Some(target) = cst.targets.iter().find(|t| &t.id == sel_id) else {
        g.set_preview_files(ModelRc::new(VecModel::<JunkPreviewFileRow>::default()));
        return;
    };

    g.set_preview_title(SharedString::from(format!(
        "Vista previa: {} ({} · {} arch.)",
        target.label,
        format_bytes(target.bytes_reclaimable),
        target.file_count
    )));

    let items = build_preview_for_target(target, &cst.preview_filter, 250);
    let rows: Vec<JunkPreviewFileRow> = items
        .into_iter()
        .map(|it| JunkPreviewFileRow {
            file_name: SharedString::from(it.file_name),
            full_path: SharedString::from(it.full_path),
            size_text: SharedString::from(format_bytes(it.size_bytes)),
            modified_text: SharedString::from(it.modified_str),
        })
        .collect();
    g.set_preview_files(ModelRc::new(VecModel::from(rows)));
}

fn sync_reg_rules_and_backups(ui: &MainWindow, cst: &CleanState) {
    let g = ui.global::<CleanProBridge>();
    let rule_rows: Vec<RegRuleRow> = SafeRegRule::all()
        .iter()
        .map(|&rule| {
            let cnt = cst.reg_issues.iter().filter(|i| i.rule == rule).count() as i32;
            RegRuleRow {
                id: SharedString::from(rule.id()),
                label: SharedString::from(rule.label()),
                issue_count: cnt,
                enabled: cst.enabled_reg_rules.contains(&rule),
            }
        })
        .collect();
    g.set_reg_rule_rows(ModelRc::new(VecModel::from(rule_rows)));

    let backups = list_registry_backups(&backup_dir());
    let bkp_rows: Vec<RegBackupRow> = backups
        .into_iter()
        .map(|b| RegBackupRow {
            file_name: SharedString::from(b.file_name),
            full_path: SharedString::from(b.full_path.to_string_lossy().to_string()),
            size_text: SharedString::from(format_bytes(b.size_bytes)),
            modified_text: SharedString::from(b.modified_str),
        })
        .collect();
    g.set_reg_backup_rows(ModelRc::new(VecModel::from(bkp_rows)));
}

fn sync_custom_rules_ui(ui: &MainWindow, app_state: &Arc<Mutex<AppState>>) {
    let (excls, incs) = {
        let app = app_state.lock().unwrap();
        (
            app.config.clean_exclusions.clone(),
            app.config.clean_custom_includes.clone(),
        )
    };
    let g = ui.global::<CleanProBridge>();
    let ex_rows: Vec<CustomRuleRow> = excls
        .into_iter()
        .map(|p| CustomRuleRow {
            path: SharedString::from(p),
            detail: SharedString::from("Excluida"),
        })
        .collect();
    let inc_rows: Vec<CustomRuleRow> = incs
        .into_iter()
        .map(|i| CustomRuleRow {
            path: SharedString::from(i.path),
            detail: SharedString::from(format!(
                "Patrón: {} · {}",
                if i.pattern.trim().is_empty() { "*" } else { i.pattern.trim() },
                if i.recursive { "Recursivo" } else { "Solo carpeta raíz" }
            )),
        })
        .collect();
    g.set_exclusion_rows(ModelRc::new(VecModel::from(ex_rows)));
    g.set_include_rows(ModelRc::new(VecModel::from(inc_rows)));
}

fn sync_clean_ui(ui: &MainWindow, cst: &CleanState, last_backup: &str) {
    let mut win_bytes = 0u64;
    let mut browser_bytes = 0u64;
    let mut apps_bytes = 0u64;
    let mut recycle_bytes = 0u64;
    let mut selected_bytes = 0u64;
    let mut selected_files = 0u32;

    let mut win_checked = cst.macro_prefs[0];
    let mut browser_checked = cst.macro_prefs[1];
    let mut apps_checked = cst.macro_prefs[2];
    let mut recycle_checked = cst.macro_prefs[3];

    if cst.analyzed {
        win_checked = false;
        browser_checked = false;
        apps_checked = false;
        recycle_checked = false;
    }

    let mut rows = Vec::with_capacity(cst.targets.len());
    for t in &cst.targets {
        let checked = cst.checked_ids.contains(&t.id);
        if checked {
            selected_bytes = selected_bytes.saturating_add(t.bytes_reclaimable);
            selected_files = selected_files.saturating_add(t.file_count);
        }
        match t.group {
            JunkGroup::WindowsSystem => {
                win_bytes += t.bytes_reclaimable;
                if checked {
                    win_checked = true;
                }
            }
            JunkGroup::BrowsersSafeCache => {
                browser_bytes += t.bytes_reclaimable;
                if checked {
                    browser_checked = true;
                }
            }
            JunkGroup::BrowsersHistoryCookies => {}
            JunkGroup::AppCaches | JunkGroup::GpuShaders => {
                apps_bytes += t.bytes_reclaimable;
                if checked {
                    apps_checked = true;
                }
            }
            JunkGroup::RecycleBin => {
                recycle_bytes += t.bytes_reclaimable;
                if checked {
                    recycle_checked = true;
                }
            }
        }

        rows.push(JunkRowData {
            id: SharedString::from(t.id.as_str()),
            group_label: SharedString::from(t.group.label()),
            label: SharedString::from(t.label.as_str()),
            subtitle: SharedString::from(t.subtitle.as_str()),
            size_text: SharedString::from(format_bytes(t.bytes_reclaimable)),
            file_count: t.file_count as i32,
            warning_badge: SharedString::from(t.warning_badge.as_deref().unwrap_or("")),
            checked,
        });
    }

    let reg_rows: Vec<RegRowData> = cst
        .reg_issues
        .iter()
        .take(300)
        .map(|iss| RegRowData {
            rule_label: SharedString::from(iss.rule.label()),
            hive_path: SharedString::from(format!(
                "{}\\{}",
                iss.hive.header_prefix(),
                iss.subkey_path
            )),
            missing_target: SharedString::from(iss.referenced_missing_path.as_str()),
        })
        .collect();

    ui.set_clean_analyzed(cst.analyzed);
    ui.set_macro_win_checked(win_checked);
    ui.set_macro_browser_checked(browser_checked);
    ui.set_macro_apps_checked(apps_checked);
    ui.set_macro_recycle_checked(recycle_checked);
    ui.set_clean_reg_enabled(cst.reg_enabled);

    if cst.analyzed {
        ui.set_macro_win_size(SharedString::from(format_bytes(win_bytes)));
        ui.set_macro_browser_size(SharedString::from(format_bytes(browser_bytes)));
        ui.set_macro_apps_size(SharedString::from(format_bytes(apps_bytes)));
        ui.set_macro_recycle_size(SharedString::from(format_bytes(recycle_bytes)));
        ui.set_clean_summary(SharedString::from(format!(
            "Seleccionado: {} ({} archivos en {} categorías) · {} huérfanos en Registro.",
            format_bytes(selected_bytes),
            selected_files,
            cst.targets.iter().filter(|t| cst.checked_ids.contains(&t.id)).count(),
            cst.reg_issues.len()
        )));
        ui.set_badge_clean(SharedString::from(if selected_bytes > 0 {
            format_bytes(selected_bytes)
        } else {
            "OK".to_string()
        }));
    }

    ui.set_reg_issue_count(cst.reg_issues.len() as i32);
    ui.set_junk_rows(ModelRc::new(VecModel::from(rows)));
    ui.set_reg_rows(ModelRc::new(VecModel::from(reg_rows)));

    let backup_exists = !last_backup.is_empty() && Path::new(last_backup).exists();
    ui.set_has_reg_backup(backup_exists);
    if backup_exists {
        let name = Path::new(last_backup)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| last_backup.to_string());
        ui.set_reg_backup_label(SharedString::from(name));
    } else {
        ui.set_reg_backup_label(SharedString::from(""));
    }

    sync_preview_panel(ui, cst);
    sync_reg_rules_and_backups(ui, cst);
}

pub fn wire_clean_bridge(
    ui: &MainWindow,
    app_state: Arc<Mutex<AppState>>,
    hub: Arc<FeedbackHub>,
) {
    let default_rules: HashSet<SafeRegRule> = SafeRegRule::all()
        .iter()
        .copied()
        .filter(|r| r.default_enabled())
        .collect();

    let cstate = Arc::new(Mutex::new(CleanState {
        targets: Vec::new(),
        checked_ids: HashSet::new(),
        macro_prefs: [true, true, false, false],
        selected_preview_id: None,
        preview_filter: String::new(),
        reg_issues: Vec::new(),
        enabled_reg_rules: default_rules,
        reg_enabled: true,
        analyzed: false,
        broken_shortcuts: Vec::new(),
    }));

    {
        let last_bkp = app_state.lock().unwrap().config.last_reg_backup_path.clone();
        let cst = cstate.lock().unwrap();
        sync_clean_ui(ui, &cst, &last_bkp);
        sync_custom_rules_ui(ui, &app_state);
    }

    // Open backups folder in Explorer unelevated
    {
        let ui_weak = ui.as_weak();
        ui.on_clean_open_backups_clicked(move || {
            let dir = backup_dir();
            let _ = std::fs::create_dir_all(&dir);
            if let Err(e) = open_in_explorer_unelevated(&dir.to_string_lossy(), false) {
                if let Some(ui) = ui_weak.upgrade() {
                    set_clean_toast(&ui, e, 2);
                }
            }
        });
    }

    // Analyze button (with live progress bar + Cancel + Activity Console!)
    {
        let ui_weak = ui.as_weak();
        let cstate_cb = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        let h_cb = Arc::clone(&hub);
        ui.on_clean_analyze_clicked(move || {
            let cancel = h_cb.new_cancel_token();
            let (excls, incs, enabled_rules) = {
                let app = app_cb.lock().unwrap();
                let st = cstate_cb.lock().unwrap();
                (
                    app.config.clean_exclusions.clone(),
                    app.config.clean_custom_includes.clone(),
                    st.enabled_reg_rules.iter().copied().collect::<Vec<_>>(),
                )
            };

            if let Some(ui) = ui_weak.upgrade() {
                ui.set_clean_busy(true);
                ui.global::<CleanProBridge>().set_show_post_report(false);
                set_clean_toast(
                    &ui,
                    "Analizando 28+ categorías de disco, perfiles de navegadores y 11 reglas del Registro...",
                    0,
                );
            }
            h_cb.push_log(&ui_weak, 0, "LIMPIADOR", "Iniciando análisis profundo de 28+ categorías...", "");

            let ui_th = ui_weak.clone();
            let cst_th = Arc::clone(&cstate_cb);
            let app_th = Arc::clone(&app_cb);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let ui_p = ui_th.clone();
                let h_p = Arc::clone(&h_th);
                let targets =
                    scan_junk_targets_with_progress(60, &excls, &incs, &cancel, move |ev| {
                        h_p.set_busy(
                            &ui_p,
                            true,
                            ev.progress,
                            format!("Analizando: {}", ev.category),
                            ev.current_path,
                            format!("{} arch. · {}", ev.files_so_far, format_bytes(ev.bytes_so_far)),
                            true,
                        );
                    });

                h_th.set_busy(
                    &ui_th,
                    true,
                    0.95,
                    "Analizando 11 reglas seguras del Registro...",
                    "HKCU / HKLM",
                    "",
                    false,
                );
                let reg_issues = scan_registry_issues_filtered(&enabled_rules);
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);

                let last_bkp = app_th.lock().unwrap().config.last_reg_backup_path.clone();
                let total_found: u64 = targets.iter().map(|t| t.bytes_reclaimable).sum();
                let total_files: u32 = targets.iter().map(|t| t.file_count).sum();
                let reg_n = reg_issues.len();

                {
                    let mut st = cst_th.lock().unwrap();
                    if !st.analyzed {
                        let mut checked = HashSet::new();
                        for t in &targets {
                            if t.default_checked {
                                checked.insert(t.id.clone());
                            }
                        }
                        st.checked_ids = checked;
                    }
                    if st.selected_preview_id.is_none() {
                        st.selected_preview_id = targets.first().map(|t| t.id.clone());
                    }
                    st.targets = targets;
                    st.reg_issues = reg_issues;
                    st.analyzed = true;
                }

                let msg = format!(
                    "Análisis listo: {} ({} archivos) en disco y {} entradas huérfanas en Registro.",
                    format_bytes(total_found),
                    total_files,
                    reg_n
                );
                h_th.push_log(&ui_th, 1, "LIMPIADOR", msg.clone(), "");

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_clean_busy(false);
                        set_clean_toast(&ui, msg, 0);
                        let st = cst_th.lock().unwrap();
                        sync_clean_ui(&ui, &st, &last_bkp);
                    }
                });
            });
        });
    }

    // Simple mode macro card toggles (kept for backward compatibility)
    {
        let ui_weak = ui.as_weak();
        let cstate_cb = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        ui.on_clean_toggle_macro(move |idx, val| {
            let mut st = cstate_cb.lock().unwrap();
            if (0..4).contains(&idx) {
                st.macro_prefs[idx as usize] = val;
            }
            let ids: Vec<String> = st
                .targets
                .iter()
                .filter(|t| match idx {
                    0 => t.group == JunkGroup::WindowsSystem,
                    1 => t.group == JunkGroup::BrowsersSafeCache,
                    2 => matches!(t.group, JunkGroup::AppCaches | JunkGroup::GpuShaders),
                    3 => t.group == JunkGroup::RecycleBin,
                    _ => false,
                })
                .map(|t| t.id.clone())
                .collect();
            for id in ids {
                if val {
                    st.checked_ids.insert(id);
                } else {
                    st.checked_ids.remove(&id);
                }
            }
            let last_bkp = app_cb.lock().unwrap().config.last_reg_backup_path.clone();
            if let Some(ui) = ui_weak.upgrade() {
                sync_clean_ui(&ui, &st, &last_bkp);
            }
        });
    }

    // Granular per-item toggle
    {
        let ui_weak = ui.as_weak();
        let cstate_cb = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        ui.on_clean_toggle_item(move |id, val| {
            let mut st = cstate_cb.lock().unwrap();
            if val {
                st.checked_ids.insert(id.to_string());
            } else {
                st.checked_ids.remove(id.as_str());
            }
            let last_bkp = app_cb.lock().unwrap().config.last_reg_backup_path.clone();
            if let Some(ui) = ui_weak.upgrade() {
                sync_clean_ui(&ui, &st, &last_bkp);
            }
        });
    }

    // Safe Registry toggle
    {
        let ui_weak = ui.as_weak();
        let cstate_cb = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        ui.on_clean_toggle_reg(move |val| {
            let mut st = cstate_cb.lock().unwrap();
            st.reg_enabled = val;
            let last_bkp = app_cb.lock().unwrap().config.last_reg_backup_path.clone();
            if let Some(ui) = ui_weak.upgrade() {
                sync_clean_ui(&ui, &st, &last_bkp);
            }
        });
    }

    // Execute clean with live progress, Cancel, Post-Clean per-category report, Before/After strip & locked paths!
    {
        let ui_weak = ui.as_weak();
        let cstate_cb = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        let h_cb = Arc::clone(&hub);
        ui.on_clean_run_clicked(move || {
            let (selected_targets, excls, incs, enabled_rules) = {
                let st = cstate_cb.lock().unwrap();
                let app = app_cb.lock().unwrap();
                let sel: Vec<JunkTargetResult> = st
                    .targets
                    .iter()
                    .filter(|t| st.checked_ids.contains(&t.id))
                    .cloned()
                    .collect();
                (
                    sel,
                    app.config.clean_exclusions.clone(),
                    app.config.clean_custom_includes.clone(),
                    st.enabled_reg_rules.iter().copied().collect::<Vec<_>>(),
                )
            };

            if selected_targets.is_empty() {
                if let Some(ui) = ui_weak.upgrade() {
                    set_clean_toast(&ui, "No hay categorías seleccionadas para limpiar.", 1);
                }
                return;
            }

            let before_bytes: u64 = selected_targets.iter().map(|t| t.bytes_reclaimable).sum();
            let cancel = h_cb.new_cancel_token();
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_clean_busy(true);
                set_clean_toast(&ui, "Limpiando categorías seleccionadas...", 0);
            }
            h_cb.push_log(
                &ui_weak,
                0,
                "LIMPIADOR",
                format!(
                    "Limpiando {} categorías ({} estimados)...",
                    selected_targets.len(),
                    format_bytes(before_bytes)
                ),
                "",
            );

            let ui_th = ui_weak.clone();
            let cst_th = Arc::clone(&cstate_cb);
            let app_th = Arc::clone(&app_cb);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let refs: Vec<&JunkTargetResult> = selected_targets.iter().collect();
                let ui_p = ui_th.clone();
                let h_p = Arc::clone(&h_th);
                let det = clean_junk_targets_with_progress(&refs, &excls, &cancel, move |ev| {
                    h_p.set_busy(
                        &ui_p,
                        true,
                        ev.progress,
                        format!("Limpiando: {}", ev.category),
                        ev.current_path,
                        format!(
                            "{} borrados · {} liberados",
                            ev.files_so_far,
                            format_bytes(ev.bytes_so_far)
                        ),
                        true,
                    );
                });
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);

                // Log any locked files into Activity Console with clickable "¿Quién lo bloquea?"!
                for lp in det.all_locked_paths.iter().take(12) {
                    let ps = lp.to_string_lossy().to_string();
                    h_th.push_log(
                        &ui_th,
                        2,
                        "BLOQUEADO",
                        format!("Omitido (en uso): {}", ps),
                        ps,
                    );
                }

                let report_md = det.to_markdown();
                h_th.set_summary(
                    &ui_th,
                    if det.cancelled {
                        "Limpieza cancelada parcialmente"
                    } else {
                        "Limpieza de disco completada"
                    },
                    format!("Objetivo: {}", format_bytes(before_bytes)),
                    format!(
                        "{} archivos borrados · {} omitidos ({:.1}s)",
                        det.total_files_deleted,
                        det.total_files_skipped,
                        det.elapsed_ms as f64 / 1000.0
                    ),
                    format!("+{} liberados", format_bytes(det.total_bytes_freed)),
                    report_md,
                );

                let post_rows: Vec<CleanCategoryReportRow> = det
                    .categories
                    .iter()
                    .map(|c| CleanCategoryReportRow {
                        category_label: SharedString::from(c.category_label.as_str()),
                        freed_text: SharedString::from(format_bytes(c.bytes_freed)),
                        deleted_count: c.files_deleted as i32,
                        skipped_count: c.files_skipped as i32,
                        first_locked_path: SharedString::from(
                            c.locked_paths
                                .first()
                                .map(|p| p.to_string_lossy().to_string())
                                .unwrap_or_default(),
                        ),
                    })
                    .collect();

                let msg = format!(
                    "Limpieza terminada: {} liberados ({} borrados, {} omitidos en uso).",
                    format_bytes(det.total_bytes_freed),
                    det.total_files_deleted,
                    det.total_files_skipped
                );
                h_th.push_log(&ui_th, 1, "LIMPIADOR", msg.clone(), "");

                // Rescan silently to refresh remaining sizes
                let never = std::sync::atomic::AtomicBool::new(false);
                let new_targets =
                    scan_junk_targets_with_progress(60, &excls, &incs, &never, |_| {});
                let new_reg = scan_registry_issues_filtered(&enabled_rules);
                let last_bkp = app_th.lock().unwrap().config.last_reg_backup_path.clone();
                {
                    let mut st = cst_th.lock().unwrap();
                    st.targets = new_targets;
                    st.reg_issues = new_reg;
                }

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_clean_busy(false);
                        set_clean_toast(&ui, msg, 0);
                        let g = ui.global::<CleanProBridge>();
                        g.set_post_clean_rows(ModelRc::new(VecModel::from(post_rows)));
                        g.set_show_post_report(true);
                        let st = cst_th.lock().unwrap();
                        sync_clean_ui(&ui, &st, &last_bkp);
                    }
                });
            });
        });
    }

    // 1-Click Registry Undo (.reg import)
    {
        let ui_weak = ui.as_weak();
        let cstate_cb = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        let h_cb = Arc::clone(&hub);
        ui.on_clean_undo_reg_clicked(move || {
            let bkp = app_cb.lock().unwrap().config.last_reg_backup_path.clone();
            if bkp.is_empty() {
                return;
            }
            run_restore_backup_path(
                ui_weak.clone(),
                Arc::clone(&cstate_cb),
                Arc::clone(&app_cb),
                Arc::clone(&h_cb),
                bkp,
            );
        });
    }

    // ===== CleanProBridge v3.0 CALLBACKS =====
    let cp = ui.global::<CleanProBridge>();

    // Click category -> inspect exact files in right-side preview
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        cp.on_select_category_preview(move |id| {
            let mut st = cst.lock().unwrap();
            st.selected_preview_id = Some(id.to_string());
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<CleanProBridge>().set_show_post_report(false);
                sync_preview_panel(&ui, &st);
            }
        });
    }

    // Filter preview files live
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        cp.on_preview_filter_changed(move |q| {
            let mut st = cst.lock().unwrap();
            st.preview_filter = q.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                sync_preview_panel(&ui, &st);
            }
        });
    }

    // Exclude a specific preview file path permanently
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        let h_cb = Arc::clone(&hub);
        cp.on_exclude_preview_path(move |path| {
            let p = path.to_string();
            if p.is_empty() {
                return;
            }
            {
                let mut app = app_cb.lock().unwrap();
                if !app
                    .config
                    .clean_exclusions
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&p))
                {
                    app.config.clean_exclusions.push(p.clone());
                    let _ = app.config.save();
                }
            }
            {
                let excluded_size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                let mut st = cst.lock().unwrap();
                for t in &mut st.targets {
                    let before_len = t.paths.len();
                    t.paths.retain(|x| !x.to_string_lossy().eq_ignore_ascii_case(&p));
                    if t.paths.len() < before_len {
                        t.file_count = t.paths.len() as u32;
                        t.bytes_reclaimable = t.bytes_reclaimable.saturating_sub(excluded_size);
                    }
                }
            }
            h_cb.push_log(&ui_weak, 1, "EXCLUSIÓN", format!("Ruta excluida permanentemente: {}", p), "");
            if let Some(ui) = ui_weak.upgrade() {
                let last_bkp = app_cb.lock().unwrap().config.last_reg_backup_path.clone();
                let st = cst.lock().unwrap();
                sync_clean_ui(&ui, &st, &last_bkp);
                sync_custom_rules_ui(&ui, &app_cb);
            }
        });
    }

    // Quick select group chips
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        cp.on_quick_select_group(move |mode| {
            let mut st = cst.lock().unwrap();
            let mut next = HashSet::new();
            for t in &st.targets {
                let pick = match mode {
                    0 => t.default_checked,
                    1 => t.group == JunkGroup::WindowsSystem && t.default_checked,
                    2 => t.group == JunkGroup::BrowsersSafeCache,
                    3 => matches!(t.group, JunkGroup::AppCaches | JunkGroup::GpuShaders),
                    _ => false,
                };
                if pick {
                    next.insert(t.id.clone());
                }
            }
            st.checked_ids = next;
            let last_bkp = app_cb.lock().unwrap().config.last_reg_backup_path.clone();
            if let Some(ui) = ui_weak.upgrade() {
                sync_clean_ui(&ui, &st, &last_bkp);
            }
        });
    }

    // Toggle one of the 11 Registry rules
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        cp.on_toggle_reg_rule(move |rule_id, enabled| {
            if let Some(&rule) = SafeRegRule::all().iter().find(|r| r.id() == rule_id.as_str()) {
                let mut st = cst.lock().unwrap();
                if enabled {
                    st.enabled_reg_rules.insert(rule);
                } else {
                    st.enabled_reg_rules.remove(&rule);
                }
                if let Some(ui) = ui_weak.upgrade() {
                    sync_reg_rules_and_backups(&ui, &st);
                }
            }
        });
    }

    // Scan Registry ONLY (11 rules)
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        let h_cb = Arc::clone(&hub);
        cp.on_scan_registry_only(move || {
            let rules: Vec<SafeRegRule> = cst
                .lock()
                .unwrap()
                .enabled_reg_rules
                .iter()
                .copied()
                .collect();
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_clean_busy(true);
            }
            let ui_th = ui_weak.clone();
            let cst_th = Arc::clone(&cst);
            let app_th = Arc::clone(&app_cb);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let issues = scan_registry_issues_filtered(&rules);
                let n = issues.len();
                cst_th.lock().unwrap().reg_issues = issues;
                let last_bkp = app_th.lock().unwrap().config.last_reg_backup_path.clone();
                h_th.push_log(&ui_th, 1, "REGISTRO", format!("Escaneo Registro (11 reglas): {} huérfanos.", n), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_clean_busy(false);
                        let st = cst_th.lock().unwrap();
                        sync_clean_ui(&ui, &st, &last_bkp);
                    }
                });
            });
        });
    }

    // Clean Registry ONLY (with mandatory UTF-16LE .reg backup!)
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        let h_cb = Arc::clone(&hub);
        cp.on_clean_registry_only(move || {
            let (issues, rules) = {
                let st = cst.lock().unwrap();
                (
                    st.reg_issues.clone(),
                    st.enabled_reg_rules.iter().copied().collect::<Vec<_>>(),
                )
            };
            if issues.is_empty() {
                return;
            }
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_clean_busy(true);
            }
            let ui_th = ui_weak.clone();
            let cst_th = Arc::clone(&cst);
            let app_th = Arc::clone(&app_cb);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let rep = clean_registry_issues(&issues, &backup_dir());
                if !rep.backup_path.is_empty() && rep.removed_count > 0 {
                    let mut app = app_th.lock().unwrap();
                    app.config.last_reg_backup_path = rep.backup_path.clone();
                    let _ = app.config.save();
                }
                let new_reg = scan_registry_issues_filtered(&rules);
                cst_th.lock().unwrap().reg_issues = new_reg;
                let last_bkp = app_th.lock().unwrap().config.last_reg_backup_path.clone();
                let (msg, lvl) = if let Some(err) = rep.error {
                    (format!("Error Registro: {}", err), 2)
                } else {
                    (
                        format!(
                            "Registro limpiado: {} huérfanos eliminados (backup .reg guardado).",
                            rep.removed_count
                        ),
                        0,
                    )
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "REGISTRO", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_clean_busy(false);
                        set_clean_toast(&ui, msg, lvl);
                        let st = cst_th.lock().unwrap();
                        sync_clean_ui(&ui, &st, &last_bkp);
                    }
                });
            });
        });
    }

    // Restore specific .reg backup from history
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        let app_cb = Arc::clone(&app_state);
        let h_cb = Arc::clone(&hub);
        cp.on_restore_specific_backup(move |path| {
            run_restore_backup_path(
                ui_weak.clone(),
                Arc::clone(&cst),
                Arc::clone(&app_cb),
                Arc::clone(&h_cb),
                path.to_string(),
            );
        });
    }

    // Delete specific .reg backup file
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        let h_cb = Arc::clone(&hub);
        cp.on_delete_specific_backup(move |path| {
            let p = path.to_string();
            match delete_registry_backup(Path::new(&p)) {
                Ok(()) => h_cb.push_log(&ui_weak, 0, "REGISTRO", format!("Backup eliminado: {}", p), ""),
                Err(e) => h_cb.push_log(&ui_weak, 3, "REGISTRO", e, ""),
            }
            if let Some(ui) = ui_weak.upgrade() {
                let st = cst.lock().unwrap();
                sync_reg_rules_and_backups(&ui, &st);
            }
        });
    }

    // Add Exclusion Folder (folder picker in worker thread!)
    {
        let ui_weak = ui.as_weak();
        let app_cb = Arc::clone(&app_state);
        let h_cb = Arc::clone(&hub);
        cp.on_add_exclusion_folder(move || {
            let ui_th = ui_weak.clone();
            let app_th = Arc::clone(&app_cb);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let Some(folder) = pick_backup_folder() else {
                    return;
                };
                let p = folder.to_string_lossy().to_string();
                {
                    let mut app = app_th.lock().unwrap();
                    if !app
                        .config
                        .clean_exclusions
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&p))
                    {
                        app.config.clean_exclusions.push(p.clone());
                        let _ = app.config.save();
                    }
                }
                h_th.push_log(&ui_th, 1, "EXCLUSIÓN", format!("Carpeta excluida: {}", p), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        sync_custom_rules_ui(&ui, &app_th);
                        ui.global::<CleanProBridge>()
                            .set_extra_toast(SharedString::from(format!("Excluida: {}", p)));
                    }
                });
            });
        });
    }

    // Remove Exclusion
    {
        let ui_weak = ui.as_weak();
        let app_cb = Arc::clone(&app_state);
        cp.on_remove_exclusion(move |path| {
            let p = path.to_string();
            {
                let mut app = app_cb.lock().unwrap();
                app.config
                    .clean_exclusions
                    .retain(|e| !e.eq_ignore_ascii_case(&p));
                let _ = app.config.save();
            }
            if let Some(ui) = ui_weak.upgrade() {
                sync_custom_rules_ui(&ui, &app_cb);
            }
        });
    }

    // Add Custom Include Folder (validates safety!)
    {
        let ui_weak = ui.as_weak();
        let app_cb = Arc::clone(&app_state);
        let h_cb = Arc::clone(&hub);
        cp.on_add_include_folder(move |pattern| {
            let pat = pattern.to_string();
            let ui_th = ui_weak.clone();
            let app_th = Arc::clone(&app_cb);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let Some(folder) = pick_backup_folder() else {
                    return;
                };
                if let Err(err) = is_safe_custom_include(&folder) {
                    h_th.push_log(&ui_th, 3, "INCLUSIÓN", err.clone(), "");
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_th.upgrade() {
                            ui.global::<CleanProBridge>()
                                .set_extra_toast(SharedString::from(err));
                        }
                    });
                    return;
                }
                let p = folder.to_string_lossy().to_string();
                {
                    let mut app = app_th.lock().unwrap();
                    app.config.clean_custom_includes.push(CustomCleanInclude {
                        path: p.clone(),
                        pattern: if pat.trim().is_empty() { "*".into() } else { pat },
                        recursive: true,
                    });
                    let _ = app.config.save();
                }
                h_th.push_log(&ui_th, 1, "INCLUSIÓN", format!("Carpeta incluida añadida: {}", p), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        sync_custom_rules_ui(&ui, &app_th);
                        ui.global::<CleanProBridge>().set_extra_toast(SharedString::from(format!(
                            "Carpeta añadida: {} (pulsa Analizar Todo para incluirla).",
                            p
                        )));
                    }
                });
            });
        });
    }

    // Remove Custom Include
    {
        let ui_weak = ui.as_weak();
        let app_cb = Arc::clone(&app_state);
        cp.on_remove_include(move |path| {
            let p = path.to_string();
            {
                let mut app = app_cb.lock().unwrap();
                app.config
                    .clean_custom_includes
                    .retain(|i| !i.path.eq_ignore_ascii_case(&p));
                let _ = app.config.save();
            }
            if let Some(ui) = ui_weak.upgrade() {
                sync_custom_rules_ui(&ui, &app_cb);
            }
        });
    }

    // Scan Broken Shortcuts (.lnk) via COM IShellLinkW
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        let h_cb = Arc::clone(&hub);
        cp.on_scan_broken_shortcuts(move || {
            let ui_th = ui_weak.clone();
            let cst_th = Arc::clone(&cst);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let broken = scan_broken_shortcuts();
                let n = broken.len();
                let rows: Vec<BrokenShortcutRow> = broken
                    .iter()
                    .map(|b| BrokenShortcutRow {
                        lnk_path: SharedString::from(b.lnk_path.to_string_lossy().to_string()),
                        display_name: SharedString::from(b.display_name.as_str()),
                        missing_target: SharedString::from(b.missing_target.as_str()),
                        location_label: SharedString::from(b.location_label.as_str()),
                    })
                    .collect();
                cst_th.lock().unwrap().broken_shortcuts = broken;
                let msg = format!("Escaneo .lnk: {} acceso(s) directo(s) roto(s) detectado(s).", n);
                h_th.push_log(&ui_th, 1, "ACCESOS .LNK", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<CleanProBridge>();
                        g.set_broken_lnk_rows(ModelRc::new(VecModel::from(rows)));
                        g.set_extra_toast(SharedString::from(msg));
                    }
                });
            });
        });
    }

    // Clean Broken Shortcuts to Recycle Bin
    {
        let ui_weak = ui.as_weak();
        let cst = Arc::clone(&cstate);
        let h_cb = Arc::clone(&hub);
        cp.on_clean_broken_shortcuts(move || {
            let list = std::mem::take(&mut cst.lock().unwrap().broken_shortcuts);
            if list.is_empty() {
                return;
            }
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let mut ok = 0usize;
                for item in &list {
                    if move_to_recycle_bin(&item.lnk_path).is_ok() {
                        ok += 1;
                    }
                }
                let msg = format!("{} acceso(s) directo(s) roto(s) enviados a la Papelera.", ok);
                h_th.push_log(&ui_th, 1, "ACCESOS .LNK", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<CleanProBridge>();
                        g.set_broken_lnk_rows(ModelRc::new(VecModel::<BrokenShortcutRow>::default()));
                        g.set_extra_toast(SharedString::from(msg));
                    }
                });
            });
        });
    }
}

fn run_restore_backup_path(
    ui_weak: slint::Weak<MainWindow>,
    cst: Arc<Mutex<CleanState>>,
    app_cb: Arc<Mutex<AppState>>,
    hub: Arc<FeedbackHub>,
    bkp: String,
) {
    if let Some(ui) = ui_weak.upgrade() {
        ui.set_clean_busy(true);
        set_clean_toast(&ui, "Restaurando copia de seguridad .reg del Registro...", 0);
    }
    std::thread::spawn(move || {
        let res = restore_registry_backup(Path::new(&bkp));
        let rules: Vec<SafeRegRule> = cst
            .lock()
            .unwrap()
            .enabled_reg_rules
            .iter()
            .copied()
            .collect();
        let new_reg = scan_registry_issues_filtered(&rules);
        cst.lock().unwrap().reg_issues = new_reg;
        let last_bkp = app_cb.lock().unwrap().config.last_reg_backup_path.clone();
        let (msg, lvl) = match res {
            Ok(()) => (
                "Registro restaurado correctamente desde la copia de seguridad .reg.".to_string(),
                0,
            ),
            Err(e) => (format!("Error al restaurar Registro: {e}"), 2),
        };
        hub.push_log(&ui_weak, if lvl == 0 { 1 } else { 3 }, "REGISTRO", msg.clone(), "");
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_clean_busy(false);
                set_clean_toast(&ui, msg, lvl);
                let st = cst.lock().unwrap();
                sync_clean_ui(&ui, &st, &last_bkp);
            }
        });
    });
}
