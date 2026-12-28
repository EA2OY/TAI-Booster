use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel};
use tai_core::format_bytes;
use tai_core::uac::open_in_explorer_unelevated;
use tai_diag::copy_text_to_clipboard;
use tai_diskmap::{open_in_explorer, open_item_unelevated};
use tai_drivers::pick_backup_folder;
use tai_photos::{
    build_execution_plan, build_photo_cache_only, cleanup_verified_originals, execute_photo_plan,
    export_plan_csv, export_plan_html, list_photo_sessions, render_thumbnail_rgba,
    rollback_photo_session, scan_and_deduplicate_photos, KeeperRule, MediaKind, MediaSourceKind,
    OrgTemplate, PhotoPlan, PhotoPlanOptions, PhotoScanOptions, PhotoScanProgress, PhotoScanReport,
    PhotoWorkMode,
};

use crate::bridges::feedback_bridge::FeedbackHub;
use crate::{MainWindow, PhotoDupRow, PhotoSessionRow, PhotoSourceDirRow, PhotosBridge};

struct PhotosState {
    source_dirs: Vec<PathBuf>,
    dest_dir: Option<PathBuf>,
    report: Option<PhotoScanReport>,
    plan: PhotoPlan,
    approved_visual_groups: HashSet<usize>,
}

fn set_status(ui: &MainWindow, msg: impl Into<String>, level: i32) {
    let g = ui.global::<PhotosBridge>();
    g.set_status_text(SharedString::from(msg.into()));
    g.set_status_level(level);
}

fn sync_source_dirs_ui(ui: &MainWindow, st: &PhotosState) {
    let rows: Vec<PhotoSourceDirRow> = st
        .source_dirs
        .iter()
        .map(|p| PhotoSourceDirRow {
            path: SharedString::from(p.to_string_lossy().to_string()),
        })
        .collect();
    ui.global::<PhotosBridge>()
        .set_source_dirs(ModelRc::new(VecModel::from(rows)));
}

fn build_plan_opts_from_ui(ui: &MainWindow, st: &PhotosState) -> PhotoPlanOptions {
    let g = ui.global::<PhotosBridge>();
    PhotoPlanOptions {
        mode: if g.get_work_mode() == 1 {
            PhotoWorkMode::ConsolidateCopy
        } else {
            PhotoWorkMode::InSitu
        },
        dest_dir: st.dest_dir.clone(),
        template: OrgTemplate::from_i32(g.get_org_template()),
        use_quarantine_instead_of_recycle: g.get_use_quarantine(),
        skip_deletion_export_all: g.get_skip_deletion_all(),
        approved_visual_group_ids: st.approved_visual_groups.clone(),
    }
}

fn rebuild_plan_and_sync_ui(ui: &MainWindow, st: &mut PhotosState) {
    let g = ui.global::<PhotosBridge>();
    let Some(ref rep) = st.report else {
        g.set_has_scan(false);
        g.set_dup_rows(ModelRc::new(VecModel::<PhotoDupRow>::default()));
        return;
    };

    let plan_opts = build_plan_opts_from_ui(ui, st);
    st.plan = build_execution_plan(rep, &plan_opts);

    g.set_has_scan(true);
    g.set_kpi_total_files(SharedString::from(format!("{}", rep.items.len())));
    g.set_kpi_exact_dupes(SharedString::from(format!("{} grupos", rep.exact_group_count)));
    g.set_kpi_visual_dupes(SharedString::from(format!("{} grupos", rep.visual_group_count)));
    g.set_kpi_reclaimable(SharedString::from(format_bytes(rep.total_wasted_bytes)));

    let plan_txt = match plan_opts.mode {
        PhotoWorkMode::InSitu => format!(
            "Plan In-Situ: {} duplicados a {} ({} recuperables) · {} fechas reparadas · {} aciertos caché.",
            st.plan.remove_count,
            if plan_opts.use_quarantine_instead_of_recycle {
                "Cuarentena mismo disco"
            } else {
                "Papelera de Reciclaje"
            },
            format_bytes(st.plan.total_reclaim_bytes),
            rep.dates_repaired_count,
            rep.cache_hits
        ),
        PhotoWorkMode::ConsolidateCopy => format!(
            "Plan Copia Pura (Solo Lectura origen): {} archivos únicos a copiar ({}) · 0 archivos tocados en origen.",
            st.plan.copy_count,
            format_bytes(st.plan.total_copy_bytes)
        ),
    };
    g.set_plan_summary(SharedString::from(plan_txt));

    // Apply live Dry-Run filters
    let q = g.get_filter_query().to_string().trim().to_ascii_lowercase();
    let fkind = g.get_filter_kind();
    let min_bytes = (g.get_filter_min_mb().max(0) as u64) * 1024 * 1024;

    let mut rows = Vec::new();
    for grp in &rep.groups {
        if fkind == 1 && !grp.is_exact {
            continue;
        }
        if fkind == 2 && grp.is_exact {
            continue;
        }

        let matching_members: Vec<usize> = grp
            .member_ids
            .iter()
            .copied()
            .filter(|&mid| {
                let it = &rep.items[mid];
                if min_bytes > 0 && it.size_bytes < min_bytes {
                    return false;
                }
                if fkind == 3 && it.source_kind != MediaSourceKind::WhatsApp {
                    return false;
                }
                if fkind == 4 && it.source_kind != MediaSourceKind::Screenshot {
                    return false;
                }
                if fkind == 5 && it.media_kind != MediaKind::Video {
                    return false;
                }
                if !q.is_empty()
                    && !it.file_name.to_ascii_lowercase().contains(&q)
                    && !it.parent_dir.to_ascii_lowercase().contains(&q)
                {
                    return false;
                }
                true
            })
            .collect();

        if matching_members.is_empty() {
            continue;
        }

        let vis_approved = st.approved_visual_groups.contains(&grp.group_id);
        rows.push(PhotoDupRow {
            group_id: grp.group_id as i32,
            item_id: -1,
            is_header: true,
            header_label: SharedString::from(format!(
                "{} #{} · {} archivos · {} recuperables",
                if grp.is_exact {
                    "DUPLICADO EXACTO"
                } else {
                    "SIMILAR VISUAL (dHash ≤ 3)"
                },
                grp.group_id + 1,
                grp.member_ids.len(),
                format_bytes(grp.wasted_bytes)
            )),
            is_exact: grp.is_exact,
            is_keeper: false,
            visual_approved: vis_approved,
            file_name: SharedString::from(""),
            full_path: SharedString::from(""),
            size_text: SharedString::from(""),
            date_text: SharedString::from(""),
            source_label: SharedString::from(""),
            meta_summary: SharedString::from(""),
        });

        for &mid in &grp.member_ids {
            let it = &rep.items[mid];
            let date_txt = it
                .meta
                .date_taken
                .as_deref()
                .map(|d| format!("{} ({})", d, it.meta.date_source))
                .unwrap_or_else(|| "Sin fecha".into());
            let res_txt = if it.meta.width > 0 && it.meta.height > 0 {
                format!("{}×{}", it.meta.width, it.meta.height)
            } else {
                "—".into()
            };
            rows.push(PhotoDupRow {
                group_id: grp.group_id as i32,
                item_id: mid as i32,
                is_header: false,
                header_label: SharedString::from(""),
                is_exact: grp.is_exact,
                is_keeper: mid == grp.keeper_item_id,
                visual_approved: vis_approved,
                file_name: SharedString::from(it.file_name.as_str()),
                full_path: SharedString::from(it.path.to_string_lossy().to_string()),
                size_text: SharedString::from(format_bytes(it.size_bytes)),
                date_text: SharedString::from(date_txt),
                source_label: SharedString::from(it.source_kind.label()),
                meta_summary: SharedString::from(res_txt),
            });
            if rows.len() >= 1200 {
                break;
            }
        }
        if rows.len() >= 1200 {
            break;
        }
    }

    g.set_dup_rows(ModelRc::new(VecModel::from(rows)));
}

fn sync_sessions_ui(ui: &MainWindow) {
    let sessions = list_photo_sessions();
    let rows: Vec<PhotoSessionRow> = sessions
        .into_iter()
        .map(|s| PhotoSessionRow {
            session_id: SharedString::from(s.session_id.as_str()),
            title: SharedString::from(format!("{} · {}", s.timestamp_str, s.mode_label)),
            summary: SharedString::from(format!(
                "{} OK · {} errores · {} procesados{}{}",
                s.succeeded,
                s.failed,
                format_bytes(s.bytes_processed),
                if s.rolled_back { " · [REVERTIDA]" } else { "" },
                if s.originals_cleaned {
                    " · [ORIGINALES LIMPIADOS]"
                } else {
                    ""
                }
            )),
            is_copy_mode: s.is_copy_mode,
            can_rollback: !s.rolled_back && s.succeeded > 0,
            can_cleanup_originals: s.is_copy_mode && !s.originals_cleaned && !s.rolled_back && s.succeeded > 0,
        })
        .collect();
    ui.global::<PhotosBridge>()
        .set_session_rows(ModelRc::new(VecModel::from(rows)));
}

fn format_photo_meta_card(it: &tai_photos::PhotoItem) -> String {
    let mut parts = vec![
        format!("Tamaño: {}", format_bytes(it.size_bytes)),
        format!("Origen: {}", it.source_kind.label()),
    ];
    if it.meta.width > 0 && it.meta.height > 0 {
        parts.push(format!("Resolución: {}×{}", it.meta.width, it.meta.height));
    }
    if let Some(ref d) = it.meta.date_taken {
        parts.push(format!("Fecha: {} ({})", d, it.meta.date_source));
    }
    if !it.meta.camera_make.is_empty() || !it.meta.camera_model.is_empty() {
        parts.push(format!(
            "Cámara: {} {}",
            it.meta.camera_make, it.meta.camera_model
        ));
    }
    if it.meta.has_gps {
        parts.push("GPS: Sí".into());
    }
    if !it.meta.tags.is_empty() {
        parts.push(format!("Tags: {}", it.meta.tags.join(", ")));
    }
    parts.push(format!("Ruta: {}", it.path.display()));
    parts.join("\n")
}

pub fn wire_photos_bridge(ui: &MainWindow, hub: Arc<FeedbackHub>) {
    let pstate = Arc::new(Mutex::new(PhotosState {
        source_dirs: Vec::new(),
        dest_dir: None,
        report: None,
        plan: PhotoPlan::default(),
        approved_visual_groups: HashSet::new(),
    }));

    sync_sessions_ui(ui);

    let pb = ui.global::<PhotosBridge>();

    // Add source folder
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        pb.on_add_source_folder(move || {
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            std::thread::spawn(move || {
                let Some(folder) = pick_backup_folder() else {
                    return;
                };
                {
                    let mut guard = st_th.lock().unwrap();
                    if !guard
                        .source_dirs
                        .iter()
                        .any(|p| p.to_string_lossy().eq_ignore_ascii_case(&folder.to_string_lossy()))
                    {
                        guard.source_dirs.push(folder);
                    }
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let guard = st_th.lock().unwrap();
                        sync_source_dirs_ui(&ui, &guard);
                    }
                });
            });
        });
    }

    // Remove source folder
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        pb.on_remove_source_folder(move |path| {
            let p = path.to_string();
            let mut guard = st.lock().unwrap();
            guard
                .source_dirs
                .retain(|x| !x.to_string_lossy().eq_ignore_ascii_case(&p));
            if let Some(ui) = ui_weak.upgrade() {
                sync_source_dirs_ui(&ui, &guard);
            }
        });
    }

    // Clear source folders
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        pb.on_clear_source_folders(move || {
            let mut guard = st.lock().unwrap();
            guard.source_dirs.clear();
            if let Some(ui) = ui_weak.upgrade() {
                sync_source_dirs_ui(&ui, &guard);
            }
        });
    }

    // Pick destination folder
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        pb.on_pick_dest_folder(move || {
            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            std::thread::spawn(move || {
                let Some(folder) = pick_backup_folder() else {
                    return;
                };
                let s = folder.to_string_lossy().to_string();
                st_th.lock().unwrap().dest_dir = Some(folder);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.global::<PhotosBridge>()
                            .set_dest_dir(SharedString::from(s));
                        let mut guard = st_th.lock().unwrap();
                        rebuild_plan_and_sync_ui(&ui, &mut guard);
                    }
                });
            });
        });
    }

    // Pre-generate incremental cache only
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        let h = Arc::clone(&hub);
        pb.on_build_cache_clicked(move || {
            let dirs = st.lock().unwrap().source_dirs.clone();
            if dirs.is_empty() {
                return;
            }
            let cancel = h.new_cancel_token();
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<PhotosBridge>().set_busy(true);
                set_status(&ui, "Generando caché incremental de hashes y metadatos...", 0);
            }
            h.push_log(&ui_weak, 0, "FOTOS", "Pre-generando caché incremental por unidad...", "");
            let prog = Arc::new(PhotoScanProgress::default());
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                h_th.set_busy(&ui_th, true, -1.0, "Generando caché de fotos...", "", "", true);
                let res = build_photo_cache_only(&dirs, &cancel, prog);
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                let (msg, lvl) = match res {
                    Ok((tot, hits)) => (
                        format!("Caché actualizada: {} archivos indexados ({} ya estaban cacheados).", tot, hits),
                        0,
                    ),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "FOTOS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.global::<PhotosBridge>().set_busy(false);
                        set_status(&ui, msg, lvl);
                    }
                });
            });
        });
    }

    // Run full parallel Dry-Run Scan
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        let h = Arc::clone(&hub);
        pb.on_run_scan_clicked(move || {
            let dirs = st.lock().unwrap().source_dirs.clone();
            if dirs.is_empty() {
                return;
            }
            let opts = if let Some(ui) = ui_weak.upgrade() {
                let g = ui.global::<PhotosBridge>();
                g.set_busy(true);
                set_status(&ui, "Escaneando biblioteca con BLAKE2b paralelo y lector EXIF/MP4 nativo...", 0);
                PhotoScanOptions {
                    source_dirs: dirs,
                    keeper_rule: KeeperRule::from_i32(g.get_keeper_rule()),
                    priority_keyword: g.get_priority_keyword().to_string(),
                    enable_visual_similarity: g.get_enable_visual_dhash(),
                    fast_scan_skip_exif_non_dupes: g.get_fast_scan(),
                    use_incremental_cache: g.get_use_cache(),
                }
            } else {
                return;
            };

            let cancel = h.new_cancel_token();
            let progress = Arc::new(PhotoScanProgress::default());
            let done = Arc::new(AtomicBool::new(false));
            h.push_log(&ui_weak, 0, "FOTOS", "Iniciando análisis paralelo de biblioteca multimedia...", "");

            // Live progress ticker
            {
                let p_t = Arc::clone(&progress);
                let d_t = Arc::clone(&done);
                let ui_p = ui_weak.clone();
                let h_p = Arc::clone(&h);
                std::thread::spawn(move || {
                    while !d_t.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(200));
                        if d_t.load(Ordering::Relaxed) {
                            break;
                        }
                        let phase = match p_t.phase_code.load(Ordering::Relaxed) {
                            0 => "Fase 1/4: Recorriendo carpetas...",
                            1 => "Fase 2/4: Hash parcial 64 KB paralelo...",
                            2 => "Fase 3/4: Hash completo BLAKE2b paralelo...",
                            3 => "Fase 3.5/4: Similitud visual dHash (WIC)...",
                            _ => "Fase 4/4: Metadatos EXIF/MP4 y Smart Merge...",
                        };
                        let tot = p_t.files_total.load(Ordering::Relaxed);
                        let bytes = p_t.bytes_processed.load(Ordering::Relaxed);
                        h_p.set_busy(
                            &ui_p,
                            true,
                            -1.0,
                            phase,
                            "",
                            format!("{} archivos · {}", tot, format_bytes(bytes)),
                            true,
                        );
                    }
                });
            }

            let ui_th = ui_weak.clone();
            let st_th = Arc::clone(&st);
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let rep = scan_and_deduplicate_photos(&opts, &cancel, progress);
                done.store(true, Ordering::Relaxed);
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);

                let msg = format!(
                    "Análisis completado en {:.1}s: {} archivos · {} grupos exactos · {} similares · {} recuperables.",
                    rep.elapsed_ms as f64 / 1000.0,
                    rep.items.len(),
                    rep.exact_group_count,
                    rep.visual_group_count,
                    format_bytes(rep.total_wasted_bytes)
                );
                h_th.push_log(&ui_th, 1, "FOTOS", msg.clone(), "");

                {
                    let mut guard = st_th.lock().unwrap();
                    guard.report = Some(rep);
                    guard.approved_visual_groups.clear();
                }

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<PhotosBridge>();
                        g.set_busy(false);
                        g.set_has_preview(false);
                        set_status(&ui, msg, 0);
                        let mut guard = st_th.lock().unwrap();
                        rebuild_plan_and_sync_ui(&ui, &mut guard);
                        g.set_sub_tab(1); // Jump straight to Dry-Run Review tab!
                    }
                });
            });
        });
    }

    // Plan options changed (preserves Read-Only mode strictly!)
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        pb.on_plan_options_changed(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let mut guard = st.lock().unwrap();
                rebuild_plan_and_sync_ui(&ui, &mut guard);
            }
        });
    }

    // Live filter changed
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        pb.on_filter_changed(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let mut guard = st.lock().unwrap();
                rebuild_plan_and_sync_ui(&ui, &mut guard);
            }
        });
    }

    // Side-by-side WIC visual preview (decoded on worker thread, 0 MB VRAM!)
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        pb.on_select_row_preview(move |gid, iid| {
            let pair = {
                let guard = st.lock().unwrap();
                let Some(ref rep) = guard.report else {
                    return;
                };
                let Some(grp) = rep.groups.get(gid as usize) else {
                    return;
                };
                let Some(k_it) = rep.items.get(grp.keeper_item_id) else {
                    return;
                };
                let Some(s_it) = rep.items.get(iid as usize) else {
                    return;
                };
                (
                    k_it.path.clone(),
                    k_it.file_name.clone(),
                    format_photo_meta_card(k_it),
                    s_it.path.clone(),
                    s_it.file_name.clone(),
                    format_photo_meta_card(s_it),
                )
            };
            let ui_th = ui_weak.clone();
            std::thread::spawn(move || {
                let (kp, kt, km, sp, stitle, sm) = pair;
                let k_thumb = render_thumbnail_rgba(&kp, 220);
                let s_thumb = render_thumbnail_rgba(&sp, 220);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<PhotosBridge>();
                        g.set_has_preview(true);
                        g.set_preview_keeper_title(SharedString::from(kt));
                        g.set_preview_keeper_meta(SharedString::from(km));
                        if let Some((w, h, rgba)) = k_thumb {
                            let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&rgba, w, h);
                            g.set_preview_keeper_img(Image::from_rgba8(buf));
                            g.set_preview_keeper_has_img(true);
                        } else {
                            g.set_preview_keeper_has_img(false);
                        }

                        g.set_preview_sel_title(SharedString::from(stitle));
                        g.set_preview_sel_meta(SharedString::from(sm));
                        if let Some((w, h, rgba)) = s_thumb {
                            let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&rgba, w, h);
                            g.set_preview_sel_img(Image::from_rgba8(buf));
                            g.set_preview_sel_has_img(true);
                        } else {
                            g.set_preview_sel_has_img(false);
                        }
                    }
                });
            });
        });
    }

    // Override Keeper manually (rebuilds plan strictly preserving Read-Only mode!)
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        pb.on_set_item_as_keeper(move |gid, iid| {
            if let Some(ui) = ui_weak.upgrade() {
                let mut guard = st.lock().unwrap();
                if let Some(ref mut rep) = guard.report {
                    if let Some(grp) = rep.groups.get_mut(gid as usize) {
                        grp.keeper_item_id = iid as usize;
                    }
                }
                rebuild_plan_and_sync_ui(&ui, &mut guard);
            }
        });
    }

    // Opt-in visual group approval
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        pb.on_toggle_visual_group_approved(move |gid, approved| {
            if let Some(ui) = ui_weak.upgrade() {
                let mut guard = st.lock().unwrap();
                if approved {
                    guard.approved_visual_groups.insert(gid as usize);
                } else {
                    guard.approved_visual_groups.remove(&(gid as usize));
                }
                rebuild_plan_and_sync_ui(&ui, &mut guard);
            }
        });
    }

    // Open photo / folder / copy path (all unelevated!)
    {
        pb.on_open_photo_file(move |p| {
            let _ = open_item_unelevated(Path::new(p.as_str()));
        });
    }
    {
        pb.on_open_photo_folder(move |p| {
            let _ = open_in_explorer(Path::new(p.as_str()));
        });
    }
    {
        pb.on_copy_photo_path(move |p| {
            let _ = copy_text_to_clipboard(p.as_str());
        });
    }

    // Export CSV / HTML manifests to Desktop or Documents
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        let h = Arc::clone(&hub);
        pb.on_export_csv_clicked(move || {
            let plan = st.lock().unwrap().plan.clone();
            let base = std::env::var("USERPROFILE")
                .map(|u| PathBuf::from(u).join("Desktop"))
                .unwrap_or_else(|_| std::env::temp_dir());
            let out = base.join("TAI_Photos_Manifiesto.csv");
            match export_plan_csv(&plan, &out) {
                Ok(()) => {
                    let msg = format!("Manifiesto CSV exportado: {}", out.display());
                    h.push_log(&ui_weak, 1, "FOTOS", msg.clone(), "");
                    if let Some(ui) = ui_weak.upgrade() {
                        set_status(&ui, msg, 0);
                    }
                }
                Err(e) => {
                    if let Some(ui) = ui_weak.upgrade() {
                        set_status(&ui, e, 2);
                    }
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        let h = Arc::clone(&hub);
        pb.on_export_html_clicked(move || {
            let plan = st.lock().unwrap().plan.clone();
            let base = std::env::var("USERPROFILE")
                .map(|u| PathBuf::from(u).join("Desktop"))
                .unwrap_or_else(|_| std::env::temp_dir());
            let out = base.join("TAI_Photos_Manifiesto.html");
            match export_plan_html(&plan, &out) {
                Ok(()) => {
                    let msg = format!("Manifiesto HTML exportado: {}", out.display());
                    h.push_log(&ui_weak, 1, "FOTOS", msg.clone(), "");
                    let _ = open_item_unelevated(&out);
                    if let Some(ui) = ui_weak.upgrade() {
                        set_status(&ui, msg, 0);
                    }
                }
                Err(e) => {
                    if let Some(ui) = ui_weak.upgrade() {
                        set_status(&ui, e, 2);
                    }
                }
            }
        });
    }

    // Execute Plan asynchronously with live progress, Cancel & Session logging!
    {
        let ui_weak = ui.as_weak();
        let st = Arc::clone(&pstate);
        let h = Arc::clone(&hub);
        pb.on_execute_plan_clicked(move || {
            let plan = st.lock().unwrap().plan.clone();
            if plan.entries.is_empty() {
                if let Some(ui) = ui_weak.upgrade() {
                    set_status(&ui, "No hay operaciones pendientes en el plan actual (elige carpeta destino si estás en modo Consolidar).", 1);
                }
                return;
            }
            let cancel = h.new_cancel_token();
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<PhotosBridge>().set_busy(true);
                set_status(&ui, "Ejecutando plan de biblioteca de fotos...", 0);
            }
            h.push_log(&ui_weak, 0, "FOTOS", format!("Ejecutando {} operaciones...", plan.entries.len()), "");

            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let ui_p = ui_th.clone();
                let h_p = Arc::clone(&h_th);
                let res = execute_photo_plan(&plan, &cancel, move |ev| {
                    let ratio = if ev.total > 0 {
                        ev.done as f32 / ev.total as f32
                    } else {
                        0.0
                    };
                    h_p.set_busy(
                        &ui_p,
                        true,
                        ratio,
                        format!("Procesando fotos ({}/{})...", ev.done + 1, ev.total),
                        ev.current_path,
                        format_bytes(ev.bytes_done),
                        true,
                    );
                });
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);

                let (msg, lvl) = match res {
                    Ok(rep) => {
                        let m = format!(
                            "Sesión {} completada: {} OK · {} errores · {} procesados.",
                            rep.session_id,
                            rep.succeeded,
                            rep.failed,
                            format_bytes(rep.bytes_processed)
                        );
                        h_th.set_summary(
                            &ui_th,
                            "Biblioteca de Fotos procesada",
                            format!("{} operaciones planificadas", plan.entries.len()),
                            format!("{} completadas · {} errores", rep.succeeded, rep.failed),
                            format_bytes(rep.bytes_processed),
                            m.clone(),
                        );
                        (m, if rep.failed == 0 { 0 } else { 1 })
                    }
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "FOTOS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.global::<PhotosBridge>().set_busy(false);
                        set_status(&ui, msg, lvl);
                        sync_sessions_ui(&ui);
                    }
                });
            });
        });
    }

    // Sessions history, Rollback & Deferred Verified Original Cleanup
    {
        let ui_weak = ui.as_weak();
        pb.on_refresh_sessions(move || {
            if let Some(ui) = ui_weak.upgrade() {
                sync_sessions_ui(&ui);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        pb.on_rollback_session(move |sid| {
            let id = sid.to_string();
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let (msg, lvl) = match rollback_photo_session(&id) {
                    Ok(m) => (m, 0),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "FOTOS ROLLBACK", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        set_status(&ui, msg, lvl);
                        sync_sessions_ui(&ui);
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let h = Arc::clone(&hub);
        pb.on_cleanup_originals_session(move |sid| {
            let id = sid.to_string();
            let cancel = h.new_cancel_token();
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<PhotosBridge>().set_busy(true);
                set_status(&ui, "Verificando tamaño + hash BLAKE2b en destino antes de enviar originales a Papelera...", 0);
            }
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h);
            std::thread::spawn(move || {
                let res = cleanup_verified_originals(&id, &cancel);
                let (msg, lvl) = match res {
                    Ok((c, sk, freed)) => (
                        format!(
                            "Limpieza diferida completada: {} originales verificados enviados a Papelera ({} liberados, {} omitidos).",
                            c,
                            format_bytes(freed),
                            sk
                        ),
                        0,
                    ),
                    Err(e) => (e, 2),
                };
                h_th.push_log(&ui_th, if lvl == 0 { 1 } else { 3 }, "FOTOS CLEANUP", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.global::<PhotosBridge>().set_busy(false);
                        set_status(&ui, msg, lvl);
                        sync_sessions_ui(&ui);
                    }
                });
            });
        });
    }

    // Open logs/sessions folder in Explorer unelevated
    {
        pb.on_open_logs_folder(move || {
            let base = std::env::var("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|_| std::env::temp_dir())
                .join("TaiSoluciones")
                .join("TAI-Booster");
            let _ = std::fs::create_dir_all(&base);
            let _ = open_in_explorer_unelevated(&base.to_string_lossy(), false);
        });
    }
}
