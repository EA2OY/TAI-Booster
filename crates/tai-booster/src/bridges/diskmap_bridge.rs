use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{
    ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, Timer,
    TimerMode, VecModel,
};
use tai_diag::copy_text_to_clipboard;
use tai_diskmap::{
    analyze_tree_categories, delete_ads_stream, find_duplicates, format_bytes, hit_test,
    is_executable_file, is_path_on_ssd, is_protected_system_path, list_available_drives,
    move_to_recycle_bin, open_in_explorer, open_item_unelevated, open_properties_dialog,
    render_treemap, scan_ads_streams, scan_directory, scan_empty_items, shred_file_1pass,
    top_giant_files, DiskTree, DriveVolumeInfo, DuplicateGroup, DuplicateScanOptions,
    DuplicateScanProgress, EmptyItem, ExtCategory, ScanOptions, ScanProgress, TreemapHitRect,
    TreemapPalette, TreemapRenderOptions,
};
use tai_drivers::pick_backup_folder;

use crate::bridges::feedback_bridge::FeedbackHub;
use crate::{
    AdsRow, CategoryBreakRow, DiskChildRow, DiskCrumbRow, DiskDriveRow, DiskToolsBridge,
    DupItemRow, EmptyItemRow, GiantFileRow, MainWindow,
};

#[derive(Clone)]
enum PendingConfirm {
    Recycle { node_idx: u32, path: String },
    LaunchExe { path: String },
}

struct DiskMapState {
    drives: Vec<DriveVolumeInfo>,
    selected_drive: String,
    skip_mounts: bool,
    cloud_physical: bool,
    palette_by_type: bool,
    show_free_space: bool,
    filter_cat: Option<ExtCategory>,
    search_query: String,
    tree: Option<DiskTree>,
    focus_dir_idx: u32,
    selected_node_idx: Option<u32>,
    hit_rects: Vec<TreemapHitRect>,
    viewport_logical_w: f32,
    viewport_logical_h: f32,
    rendered_phys_w: u32,
    rendered_phys_h: u32,
    cancel_flag: Arc<AtomicBool>,
    pending_confirm: Option<PendingConfirm>,
    // v3.0 DiskTools state
    dup_folder: String,
    dup_groups: Vec<DuplicateGroup>,
    dup_checked_paths: HashSet<String>,
    empty_items: Vec<EmptyItem>,
    tool_target_path: String,
}

fn cat_from_int(v: i32) -> Option<ExtCategory> {
    match v {
        1 => Some(ExtCategory::AiModel),
        2 => Some(ExtCategory::Video),
        3 => Some(ExtCategory::Audio),
        4 => Some(ExtCategory::Image),
        5 => Some(ExtCategory::Archive),
        6 => Some(ExtCategory::Executable),
        7 => Some(ExtCategory::GameData),
        8 => Some(ExtCategory::DocumentCode),
        _ => None,
    }
}

fn set_toast(ui: &MainWindow, msg: impl Into<String>, level: i32) {
    ui.set_disk_toast(SharedString::from(msg.into()));
    ui.set_disk_toast_level(level);
}

#[cfg(windows)]
fn pick_any_file_dialog() -> Option<PathBuf> {
    use windows::core::{w, PCWSTR, PWSTR};
    use windows::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    let mut file_buf = [0u16; 1024];
    let filter: Vec<u16> = "Todos los archivos (*.*)\0*.*\0\0".encode_utf16().collect();
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: w!("Seleccionar archivo para inspeccionar / triturar"),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    let ok = unsafe { GetOpenFileNameW(&mut ofn).as_bool() };
    if ok {
        let len = file_buf.iter().position(|&c| c == 0).unwrap_or(0);
        let s = String::from_utf16_lossy(&file_buf[..len]);
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    None
}

#[cfg(not(windows))]
fn pick_any_file_dialog() -> Option<PathBuf> {
    None
}

fn sync_drives_ui(ui: &MainWindow, dst: &DiskMapState) {
    let rows: Vec<DiskDriveRow> = dst
        .drives
        .iter()
        .map(|d| {
            let ratio = if d.total_bytes > 0 {
                (d.used_bytes as f32 / d.total_bytes as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            DiskDriveRow {
                root_path: SharedString::from(d.root_path.as_str()),
                label: SharedString::from(d.label.as_str()),
                free_text: SharedString::from(format!(
                    "{} libres / {}",
                    format_bytes(d.free_bytes),
                    format_bytes(d.total_bytes)
                )),
                used_ratio: ratio,
                selected: d.root_path.eq_ignore_ascii_case(&dst.selected_drive),
            }
        })
        .collect();
    ui.set_disk_drives(ModelRc::new(VecModel::from(rows)));
    ui.set_disk_selected_drive(SharedString::from(dst.selected_drive.as_str()));
}

fn sync_selection_overlay(ui: &MainWindow, dst: &DiskMapState) {
    let (Some(tree), Some(idx)) = (&dst.tree, dst.selected_node_idx) else {
        ui.set_has_selection(false);
        ui.set_sel_rect_visible(false);
        return;
    };
    let Some(node) = tree.nodes.get(idx as usize) else {
        ui.set_has_selection(false);
        ui.set_sel_rect_visible(false);
        return;
    };

    let full = tree.full_path(idx);
    let name = tree.node_name(idx);
    let size_detail = if node.is_skipped_mount() {
        "Punto de montaje NTFS / enlace omitido".to_string()
    } else if node.is_cloud_placeholder() {
        format!(
            "{} en disco (Nube: {} lógicos — sin descargar)",
            format_bytes(node.physical_size),
            format_bytes(node.logical_size)
        )
    } else if node.is_dir() {
        format!(
            "{} ({} archivos)",
            format_bytes(node.physical_size),
            node.file_count
        )
    } else {
        format_bytes(node.physical_size)
    };

    let can_del = idx != 0
        && !node.is_system_overhead()
        && !node.is_skipped_mount()
        && !is_protected_system_path(Path::new(&full));
    let can_zoom = node.is_dir() && !node.is_skipped_mount() && idx != dst.focus_dir_idx;

    ui.set_has_selection(true);
    ui.set_sel_name(SharedString::from(name));
    ui.set_sel_full_path(SharedString::from(full));
    ui.set_sel_size_detail(SharedString::from(size_detail));
    ui.set_sel_is_dir(node.is_dir());
    ui.set_sel_can_zoom(can_zoom);
    ui.set_sel_can_delete(can_del);

    if dst.rendered_phys_w > 0
        && dst.rendered_phys_h > 0
        && dst.viewport_logical_w > 1.0
        && dst.viewport_logical_h > 1.0
    {
        if let Some(r) = dst.hit_rects.iter().find(|r| r.node_idx == idx) {
            let sx = dst.viewport_logical_w / dst.rendered_phys_w as f32;
            let sy = dst.viewport_logical_h / dst.rendered_phys_h as f32;
            ui.set_sel_rect_visible(true);
            ui.set_sel_rect_x(r.x as f32 * sx);
            ui.set_sel_rect_y(r.y as f32 * sy);
            ui.set_sel_rect_w(r.w as f32 * sx);
            ui.set_sel_rect_h(r.h as f32 * sy);
        } else {
            ui.set_sel_rect_visible(false);
        }
    } else {
        ui.set_sel_rect_visible(false);
    }
}

fn populate_explorer_list(
    ui: &MainWindow,
    explorer_model: &Rc<VecModel<DiskChildRow>>,
    dst: &DiskMapState,
) {
    let Some(tree) = dst.tree.as_ref() else {
        explorer_model.set_vec(Vec::new());
        return;
    };

    let focus = dst.focus_dir_idx;
    let focus_phys = tree
        .nodes
        .get(focus as usize)
        .map(|n| n.physical_size)
        .unwrap_or(1)
        .max(1);

    let use_search = !dst.search_query.trim().is_empty() || dst.filter_cat.is_some();
    let item_ids: Vec<u32> = if use_search {
        tree.search_subtree(focus, &dst.search_query, dst.filter_cat, 400)
    } else {
        tree.children_of(focus).into_iter().take(400).collect()
    };

    let max_child = item_ids
        .first()
        .and_then(|&cid| tree.nodes.get(cid as usize))
        .map(|n| n.physical_size)
        .unwrap_or(1)
        .max(1);

    let rows: Vec<DiskChildRow> = item_ids
        .into_iter()
        .filter_map(|cid| {
            let n = tree.nodes.get(cid as usize)?;
            let pct = (n.physical_size as f64 / focus_phys as f64) * 100.0;
            let size_text = if n.is_skipped_mount() {
                "Omitido".to_string()
            } else if n.is_cloud_placeholder() {
                format!("{} (Nube)", format_bytes(n.physical_size))
            } else {
                format_bytes(n.physical_size)
            };
            Some(DiskChildRow {
                node_idx: cid as i32,
                name: SharedString::from(tree.node_name(cid)),
                size_text: SharedString::from(size_text),
                pct_text: SharedString::from(format!("{:.1}%", pct)),
                size_ratio: (n.physical_size as f32 / max_child as f32).clamp(0.0, 1.0),
                is_dir: n.is_dir(),
                is_cloud: n.is_cloud_placeholder(),
                is_skipped_mount: n.is_skipped_mount(),
                is_system: n.is_system_overhead(),
                selected: dst.selected_node_idx == Some(cid),
            })
        })
        .collect();

    if rows.is_empty() && use_search {
        ui.set_disk_status(SharedString::from("Sin coincidencias para este filtro."));
    }
    explorer_model.set_vec(rows);
}

fn render_treemap_1to1(ui: &MainWindow, dst: &mut DiskMapState) {
    let Some(tree) = dst.tree.as_ref() else {
        ui.set_has_treemap(false);
        return;
    };

    let scale = ui.window().scale_factor().clamp(1.0, 2.5);
    let lw = dst.viewport_logical_w.max(320.0);
    let lh = dst.viewport_logical_h.max(220.0);
    let phys_w = ((lw * scale).round() as u32).clamp(240, 3840);
    let phys_h = ((lh * scale).round() as u32).clamp(160, 2400);

    let palette = if dst.palette_by_type {
        TreemapPalette::ByFileType
    } else {
        TreemapPalette::ByDepth
    };
    let rendered = render_treemap(
        tree,
        dst.focus_dir_idx,
        TreemapRenderOptions {
            width: phys_w,
            height: phys_h,
            scale,
            palette,
            show_free_space: dst.show_free_space,
            filter_category: dst.filter_cat,
        },
    );
    let pix = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
        &rendered.rgba,
        rendered.width,
        rendered.height,
    );
    dst.rendered_phys_w = rendered.width;
    dst.rendered_phys_h = rendered.height;
    dst.hit_rects = rendered.hit_rects;

    ui.set_treemap_image(Image::from_rgba8(pix));
    ui.set_has_treemap(true);
    ui.set_hover_visible(false);
    sync_selection_overlay(ui, dst);
}

fn sync_full_view(
    ui: &MainWindow,
    explorer_model: &Rc<VecModel<DiskChildRow>>,
    dst: &mut DiskMapState,
) {
    let Some(tree) = dst.tree.as_ref() else {
        ui.set_has_treemap(false);
        explorer_model.set_vec(Vec::new());
        ui.set_disk_crumbs(ModelRc::new(VecModel::<DiskCrumbRow>::default()));
        ui.set_disk_can_go_up(false);
        return;
    };

    let focus = dst.focus_dir_idx;
    let crumbs: Vec<DiskCrumbRow> = tree
        .ancestors(focus)
        .into_iter()
        .map(|(nid, label)| DiskCrumbRow {
            node_idx: nid as i32,
            label: SharedString::from(label),
        })
        .collect();
    ui.set_disk_crumbs(ModelRc::new(VecModel::from(crumbs)));
    ui.set_disk_can_go_up(focus != 0);

    let badge = format!(
        "{:.1}s · {} montajes omitidos · {} nube (0 B)",
        tree.scan_duration_ms as f64 / 1000.0,
        tree.skipped_mounts.len(),
        tree.cloud_placeholder_count
    );
    ui.set_disk_stats_badge(SharedString::from(badge));

    populate_explorer_list(ui, explorer_model, dst);
    render_treemap_1to1(ui, dst);
}

fn sync_giant_analytics_ui(ui: &MainWindow, dst: &DiskMapState, min_mb: i32, min_days: i32) {
    let g = ui.global::<DiskToolsBridge>();
    let Some(tree) = dst.tree.as_ref() else {
        g.set_cat_breakdown_rows(ModelRc::new(VecModel::<CategoryBreakRow>::default()));
        g.set_giant_file_rows(ModelRc::new(VecModel::<GiantFileRow>::default()));
        return;
    };

    let cats = analyze_tree_categories(tree, dst.focus_dir_idx);
    let cat_rows: Vec<CategoryBreakRow> = cats
        .into_iter()
        .map(|c| CategoryBreakRow {
            cat_id: c.category as i32,
            label: SharedString::from(c.label),
            size_text: SharedString::from(format_bytes(c.total_bytes)),
            file_count: c.file_count as i32,
            pct_ratio: (c.pct / 100.0).clamp(0.0, 1.0),
            pct_text: SharedString::from(format!("{:.1}%", c.pct)),
        })
        .collect();
    g.set_cat_breakdown_rows(ModelRc::new(VecModel::from(cat_rows)));

    let min_bytes = (min_mb.max(1) as u64) * 1024 * 1024;
    let giants = top_giant_files(
        tree,
        dst.focus_dir_idx,
        min_bytes,
        min_days.max(0) as u32,
        None,
        100,
    );
    let g_rows: Vec<GiantFileRow> = giants
        .into_iter()
        .map(|gf| {
            let can_del = !is_protected_system_path(Path::new(&gf.full_path));
            GiantFileRow {
                node_idx: gf.node_idx as i32,
                name: SharedString::from(gf.name),
                full_path: SharedString::from(gf.full_path),
                size_text: SharedString::from(format_bytes(gf.size_bytes)),
                cat_label: SharedString::from(gf.category.label_es()),
                modified_text: SharedString::from(gf.modified_str),
                can_delete: can_del,
            }
        })
        .collect();
    g.set_giant_file_rows(ModelRc::new(VecModel::from(g_rows)));
}

fn sync_duplicates_ui(ui: &MainWindow, dst: &DiskMapState) {
    let mut rows = Vec::new();
    for (gi, grp) in dst.dup_groups.iter().enumerate() {
        rows.push(DupItemRow {
            group_id: gi as i32,
            is_header: true,
            header_label: SharedString::from(format!(
                "Grupo #{} · {} copias · {} c/u ({} desperdiciados)",
                gi + 1,
                grp.paths.len(),
                format_bytes(grp.file_size),
                format_bytes(grp.wasted_bytes)
            )),
            file_name: SharedString::from(""),
            full_path: SharedString::from(""),
            size_text: SharedString::from(""),
            is_original_protected: false,
            checked: false,
        });
        for (pi, p) in grp.paths.iter().enumerate() {
            let full = p.to_string_lossy().to_string();
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| full.clone());
            let is_orig = pi == 0;
            rows.push(DupItemRow {
                group_id: gi as i32,
                is_header: false,
                header_label: SharedString::from(""),
                file_name: SharedString::from(name),
                full_path: SharedString::from(full.as_str()),
                size_text: SharedString::from(format_bytes(grp.file_size)),
                is_original_protected: is_orig,
                checked: !is_orig && dst.dup_checked_paths.contains(&full),
            });
        }
    }
    ui.global::<DiskToolsBridge>()
        .set_dup_rows(ModelRc::new(VecModel::from(rows)));
}

fn map_mouse_to_pixel(mx: f32, my: f32, mw: f32, mh: f32, pw: u32, ph: u32) -> Option<(u32, u32)> {
    if mw <= 1.0 || mh <= 1.0 || pw == 0 || ph == 0 {
        return None;
    }
    let px = ((mx / mw) * pw as f32).clamp(0.0, (pw - 1) as f32) as u32;
    let py = ((my / mh) * ph as f32).clamp(0.0, (ph - 1) as f32) as u32;
    Some((px, py))
}

pub fn wire_diskmap_bridge(ui: &MainWindow, hub: Arc<FeedbackHub>) {
    let drives = list_available_drives();
    let default_drive = drives
        .first()
        .map(|d| d.root_path.clone())
        .unwrap_or_else(|| "C:\\".to_string());

    let explorer_model = Rc::new(VecModel::<DiskChildRow>::default());
    ui.set_disk_children(ModelRc::from(explorer_model.clone()));

    let dstate = Arc::new(Mutex::new(DiskMapState {
        drives,
        selected_drive: default_drive,
        skip_mounts: true,
        cloud_physical: true,
        palette_by_type: false,
        show_free_space: true,
        filter_cat: None,
        search_query: String::new(),
        tree: None,
        focus_dir_idx: 0,
        selected_node_idx: None,
        hit_rects: Vec::new(),
        viewport_logical_w: 680.0,
        viewport_logical_h: 500.0,
        rendered_phys_w: 0,
        rendered_phys_h: 0,
        cancel_flag: Arc::new(AtomicBool::new(false)),
        pending_confirm: None,
        dup_folder: String::new(),
        dup_groups: Vec::new(),
        dup_checked_paths: HashSet::new(),
        empty_items: Vec::new(),
        tool_target_path: String::new(),
    }));

    let resize_timer = Rc::new(Timer::default());

    {
        let st = dstate.lock().unwrap();
        sync_drives_ui(ui, &st);
    }

    // Dynamic 1:1 HiDPI viewport resize handler
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let timer = Rc::clone(&resize_timer);
        ui.on_disk_viewport_resized(move |lw, lh| {
            if lw < 120.0 || lh < 100.0 {
                return;
            }
            {
                let mut st = ds.lock().unwrap();
                st.viewport_logical_w = lw;
                st.viewport_logical_h = lh;
                if st.tree.is_none() {
                    return;
                }
            }
            let ui_t = ui_weak.clone();
            let ds_t = Arc::clone(&ds);
            timer.start(TimerMode::SingleShot, Duration::from_millis(35), move || {
                if let Some(ui) = ui_t.upgrade() {
                    let mut st = ds_t.lock().unwrap();
                    let scale = ui.window().scale_factor().clamp(1.0, 2.5);
                    let target_w = ((st.viewport_logical_w * scale).round() as u32).clamp(240, 3840);
                    let target_h = ((st.viewport_logical_h * scale).round() as u32).clamp(160, 2400);
                    if target_w != st.rendered_phys_w || target_h != st.rendered_phys_h {
                        render_treemap_1to1(&ui, &mut st);
                    }
                }
            });
        });
    }

    // Refresh drives
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_refresh_drives(move || {
            let fresh = list_available_drives();
            let mut st = ds.lock().unwrap();
            st.drives = fresh;
            if !st
                .drives
                .iter()
                .any(|d| d.root_path.eq_ignore_ascii_case(&st.selected_drive))
            {
                if let Some(first) = st.drives.first() {
                    st.selected_drive = first.root_path.clone();
                }
            }
            if let Some(ui) = ui_weak.upgrade() {
                sync_drives_ui(&ui, &st);
                set_toast(&ui, "Unidades de almacenamiento actualizadas.", 0);
            }
        });
    }

    // Select drive
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_select_drive(move |root| {
            let mut st = ds.lock().unwrap();
            st.selected_drive = root.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                sync_drives_ui(&ui, &st);
            }
        });
    }

    // Options toggled
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_options_changed(move |skip_mnt, cloud_phys, by_type, show_free| {
            let mut st = ds.lock().unwrap();
            let visual_changed = st.palette_by_type != by_type || st.show_free_space != show_free;
            st.skip_mounts = skip_mnt;
            st.cloud_physical = cloud_phys;
            st.palette_by_type = by_type;
            st.show_free_space = show_free;
            if visual_changed && st.tree.is_some() {
                if let Some(ui) = ui_weak.upgrade() {
                    render_treemap_1to1(&ui, &mut st);
                }
            }
        });
    }

    // Interactive category filter pills
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_filter_cat_changed(move |cat_id| {
            let mut st = ds.lock().unwrap();
            st.filter_cat = cat_from_int(cat_id);
            if cat_id != 0 && !st.palette_by_type {
                st.palette_by_type = true;
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_disk_palette_by_type(true);
                }
            }
            if let Some(ui) = ui_weak.upgrade() {
                if st.tree.is_some() {
                    let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                    populate_explorer_list(&ui, &fresh_m, &st);
                    ui.set_disk_children(ModelRc::from(fresh_m));
                    render_treemap_1to1(&ui, &mut st);
                }
            }
        });
    }

    // Instant subtree search in Explorer
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_search_changed(move |q| {
            let mut st = ds.lock().unwrap();
            st.search_query = q.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                populate_explorer_list(&ui, &fresh_m, &st);
                ui.set_disk_children(ModelRc::from(fresh_m));
            }
        });
    }

    // Cancel scan
    {
        let ds = Arc::clone(&dstate);
        ui.on_disk_cancel_clicked(move || {
            ds.lock().unwrap().cancel_flag.store(true, Ordering::Relaxed);
        });
    }

    // Scan drive asynchronously
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        ui.on_disk_scan_clicked(move || {
            let cancel = h_cb.new_cancel_token();
            let (root, opts) = {
                let mut st = ds.lock().unwrap();
                st.cancel_flag = Arc::clone(&cancel);
                (
                    st.selected_drive.clone(),
                    ScanOptions {
                        skip_mount_points: st.skip_mounts,
                        cloud_physical_only: st.cloud_physical,
                    },
                )
            };

            if let Some(ui) = ui_weak.upgrade() {
                ui.set_disk_scanning(true);
                ui.set_has_treemap(false);
                ui.set_ctx_visible(false);
                ui.set_disk_status(SharedString::from(format!("Escaneando {} ...", root)));
                set_toast(&ui, "", 0);
            }
            h_cb.push_log(&ui_weak, 0, "DISCO", format!("Escaneando unidad {}...", root), "");

            let progress = Arc::new(ScanProgress::default());
            let done_flag = Arc::new(AtomicBool::new(false));

            {
                let prog_t = Arc::clone(&progress);
                let done_t = Arc::clone(&done_flag);
                let ui_p = ui_weak.clone();
                let root_p = root.clone();
                let h_p = Arc::clone(&h_cb);
                std::thread::spawn(move || {
                    while !done_t.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(220));
                        if done_t.load(Ordering::Relaxed) {
                            break;
                        }
                        let f = prog_t.files_scanned.load(Ordering::Relaxed);
                        let b = prog_t.bytes_scanned.load(Ordering::Relaxed);
                        let m = prog_t.skipped_mounts.load(Ordering::Relaxed);
                        let counter = format!("{} arch. · {} · {} montajes", f, format_bytes(b), m);
                        h_p.set_busy(&ui_p, true, -1.0, format!("Escaneando disco {}...", root_p), "", counter.clone(), true);
                        let ui_c = ui_p.clone();
                        let msg = format!("Escaneando {} · {}", root_p, counter);
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_c.upgrade() {
                                ui.set_disk_status(SharedString::from(msg));
                            }
                        });
                    }
                });
            }

            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h_cb);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let res = scan_directory(PathBuf::from(&root).as_path(), opts, &cancel, progress);
                done_flag.store(true, Ordering::Relaxed);
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                let was_cancelled = cancel.load(Ordering::Relaxed);
                let _ = tx.send((res, was_cancelled));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.set_disk_scanning(false);
                        if let Ok((res, was_cancelled)) = rx.try_recv() {
                            match res {
                                Ok(tree) => {
                                    let mut st = ds_th.lock().unwrap();
                                    let toast = if was_cancelled {
                                        "Escaneo cancelado (datos parciales).".to_string()
                                    } else {
                                        format!(
                                            "Completado en {:.1}s · {} archivos · {} montajes omitidos · {} nube.",
                                            tree.scan_duration_ms as f64 / 1000.0,
                                            tree.nodes.first().map(|n| n.file_count).unwrap_or(0),
                                            tree.skipped_mounts.len(),
                                            tree.cloud_placeholder_count
                                        )
                                    };
                                    h_th.push_log(&ui_th, if was_cancelled { 2 } else { 1 }, "DISCO", toast.clone(), "");
                                    st.tree = Some(tree);
                                    st.focus_dir_idx = 0;
                                    st.selected_node_idx = None;
                                    set_toast(&ui, toast, if was_cancelled { 1 } else { 0 });
                                    let fresh_model = Rc::new(VecModel::<DiskChildRow>::default());
                                    sync_full_view(&ui, &fresh_model, &mut st);
                                    ui.set_disk_children(ModelRc::from(fresh_model));
                                    let g = ui.global::<DiskToolsBridge>();
                                    sync_giant_analytics_ui(&ui, &st, g.get_giant_min_mb(), g.get_giant_min_days());
                                }
                                Err(e) => {
                                    ui.set_disk_status(SharedString::from(format!("Error: {e}")));
                                    set_toast(&ui, format!("Error escaneando: {e}"), 2);
                                    h_th.push_log(&ui_th, 3, "DISCO", e, "");
                                }
                            }
                        }
                    }
                });
            });
        });
    }

    // Navigate into folder / breadcrumb
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_navigate_to(move |node_idx| {
            let mut st = ds.lock().unwrap();
            let idx = node_idx as u32;
            let is_valid_dir = st
                .tree
                .as_ref()
                .and_then(|t| t.nodes.get(idx as usize))
                .map(|n| n.is_dir() && !n.is_skipped_mount())
                .unwrap_or(false);
            if is_valid_dir {
                st.focus_dir_idx = idx;
                st.selected_node_idx = Some(idx);
                if let Some(ui) = ui_weak.upgrade() {
                    let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                    sync_full_view(&ui, &fresh_m, &mut st);
                    ui.set_disk_children(ModelRc::from(fresh_m));
                }
            }
        });
    }

    // Zoom selected folder
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_zoom_selected(move || {
            let mut st = ds.lock().unwrap();
            let Some(idx) = st.selected_node_idx else {
                return;
            };
            let is_valid = st
                .tree
                .as_ref()
                .and_then(|t| t.nodes.get(idx as usize))
                .map(|n| n.is_dir() && !n.is_skipped_mount())
                .unwrap_or(false);
            if is_valid {
                st.focus_dir_idx = idx;
                if let Some(ui) = ui_weak.upgrade() {
                    let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                    sync_full_view(&ui, &fresh_m, &mut st);
                    ui.set_disk_children(ModelRc::from(fresh_m));
                }
            }
        });
    }

    // Go up one directory
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_go_up_clicked(move || {
            let mut st = ds.lock().unwrap();
            let parent = st
                .tree
                .as_ref()
                .and_then(|t| t.nodes.get(st.focus_dir_idx as usize))
                .map(|n| n.parent)
                .unwrap_or(u32::MAX);
            if parent != u32::MAX {
                st.focus_dir_idx = parent;
                st.selected_node_idx = Some(parent);
                if let Some(ui) = ui_weak.upgrade() {
                    let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                    sync_full_view(&ui, &fresh_m, &mut st);
                    ui.set_disk_children(ModelRc::from(fresh_m));
                }
            }
        });
    }

    // Select node in Explorer list
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_select_node(move |node_idx| {
            let mut st = ds.lock().unwrap();
            let idx = node_idx as u32;
            st.selected_node_idx = Some(idx);
            if let Some(ui) = ui_weak.upgrade() {
                let mrc = ui.get_disk_children();
                if let Some(vm) = mrc.as_any().downcast_ref::<VecModel<DiskChildRow>>() {
                    for i in 0..vm.row_count() {
                        if let Some(mut row) = vm.row_data(i) {
                            let want = row.node_idx as u32 == idx;
                            if row.selected != want {
                                row.selected = want;
                                vm.set_row_data(i, row);
                            }
                        }
                    }
                }
                sync_selection_overlay(&ui, &st);
            }
        });
    }

    // Right-click on Explorer row
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_row_right_click(move |node_idx, rx, ry| {
            let mut st = ds.lock().unwrap();
            let idx = node_idx as u32;
            st.selected_node_idx = Some(idx);
            if let Some(ui) = ui_weak.upgrade() {
                let mrc = ui.get_disk_children();
                if let Some(vm) = mrc.as_any().downcast_ref::<VecModel<DiskChildRow>>() {
                    for i in 0..vm.row_count() {
                        if let Some(mut row) = vm.row_data(i) {
                            let want = row.node_idx as u32 == idx;
                            if row.selected != want {
                                row.selected = want;
                                vm.set_row_data(i, row);
                            }
                        }
                    }
                }
                sync_selection_overlay(&ui, &st);
                ui.set_ctx_x(rx);
                ui.set_ctx_y(ry);
                ui.set_ctx_visible(true);
            }
        });
    }

    // Treemap Hover
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_treemap_hover(move |mx, my, mw, mh| {
            let st = ds.lock().unwrap();
            let Some((px, py)) =
                map_mouse_to_pixel(mx, my, mw, mh, st.rendered_phys_w, st.rendered_phys_h)
            else {
                return;
            };
            let Some(tree) = st.tree.as_ref() else {
                return;
            };
            if let Some(hit) = hit_test(&st.hit_rects, px, py) {
                let sx = mw / st.rendered_phys_w as f32;
                let sy = mh / st.rendered_phys_h as f32;
                let name = tree.node_name(hit.node_idx);
                let focus_phys = tree
                    .nodes
                    .get(st.focus_dir_idx as usize)
                    .map(|n| n.physical_size)
                    .unwrap_or(1)
                    .max(1);
                let sub = if let Some(n) = tree.nodes.get(hit.node_idx as usize) {
                    let pct = (n.physical_size as f64 / focus_phys as f64) * 100.0;
                    if n.is_dir() {
                        format!(
                            "{}  ({:.1}%)  ·  {} archivos  ·  Carpeta",
                            format_bytes(n.physical_size),
                            pct,
                            n.file_count
                        )
                    } else {
                        format!(
                            "{}  ({:.1}%)  ·  {}",
                            format_bytes(n.physical_size),
                            pct,
                            ExtCategory::from_u8(n.ext_cat).label_es()
                        )
                    }
                } else {
                    String::new()
                };
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_hover_visible(true);
                    ui.set_hover_x(hit.x as f32 * sx);
                    ui.set_hover_y(hit.y as f32 * sy);
                    ui.set_hover_w(hit.w as f32 * sx);
                    ui.set_hover_h(hit.h as f32 * sy);
                    ui.set_hover_tip_x(mx + 14.0);
                    ui.set_hover_tip_y(my + 14.0);
                    ui.set_hover_label(SharedString::from(name));
                    ui.set_hover_sublabel(SharedString::from(sub));
                }
            } else if let Some(ui) = ui_weak.upgrade() {
                ui.set_hover_visible(false);
            }
        });
    }

    // Treemap Left Click
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_treemap_click(move |mx, my, mw, mh| {
            let mut st = ds.lock().unwrap();
            let Some((px, py)) =
                map_mouse_to_pixel(mx, my, mw, mh, st.rendered_phys_w, st.rendered_phys_h)
            else {
                return;
            };
            if let Some(hit) = hit_test(&st.hit_rects, px, py) {
                st.selected_node_idx = Some(hit.node_idx);
                if let Some(ui) = ui_weak.upgrade() {
                    if let Some(tree) = st.tree.as_ref() {
                        let mrc = ui.get_disk_children();
                        if let Some(vm) = mrc.as_any().downcast_ref::<VecModel<DiskChildRow>>() {
                            let target = tree
                                .direct_child_containing(st.focus_dir_idx, hit.node_idx)
                                .unwrap_or(hit.node_idx);
                            for i in 0..vm.row_count() {
                                if let Some(mut row) = vm.row_data(i) {
                                    let want = row.node_idx as u32 == target;
                                    if row.selected != want {
                                        row.selected = want;
                                        vm.set_row_data(i, row);
                                    }
                                }
                            }
                        }
                    }
                    sync_selection_overlay(&ui, &st);
                }
            }
        });
    }

    // Treemap Right Click -> select + context menu
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_treemap_right_click(move |mx, my, mw, mh, rx, ry| {
            let mut st = ds.lock().unwrap();
            let Some((px, py)) =
                map_mouse_to_pixel(mx, my, mw, mh, st.rendered_phys_w, st.rendered_phys_h)
            else {
                return;
            };
            if let Some(hit) = hit_test(&st.hit_rects, px, py) {
                st.selected_node_idx = Some(hit.node_idx);
                if let Some(ui) = ui_weak.upgrade() {
                    sync_selection_overlay(&ui, &st);
                    ui.set_ctx_x(rx);
                    ui.set_ctx_y(ry);
                    ui.set_ctx_visible(true);
                }
            }
        });
    }

    // Treemap Double Click -> Zoom
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_treemap_double_click(move |mx, my, mw, mh| {
            let mut st = ds.lock().unwrap();
            let Some((px, py)) =
                map_mouse_to_pixel(mx, my, mw, mh, st.rendered_phys_w, st.rendered_phys_h)
            else {
                return;
            };
            let target_dir = hit_test(&st.hit_rects, px, py).and_then(|hit| {
                let tree = st.tree.as_ref()?;
                let n = tree.nodes.get(hit.node_idx as usize)?;
                if n.is_dir() && !n.is_skipped_mount() {
                    Some(hit.node_idx)
                } else if n.parent != u32::MAX && n.parent != st.focus_dir_idx {
                    Some(n.parent)
                } else {
                    None
                }
            });
            if let Some(dir_idx) = target_dir {
                st.focus_dir_idx = dir_idx;
                st.selected_node_idx = Some(dir_idx);
                if let Some(ui) = ui_weak.upgrade() {
                    let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                    sync_full_view(&ui, &fresh_m, &mut st);
                    ui.set_disk_children(ModelRc::from(fresh_m));
                }
            }
        });
    }

    // Mouse-wheel zoom
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_treemap_scroll(move |mx, my, mw, mh, dy| {
            let mut st = ds.lock().unwrap();
            if dy > 0.5 {
                let Some((px, py)) =
                    map_mouse_to_pixel(mx, my, mw, mh, st.rendered_phys_w, st.rendered_phys_h)
                else {
                    return;
                };
                let step_in = hit_test(&st.hit_rects, px, py).and_then(|hit| {
                    let tree = st.tree.as_ref()?;
                    let direct = tree.direct_child_containing(st.focus_dir_idx, hit.node_idx)?;
                    let n = tree.nodes.get(direct as usize)?;
                    if n.is_dir() && !n.is_skipped_mount() {
                        Some(direct)
                    } else {
                        None
                    }
                });
                if let Some(next_dir) = step_in {
                    st.focus_dir_idx = next_dir;
                    st.selected_node_idx = Some(next_dir);
                    if let Some(ui) = ui_weak.upgrade() {
                        let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                        sync_full_view(&ui, &fresh_m, &mut st);
                        ui.set_disk_children(ModelRc::from(fresh_m));
                    }
                }
            } else if dy < -0.5 {
                let parent = st
                    .tree
                    .as_ref()
                    .and_then(|t| t.nodes.get(st.focus_dir_idx as usize))
                    .map(|n| n.parent)
                    .unwrap_or(u32::MAX);
                if parent != u32::MAX {
                    st.focus_dir_idx = parent;
                    st.selected_node_idx = Some(parent);
                    if let Some(ui) = ui_weak.upgrade() {
                        let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                        sync_full_view(&ui, &fresh_m, &mut st);
                        ui.set_disk_children(ModelRc::from(fresh_m));
                    }
                }
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        ui.on_disk_treemap_leave(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_hover_visible(false);
            }
        });
    }

    // Open / Launch item
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_open_item_clicked(move || {
            let info = {
                let st = ds.lock().unwrap();
                st.selected_node_idx.and_then(|idx| {
                    let tree = st.tree.as_ref()?;
                    let n = tree.nodes.get(idx as usize)?;
                    Some((tree.node_name(idx).to_string(), tree.full_path(idx), n.is_dir()))
                })
            };
            let Some((name, path, is_dir)) = info else {
                return;
            };
            if !is_dir && is_executable_file(Path::new(&path)) {
                ds.lock().unwrap().pending_confirm = Some(PendingConfirm::LaunchExe {
                    path: path.clone(),
                });
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_confirm_is_delete(false);
                    ui.set_confirm_title(SharedString::from("¿Ejecutar archivo binario / script?"));
                    ui.set_confirm_body(SharedString::from(format!(
                        "Vas a ejecutar «{}» sin privilegios de Administrador:\n\n{}",
                        name, path
                    )));
                    ui.set_confirm_visible(true);
                }
                return;
            }
            if let Some(ui) = ui_weak.upgrade() {
                match open_item_unelevated(Path::new(&path)) {
                    Ok(()) => set_toast(&ui, format!("Abierto: {}", name), 0),
                    Err(e) => set_toast(&ui, e, 2),
                }
            }
        });
    }

    // Open in Explorer
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_open_explorer_clicked(move || {
            let path = {
                let st = ds.lock().unwrap();
                st.selected_node_idx
                    .and_then(|idx| st.tree.as_ref().map(|t| t.full_path(idx)))
            };
            if let (Some(p), Some(ui)) = (path, ui_weak.upgrade()) {
                match open_in_explorer(Path::new(&p)) {
                    Ok(()) => set_toast(&ui, "Abierto en el Explorador de Windows.", 0),
                    Err(e) => set_toast(&ui, e, 2),
                }
            }
        });
    }

    // Properties
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_properties_clicked(move || {
            let path = {
                let st = ds.lock().unwrap();
                st.selected_node_idx
                    .and_then(|idx| st.tree.as_ref().map(|t| t.full_path(idx)))
            };
            if let (Some(p), Some(ui)) = (path, ui_weak.upgrade()) {
                if let Err(e) = open_properties_dialog(Path::new(&p)) {
                    set_toast(&ui, e, 2);
                }
            }
        });
    }

    // Copy path
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_copy_path_clicked(move || {
            let path = {
                let st = ds.lock().unwrap();
                st.selected_node_idx
                    .and_then(|idx| st.tree.as_ref().map(|t| t.full_path(idx)))
            };
            if let (Some(p), Some(ui)) = (path, ui_weak.upgrade()) {
                match copy_text_to_clipboard(&p) {
                    Ok(()) => set_toast(&ui, format!("Ruta copiada: {}", p), 0),
                    Err(e) => set_toast(&ui, format!("Error copiando: {e}"), 2),
                }
            }
        });
    }

    // Recycle request
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_recycle_request(move || {
            let info = {
                let st = ds.lock().unwrap();
                st.selected_node_idx.and_then(|idx| {
                    let tree = st.tree.as_ref()?;
                    let n = tree.nodes.get(idx as usize)?;
                    Some((
                        idx,
                        tree.node_name(idx).to_string(),
                        tree.full_path(idx),
                        n.physical_size,
                        n.is_dir(),
                        n.file_count,
                    ))
                })
            };
            let Some((idx, name, path, size, is_dir, fcount)) = info else {
                return;
            };
            ds.lock().unwrap().pending_confirm = Some(PendingConfirm::Recycle {
                node_idx: idx,
                path: path.clone(),
            });
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_confirm_is_delete(true);
                ui.set_confirm_title(SharedString::from(if is_dir {
                    "¿Enviar carpeta a la Papelera de Reciclaje?"
                } else {
                    "¿Enviar archivo a la Papelera de Reciclaje?"
                }));
                let extra = if is_dir {
                    format!("{} ({} archivos)", format_bytes(size), fcount)
                } else {
                    format_bytes(size)
                };
                ui.set_confirm_body(SharedString::from(format!(
                    "Elemento: {} · {}\nRuta: {}\n\nProtegido con FOFX_RECYCLEONDELETE.",
                    name, extra, path
                )));
                ui.set_confirm_visible(true);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        ui.on_disk_confirm_cancel(move || {
            ds.lock().unwrap().pending_confirm = None;
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_confirm_visible(false);
            }
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        ui.on_disk_confirm_accept(move || {
            let action = ds.lock().unwrap().pending_confirm.take();
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_confirm_visible(false);
            }
            match action {
                Some(PendingConfirm::Recycle { node_idx, path }) => {
                    if let Some(ui) = ui_weak.upgrade() {
                        set_toast(&ui, "Enviando a la Papelera de Reciclaje...", 0);
                    }
                    let ui_th = ui_weak.clone();
                    let ds_th = Arc::clone(&ds);
                    let h_th = Arc::clone(&h_cb);
                    std::thread::spawn(move || {
                        let res = move_to_recycle_bin(Path::new(&path));
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_th.upgrade() {
                                match res {
                                    Ok(()) => {
                                        let mut st = ds_th.lock().unwrap();
                                        if let Some(tree) = st.tree.as_mut() {
                                            tree.mark_deleted(node_idx);
                                        }
                                        st.selected_node_idx = None;
                                        set_toast(&ui, format!("Movido a la Papelera: {}", path), 0);
                                        h_th.push_log(&ui_th, 1, "PAPELERA", format!("Movido a Papelera: {}", path), "");
                                        let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                                        sync_full_view(&ui, &fresh_m, &mut st);
                                        ui.set_disk_children(ModelRc::from(fresh_m));
                                    }
                                    Err(e) => {
                                        set_toast(&ui, e.clone(), 2);
                                        h_th.push_log(&ui_th, 2, "BLOQUEADO", e, path);
                                    }
                                }
                            }
                        });
                    });
                }
                Some(PendingConfirm::LaunchExe { path }) => {
                    if let Some(ui) = ui_weak.upgrade() {
                        match open_item_unelevated(Path::new(&path)) {
                            Ok(()) => set_toast(&ui, format!("Ejecutado sin Admin: {}", path), 0),
                            Err(e) => set_toast(&ui, e, 2),
                        }
                    }
                }
                None => {}
            }
        });
    }

    // ===== DiskToolsBridge v3.0 CALLBACKS =====
    let dt = ui.global::<DiskToolsBridge>();

    // Sub-Tab 1: Refresh Top 100 Giant Files & Category Breakdown
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        dt.on_refresh_giant_analytics(move |min_mb, min_days| {
            let st = ds.lock().unwrap();
            if let Some(ui) = ui_weak.upgrade() {
                sync_giant_analytics_ui(&ui, &st, min_mb, min_days);
            }
        });
    }

    // Locate giant file directly inside SpaceMonger Treemap!
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        dt.on_locate_giant_in_treemap(move |node_idx| {
            let mut st = ds.lock().unwrap();
            let idx = node_idx as u32;
            let parent = st
                .tree
                .as_ref()
                .and_then(|t| t.nodes.get(idx as usize))
                .map(|n| n.parent)
                .unwrap_or(0);
            st.focus_dir_idx = if parent == u32::MAX { 0 } else { parent };
            st.selected_node_idx = Some(idx);
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<DiskToolsBridge>().set_sub_tab(0);
                let fresh_m = Rc::new(VecModel::<DiskChildRow>::default());
                sync_full_view(&ui, &fresh_m, &mut st);
                ui.set_disk_children(ModelRc::from(fresh_m));
            }
        });
    }

    // Recycle a giant file asynchronously with O(1) tree node deletion!
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        dt.on_recycle_giant_file(move |node_idx, path| {
            let p = path.to_string();
            let idx = node_idx as u32;
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let res = move_to_recycle_bin(Path::new(&p));
                let _ = slint::invoke_from_event_loop(move || {
                    match res {
                        Ok(()) => {
                            h_th.push_log(&ui_th, 1, "TOP 100", format!("Enviado a Papelera: {}", p), "");
                            let mut st = ds_th.lock().unwrap();
                            if let Some(tree) = st.tree.as_mut() {
                                tree.mark_deleted(idx);
                            }
                            if let Some(ui) = ui_th.upgrade() {
                                let g = ui.global::<DiskToolsBridge>();
                                sync_giant_analytics_ui(&ui, &st, g.get_giant_min_mb(), g.get_giant_min_days());
                            }
                        }
                        Err(e) => h_th.push_log(&ui_th, 2, "BLOQUEADO", e, p),
                    }
                });
            });
        });
    }

    // Sub-Tab 2: Pick folder for Duplicates / Empties
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        dt.on_pick_dup_folder(move || {
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            std::thread::spawn(move || {
                let Some(folder) = pick_backup_folder() else {
                    return;
                };
                let s = folder.to_string_lossy().to_string();
                ds_th.lock().unwrap().dup_folder = s.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        ui.global::<DiskToolsBridge>()
                            .set_dup_folder(SharedString::from(s));
                    }
                });
            });
        });
    }

    // Scan Duplicates (3-phase BLAKE2b in pure Rust + Cancel + live progress)
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        dt.on_scan_duplicates(move |min_mb| {
            let folder = ds.lock().unwrap().dup_folder.clone();
            if folder.is_empty() {
                return;
            }
            let cancel = h_cb.new_cancel_token();
            let progress = Arc::new(DuplicateScanProgress::default());
            let done = Arc::new(AtomicBool::new(false));
            h_cb.push_log(&ui_weak, 0, "DUPLICADOS", format!("Buscando duplicados BLAKE2b en {}...", folder), "");

            {
                let p_t = Arc::clone(&progress);
                let d_t = Arc::clone(&done);
                let ui_p = ui_weak.clone();
                let h_p = Arc::clone(&h_cb);
                std::thread::spawn(move || {
                    while !d_t.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(200));
                        if d_t.load(Ordering::Relaxed) {
                            break;
                        }
                        let w = p_t.files_walked.load(Ordering::Relaxed);
                        let hashed = p_t.candidates_hashed.load(Ordering::Relaxed);
                        let tot = p_t.total_candidates.load(Ordering::Relaxed);
                        let prog = if tot > 0 { hashed as f32 / tot as f32 } else { -1.0 };
                        h_p.set_busy(
                            &ui_p,
                            true,
                            prog,
                            "Buscando duplicados (3 fases BLAKE2b)...",
                            "",
                            format!("{} revisados · {}/{} hashes", w, hashed, tot),
                            true,
                        );
                    }
                });
            }

            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let opts = DuplicateScanOptions {
                    min_size_bytes: (min_mb.max(1) as u64) * 1024 * 1024,
                    skip_system_dirs: true,
                };
                let rep = find_duplicates(Path::new(&folder), opts, &cancel, progress);
                done.store(true, Ordering::Relaxed);
                h_th.set_busy(&ui_th, false, 1.0, "", "", "", false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let msg = format!(
                            "{} grupos · {} archivos duplicados ({} recuperables) en {:.1}s{}.",
                            rep.groups.len(),
                            rep.total_duplicate_files,
                            format_bytes(rep.total_wasted_bytes),
                            rep.elapsed_ms as f64 / 1000.0,
                            if rep.cancelled { " (cancelado)" } else { "" }
                        );
                        h_th.push_log(&ui_th, 1, "DUPLICADOS", msg.clone(), "");
                        let mut checked = HashSet::new();
                        for grp in &rep.groups {
                            // Protect index 0 (original); auto-select duplicates 1..N
                            for p in grp.paths.iter().skip(1) {
                                checked.insert(p.to_string_lossy().to_string());
                            }
                        }
                        let mut st = ds_th.lock().unwrap();
                        st.dup_groups = rep.groups;
                        st.dup_checked_paths = checked;
                        ui.global::<DiskToolsBridge>()
                            .set_dup_summary(SharedString::from(msg));
                        sync_duplicates_ui(&ui, &st);
                    }
                });
            });
        });
    }

    // Toggle duplicate checkbox (never allows checking protected original index 0!)
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        dt.on_toggle_dup_checked(move |path, checked| {
            let mut st = ds.lock().unwrap();
            let p = path.to_string();
            // Double invariant check: never check index 0 of any group!
            let is_orig = st
                .dup_groups
                .iter()
                .any(|g| g.paths.first().map(|x| x.to_string_lossy() == p).unwrap_or(false));
            if is_orig {
                return;
            }
            if checked {
                st.dup_checked_paths.insert(p);
            } else {
                st.dup_checked_paths.remove(&p);
            }
            if let Some(ui) = ui_weak.upgrade() {
                sync_duplicates_ui(&ui, &st);
            }
        });
    }

    // Recycle selected duplicates (enforcing ≥1 original per group invariant!)
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        dt.on_recycle_selected_duplicates(move || {
            let paths: Vec<String> = {
                let st = ds.lock().unwrap();
                let mut out = Vec::new();
                for grp in &st.dup_groups {
                    for p in grp.paths.iter().skip(1) {
                        let ps = p.to_string_lossy().to_string();
                        if st.dup_checked_paths.contains(&ps) {
                            out.push(ps);
                        }
                    }
                }
                out
            };
            if paths.is_empty() {
                return;
            }
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let mut ok = 0usize;
                let mut freed = 0u64;
                for ps in &paths {
                    let sz = std::fs::metadata(ps).map(|m| m.len()).unwrap_or(0);
                    if move_to_recycle_bin(Path::new(ps)).is_ok() {
                        ok += 1;
                        freed = freed.saturating_add(sz);
                    }
                }
                let msg = format!(
                    "{} archivo(s) duplicado(s) enviados a Papelera ({} liberados).",
                    ok,
                    format_bytes(freed)
                );
                h_th.push_log(&ui_th, 1, "DUPLICADOS", msg.clone(), "");
                h_th.set_summary(
                    &ui_th,
                    "Duplicados limpiados (originales intactos)",
                    format!("{} copias seleccionadas", paths.len()),
                    format!("{} movidos a Papelera", ok),
                    format!("+{} liberados", format_bytes(freed)),
                    msg.clone(),
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let mut st = ds_th.lock().unwrap();
                        st.dup_groups.clear();
                        st.dup_checked_paths.clear();
                        let g = ui.global::<DiskToolsBridge>();
                        g.set_dup_summary(SharedString::from(msg));
                        g.set_dup_rows(ModelRc::new(VecModel::<DupItemRow>::default()));
                    }
                });
            });
        });
    }

    // Scan empty files & folders
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        dt.on_scan_empty_items(move || {
            let folder = ds.lock().unwrap().dup_folder.clone();
            if folder.is_empty() {
                return;
            }
            let cancel = h_cb.new_cancel_token();
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let res = scan_empty_items(Path::new(&folder), &cancel);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<DiskToolsBridge>();
                        match res {
                            Ok(mut rep) => {
                                let total_found = rep.items.len();
                                // Guarantee 1:1 parity: only keep items actually displayed in the UI list!
                                rep.items.truncate(400);
                                let msg = if total_found > 400 {
                                    format!(
                                        "Mostrando 400 de {} elementos ({} carpetas vacías · {} archivos 0 B).",
                                        total_found, rep.empty_dirs, rep.zero_byte_files
                                    )
                                } else {
                                    format!(
                                        "{} carpetas vacías · {} archivos de 0 bytes detectados.",
                                        rep.empty_dirs, rep.zero_byte_files
                                    )
                                };
                                h_th.push_log(&ui_th, 1, "VACÍOS", msg.clone(), "");
                                let rows: Vec<EmptyItemRow> = rep
                                    .items
                                    .iter()
                                    .map(|it| EmptyItemRow {
                                        path: SharedString::from(it.path.to_string_lossy().to_string()),
                                        is_dir: it.is_dir,
                                        checked: true,
                                    })
                                    .collect();
                                ds_th.lock().unwrap().empty_items = rep.items;
                                g.set_empty_summary(SharedString::from(msg));
                                g.set_empty_rows(ModelRc::new(VecModel::from(rows)));
                            }
                            Err(e) => {
                                g.set_empty_summary(SharedString::from(e.clone()));
                                h_th.push_log(&ui_th, 3, "VACÍOS", e, "");
                            }
                        }
                    }
                });
            });
        });
    }

    // Recycle empty files & folders
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        dt.on_recycle_empty_items(move || {
            let items = std::mem::take(&mut ds.lock().unwrap().empty_items);
            if items.is_empty() {
                return;
            }
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let mut ok = 0usize;
                for it in &items {
                    if it.is_dir {
                        if std::fs::remove_dir(&it.path).is_ok() {
                            ok += 1;
                        }
                    } else if move_to_recycle_bin(&it.path).is_ok() {
                        ok += 1;
                    }
                }
                let msg = format!("{} elementos vacíos eliminados de forma segura.", ok);
                h_th.push_log(&ui_th, 1, "VACÍOS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<DiskToolsBridge>();
                        g.set_empty_summary(SharedString::from(msg));
                        g.set_empty_rows(ModelRc::new(VecModel::<EmptyItemRow>::default()));
                    }
                });
            });
        });
    }

    // Sub-Tab 3: Pick File / Folder for Locksmith, ADS & Shredder
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        dt.on_pick_tool_file(move || {
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            std::thread::spawn(move || {
                let Some(f) = pick_any_file_dialog() else {
                    return;
                };
                let ssd = is_path_on_ssd(&f).unwrap_or(false);
                let s = f.to_string_lossy().to_string();
                ds_th.lock().unwrap().tool_target_path = s.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<DiskToolsBridge>();
                        g.set_tool_target_path(SharedString::from(s));
                        g.set_shred_is_ssd(ssd);
                        g.set_shred_confirmed(false);
                        g.set_tool_status(SharedString::from(""));
                    }
                });
            });
        });
    }

    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        dt.on_pick_tool_folder(move || {
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            std::thread::spawn(move || {
                let Some(f) = pick_backup_folder() else {
                    return;
                };
                let ssd = is_path_on_ssd(&f).unwrap_or(false);
                let s = f.to_string_lossy().to_string();
                ds_th.lock().unwrap().tool_target_path = s.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<DiskToolsBridge>();
                        g.set_tool_target_path(SharedString::from(s));
                        g.set_shred_is_ssd(ssd);
                        g.set_shred_confirmed(false);
                        g.set_tool_status(SharedString::from(""));
                    }
                });
            });
        });
    }

    // Standalone Locksmith trigger -> opens global LocksmithModal!
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        dt.on_check_file_locks(move || {
            let p = ds.lock().unwrap().tool_target_path.clone();
            if !p.is_empty() {
                h_cb.inspect_locks_for_path(&ui_weak, p);
            }
        });
    }

    // Scan NTFS Alternate Data Streams (ADS)
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        dt.on_scan_ads_on_target(move || {
            let p = ds.lock().unwrap().tool_target_path.clone();
            if p.is_empty() {
                return;
            }
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let streams = scan_ads_streams(Path::new(&p), 2500);
                let n = streams.len();
                let rows: Vec<AdsRow> = streams
                    .into_iter()
                    .map(|a| AdsRow {
                        file_path: SharedString::from(a.file_path),
                        stream_name: SharedString::from(a.stream_name),
                        size_text: SharedString::from(format_bytes(a.size_bytes)),
                        is_zone: a.is_zone_identifier,
                    })
                    .collect();
                let msg = format!("Escaneo ADS NTFS completado: {} stream(s) alternativo(s) hallado(s).", n);
                h_th.push_log(&ui_th, 1, "ADS NTFS", msg.clone(), "");
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<DiskToolsBridge>();
                        g.set_ads_rows(ModelRc::new(VecModel::from(rows)));
                        g.set_tool_status(SharedString::from(msg));
                    }
                });
            });
        });
    }

    // Delete specific ADS stream
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        dt.on_delete_ads_item(move |file_path, stream_name| {
            let fp = file_path.to_string();
            let sn = stream_name.to_string();
            let target_root = ds.lock().unwrap().tool_target_path.clone();
            let ui_th = ui_weak.clone();
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let msg = match delete_ads_stream(&fp, &sn) {
                    Ok(()) => format!("Flujo ADS eliminado: {}{}", fp, sn),
                    Err(e) => e,
                };
                h_th.push_log(&ui_th, 1, "ADS NTFS", msg.clone(), "");
                let fresh = if !target_root.is_empty() {
                    scan_ads_streams(Path::new(&target_root), 2500)
                } else {
                    Vec::new()
                };
                let rows: Vec<AdsRow> = fresh
                    .into_iter()
                    .map(|a| AdsRow {
                        file_path: SharedString::from(a.file_path),
                        stream_name: SharedString::from(a.stream_name),
                        size_text: SharedString::from(format_bytes(a.size_bytes)),
                        is_zone: a.is_zone_identifier,
                    })
                    .collect();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<DiskToolsBridge>();
                        g.set_ads_rows(ModelRc::new(VecModel::from(rows)));
                        g.set_tool_status(SharedString::from(msg));
                    }
                });
            });
        });
    }

    // Secure File Shredder (1-pass BCryptGenRandom + flush + MFT rename)
    {
        let ui_weak = ui.as_weak();
        let ds = Arc::clone(&dstate);
        let h_cb = Arc::clone(&hub);
        dt.on_run_shred_target(move || {
            let p = ds.lock().unwrap().tool_target_path.clone();
            if p.is_empty() {
                return;
            }
            let ui_th = ui_weak.clone();
            let ds_th = Arc::clone(&ds);
            let h_th = Arc::clone(&h_cb);
            std::thread::spawn(move || {
                let res = shred_file_1pass(Path::new(&p));
                let (msg, ok) = match res {
                    Ok(b) => (
                        format!(
                            "Archivo triturado irreversiblemente ({} sobrescritos con BCryptGenRandom).",
                            format_bytes(b)
                        ),
                        true,
                    ),
                    Err(e) => (e, false),
                };
                h_th.push_log(&ui_th, if ok { 1 } else { 3 }, "SHREDDER", msg.clone(), "");
                if ok {
                    ds_th.lock().unwrap().tool_target_path.clear();
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        let g = ui.global::<DiskToolsBridge>();
                        g.set_shred_confirmed(false);
                        g.set_tool_status(SharedString::from(msg));
                        if ok {
                            g.set_tool_target_path(SharedString::from(""));
                        }
                    }
                });
            });
        });
    }
}
