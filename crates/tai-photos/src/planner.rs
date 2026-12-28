//! Planificador Dry-Run, Ejecutor Transaccional, Exportación CSV/HTML, Rollback y Limpieza Diferida Post-Copia.
//!
//! Corrige todos los fallos críticos de KachoFotos:
//! - Jamás convierte `COPY` en `MOVE`/`DELETE` al cambiar un Keeper en modo Solo Lectura.
//! - Resuelve colisiones de destino en memoria con `HashSet` + sufijo `_{hash8}` (nunca `_v1`/`_v2`).
//! - Soporta preservación inteligente de carpetas ya nombradas (p.ej. `2024/Viaje Asturias/`).
//! - Verifica espacio libre (`GetDiskFreeSpaceExW`), reintentos ante locks, y verificación tamaño+hash post-copia.
//! - Escapa HTML correctamente al exportar manifiestos.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tai_diskmap::{format_bytes, is_protected_system_path, move_to_recycle_bin};

use crate::engine::{compute_full_hash_blake2b, PhotoScanReport};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhotoWorkMode {
    /// Cleans duplicates inside existing folders (Recycle Bin or atomic same-drive Quarantine).
    InSitu = 0,
    /// Strict Read-Only on sources: copies deduplicated & organized keepers to `dest_dir`.
    ConsolidateCopy = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrgTemplate {
    YearMonth = 0,                 // YYYY/YYYY-MM/
    YearMonthDay = 1,              // YYYY/YYYY-MM/YYYY-MM-DD/
    SmartPreserveNamedFolders = 2, // Preserves meaningful folder names (e.g. YYYY/Viaje_Asturias/); messy ones -> YYYY/YYYY-MM/
    BySourceAndDate = 3,           // Camara|WhatsApp|Capturas/YYYY/YYYY-MM/
}

impl OrgTemplate {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::YearMonthDay,
            2 => Self::SmartPreserveNamedFolders,
            3 => Self::BySourceAndDate,
            _ => Self::YearMonth,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhotoOpKind {
    Keep,
    CopyToMaster,
    RecycleDuplicate,
    QuarantineDuplicate,
}

impl PhotoOpKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Keep => "Conservar",
            Self::CopyToMaster => "Copiar a Destino",
            Self::RecycleDuplicate => "Enviar a Papelera",
            Self::QuarantineDuplicate => "Mover a Cuarentena",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PhotoPlanOptions {
    pub mode: PhotoWorkMode,
    pub dest_dir: Option<PathBuf>,
    pub template: OrgTemplate,
    pub use_quarantine_instead_of_recycle: bool,
    /// When true, exports ALL files (adding `_{hash8}` on collisions) without deleting/skipping any duplicate!
    pub skip_deletion_export_all: bool,
    /// Optional visual similarity groups explicitly approved by user for cleanup (by default visual groups are NOT touched!).
    pub approved_visual_group_ids: HashSet<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoPlanEntry {
    pub item_id: usize,
    pub group_id: Option<usize>,
    pub op: PhotoOpKind,
    pub src_path: PathBuf,
    pub dst_path: Option<PathBuf>,
    pub size_bytes: u64,
    pub short_hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhotoPlan {
    pub mode: Option<PhotoWorkMode>,
    pub entries: Vec<PhotoPlanEntry>,
    pub copy_count: usize,
    pub remove_count: usize,
    pub total_copy_bytes: u64,
    pub total_reclaim_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ExecutionProgress {
    pub done: usize,
    pub total: usize,
    pub bytes_done: u64,
    pub current_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutedTx {
    pub op: PhotoOpKind,
    pub src: String,
    pub dst: Option<String>,
    pub size_bytes: u64,
    pub full_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoSessionRecord {
    pub session_id: String,
    pub timestamp_str: String,
    pub mode_label: String,
    pub is_copy_mode: bool,
    pub dest_dir: String,
    pub succeeded: usize,
    pub failed: usize,
    pub bytes_processed: u64,
    pub originals_cleaned: bool,
    pub rolled_back: bool,
    pub transactions: Vec<ExecutedTx>,
}

#[derive(Debug, Clone, Default)]
pub struct PhotoExecutionReport {
    pub session_id: String,
    pub succeeded: usize,
    pub failed: usize,
    pub bytes_processed: u64,
    pub cancelled: bool,
    pub errors: Vec<String>,
}

const GENERIC_MESSY_FOLDER_NAMES: &[&str] = &[
    "dcim",
    "camera",
    "camara",
    "100apple",
    "101apple",
    "100andro",
    "100media",
    "whatsapp images",
    "whatsapp video",
    "sent",
    "private",
    "downloads",
    "descargas",
    "pictures",
    "imagenes",
    "fotos",
    "photos",
    "screenshots",
    "capturas",
    "nueva carpeta",
    "new folder",
    "backup",
    "misc",
    "varios",
    "temp",
    "sin ordenar",
];

fn is_meaningful_folder_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.len() < 3 {
        return false;
    }
    if GENERIC_MESSY_FOLDER_NAMES.contains(&low.as_str()) {
        return false;
    }
    // Reject pure numeric/date-only folders like "2024", "2024-05", "100MSDCF"
    if low.chars().all(|c| c.is_ascii_digit() || c == '-' || c == '_') {
        return false;
    }
    if low.starts_with("10") && low.len() <= 9 && low.chars().take(3).all(|c| c.is_ascii_digit()) {
        return false;
    }
    true
}

fn build_target_rel_folder(
    date_opt: Option<&str>,
    parent_dir: &str,
    source_folder: &str,
    template: OrgTemplate,
) -> PathBuf {
    let (year, ym, ymd) = match date_opt {
        Some(d) if d.len() >= 10 => (
            d[0..4].to_string(),
            d[0..7].to_string(),
            d[0..10].to_string(),
        ),
        _ => ("Sin_Fecha".into(), "Sin_Fecha".into(), "Sin_Fecha".into()),
    };

    match template {
        OrgTemplate::YearMonth => {
            if year == "Sin_Fecha" {
                PathBuf::from("Sin_Fecha")
            } else {
                PathBuf::from(&year).join(&ym)
            }
        }
        OrgTemplate::YearMonthDay => {
            if year == "Sin_Fecha" {
                PathBuf::from("Sin_Fecha")
            } else {
                PathBuf::from(&year).join(&ym).join(&ymd)
            }
        }
        OrgTemplate::SmartPreserveNamedFolders => {
            let leaf = Path::new(parent_dir)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if is_meaningful_folder_name(leaf) {
                if year == "Sin_Fecha" {
                    PathBuf::from("Carpetas_Conservadas").join(leaf)
                } else {
                    PathBuf::from(&year).join(leaf)
                }
            } else if year == "Sin_Fecha" {
                PathBuf::from("Sin_Fecha")
            } else {
                PathBuf::from(&year).join(&ym)
            }
        }
        OrgTemplate::BySourceAndDate => {
            if year == "Sin_Fecha" {
                PathBuf::from(source_folder).join("Sin_Fecha")
            } else {
                PathBuf::from(source_folder).join(&year).join(&ym)
            }
        }
    }
}

fn quarantine_path_same_drive(src: &Path) -> PathBuf {
    let s = src.to_string_lossy();
    let clean = s.trim_start_matches(r"\\?\");
    let drive_prefix = if clean.len() >= 3 && clean.as_bytes()[1] == b':' {
        &clean[0..3]
    } else {
        "C:\\"
    };
    let rel = clean.get(3..).unwrap_or(clean).trim_start_matches('\\');
    PathBuf::from(drive_prefix)
        .join("_TAI_PhotoQuarantine")
        .join(rel)
}

fn append_hash_suffix(path: &Path, short_hash: &str) -> PathBuf {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let new_name = if ext.is_empty() {
        format!("{}_{}", stem, short_hash)
    } else {
        format!("{}_{}.{}", stem, short_hash, ext)
    };
    path.with_file_name(new_name)
}

/// Builds an in-memory collision-free execution plan (NEVER touches disk!).
pub fn build_execution_plan(report: &PhotoScanReport, opts: &PhotoPlanOptions) -> PhotoPlan {
    // Map item_id -> (group_id, is_duplicate_to_skip_or_remove)
    let mut dup_map: HashMap<usize, (usize, bool)> = HashMap::new();
    for g in &report.groups {
        let active_group = g.is_exact || opts.approved_visual_group_ids.contains(&g.group_id);
        for &mid in &g.member_ids {
            let is_dup = active_group && mid != g.keeper_item_id;
            dup_map.insert(mid, (g.group_id, is_dup));
        }
    }

    let mut plan = PhotoPlan {
        mode: Some(opts.mode),
        ..Default::default()
    };
    let mut planned_dests: HashSet<String> = HashSet::new();

    for it in &report.items {
        let (gid, is_dup) = match dup_map.get(&it.id) {
            Some(&(g, d)) => (Some(g), d),
            None => (None, false),
        };
        let short_hash = it
            .full_hash
            .as_deref()
            .or(it.partial_hash.as_deref())
            .map(|h| h.chars().take(8).collect::<String>())
            .unwrap_or_else(|| format!("{:08x}", it.id ^ (it.size_bytes as usize)));

        match opts.mode {
            PhotoWorkMode::InSitu => {
                if is_dup && !opts.skip_deletion_export_all {
                    let (op, dst) = if opts.use_quarantine_instead_of_recycle {
                        (
                            PhotoOpKind::QuarantineDuplicate,
                            Some(quarantine_path_same_drive(&it.path)),
                        )
                    } else {
                        (PhotoOpKind::RecycleDuplicate, None)
                    };
                    plan.remove_count += 1;
                    plan.total_reclaim_bytes =
                        plan.total_reclaim_bytes.saturating_add(it.size_bytes);
                    plan.entries.push(PhotoPlanEntry {
                        item_id: it.id,
                        group_id: gid,
                        op,
                        src_path: it.path.clone(),
                        dst_path: dst,
                        size_bytes: it.size_bytes,
                        short_hash,
                    });
                }
            }
            PhotoWorkMode::ConsolidateCopy => {
                if is_dup && !opts.skip_deletion_export_all {
                    continue; // Read-Only mode: NEVER touches duplicate in source!
                }
                let Some(ref dest_root) = opts.dest_dir else {
                    continue;
                };
                let rel_dir = build_target_rel_folder(
                    it.meta.date_taken.as_deref(),
                    &it.parent_dir,
                    it.source_kind.folder_name(),
                    opts.template,
                );
                let mut candidate = dest_root.join(rel_dir).join(&it.file_name);
                let mut key = candidate.to_string_lossy().to_ascii_lowercase();
                if planned_dests.contains(&key) || candidate.exists() {
                    candidate = append_hash_suffix(&candidate, &short_hash);
                    key = candidate.to_string_lossy().to_ascii_lowercase();
                    // Ultimate collision guard if two files had identical name + same short_hash
                    if planned_dests.contains(&key) {
                        candidate = append_hash_suffix(&candidate, &format!("{:04x}", it.id & 0xFFFF));
                        key = candidate.to_string_lossy().to_ascii_lowercase();
                    }
                }
                planned_dests.insert(key);
                plan.copy_count += 1;
                plan.total_copy_bytes = plan.total_copy_bytes.saturating_add(it.size_bytes);
                plan.entries.push(PhotoPlanEntry {
                    item_id: it.id,
                    group_id: gid,
                    op: PhotoOpKind::CopyToMaster,
                    src_path: it.path.clone(),
                    dst_path: Some(candidate),
                    size_bytes: it.size_bytes,
                    short_hash,
                });
            }
        }
    }

    plan
}

#[cfg(windows)]
fn available_disk_bytes(path: &Path) -> Option<u64> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let s = path.to_string_lossy();
    let clean = s.trim_start_matches(r"\\?\");
    let root = if clean.len() >= 3 && clean.as_bytes()[1] == b':' {
        format!("{}\\", &clean[0..2])
    } else {
        clean.to_string()
    };
    let w: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
    let mut free_avail = 0u64;
    unsafe {
        if GetDiskFreeSpaceExW(PCWSTR(w.as_ptr()), Some(&mut free_avail), None, None).is_ok() {
            return Some(free_avail);
        }
    }
    None
}

#[cfg(not(windows))]
fn available_disk_bytes(_path: &Path) -> Option<u64> {
    None
}

fn sessions_dir() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base
        .join("TaiSoluciones")
        .join("TAI-Booster")
        .join("photo-sessions");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn save_session_record(rec: &PhotoSessionRecord) {
    let p = sessions_dir().join(format!("{}.json", rec.session_id));
    if let Ok(txt) = serde_json::to_string_pretty(rec) {
        let _ = std::fs::write(p, txt);
    }
}

pub fn list_photo_sessions() -> Vec<PhotoSessionRecord> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(sessions_dir()) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            if let Ok(txt) = std::fs::read_to_string(&p) {
                if let Ok(rec) = serde_json::from_str::<PhotoSessionRecord>(&txt) {
                    out.push(rec);
                }
            }
        }
    }
    out.sort_by(|a, b| b.session_id.cmp(&a.session_id));
    out
}

/// Executes a planned Dry-Run with free-space watchdog, file-lock retries, and persistent session logging!
pub fn execute_photo_plan<F>(
    plan: &PhotoPlan,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<PhotoExecutionReport, String>
where
    F: FnMut(ExecutionProgress),
{
    // Pre-flight disk space check for ConsolidateCopy (+100 MB safety buffer)
    if plan.mode == Some(PhotoWorkMode::ConsolidateCopy) {
        if let Some(first_dst) = plan.entries.first().and_then(|e| e.dst_path.as_ref()) {
            if let Some(avail) = available_disk_bytes(first_dst) {
                let needed = plan.total_copy_bytes.saturating_add(100 * 1024 * 1024);
                if avail < needed {
                    return Err(format!(
                        "Espacio insuficiente en destino: se necesitan {} (+100 MB margen) y solo hay {} libres.",
                        format_bytes(plan.total_copy_bytes),
                        format_bytes(avail)
                    ));
                }
            }
        }
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let session_id = format!("session_{}", ts);
    let mut report = PhotoExecutionReport {
        session_id: session_id.clone(),
        ..Default::default()
    };
    let mut txs: Vec<ExecutedTx> = Vec::new();
    let total = plan.entries.len();

    for (i, entry) in plan.entries.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        on_progress(ExecutionProgress {
            done: i,
            total,
            bytes_done: report.bytes_processed,
            current_path: entry.src_path.to_string_lossy().to_string(),
        });

        let res: Result<Option<String>, String> = match entry.op {
            PhotoOpKind::Keep => Ok(None),
            PhotoOpKind::RecycleDuplicate => {
                if is_protected_system_path(&entry.src_path) {
                    Err("Ruta protegida del sistema".into())
                } else {
                    move_to_recycle_bin(&entry.src_path).map(|()| None)
                }
            }
            PhotoOpKind::QuarantineDuplicate => {
                let Some(ref dst) = entry.dst_path else {
                    continue;
                };
                if let Some(parent) = dst.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                // 3x retry on transient Windows file locks
                let mut ok = Err("Error moviendo a cuarentena".to_string());
                for attempt in 0..3 {
                    match std::fs::rename(&entry.src_path, dst) {
                        Ok(()) => {
                            ok = Ok(None);
                            break;
                        }
                        Err(e) => {
                            ok = Err(format!("Quarantine '{}': {e}", entry.src_path.display()));
                            std::thread::sleep(std::time::Duration::from_millis(120 * (attempt + 1)));
                        }
                    }
                }
                ok
            }
            PhotoOpKind::CopyToMaster => {
                let Some(ref dst) = entry.dst_path else {
                    continue;
                };
                if let Some(parent) = dst.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let mut copied_hash = Err("Error copiando".to_string());
                for attempt in 0..3 {
                    match std::fs::copy(&entry.src_path, dst) {
                        Ok(written) if written == entry.size_bytes => {
                            let h = compute_full_hash_blake2b(dst, cancel);
                            copied_hash = Ok(h);
                            break;
                        }
                        Ok(_) => {
                            let _ = std::fs::remove_file(dst);
                            copied_hash = Err("Tamaño copiado no coincide con original".into());
                        }
                        Err(e) => {
                            copied_hash = Err(format!("Copy '{}': {e}", entry.src_path.display()));
                            std::thread::sleep(std::time::Duration::from_millis(150 * (attempt + 1)));
                        }
                    }
                }
                copied_hash
            }
        };

        match res {
            Ok(verified_hash) => {
                report.succeeded += 1;
                report.bytes_processed = report.bytes_processed.saturating_add(entry.size_bytes);
                txs.push(ExecutedTx {
                    op: entry.op,
                    src: entry.src_path.to_string_lossy().to_string(),
                    dst: entry.dst_path.as_ref().map(|p| p.to_string_lossy().to_string()),
                    size_bytes: entry.size_bytes,
                    full_hash: verified_hash,
                });
            }
            Err(e) => {
                report.failed += 1;
                if report.errors.len() < 40 {
                    report.errors.push(e);
                }
            }
        }
    }

    let is_copy = plan.mode == Some(PhotoWorkMode::ConsolidateCopy);
    let dest_str = plan
        .entries
        .first()
        .and_then(|e| e.dst_path.as_ref())
        .and_then(|p| p.parent())
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let rec = PhotoSessionRecord {
        session_id: session_id.clone(),
        timestamp_str: format!("Sesión #{}", ts % 100_000),
        mode_label: if is_copy {
            "Consolidación (Solo Lectura / Copia)".into()
        } else {
            "Limpieza In-Situ".into()
        },
        is_copy_mode: is_copy,
        dest_dir: dest_str,
        succeeded: report.succeeded,
        failed: report.failed,
        bytes_processed: report.bytes_processed,
        originals_cleaned: false,
        rolled_back: false,
        transactions: txs,
    };
    save_session_record(&rec);

    Ok(report)
}

/// Reverts a completed session (moves quarantined files back to origin, or removes copied destination files).
pub fn rollback_photo_session(session_id: &str) -> Result<String, String> {
    let p = sessions_dir().join(format!("{}.json", session_id));
    let txt = std::fs::read_to_string(&p).map_err(|e| format!("Sesión no encontrada: {e}"))?;
    let mut rec: PhotoSessionRecord = serde_json::from_str(&txt).map_err(|e| e.to_string())?;
    if rec.rolled_back {
        return Err("Esta sesión ya fue revertida anteriormente.".into());
    }

    let mut reverted = 0usize;
    for tx in rec.transactions.iter().rev() {
        match tx.op {
            PhotoOpKind::QuarantineDuplicate => {
                if let Some(ref dst) = tx.dst {
                    if Path::new(dst).exists() && !Path::new(&tx.src).exists() {
                        if let Some(parent) = Path::new(&tx.src).parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        if std::fs::rename(dst, &tx.src).is_ok() {
                            reverted += 1;
                        }
                    }
                }
            }
            PhotoOpKind::CopyToMaster => {
                if let Some(ref dst) = tx.dst {
                    if Path::new(dst).exists() && std::fs::remove_file(dst).is_ok() {
                        reverted += 1;
                    }
                }
            }
            _ => {}
        }
    }
    rec.rolled_back = true;
    save_session_record(&rec);
    Ok(format!(
        "Rollback completado: {} operación(es) revertidas correctamente.",
        reverted
    ))
}

/// Deferred Post-Copy Cleanup: ONLY deletes originals whose destination copy STILL exists, matches exact size,
/// AND matches exact BLAKE2b-256 hash — sending originals safely to Recycle Bin!
pub fn cleanup_verified_originals(
    session_id: &str,
    cancel: &AtomicBool,
) -> Result<(usize, usize, u64), String> {
    let p = sessions_dir().join(format!("{}.json", session_id));
    let txt = std::fs::read_to_string(&p).map_err(|e| format!("Sesión no encontrada: {e}"))?;
    let mut rec: PhotoSessionRecord = serde_json::from_str(&txt).map_err(|e| e.to_string())?;
    if !rec.is_copy_mode {
        return Err("Esta sesión no fue de tipo Copia (Solo Lectura).".into());
    }
    if rec.originals_cleaned {
        return Err("Los originales de esta sesión ya fueron limpiados.".into());
    }

    let mut cleaned = 0usize;
    let mut skipped = 0usize;
    let mut freed = 0u64;

    for tx in &rec.transactions {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if tx.op != PhotoOpKind::CopyToMaster {
            continue;
        }
        let Some(ref dst) = tx.dst else {
            skipped += 1;
            continue;
        };
        let src_p = Path::new(&tx.src);
        let dst_p = Path::new(dst);
        if !src_p.is_file() || !dst_p.is_file() {
            skipped += 1;
            continue;
        }
        // Triple verification: existence + exact size + exact BLAKE2b hash match!
        let Ok(dst_meta) = std::fs::metadata(dst_p) else {
            skipped += 1;
            continue;
        };
        if dst_meta.len() != tx.size_bytes {
            skipped += 1;
            continue;
        }
        let src_h = compute_full_hash_blake2b(src_p, cancel);
        let dst_h = tx
            .full_hash
            .clone()
            .or_else(|| compute_full_hash_blake2b(dst_p, cancel));
        if src_h.is_some() && src_h == dst_h {
            if move_to_recycle_bin(src_p).is_ok() {
                cleaned += 1;
                freed = freed.saturating_add(tx.size_bytes);
            } else {
                skipped += 1;
            }
        } else {
            skipped += 1;
        }
    }

    if !cancel.load(Ordering::Relaxed) {
        rec.originals_cleaned = true;
        save_session_record(&rec);
    }
    Ok((cleaned, skipped, freed))
}

fn escape_csv(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn export_plan_csv(plan: &PhotoPlan, out_path: &Path) -> Result<(), String> {
    let mut out = String::from("Operacion,Origen,Destino,Tamano_Bytes,Hash_Corto\r\n");
    for e in &plan.entries {
        let dst = e
            .dst_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        out.push_str(&format!(
            "{},{},{},{},{}\r\n",
            escape_csv(e.op.label()),
            escape_csv(&e.src_path.to_string_lossy()),
            escape_csv(&dst),
            e.size_bytes,
            escape_csv(&e.short_hash)
        ));
    }
    std::fs::write(out_path, out).map_err(|e| format!("Error exportando CSV: {e}"))
}

pub fn export_plan_html(plan: &PhotoPlan, out_path: &Path) -> Result<(), String> {
    let mut html = String::from(
        "<!DOCTYPE html><html lang=\"es\"><head><meta charset=\"utf-8\"><title>Manifiesto TAI Photos</title>\
        <style>body{background:#0b101d;color:#e2e8f0;font-family:Segoe UI,sans-serif;padding:20px}\
        table{width:100%;border-collapse:collapse;font-size:12px}th,td{border:1px solid #1e293b;padding:6px 8px;text-align:left}\
        th{background:#141e36;color:#93c5fd}</style></head><body><h1>Manifiesto Dry-Run — TAI Booster Fotos Pro (Tai Soluciones)</h1>",
    );
    html.push_str(&format!(
        "<p>Operaciones: <b>{}</b> · Copias: <b>{}</b> ({}) · Duplicados a retirar: <b>{}</b> ({})</p><table><thead><tr><th>Operación</th><th>Origen</th><th>Destino</th><th>Tamaño</th></tr></thead><tbody>",
        plan.entries.len(),
        plan.copy_count,
        format_bytes(plan.total_copy_bytes),
        plan.remove_count,
        format_bytes(plan.total_reclaim_bytes)
    ));
    for e in &plan.entries {
        let dst = e
            .dst_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "—".into());
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(e.op.label()),
            escape_html(&e.src_path.to_string_lossy()),
            escape_html(&dst),
            escape_html(&format_bytes(e.size_bytes))
        ));
    }
    html.push_str("</tbody></table></body></html>");
    std::fs::write(out_path, html).map_err(|e| format!("Error exportando HTML: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_meaningful_folder_names_and_flattens_messy_ones() {
        assert!(is_meaningful_folder_name("Viaje Asturias 2024"));
        assert!(!is_meaningful_folder_name("DCIM"));
        assert!(!is_meaningful_folder_name("100APPLE"));
        assert!(!is_meaningful_folder_name("WhatsApp Images"));
        assert!(!is_meaningful_folder_name("2024-08"));

        let p = build_target_rel_folder(
            Some("2024-08-15 10:00:00"),
            r"D:\Fotos\Viaje Asturias",
            "Camara",
            OrgTemplate::SmartPreserveNamedFolders,
        );
        assert_eq!(p, PathBuf::from("2024").join("Viaje Asturias"));

        let p2 = build_target_rel_folder(
            Some("2024-08-15 10:00:00"),
            r"D:\Fotos\WhatsApp Images",
            "WhatsApp",
            OrgTemplate::SmartPreserveNamedFolders,
        );
        assert_eq!(p2, PathBuf::from("2024").join("2024-08"));
    }

    #[test]
    fn html_export_escapes_special_characters() {
        assert_eq!(
            escape_html("<script>alert('x')</script>"),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"
        );
    }
}
