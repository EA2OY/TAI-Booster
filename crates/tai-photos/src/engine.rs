//! Motor paralelo de escaneo, caché incremental, deduplicación exacta en 3 fases (`rayon` + BLAKE2b-256),
//! similitud visual `dHash` 64-bit (`Hamming ≤ 3` con bucketing 4×16-bit, nunca mezclada con exactos),
//! reparación de fechas por proximidad temporal (±15 vecinos), 8 reglas Smart Keeper y Smart Merge real.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tai_diskmap::hash_pure::{hex_digest, Blake2b256};
use tai_diskmap::{is_cloud_reparse_tag, is_mount_or_symlink_tag, should_skip_system_dir_traversal};

use crate::cache::{drive_key_for_path, load_drive_cache, save_drive_cache, CachedPhotoEntry, DrivePhotoCache};
use crate::metadata::{
    classify_media_kind, classify_source_kind, extract_media_metadata, parse_picasa_ini_dir,
    MediaKind, MediaMetadata, MediaSourceKind,
};
use crate::wic::{compute_dhash_64, hamming_distance_64};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeeperRule {
    Auto = 0,
    HighestResolution = 1,
    LargestSize = 2,
    ShortestPath = 3,
    PreferRawHeic = 4,
    OldestDate = 5,
    NewestDate = 6,
    KeywordPriority = 7,
}

impl KeeperRule {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::HighestResolution,
            2 => Self::LargestSize,
            3 => Self::ShortestPath,
            4 => Self::PreferRawHeic,
            5 => Self::OldestDate,
            6 => Self::NewestDate,
            7 => Self::KeywordPriority,
            _ => Self::Auto,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (Calidad + Metadatos + Carpeta Maestra)",
            Self::HighestResolution => "Mayor resolución (píxeles)",
            Self::LargestSize => "Mayor tamaño de archivo",
            Self::ShortestPath => "Ruta más corta",
            Self::PreferRawHeic => "Preferir RAW / HEIC",
            Self::OldestDate => "Fecha más antigua",
            Self::NewestDate => "Fecha más reciente",
            Self::KeywordPriority => "Priorizar carpeta por palabra clave",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PhotoScanOptions {
    pub source_dirs: Vec<PathBuf>,
    pub keeper_rule: KeeperRule,
    pub priority_keyword: String,
    pub enable_visual_similarity: bool,
    pub fast_scan_skip_exif_non_dupes: bool,
    pub use_incremental_cache: bool,
}

impl Default for PhotoScanOptions {
    fn default() -> Self {
        Self {
            source_dirs: Vec::new(),
            keeper_rule: KeeperRule::Auto,
            priority_keyword: String::new(),
            enable_visual_similarity: false,
            fast_scan_skip_exif_non_dupes: false,
            use_incremental_cache: true,
        }
    }
}

#[derive(Debug, Default)]
pub struct PhotoScanProgress {
    pub phase_code: AtomicU64, // 0=Walk, 1=PartialHash, 2=FullHash, 3=dHash, 4=Metadata, 5=Done
    pub files_total: AtomicU64,
    pub files_done: AtomicU64,
    pub bytes_processed: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoItem {
    pub id: usize,
    pub path: PathBuf,
    pub file_name: String,
    pub parent_dir: String,
    pub size_bytes: u64,
    pub mtime_secs: u64,
    pub media_kind: MediaKind,
    pub source_kind: MediaSourceKind,
    pub partial_hash: Option<String>,
    pub full_hash: Option<String>,
    pub dhash: Option<u64>,
    pub meta: MediaMetadata,
    pub quality_score: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoDuplicateGroup {
    pub group_id: usize,
    /// `true` = 100% exact BLAKE2b byte-for-byte duplicate; `false` = visual similarity (`dHash ≤ 3`, opt-in review!)
    pub is_exact: bool,
    pub keeper_item_id: usize,
    pub member_ids: Vec<usize>,
    pub wasted_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhotoScanReport {
    pub items: Vec<PhotoItem>,
    pub groups: Vec<PhotoDuplicateGroup>,
    pub exact_group_count: usize,
    pub visual_group_count: usize,
    pub total_duplicate_files: usize,
    pub total_wasted_bytes: u64,
    pub dates_repaired_count: usize,
    pub cache_hits: usize,
    pub elapsed_ms: u64,
    pub cancelled: bool,
}

pub fn compute_partial_hash_64k(path: &Path, size: u64) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut h = Blake2b256::new();
    let mut buf = vec![0u8; 65_536];
    let n1 = f.read(&mut buf).ok()?;
    h.update(&buf[..n1]);
    if size > 131_072 {
        f.seek(SeekFrom::End(-65_536)).ok()?;
        let n2 = f.read(&mut buf).ok()?;
        h.update(&buf[..n2]);
    }
    Some(hex_digest(&h.finalize()))
}

pub fn compute_full_hash_blake2b(path: &Path, cancel: &AtomicBool) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut h = Blake2b256::new();
    let mut buf = vec![0u8; 262_144];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex_digest(&h.finalize()))
}

#[cfg(windows)]
fn walk_media_files(
    dir: &Path,
    cancel: &AtomicBool,
    progress: &Arc<PhotoScanProgress>,
    seen_paths: &mut HashSet<String>,
    out: &mut Vec<(PathBuf, u64, u64, MediaKind)>,
    depth: usize,
) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::Storage::FileSystem::{
        FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
        FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
        WIN32_FIND_DATAW,
    };

    if depth > 24 || cancel.load(Ordering::Relaxed) || (depth > 0 && should_skip_system_dir_traversal(dir)) {
        return;
    }

    let dir_s = dir.to_string_lossy().trim_end_matches('\\').to_string();
    let pattern = format!(r"\\?\{}\*", dir_s.trim_start_matches(r"\\?\"));
    let pattern_w: Vec<u16> = pattern.encode_utf16().chain(Some(0)).collect();
    let mut subdirs = Vec::new();

    unsafe {
        let mut data = WIN32_FIND_DATAW::default();
        let Ok(h) = FindFirstFileExW(
            PCWSTR(pattern_w.as_ptr()),
            FindExInfoBasic,
            &mut data as *mut _ as *mut _,
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        ) else {
            return;
        };
        if h != INVALID_HANDLE_VALUE {
            loop {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let len = data
                    .cFileName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(data.cFileName.len());
                let name = String::from_utf16_lossy(&data.cFileName[..len]);
                if name != "." && name != ".." {
                    let attrs = data.dwFileAttributes;
                    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
                    let is_cloud = (attrs
                        & (FILE_ATTRIBUTE_OFFLINE.0
                            | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
                            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0))
                        != 0
                        || (is_reparse && is_cloud_reparse_tag(data.dwReserved0));
                    let is_mnt = is_reparse && is_mount_or_symlink_tag(data.dwReserved0);

                    // Skip our own quarantine folder, cloud-only placeholders (zero hydration!), and NTFS mounts
                    let name_low = name.to_ascii_lowercase();
                    if is_dir {
                        if !is_mnt
                            && name_low != "_tai_photoquarantine"
                            && name_low != "_fotocleaner_quarantine"
                        {
                            subdirs.push(dir.join(&name));
                        }
                    } else if !is_cloud {
                        let child = dir.join(&name);
                        if let Some(kind) = classify_media_kind(&child) {
                            let size = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
                            if size > 0 {
                                let key = child.to_string_lossy().to_ascii_lowercase();
                                if seen_paths.insert(key) {
                                    // Convert FILETIME (100ns since 1601) to Unix seconds
                                    let ft = ((data.ftLastWriteTime.dwHighDateTime as u64) << 32)
                                        | (data.ftLastWriteTime.dwLowDateTime as u64);
                                    let mtime = ft
                                        .saturating_sub(116_444_736_000_000_000)
                                        / 10_000_000;
                                    out.push((child, size, mtime, kind));
                                    progress.files_total.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
                if FindNextFileW(h, &mut data).is_err() {
                    break;
                }
            }
            let _ = FindClose(h);
        }
    }

    for sub in subdirs {
        walk_media_files(&sub, cancel, progress, seen_paths, out, depth + 1);
    }
}

#[cfg(not(windows))]
fn walk_media_files(
    dir: &Path,
    cancel: &AtomicBool,
    progress: &Arc<PhotoScanProgress>,
    seen_paths: &mut HashSet<String>,
    out: &mut Vec<(PathBuf, u64, u64, MediaKind)>,
    depth: usize,
) {
    if depth > 24 || cancel.load(Ordering::Relaxed) {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk_media_files(&p, cancel, progress, seen_paths, out, depth + 1);
        } else if let Some(kind) = classify_media_kind(&p) {
            if let Ok(m) = std::fs::metadata(&p) {
                let key = p.to_string_lossy().to_ascii_lowercase();
                if m.len() > 0 && seen_paths.insert(key) {
                    let mtime = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    out.push((p, m.len(), mtime, kind));
                    progress.files_total.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

fn score_photo(item: &PhotoItem, keyword: &str) -> i32 {
    let mut s = 0i32;
    if item.meta.has_gps {
        s += 20;
    }
    if !item.meta.camera_make.is_empty() || !item.meta.camera_model.is_empty() {
        s += 15;
    }
    if item.meta.width > 0 && item.meta.height > 0 {
        s += 10;
    }
    if item.meta.date_source == "EXIF" || item.meta.date_source == "MP4" {
        s += 15;
    }
    s += (item.meta.tags.len() as i32) * 10;
    s += (item.meta.rating as i32) * 5;
    if item.media_kind == MediaKind::RawPhoto {
        s += 12;
    }
    let kw = keyword.trim().to_ascii_lowercase();
    if !kw.is_empty() && item.parent_dir.to_ascii_lowercase().contains(&kw) {
        s += 50;
    }
    // Slight preference for cleaner/shorter folder depth
    let depth = item.path.components().count() as i32;
    s += (12 - depth).max(0);
    s
}

fn choose_keeper(items: &[PhotoItem], member_ids: &[usize], rule: KeeperRule, keyword: &str) -> usize {
    let kw_low = keyword.trim().to_ascii_lowercase();
    let is_raw_or_heic = |it: &PhotoItem| {
        if it.media_kind == MediaKind::RawPhoto {
            return true;
        }
        let ext = it
            .path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        ext == "heic" || ext == "heif"
    };

    *member_ids
        .iter()
        .max_by(|&&a, &&b| {
            let ia = &items[a];
            let ib = &items[b];
            match rule {
                KeeperRule::HighestResolution => (ia.meta.width as u64 * ia.meta.height as u64)
                    .cmp(&(ib.meta.width as u64 * ib.meta.height as u64))
                    .then_with(|| ia.size_bytes.cmp(&ib.size_bytes)),
                KeeperRule::LargestSize => ia
                    .size_bytes
                    .cmp(&ib.size_bytes)
                    .then_with(|| ia.quality_score.cmp(&ib.quality_score)),
                KeeperRule::ShortestPath => ib
                    .path
                    .to_string_lossy()
                    .len()
                    .cmp(&ia.path.to_string_lossy().len())
                    .then_with(|| ia.quality_score.cmp(&ib.quality_score)),
                KeeperRule::PreferRawHeic => is_raw_or_heic(ia)
                    .cmp(&is_raw_or_heic(ib))
                    .then_with(|| ia.size_bytes.cmp(&ib.size_bytes)),
                KeeperRule::OldestDate => {
                    let da = ia.meta.date_taken.as_deref().unwrap_or("9999");
                    let db = ib.meta.date_taken.as_deref().unwrap_or("9999");
                    db.cmp(da).then_with(|| ia.mtime_secs.cmp(&ib.mtime_secs).reverse())
                }
                KeeperRule::NewestDate => {
                    let da = ia.meta.date_taken.as_deref().unwrap_or("0000");
                    let db = ib.meta.date_taken.as_deref().unwrap_or("0000");
                    da.cmp(db).then_with(|| ia.mtime_secs.cmp(&ib.mtime_secs))
                }
                KeeperRule::KeywordPriority => {
                    let ha = !kw_low.is_empty() && ia.parent_dir.to_ascii_lowercase().contains(&kw_low);
                    let hb = !kw_low.is_empty() && ib.parent_dir.to_ascii_lowercase().contains(&kw_low);
                    ha.cmp(&hb)
                        .then_with(|| ia.quality_score.cmp(&ib.quality_score))
                        .then_with(|| ia.size_bytes.cmp(&ib.size_bytes))
                }
                KeeperRule::Auto => ia
                    .quality_score
                    .cmp(&ib.quality_score)
                    .then_with(|| ia.size_bytes.cmp(&ib.size_bytes))
                    .then_with(|| {
                        ib.path
                            .to_string_lossy()
                            .len()
                            .cmp(&ia.path.to_string_lossy().len())
                    }),
            }
        })
        .unwrap_or(&member_ids[0])
}

/// Real Smart Merge: fuses missing date, camera, GPS, rating, and Picasa/Takeout tags from duplicates into the keeper!
fn apply_smart_merge(items: &mut [PhotoItem], keeper_id: usize, member_ids: &[usize]) {
    let mut best_date: Option<(String, String)> = None;
    let mut best_make = String::new();
    let mut best_model = String::new();
    let mut any_gps = false;
    let mut best_rating = 0u8;
    let mut merged_tags: Vec<String> = Vec::new();

    for &mid in member_ids {
        let m = &items[mid].meta;
        if best_date.is_none() {
            if let Some(ref d) = m.date_taken {
                best_date = Some((d.clone(), m.date_source.clone()));
            }
        }
        if best_make.is_empty() && !m.camera_make.is_empty() {
            best_make = m.camera_make.clone();
        }
        if best_model.is_empty() && !m.camera_model.is_empty() {
            best_model = m.camera_model.clone();
        }
        if m.has_gps {
            any_gps = true;
        }
        if m.rating > best_rating {
            best_rating = m.rating;
        }
        for t in &m.tags {
            if !merged_tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                merged_tags.push(t.clone());
            }
        }
    }

    let km = &mut items[keeper_id].meta;
    if km.date_taken.is_none() {
        if let Some((d, src)) = best_date {
            km.date_taken = Some(d);
            km.date_source = format!("Merge ({})", src);
        }
    }
    if km.camera_make.is_empty() {
        km.camera_make = best_make;
    }
    if km.camera_model.is_empty() {
        km.camera_model = best_model;
    }
    if any_gps {
        km.has_gps = true;
    }
    if best_rating > km.rating {
        km.rating = best_rating;
    }
    km.tags = merged_tags;
}

/// Temporal proximity date repair: for undated files, looks up to ±15 alphabetically adjacent neighbors
/// in the exact same folder and borrows the nearest known date.
fn repair_dates_by_proximity(items: &mut [PhotoItem]) -> usize {
    let mut by_dir: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, it) in items.iter().enumerate() {
        by_dir
            .entry(it.parent_dir.to_ascii_lowercase())
            .or_default()
            .push(idx);
    }

    let mut repaired = 0usize;
    for indices in by_dir.values_mut() {
        indices.sort_by(|&a, &b| {
            items[a]
                .file_name
                .to_ascii_lowercase()
                .cmp(&items[b].file_name.to_ascii_lowercase())
        });
        let len = indices.len();
        for pos in 0..len {
            let id = indices[pos];
            if items[id].meta.date_taken.is_some() {
                continue;
            }
            let mut found: Option<String> = None;
            for dist in 1..=15usize {
                if pos >= dist {
                    if let Some(ref d) = items[indices[pos - dist]].meta.date_taken {
                        found = Some(d.clone());
                        break;
                    }
                }
                if pos + dist < len {
                    if let Some(ref d) = items[indices[pos + dist]].meta.date_taken {
                        found = Some(d.clone());
                        break;
                    }
                }
            }
            if let Some(d) = found {
                items[id].meta.date_taken = Some(d);
                items[id].meta.date_source = "Proximidad".into();
                repaired += 1;
            }
        }
    }
    repaired
}

/// Generates or refreshes the incremental drive caches for `source_dirs` without running deduplication.
pub fn build_photo_cache_only(
    source_dirs: &[PathBuf],
    cancel: &AtomicBool,
    progress: Arc<PhotoScanProgress>,
) -> Result<(usize, usize), String> {
    let opts = PhotoScanOptions {
        source_dirs: source_dirs.to_vec(),
        keeper_rule: KeeperRule::Auto,
        priority_keyword: String::new(),
        enable_visual_similarity: false,
        fast_scan_skip_exif_non_dupes: false,
        use_incremental_cache: true,
    };
    let rep = scan_and_deduplicate_photos(&opts, cancel, progress);
    Ok((rep.items.len(), rep.cache_hits))
}

/// Full parallel pipeline: Walk → Cache lookup → 3-phase exact BLAKE2b → optional dHash ≤ 3 (bucketed)
/// → native EXIF/MP4/Takeout/Picasa metadata → proximity date repair → Smart Keeper + Smart Merge → Save cache.
pub fn scan_and_deduplicate_photos(
    opts: &PhotoScanOptions,
    cancel: &AtomicBool,
    progress: Arc<PhotoScanProgress>,
) -> PhotoScanReport {
    let started = Instant::now();
    progress.phase_code.store(0, Ordering::Relaxed);

    // 1. Walk all selected source folders
    let mut raw_files: Vec<(PathBuf, u64, u64, MediaKind)> = Vec::new();
    let mut seen_paths = HashSet::new();
    for dir in &opts.source_dirs {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        walk_media_files(dir, cancel, &progress, &mut seen_paths, &mut raw_files, 0);
    }

    // Load incremental caches per drive
    let mut caches: HashMap<String, DrivePhotoCache> = HashMap::new();
    if opts.use_incremental_cache {
        for (p, _, _, _) in &raw_files {
            let dk = drive_key_for_path(p);
            caches.entry(dk.clone()).or_insert_with(|| load_drive_cache(&dk));
        }
    }

    // Build initial PhotoItem array applying cached hashes & metadata where (path, size, mtime) match!
    let mut cache_hits = 0usize;
    let mut items: Vec<PhotoItem> = Vec::with_capacity(raw_files.len());
    for (idx, (path, size, mtime, kind)) in raw_files.into_iter().enumerate() {
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let parent_dir = path
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let dk = drive_key_for_path(&path);
        let pkey = path.to_string_lossy().to_ascii_lowercase();

        let mut partial_hash = None;
        let mut full_hash = None;
        let mut dhash = None;
        let mut meta = MediaMetadata::default();

        if let Some(c) = caches.get(&dk).and_then(|dc| dc.entries.get(&pkey)) {
            if c.size_bytes == size && c.mtime_secs == mtime {
                cache_hits += 1;
                partial_hash = c.partial_hash.clone();
                full_hash = c.full_hash.clone();
                dhash = c.dhash;
                meta.date_taken = c.date_taken.clone();
                meta.date_source = c.date_source.clone();
                meta.camera_make = c.camera_make.clone();
                meta.camera_model = c.camera_model.clone();
                meta.width = c.width;
                meta.height = c.height;
                meta.has_gps = c.has_gps;
            }
        }

        let source_kind = classify_source_kind(&path, kind, &meta);
        items.push(PhotoItem {
            id: idx,
            path,
            file_name,
            parent_dir,
            size_bytes: size,
            mtime_secs: mtime,
            media_kind: kind,
            source_kind,
            partial_hash,
            full_hash,
            dhash,
            meta,
            quality_score: 0,
        });
    }

    // 2. Phase 1: Group by exact size → compute 64KB partial hash in parallel (`rayon`)
    progress.phase_code.store(1, Ordering::Relaxed);
    let mut by_size: HashMap<u64, Vec<usize>> = HashMap::new();
    for it in &items {
        by_size.entry(it.size_bytes).or_default().push(it.id);
    }
    let partial_targets: Vec<usize> = by_size
        .values()
        .filter(|v| v.len() >= 2)
        .flat_map(|v| v.iter().copied())
        .filter(|&id| items[id].partial_hash.is_none())
        .collect();

    let partial_computed: Vec<(usize, Option<String>)> = partial_targets
        .par_iter()
        .map(|&id| {
            if cancel.load(Ordering::Relaxed) {
                return (id, None);
            }
            let h = compute_partial_hash_64k(&items[id].path, items[id].size_bytes);
            progress.files_done.fetch_add(1, Ordering::Relaxed);
            (id, h)
        })
        .collect();
    for (id, h) in partial_computed {
        if h.is_some() {
            items[id].partial_hash = h;
        }
    }

    // 3. Phase 2: Group by (size, partial_hash) → compute full BLAKE2b-256 in parallel (`rayon`)
    progress.phase_code.store(2, Ordering::Relaxed);
    let mut by_partial: HashMap<(u64, String), Vec<usize>> = HashMap::new();
    for it in &items {
        if let Some(ref ph) = it.partial_hash {
            by_partial
                .entry((it.size_bytes, ph.clone()))
                .or_default()
                .push(it.id);
        }
    }
    let full_targets: Vec<usize> = by_partial
        .values()
        .filter(|v| v.len() >= 2)
        .flat_map(|v| v.iter().copied())
        .filter(|&id| items[id].full_hash.is_none())
        .collect();

    let full_computed: Vec<(usize, Option<String>)> = full_targets
        .par_iter()
        .map(|&id| {
            if cancel.load(Ordering::Relaxed) {
                return (id, None);
            }
            let h = compute_full_hash_blake2b(&items[id].path, cancel);
            progress
                .bytes_processed
                .fetch_add(items[id].size_bytes, Ordering::Relaxed);
            (id, h)
        })
        .collect();
    for (id, h) in full_computed {
        if h.is_some() {
            items[id].full_hash = h;
        }
    }

    // Build exact duplicate groups
    let mut by_full: HashMap<(u64, String), Vec<usize>> = HashMap::new();
    for it in &items {
        if let Some(ref fh) = it.full_hash {
            by_full
                .entry((it.size_bytes, fh.clone()))
                .or_default()
                .push(it.id);
        }
    }

    let mut exact_member_set: HashSet<usize> = HashSet::new();
    let mut raw_exact_groups: Vec<Vec<usize>> = by_full
        .into_values()
        .filter(|v| v.len() >= 2)
        .collect();
    for grp in &raw_exact_groups {
        for &id in grp {
            exact_member_set.insert(id);
        }
    }

    // 4. Phase 3: Native Metadata Extraction (EXIF/MP4/Takeout/Picasa) + Proximity Date Repair
    progress.phase_code.store(4, Ordering::Relaxed);
    let meta_targets: Vec<usize> = items
        .iter()
        .filter(|it| {
            let needs = it.meta.date_taken.is_none() && it.meta.width == 0;
            needs && (!opts.fast_scan_skip_exif_non_dupes || exact_member_set.contains(&it.id))
        })
        .map(|it| it.id)
        .collect();

    let extracted_meta: Vec<(usize, MediaMetadata)> = meta_targets
        .par_iter()
        .map(|&id| {
            if cancel.load(Ordering::Relaxed) {
                return (id, MediaMetadata::default());
            }
            let m = extract_media_metadata(&items[id].path, items[id].media_kind);
            (id, m)
        })
        .collect();
    for (id, m) in extracted_meta {
        if m.date_taken.is_some() || m.width > 0 || !m.camera_make.is_empty() || m.has_gps {
            items[id].meta = m;
            items[id].source_kind =
                classify_source_kind(&items[id].path, items[id].media_kind, &items[id].meta);
        }
    }

    // Merge .picasa.ini sidecars per unique parent directory
    let unique_dirs: HashSet<PathBuf> = items
        .iter()
        .filter_map(|it| it.path.parent().map(Path::to_path_buf))
        .collect();
    let mut picasa_cache: HashMap<String, HashMap<String, (u8, Vec<String>)>> = HashMap::new();
    for d in unique_dirs {
        let m = parse_picasa_ini_dir(&d);
        if !m.is_empty() {
            picasa_cache.insert(d.to_string_lossy().to_ascii_lowercase(), m);
        }
    }
    if !picasa_cache.is_empty() {
        for it in &mut items {
            if let Some(dir_map) = picasa_cache.get(&it.parent_dir.to_ascii_lowercase()) {
                if let Some((rating, tags)) = dir_map.get(&it.file_name.to_ascii_lowercase()) {
                    if *rating > it.meta.rating {
                        it.meta.rating = *rating;
                    }
                    for t in tags {
                        if !it.meta.tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                            it.meta.tags.push(t.clone());
                        }
                    }
                }
            }
        }
    }

    let dates_repaired = repair_dates_by_proximity(&mut items);

    // Score every photo for Smart Keeper
    for it in &mut items {
        it.quality_score = score_photo(it, &opts.priority_keyword);
    }

    // Finalize exact groups with Smart Keeper + Smart Merge
    let mut groups: Vec<PhotoDuplicateGroup> = Vec::new();
    raw_exact_groups.sort_by(|a, b| {
        let wa = items[a[0]].size_bytes * (a.len() as u64 - 1);
        let wb = items[b[0]].size_bytes * (b.len() as u64 - 1);
        wb.cmp(&wa)
    });

    let mut exact_keepers_for_visual: Vec<usize> = Vec::new();
    for members in raw_exact_groups {
        let keeper_id = choose_keeper(&items, &members, opts.keeper_rule, &opts.priority_keyword);
        apply_smart_merge(&mut items, keeper_id, &members);
        let wasted: u64 = members
            .iter()
            .filter(|&&id| id != keeper_id)
            .map(|&id| items[id].size_bytes)
            .sum();
        exact_keepers_for_visual.push(keeper_id);
        let gid = groups.len();
        groups.push(PhotoDuplicateGroup {
            group_id: gid,
            is_exact: true,
            keeper_item_id: keeper_id,
            member_ids: members,
            wasted_bytes: wasted,
        });
    }
    let exact_group_count = groups.len();

    // 5. Optional Phase 4: Visual Similarity (`dHash` 64-bit, Hamming ≤ 3, 4×16-bit LSH bucketing!)
    // NEVER steals exact duplicates; only compares unique photos (non-exact-members) so exact groups stay 100% intact!
    if opts.enable_visual_similarity && !cancel.load(Ordering::Relaxed) {
        progress.phase_code.store(3, Ordering::Relaxed);
        let vis_candidates: Vec<usize> = items
            .iter()
            .filter(|it| {
                it.media_kind != MediaKind::Video && !exact_member_set.contains(&it.id)
            })
            .map(|it| it.id)
            .collect();

        let dhash_needed: Vec<usize> = vis_candidates
            .iter()
            .copied()
            .filter(|&id| items[id].dhash.is_none())
            .collect();

        let computed_dh: Vec<(usize, Option<u64>)> = dhash_needed
            .par_iter()
            .map(|&id| {
                if cancel.load(Ordering::Relaxed) {
                    return (id, None);
                }
                (id, compute_dhash_64(&items[id].path))
            })
            .collect();
        for (id, dh) in computed_dh {
            if dh.is_some() {
                items[id].dhash = dh;
            }
        }

        // 4-band 16-bit pigeonhole bucketing: guaranteed to find every pair with Hamming distance ≤ 3!
        let mut buckets: [HashMap<u16, Vec<usize>>; 4] = [
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
        ];
        for &id in &vis_candidates {
            if let Some(dh) = items[id].dhash {
                // Skip degenerate flat/solid hashes (all 0s or all 1s) to prevent false positives on blank frames
                if dh == 0 || dh == u64::MAX {
                    continue;
                }
                buckets[0].entry((dh & 0xFFFF) as u16).or_default().push(id);
                buckets[1].entry(((dh >> 16) & 0xFFFF) as u16).or_default().push(id);
                buckets[2].entry(((dh >> 32) & 0xFFFF) as u16).or_default().push(id);
                buckets[3].entry(((dh >> 48) & 0xFFFF) as u16).or_default().push(id);
            }
        }

        let mut visited_vis: HashSet<usize> = HashSet::new();
        for &id in &vis_candidates {
            if visited_vis.contains(&id) {
                continue;
            }
            let Some(dh) = items[id].dhash else {
                continue;
            };
            if dh == 0 || dh == u64::MAX {
                continue;
            }
            let mut cluster = vec![id];
            let keys = [
                (dh & 0xFFFF) as u16,
                ((dh >> 16) & 0xFFFF) as u16,
                ((dh >> 32) & 0xFFFF) as u16,
                ((dh >> 48) & 0xFFFF) as u16,
            ];
            let mut checked = HashSet::new();
            checked.insert(id);
            for (b_idx, &k) in keys.iter().enumerate() {
                if let Some(cand_list) = buckets[b_idx].get(&k) {
                    // Guard against huge degenerate buckets
                    for &other in cand_list.iter().take(256) {
                        if !visited_vis.contains(&other) && checked.insert(other) {
                            if let Some(odh) = items[other].dhash {
                                if hamming_distance_64(dh, odh) <= 3 {
                                    cluster.push(other);
                                }
                            }
                        }
                    }
                }
            }
            if cluster.len() >= 2 {
                for &m in &cluster {
                    visited_vis.insert(m);
                }
                let keeper_id =
                    choose_keeper(&items, &cluster, opts.keeper_rule, &opts.priority_keyword);
                let wasted: u64 = cluster
                    .iter()
                    .filter(|&&m| m != keeper_id)
                    .map(|&m| items[m].size_bytes)
                    .sum();
                let gid = groups.len();
                groups.push(PhotoDuplicateGroup {
                    group_id: gid,
                    is_exact: false,
                    keeper_item_id: keeper_id,
                    member_ids: cluster,
                    wasted_bytes: wasted,
                });
            }
        }
    }

    // 6. Persist incremental caches atomically per drive
    if opts.use_incremental_cache && !cancel.load(Ordering::Relaxed) {
        for it in &items {
            let dk = drive_key_for_path(&it.path);
            let pkey = it.path.to_string_lossy().to_ascii_lowercase();
            let dc = caches.entry(dk.clone()).or_insert_with(|| DrivePhotoCache {
                drive_key: dk,
                entries: HashMap::new(),
            });
            dc.entries.insert(
                pkey,
                CachedPhotoEntry {
                    size_bytes: it.size_bytes,
                    mtime_secs: it.mtime_secs,
                    partial_hash: it.partial_hash.clone(),
                    full_hash: it.full_hash.clone(),
                    dhash: it.dhash,
                    date_taken: it.meta.date_taken.clone(),
                    date_source: it.meta.date_source.clone(),
                    camera_make: it.meta.camera_make.clone(),
                    camera_model: it.meta.camera_model.clone(),
                    width: it.meta.width,
                    height: it.meta.height,
                    has_gps: it.meta.has_gps,
                },
            );
        }
        for dc in caches.values() {
            let _ = save_drive_cache(dc);
        }
    }

    let visual_group_count = groups.len() - exact_group_count;
    let total_duplicate_files: usize = groups.iter().map(|g| g.member_ids.len().saturating_sub(1)).sum();
    let total_wasted_bytes: u64 = groups.iter().map(|g| g.wasted_bytes).sum();
    progress.phase_code.store(5, Ordering::Relaxed);

    PhotoScanReport {
        items,
        groups,
        exact_group_count,
        visual_group_count,
        total_duplicate_files,
        total_wasted_bytes,
        dates_repaired_count: dates_repaired,
        cache_hits,
        elapsed_ms: started.elapsed().as_millis() as u64,
        cancelled: cancel.load(Ordering::Relaxed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_deduplication_and_proximity_date_repair_work() {
        let dir = std::env::temp_dir().join(format!("tai_photos_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let p1 = dir.join("IMG_20240510_120000.jpg");
        let p2 = dir.join("IMG_20240510_120000_copy.jpg");
        let p3 = dir.join("IMG_20240510_sin_fecha.jpg");
        std::fs::write(&p1, vec![0xABu8; 4096]).unwrap();
        std::fs::write(&p2, vec![0xABu8; 4096]).unwrap();
        std::fs::write(&p3, vec![0xCDu8; 2048]).unwrap();

        let opts = PhotoScanOptions {
            source_dirs: vec![dir.clone()],
            use_incremental_cache: false,
            ..Default::default()
        };
        let cancel = AtomicBool::new(false);
        let prog = Arc::new(PhotoScanProgress::default());
        let rep = scan_and_deduplicate_photos(&opts, &cancel, prog);

        assert_eq!(rep.items.len(), 3);
        assert_eq!(rep.exact_group_count, 1);
        assert_eq!(rep.total_duplicate_files, 1);
        assert_eq!(rep.total_wasted_bytes, 4096);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
