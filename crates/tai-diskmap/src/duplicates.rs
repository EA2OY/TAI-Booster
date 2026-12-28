//! Buscador ultrarrápido de Archivos Duplicados en 3 fases (Tamaño → Hash parcial 4 KB inicio + 4 KB fin
//! → Hash completo BLAKE2b-256 en paralelo con `rayon`), respetando anti-mountpoints y anti-OneDrive.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::actions::should_skip_system_dir_traversal;
use crate::hash_pure::{hex_digest, Blake2b256};
use crate::scanner::{is_cloud_reparse_tag, is_mount_or_symlink_tag};

#[derive(Debug, Clone)]
pub struct DuplicateScanOptions {
    pub min_size_bytes: u64,
    pub skip_system_dirs: bool,
}

impl Default for DuplicateScanOptions {
    fn default() -> Self {
        Self {
            min_size_bytes: 1024 * 1024, // 1 MB default
            skip_system_dirs: true,
        }
    }
}

#[derive(Debug, Default)]
pub struct DuplicateScanProgress {
    pub files_walked: AtomicU64,
    pub candidates_hashed: AtomicU64,
    pub total_candidates: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub hash_hex: String,
    pub file_size: u64,
    pub wasted_bytes: u64,
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DuplicateScanReport {
    pub groups: Vec<DuplicateGroup>,
    pub total_wasted_bytes: u64,
    pub total_duplicate_files: usize,
    pub elapsed_ms: u64,
    pub cancelled: bool,
}

fn partial_hash_4k(path: &Path, size: u64) -> Option<[u8; 32]> {
    let mut f = File::open(path).ok()?;
    let mut h = Blake2b256::new();
    let mut buf = [0u8; 4096];
    let n1 = f.read(&mut buf).ok()?;
    h.update(&buf[..n1]);
    if size > 8192 {
        f.seek(SeekFrom::End(-4096)).ok()?;
        let n2 = f.read(&mut buf).ok()?;
        h.update(&buf[..n2]);
    }
    Some(h.finalize())
}

fn full_hash_blake2b(path: &Path, cancel: &AtomicBool) -> Option<[u8; 32]> {
    let mut f = File::open(path).ok()?;
    let mut h = Blake2b256::new();
    let mut buf = vec![0u8; 256 * 1024];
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
    Some(h.finalize())
}

#[cfg(windows)]
fn walk_candidates(
    dir: &Path,
    opts: &DuplicateScanOptions,
    cancel: &AtomicBool,
    progress: &Arc<DuplicateScanProgress>,
    by_size: &mut HashMap<u64, Vec<PathBuf>>,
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

    if depth > 24 || cancel.load(Ordering::Relaxed) {
        return;
    }
    if opts.skip_system_dirs && depth > 0 && should_skip_system_dir_traversal(dir) {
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
                if name != "." && name != ".." && !name.is_empty() {
                    let attrs = data.dwFileAttributes;
                    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
                    let tag = data.dwReserved0;
                    let child = dir.join(&name);

                    if is_dir {
                        if !is_reparse || is_cloud_reparse_tag(tag) {
                            if !is_mount_or_symlink_tag(tag) {
                                subdirs.push(child);
                            }
                        }
                    } else {
                        // NEVER read/hydrate cloud placeholders!
                        let is_cloud = (attrs
                            & (FILE_ATTRIBUTE_OFFLINE.0
                                | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
                                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0))
                            != 0
                            || (is_reparse && is_cloud_reparse_tag(tag));
                        if !is_cloud {
                            let sz = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
                            progress.files_walked.fetch_add(1, Ordering::Relaxed);
                            if sz >= opts.min_size_bytes {
                                by_size.entry(sz).or_default().push(child);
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
        walk_candidates(&sub, opts, cancel, progress, by_size, depth + 1);
    }
}

/// Finds exact byte-for-byte duplicate files under `root` in 3 fast phases (0 cloud hydration).
#[cfg(windows)]
pub fn find_duplicates(
    root: &Path,
    opts: DuplicateScanOptions,
    cancel: &AtomicBool,
    progress: Arc<DuplicateScanProgress>,
) -> DuplicateScanReport {
    let started = Instant::now();
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    walk_candidates(root, &opts, cancel, &progress, &mut by_size, 0);

    // Phase 1: keep only sizes with >= 2 files
    let size_candidates: Vec<(u64, PathBuf)> = by_size
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .flat_map(|(sz, paths)| paths.into_iter().map(move |p| (sz, p)))
        .collect();

    progress
        .total_candidates
        .store(size_candidates.len() as u64, Ordering::Relaxed);

    // Phase 2: parallel 4KB head+tail partial hash
    let partial_hashed: Vec<(u64, [u8; 32], PathBuf)> = size_candidates
        .into_par_iter()
        .filter_map(|(sz, p)| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let ph = partial_hash_4k(&p, sz)?;
            Some((sz, ph, p))
        })
        .collect();

    let mut by_partial: HashMap<(u64, [u8; 32]), Vec<PathBuf>> = HashMap::new();
    for (sz, ph, p) in partial_hashed {
        by_partial.entry((sz, ph)).or_default().push(p);
    }

    let full_candidates: Vec<(u64, PathBuf)> = by_partial
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .flat_map(|((sz, _), paths)| paths.into_iter().map(move |p| (sz, p)))
        .collect();

    // Phase 3: parallel full BLAKE2b-256 verification
    let full_hashed: Vec<(u64, [u8; 32], PathBuf)> = full_candidates
        .into_par_iter()
        .filter_map(|(sz, p)| {
            let fh = full_hash_blake2b(&p, cancel)?;
            progress.candidates_hashed.fetch_add(1, Ordering::Relaxed);
            Some((sz, fh, p))
        })
        .collect();

    let mut by_full: HashMap<(u64, [u8; 32]), Vec<PathBuf>> = HashMap::new();
    for (sz, fh, p) in full_hashed {
        by_full.entry((sz, fh)).or_default().push(p);
    }

    let mut groups = Vec::new();
    let mut total_wasted = 0u64;
    let mut total_dup_files = 0usize;

    for ((sz, fh), mut paths) in by_full {
        if paths.len() >= 2 {
            paths.sort();
            let dup_n = paths.len() - 1;
            let wasted = sz.saturating_mul(dup_n as u64);
            total_wasted = total_wasted.saturating_add(wasted);
            total_dup_files += dup_n;
            groups.push(DuplicateGroup {
                hash_hex: hex_digest(&fh),
                file_size: sz,
                wasted_bytes: wasted,
                paths,
            });
        }
    }

    groups.sort_unstable_by(|a, b| b.wasted_bytes.cmp(&a.wasted_bytes));

    DuplicateScanReport {
        groups,
        total_wasted_bytes: total_wasted,
        total_duplicate_files: total_dup_files,
        elapsed_ms: started.elapsed().as_millis() as u64,
        cancelled: cancel.load(Ordering::Relaxed),
    }
}

#[cfg(not(windows))]
pub fn find_duplicates(
    _root: &Path,
    _opts: DuplicateScanOptions,
    _cancel: &AtomicBool,
    _progress: Arc<DuplicateScanProgress>,
) -> DuplicateScanReport {
    DuplicateScanReport::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_phase_duplicate_finder_groups_identical_files() {
        let base = std::env::temp_dir().join(format!("tai_dup_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let payload = vec![0x5Au8; 16_384];
        std::fs::write(base.join("a.bin"), &payload).unwrap();
        std::fs::write(base.join("b.bin"), &payload).unwrap();
        std::fs::write(base.join("c_diff.bin"), vec![0xA5u8; 16_384]).unwrap();

        let cancel = AtomicBool::new(false);
        let prog = Arc::new(DuplicateScanProgress::default());
        let rep = find_duplicates(
            &base,
            DuplicateScanOptions {
                min_size_bytes: 1024,
                skip_system_dirs: false,
            },
            &cancel,
            prog,
        );
        let _ = std::fs::remove_dir_all(&base);

        assert_eq!(rep.groups.len(), 1);
        assert_eq!(rep.groups[0].paths.len(), 2);
        assert_eq!(rep.total_wasted_bytes, 16_384);
    }
}
