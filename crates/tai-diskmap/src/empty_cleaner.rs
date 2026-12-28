//! Buscador seguro de archivos de 0 bytes y carpetas vacías (protegiendo `.git`, `.hg`, `.svn`,
//! `node_modules`, `.gitkeep`, `__init__.py`, `py.typed`, `desktop.ini` y árboles del sistema).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::actions::should_skip_system_dir_traversal;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmptyItem {
    pub path: PathBuf,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmptyScanReport {
    pub items: Vec<EmptyItem>,
    pub empty_dirs: usize,
    pub zero_byte_files: usize,
}

const PROTECTED_ZERO_BYTE_MARKERS: &[&str] = &[
    ".gitkeep",
    ".keep",
    ".nomedia",
    "__init__.py",
    "py.typed",
    "desktop.ini",
    ".placeholder",
    ".stfolder",
];

const PROTECTED_VCS_OR_DEV_DIRS: &[&str] = &[".git", ".hg", ".svn", "node_modules", ".venv", "venv"];

fn walk_empty(
    dir: &Path,
    cancel: &AtomicBool,
    out: &mut Vec<EmptyItem>,
    depth: usize,
) -> bool {
    if depth > 20 || cancel.load(Ordering::Relaxed) || should_skip_system_dir_traversal(dir) {
        return false;
    }
    if depth > 0 {
        if let Some(name) = dir.file_name().and_then(|n| n.to_str()) {
            let low = name.to_ascii_lowercase();
            if PROTECTED_VCS_OR_DEV_DIRS.contains(&low.as_str()) {
                return false;
            }
        }
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut entry_count = 0usize;
    let mut empty_sub_count = 0usize;

    for e in rd.flatten() {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        entry_count += 1;
        let p = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if walk_empty(&p, cancel, out, depth + 1) {
                empty_sub_count += 1;
                out.push(EmptyItem {
                    path: p,
                    is_dir: true,
                });
            }
        } else if meta.is_file() && meta.len() == 0 {
            let fname = e.file_name().to_string_lossy().to_ascii_lowercase();
            if !PROTECTED_ZERO_BYTE_MARKERS.contains(&fname.as_str()) {
                out.push(EmptyItem {
                    path: p,
                    is_dir: false,
                });
            }
        }
    }

    // A directory is empty if it had 0 entries OR every entry inside it was itself an empty subdir
    depth > 0 && entry_count == empty_sub_count
}

pub fn scan_empty_items(root: &Path, cancel: &AtomicBool) -> Result<EmptyScanReport, String> {
    if should_skip_system_dir_traversal(root) {
        return Err("Selecciona una carpeta de usuario o datos (no una carpeta crítica del sistema Windows).".into());
    }
    let mut items = Vec::new();
    walk_empty(root, cancel, &mut items, 0);
    // Ensure deepest child directories come BEFORE their parent directories so deletion succeeds cleanly
    items.sort_by(|a, b| {
        b.path
            .components()
            .count()
            .cmp(&a.path.components().count())
    });
    let empty_dirs = items.iter().filter(|i| i.is_dir).count();
    let zero_byte_files = items.len() - empty_dirs;
    Ok(EmptyScanReport {
        items,
        empty_dirs,
        zero_byte_files,
    })
}
