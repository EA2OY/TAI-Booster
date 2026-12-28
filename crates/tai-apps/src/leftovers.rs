//! Cazador de Restos Post-Desinstalación estilo Revo Uninstaller (AppData, LocalAppData,
//! ProgramData, antiguo InstallLocation y claves HKCU/HKLM Software), con denylist estricta de
//! carpetas genéricas y envío exclusivo a Papelera.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tai_diskmap::{is_protected_system_path, move_to_recycle_bin};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeftoverKind {
    Directory,
    RegistryKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeftoverItem {
    pub kind: LeftoverKind,
    pub path: String,
    pub size_bytes: u64,
}

const GENERIC_PROTECTED_TOKENS: &[&str] = &[
    "microsoft",
    "windows",
    "google",
    "common",
    "packages",
    "python",
    "steam",
    "adobe",
    "intel",
    "nvidia",
    "amd",
    "realtek",
    "system",
    "temp",
    "cache",
    "appdata",
    "programdata",
    "programs",
    "software",
    "mozilla",
    "opera",
    "brave",
    "apple",
    "oracle",
    "java",
    "dotnet",
];

pub fn is_safe_leftover_token(token: &str) -> bool {
    let clean = token.trim().to_ascii_lowercase();
    if clean.len() < 4 {
        return false;
    }
    !GENERIC_PROTECTED_TOKENS.contains(&clean.as_str())
}

fn dir_size(p: &Path, depth: usize) -> u64 {
    if depth > 6 {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(p) else {
        return 0;
    };
    let mut sum = 0u64;
    for e in rd.flatten() {
        let cp = e.path();
        if let Ok(m) = std::fs::symlink_metadata(&cp) {
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                sum = sum.saturating_add(dir_size(&cp, depth + 1));
            } else if m.is_file() {
                sum = sum.saturating_add(m.len());
            }
        }
    }
    sum
}

/// Scans common Windows data folders for leftover directories matching `app_name` / `install_location`.
pub fn scan_leftovers_for_app(app_name: &str, install_location: &str) -> Vec<LeftoverItem> {
    let mut out = Vec::new();
    let mut tokens: Vec<String> = Vec::new();

    let clean_name = app_name
        .split('(')
        .next()
        .unwrap_or(app_name)
        .trim()
        .to_string();
    if is_safe_leftover_token(&clean_name) {
        tokens.push(clean_name.to_ascii_lowercase());
    }
    if let Some(first_word) = clean_name.split_whitespace().next() {
        let fw_low = first_word.to_ascii_lowercase();
        if is_safe_leftover_token(first_word)
            && !tokens.iter().any(|t| t == &fw_low)
        {
            // Never flag a shared vendor/suite prefix (e.g. "JetBrains", "ASUS", "Logitech", "Razer")
            // if any OTHER currently installed application starts with that same word or publisher!
            let other_apps = crate::uninstaller::scan_installed_apps(false);
            let shared_with_installed = other_apps.iter().any(|a| {
                !a.display_name.eq_ignore_ascii_case(app_name)
                    && (a
                        .display_name
                        .to_ascii_lowercase()
                        .starts_with(&format!("{} ", fw_low))
                        || a.display_name.eq_ignore_ascii_case(&fw_low)
                        || a.publisher.to_ascii_lowercase().contains(&fw_low))
            });
            if !shared_with_installed {
                tokens.push(fw_low);
            }
        }
    }

    // Check residual install_location itself if still present on disk
    let inst_trim = install_location.trim().trim_matches('"');
    if !inst_trim.is_empty() {
        let p = PathBuf::from(inst_trim);
        if p.is_dir() && !is_protected_system_path(&p) {
            let sz = dir_size(&p, 0);
            out.push(LeftoverItem {
                kind: LeftoverKind::Directory,
                path: p.to_string_lossy().to_string(),
                size_bytes: sz,
            });
        }
    }

    if tokens.is_empty() {
        return out;
    }

    let mut roots = Vec::new();
    if let Ok(v) = std::env::var("APPDATA") {
        roots.push(PathBuf::from(v));
    }
    if let Ok(v) = std::env::var("LOCALAPPDATA") {
        roots.push(PathBuf::from(v));
    }
    if let Ok(v) = std::env::var("ProgramData") {
        roots.push(PathBuf::from(v));
    }

    for root in roots {
        let Ok(rd) = std::fs::read_dir(&root) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_dir() || is_protected_system_path(&p) {
                continue;
            }
            let fname = e.file_name().to_string_lossy().to_ascii_lowercase();
            if !is_safe_leftover_token(&fname) {
                continue;
            }
            if tokens.iter().any(|t| fname == *t || fname.starts_with(&format!("{} ", t))) {
                let ps = p.to_string_lossy().to_string();
                if !out.iter().any(|x| x.path.eq_ignore_ascii_case(&ps)) {
                    let sz = dir_size(&p, 0);
                    out.push(LeftoverItem {
                        kind: LeftoverKind::Directory,
                        path: ps,
                        size_bytes: sz,
                    });
                }
            }
        }
    }

    out.sort_unstable_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    out
}

/// Safely sends selected leftover directories to the Windows Recycle Bin (`IFileOperation`).
pub fn clean_leftovers(items: &[LeftoverItem]) -> (usize, usize, u64) {
    let mut cleaned = 0usize;
    let mut failed = 0usize;
    let mut bytes = 0u64;
    for it in items {
        if it.kind == LeftoverKind::Directory {
            match move_to_recycle_bin(Path::new(&it.path)) {
                Ok(()) => {
                    cleaned += 1;
                    bytes = bytes.saturating_add(it.size_bytes);
                }
                Err(_) => failed += 1,
            }
        }
    }
    (cleaned, failed, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_vendor_names_are_never_flagged_as_leftovers() {
        assert!(!is_safe_leftover_token("Microsoft"));
        assert!(!is_safe_leftover_token("Google"));
        assert!(!is_safe_leftover_token("Steam"));
        assert!(!is_safe_leftover_token("app"));
        assert!(is_safe_leftover_token("Obsidian"));
    }
}
