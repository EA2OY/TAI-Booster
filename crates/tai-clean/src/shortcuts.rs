//! Escáner seguro de accesos directos rotos (`.lnk`) en Escritorio y Menú Inicio (Usuario y Común)
//! mediante COM `IShellLinkW` + `IPersistFile` (`SLGP_RAWPATH`, sin `Resolve` para evitar cuelgues).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokenShortcut {
    pub lnk_path: PathBuf,
    pub display_name: String,
    pub missing_target: String,
    pub location_label: String,
}

#[cfg(windows)]
fn resolve_lnk_raw_target(lnk_path: &Path) -> Option<String> {
    use windows::core::{Interface, PCWSTR};
    use windows::Win32::System::Com::{
        CoCreateInstance, IPersistFile, CLSCTX_INPROC_SERVER, STGM_READ,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink, SLGP_RAWPATH};

    let wide: Vec<u16> = lnk_path
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let pf: IPersistFile = link.cast().ok()?;
        pf.Load(PCWSTR(wide.as_ptr()), STGM_READ).ok()?;
        let mut target_buf = [0u16; 1024];
        link.GetPath(&mut target_buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
            .ok()?;
        let len = target_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(target_buf.len());
        let target = String::from_utf16_lossy(&target_buf[..len])
            .trim()
            .to_string();
        if target.is_empty() {
            None
        } else {
            Some(target)
        }
    }
}

#[cfg(windows)]
fn is_missing_on_fixed_drive(target: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    };
    use windows::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;

    // Expand ALL Windows environment variables cleanly via ExpandEnvironmentStringsW
    let expanded = if target.contains('%') {
        let w: Vec<u16> = target.encode_utf16().chain(Some(0)).collect();
        let mut buf = vec![0u16; 2048];
        let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(w.as_ptr()), Some(&mut buf)) };
        if n > 0 && (n as usize) <= buf.len() {
            String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
        } else {
            target.to_string()
        }
    } else {
        target.to_string()
    };

    // Ignore UWP/MSI/UNC/URL targets
    let bytes = expanded.as_bytes();
    if bytes.len() < 4 || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    let low = expanded.to_ascii_lowercase();
    if low.starts_with(r"c:\windows\installer\") || low.contains("{") {
        return false;
    }

    let root: Vec<u16> = format!("{}:\\\0", bytes[0] as char).encode_utf16().collect();
    if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } != 3 {
        return false; // Not DRIVE_FIXED
    }
    let w: Vec<u16> = expanded.encode_utf16().chain(Some(0)).collect();
    let attrs = unsafe { GetFileAttributesW(PCWSTR(w.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = unsafe { GetLastError() };
        err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND
    } else {
        false
    }
}

#[cfg(windows)]
fn walk_lnk_dir(dir: &Path, label: &str, out: &mut Vec<BrokenShortcut>, depth: usize) {
    if depth > 4 || !dir.is_dir() {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk_lnk_dir(&p, label, out, depth + 1);
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false)
        {
            if let Some(target) = resolve_lnk_raw_target(&p) {
                if is_missing_on_fixed_drive(&target) {
                    let display_name = p
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| p.to_string_lossy().to_string());
                    out.push(BrokenShortcut {
                        lnk_path: p,
                        display_name,
                        missing_target: target,
                        location_label: label.into(),
                    });
                }
            }
        }
    }
}

#[cfg(windows)]
fn resolve_known_folder(rfid: &windows::core::GUID) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DEFAULT};

    unsafe {
        let pwstr = SHGetKnownFolderPath(rfid, KF_FLAG_DEFAULT, None).ok()?;
        let s = pwstr.to_string().ok();
        CoTaskMemFree(Some(pwstr.0 as *const _));
        s.map(PathBuf::from)
    }
}

/// Scans Desktop & Start Menu (User and Common — respecting OneDrive folder redirection via
/// `SHGetKnownFolderPath`!) for `.lnk` shortcuts whose target no longer exists on an online fixed drive.
#[cfg(windows)]
pub fn scan_broken_shortcuts() -> Vec<BrokenShortcut> {
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows::Win32::UI::Shell::{
        FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_Programs, FOLDERID_PublicDesktop,
    };

    let mut dirs: Vec<(PathBuf, &str)> = Vec::new();
    if let Some(p) = resolve_known_folder(&FOLDERID_Desktop) {
        dirs.push((p, "Escritorio (Usuario)"));
    } else if let Ok(prof) = std::env::var("USERPROFILE") {
        dirs.push((PathBuf::from(&prof).join("Desktop"), "Escritorio (Usuario)"));
    }
    if let Some(p) = resolve_known_folder(&FOLDERID_PublicDesktop) {
        dirs.push((p, "Escritorio (Público)"));
    } else if let Ok(pub_dir) = std::env::var("PUBLIC") {
        dirs.push((PathBuf::from(&pub_dir).join("Desktop"), "Escritorio (Público)"));
    }
    if let Some(p) = resolve_known_folder(&FOLDERID_Programs) {
        dirs.push((p, "Menú Inicio (Usuario)"));
    }
    if let Some(p) = resolve_known_folder(&FOLDERID_CommonPrograms) {
        dirs.push((p, "Menú Inicio (Común)"));
    }

    let mut out = Vec::new();
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let uninit = hr.is_ok();
        for (d, lbl) in dirs {
            walk_lnk_dir(&d, lbl, &mut out, 0);
        }
        if uninit {
            CoUninitialize();
        }
    }
    out
}

#[cfg(not(windows))]
pub fn scan_broken_shortcuts() -> Vec<BrokenShortcut> {
    Vec::new()
}
