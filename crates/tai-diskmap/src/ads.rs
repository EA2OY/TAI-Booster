//! Escáner de Alternate Data Streams (ADS) NTFS mediante `FindFirstStreamW` / `FindNextStreamW`.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdsStreamEntry {
    pub file_path: String,
    pub stream_name: String, // e.g. ":Zone.Identifier:$DATA"
    pub size_bytes: u64,
    pub is_zone_identifier: bool,
}

#[cfg(windows)]
fn inspect_file_ads(path: &Path, out: &mut Vec<AdsStreamEntry>) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };

    let clean = path.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let wide: Vec<u16> = format!(r"\\?\{}", clean).encode_utf16().chain(Some(0)).collect();

    unsafe {
        let mut data = WIN32_FIND_STREAM_DATA::default();
        let Ok(h) = FindFirstStreamW(
            PCWSTR(wide.as_ptr()),
            FindStreamInfoStandard,
            &mut data as *mut _ as *mut _,
            0,
        ) else {
            return;
        };
        if h != INVALID_HANDLE_VALUE {
            loop {
                let len = data
                    .cStreamName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(data.cStreamName.len());
                let sname = String::from_utf16_lossy(&data.cStreamName[..len]);
                // Ignore the primary default data stream `::$DATA`
                if !sname.eq_ignore_ascii_case("::$DATA") && !sname.is_empty() {
                    let is_zone = sname.to_ascii_lowercase().contains("zone.identifier");
                    out.push(AdsStreamEntry {
                        file_path: clean.clone(),
                        stream_name: sname,
                        size_bytes: data.StreamSize.max(0) as u64,
                        is_zone_identifier: is_zone,
                    });
                }
                if FindNextStreamW(h, &mut data as *mut _ as *mut _).is_err() {
                    break;
                }
            }
            let _ = FindClose(h);
        }
    }
}

#[cfg(windows)]
pub fn scan_ads_streams(root: &Path, max_files: usize) -> Vec<AdsStreamEntry> {
    let mut out = Vec::new();
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];

    while let Some(p) = stack.pop() {
        if visited >= max_files {
            break;
        }
        if p.is_file() {
            visited += 1;
            inspect_file_ads(&p, &mut out);
        } else if p.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                for e in rd.flatten() {
                    let cp = e.path();
                    if let Ok(m) = std::fs::symlink_metadata(&cp) {
                        if !m.file_type().is_symlink() {
                            stack.push(cp);
                        }
                    }
                }
            }
        }
    }
    out.sort_unstable_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    out
}

/// Safely removes ONLY a named secondary ADS stream (`file_path + stream_name`),
/// blocking `::$DATA`, `:$DATA` (unnamed primary stream!), and protected OS paths.
#[cfg(windows)]
pub fn delete_ads_stream(file_path: &str, stream_name: &str) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::DeleteFileW;

    if crate::actions::is_protected_system_path(Path::new(file_path)) {
        return Err("Bloqueado por seguridad: archivo en ruta protegida del sistema.".into());
    }
    let Some(after_colon) = stream_name.strip_prefix(':') else {
        return Err("Formato de stream NTFS inválido.".into());
    };
    let name_part = after_colon.split(':').next().unwrap_or("").trim();
    if name_part.is_empty() || name_part.eq_ignore_ascii_case("$DATA") {
        return Err("Bloqueado por seguridad: nunca se puede eliminar el flujo primario $DATA del archivo.".into());
    }

    let full = format!("{}{}", file_path.trim_start_matches(r"\\?\"), stream_name);
    let wide: Vec<u16> = full.encode_utf16().chain(Some(0)).collect();
    unsafe {
        DeleteFileW(PCWSTR(wide.as_ptr()))
            .map_err(|e| format!("No se pudo eliminar el stream ADS: {e}"))
    }
}

#[cfg(not(windows))]
pub fn scan_ads_streams(_root: &Path, _max_files: usize) -> Vec<AdsStreamEntry> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn delete_ads_stream(_file_path: &str, _stream_name: &str) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ads_scanner_detects_and_deletes_secondary_stream() {
        let f = std::env::temp_dir().join(format!("tai_ads_test_{}.txt", std::process::id()));
        std::fs::write(&f, b"primary data").unwrap();
        let ads_path = format!("{}:tai_hidden", f.display());
        if std::fs::write(&ads_path, b"secret ads bytes").is_ok() {
            let found = scan_ads_streams(&f, 10);
            assert!(
                found.iter().any(|a| a.stream_name.to_ascii_lowercase().contains("tai_hidden")),
                "Expected to detect :tai_hidden ADS"
            );
            let st = found
                .iter()
                .find(|a| a.stream_name.to_ascii_lowercase().contains("tai_hidden"))
                .unwrap();
            delete_ads_stream(&st.file_path, &st.stream_name).expect("delete ADS");
            assert_eq!(std::fs::read(&f).unwrap(), b"primary data");
        }
        let _ = std::fs::remove_file(&f);
    }
}
