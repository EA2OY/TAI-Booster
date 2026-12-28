//! Acciones seguras sobre archivos y carpetas del Mapa de Disco:
//! - Enviar a la Papelera mediante COM `IFileOperation` + `FOFX_RECYCLEONDELETE` (garantiza que
//!   NUNCA borra permanentemente si el archivo supera la cuota de la Papelera o la unidad no tiene Papelera).
//! - Bloqueo por prefijo de rutas críticas del sistema y del perfil de usuario.
//! - Abrir en Explorador / Abrir archivo sin heredar privilegios Admin (`spawn_unelevated`).
//! - Ventana nativa de Propiedades de Windows (`SHObjectProperties`).

use std::path::Path;

/// Returns true if the file extension is executable / scriptable (prompt user before launching).
pub fn is_executable_file(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "exe" | "bat" | "cmd" | "msi" | "ps1" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "scr" | "com" | "reg"
    )
}

/// Returns true ONLY for OS system directory trees that should be pruned during recursive scans
/// (like Duplicate Finder / Empty Folder Cleaner) — NEVER prunes `C:\Users`, `Desktop`, `Documents`,
/// or `AppData` so user folders are scanned properly!
pub fn should_skip_system_dir_traversal(path: &Path) -> bool {
    let raw = path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let rel = raw.get(3..).unwrap_or(&raw);
    rel == "windows"
        || rel.starts_with("windows\\")
        || rel == "boot"
        || rel.starts_with("boot\\")
        || rel == "efi"
        || rel.starts_with("efi\\")
        || rel == "recovery"
        || rel.starts_with("recovery\\")
        || rel == "system volume information"
        || rel.starts_with("system volume information\\")
        || rel == "$recycle.bin"
        || rel.starts_with("$recycle.bin\\")
        || rel == "program files"
        || rel.starts_with("program files\\")
        || rel == "program files (x86)"
        || rel.starts_with("program files (x86)\\")
        || rel == "programdata"
        || rel.starts_with("programdata\\")
}

/// Refuses deleting critical system roots, any path under `Windows\`, boot/system files,
/// and base user profile root folders.
pub fn is_protected_system_path(path: &Path) -> bool {
    let raw = path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();

    // Drive roots like "c:" or empty
    if raw.len() <= 2 {
        return true;
    }

    // Protect current user's profile root and direct base folders (Desktop/Documents/AppData)
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let prof_low = profile.trim_end_matches('\\').to_ascii_lowercase();
        if raw == prof_low
            || raw == format!(r"{}\desktop", prof_low)
            || raw == format!(r"{}\documents", prof_low)
            || raw == format!(r"{}\appdata", prof_low)
            || raw == format!(r"{}\appdata\local", prof_low)
            || raw == format!(r"{}\appdata\roaming", prof_low)
        {
            return true;
        }
    }

    // Strip leading drive letter ("c:\...")
    let rel = raw.get(3..).unwrap_or(&raw);

    // Prefix-blocked system trees (NOTHING inside Windows, Boot, EFI, Recovery, SVI, Recycle Bin!)
    if rel == "windows"
        || rel.starts_with("windows\\")
        || rel == "boot"
        || rel.starts_with("boot\\")
        || rel == "efi"
        || rel.starts_with("efi\\")
        || rel == "recovery"
        || rel.starts_with("recovery\\")
        || rel == "system volume information"
        || rel.starts_with("system volume information\\")
        || rel == "$recycle.bin"
        || rel.starts_with("$recycle.bin\\")
    {
        return true;
    }

    // Exact critical top-level roots and kernel paging/hibernation files
    matches!(
        rel,
        "program files"
            | "program files (x86)"
            | "programdata"
            | "users"
            | "pagefile.sys"
            | "hiberfil.sys"
            | "swapfile.sys"
            | "bootmgr"
            | "bootnxt"
    )
}

/// Safely moves a file or folder to the Windows Recycle Bin using COM `IFileOperation` with
/// `FOFX_RECYCLEONDELETE` (`0x00080000`) so oversized files (e.g. 35 GB `.gguf`) or drives
/// without a Recycle Bin FAIL SAFELY instead of permanently destroying user data!
#[cfg(windows)]
pub fn move_to_recycle_bin(path: &Path) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{
        FileOperation, IFileOperation, IShellItem, SHCreateItemFromParsingName, FOFX_RECYCLEONDELETE,
        FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
    };

    if is_protected_system_path(path) {
        return Err(format!(
            "Bloqueado por seguridad: '{}' es una ruta crítica del sistema o del perfil.",
            path.display()
        ));
    }
    if !path.exists() {
        return Err("El archivo o carpeta ya no existe.".into());
    }

    let clean = path.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let wide: Vec<u16> = clean.encode_utf16().chain(Some(0)).collect();

    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let uninit = hr.is_ok();

        let res = (|| -> Result<(), String> {
            let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_ALL)
                .map_err(|e| format!("No se pudo inicializar IFileOperation: {e}"))?;

            let flags = FOF_ALLOWUNDO
                | FOFX_RECYCLEONDELETE
                | FOF_NOCONFIRMATION
                | FOF_SILENT
                | FOF_NOERRORUI;
            op.SetOperationFlags(flags)
                .map_err(|e| format!("SetOperationFlags falló: {e}"))?;

            let item: IShellItem = SHCreateItemFromParsingName(PCWSTR(wide.as_ptr()), None)
                .map_err(|e| format!("No se pudo localizar el elemento en Shell: {e}"))?;

            op.DeleteItem(&item, None)
                .map_err(|e| format!("DeleteItem falló: {e}"))?;

            op.PerformOperations().map_err(|e| {
                format!(
                    "No se pudo mover a la Papelera (puede estar en uso o superar la cuota máxima de la Papelera; NO se borró permanentemente): {e}"
                )
            })?;

            if op.GetAnyOperationsAborted().map(|b| b.as_bool()).unwrap_or(false) {
                return Err(
                    "Operación cancelada: el archivo supera la cuota de la Papelera o está bloqueado (no se eliminó permanentemente)."
                        .into(),
                );
            }
            Ok(())
        })();

        if uninit {
            CoUninitialize();
        }
        res
    }
}

/// Opens Windows Explorer selecting the given file or folder WITHOUT Administrator elevation.
#[cfg(windows)]
pub fn open_in_explorer(path: &Path) -> Result<(), String> {
    tai_core::uac::open_in_explorer_unelevated(&path.to_string_lossy(), true)
}

/// Opens a folder in Explorer or launches a file with its default app WITHOUT Administrator elevation.
#[cfg(windows)]
pub fn open_item_unelevated(path: &Path) -> Result<(), String> {
    tai_core::uac::open_file_unelevated(&path.to_string_lossy())
}

/// Opens the native Windows Properties dialog for a file or folder (`SHObjectProperties`).
#[cfg(windows)]
pub fn open_properties_dialog(path: &Path) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{SHObjectProperties, SHOP_FILEPATH};

    let clean = path.to_string_lossy().trim_start_matches(r"\\?\").to_string();
    if !Path::new(&clean).exists() {
        return Err("El archivo o carpeta ya no existe.".into());
    }
    let wide: Vec<u16> = clean.encode_utf16().chain(Some(0)).collect();
    let ok = unsafe { SHObjectProperties(None, SHOP_FILEPATH, PCWSTR(wide.as_ptr()), PCWSTR::null()) };
    if ok.as_bool() {
        Ok(())
    } else {
        Err("No se pudo abrir el cuadro de Propiedades de Windows.".into())
    }
}

#[cfg(not(windows))]
pub fn move_to_recycle_bin(_path: &Path) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(not(windows))]
pub fn open_in_explorer(_path: &Path) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(not(windows))]
pub fn open_item_unelevated(_path: &Path) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(not(windows))]
pub fn open_properties_dialog(_path: &Path) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_roots_and_windows_subpaths_are_blocked() {
        assert!(is_protected_system_path(Path::new(r"C:\")));
        assert!(is_protected_system_path(Path::new(r"C:\Windows")));
        assert!(is_protected_system_path(Path::new(r"C:\Windows\System32")));
        assert!(is_protected_system_path(Path::new(r"C:\Windows\System32\drivers\etc")));
        assert!(is_protected_system_path(Path::new(r"C:\Windows\Fonts")));
        assert!(is_protected_system_path(Path::new(r"C:\pagefile.sys")));
        assert!(is_protected_system_path(Path::new(r"C:\Program Files")));
        assert!(!is_protected_system_path(Path::new(r"C:\Users\Public\Downloads\test.tmp")));
    }
}
