//! Gestor 100% reversible de Menú Contextual de Windows (`ContextMenuHandlers`).
//! Deshabilita/habilita sin destruir claves mediante la clave oficial de Windows:
//! `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked`.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextMenuHandler {
    pub name: String,
    pub clsid: String,
    pub scope: String, // "Archivos (*)", "Carpetas", "Fondo Escritorio", "Unidades"
    pub dll_path: String,
    pub enabled: bool,
}

const BLOCKED_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

#[cfg(windows)]
fn read_blocked_clsids() -> HashSet<String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::ERROR_NO_MORE_ITEMS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WOW64_64KEY,
    };

    let mut set = HashSet::new();
    let sub_w: Vec<u16> = BLOCKED_KEY.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
        .is_err()
        {
            return set;
        }
        let mut idx = 0u32;
        let mut name_buf = [0u16; 256];
        loop {
            let mut nlen = name_buf.len() as u32;
            let err = RegEnumValueW(
                hkey,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut nlen,
                None,
                None,
                None,
                None,
            );
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            idx += 1;
            if err.is_ok() {
                let s = String::from_utf16_lossy(&name_buf[..nlen as usize])
                    .trim()
                    .to_ascii_uppercase();
                if s.starts_with('{') {
                    set.insert(s);
                }
            }
        }
        let _ = RegCloseKey(hkey);
    }
    set
}

#[cfg(windows)]
fn expand_env_path(input: &str) -> String {
    use windows::core::PCWSTR;
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;

    if !input.contains('%') {
        return input.to_string();
    }
    let wide: Vec<u16> = input.encode_utf16().chain(Some(0)).collect();
    let mut buf = vec![0u16; 1024];
    let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
    if n > 0 && (n as usize) <= buf.len() {
        String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
    } else {
        input.to_string()
    }
}

#[cfg(windows)]
fn read_hkcr_default_str(subkey: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegGetValueW, HKEY_CLASSES_ROOT, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let mut size = 0u32;
    unsafe {
        if RegGetValueW(
            HKEY_CLASSES_ROOT,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR::null(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            None,
            None,
            Some(&mut size),
        )
        .is_err()
            || size < 2
        {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if RegGetValueW(
            HKEY_CLASSES_ROOT,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR::null(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut _),
            Some(&mut size),
        )
        .is_ok()
        {
            let wide: Vec<u16> = buf
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            let s = String::from_utf16_lossy(&wide).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

/// Scans third-party Windows Explorer context menu shell extensions (skipping core Windows DLLs).
#[cfg(windows)]
pub fn scan_context_menu_handlers() -> Vec<ContextMenuHandler> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CLASSES_ROOT, KEY_READ,
        KEY_WOW64_64KEY,
    };

    let blocked = read_blocked_clsids();
    let scopes = [
        (r"*\shellex\ContextMenuHandlers", "Archivos (*)"),
        (r"Directory\shellex\ContextMenuHandlers", "Carpetas"),
        (
            r"Directory\Background\shellex\ContextMenuHandlers",
            "Fondo / Escritorio",
        ),
        (r"Drive\shellex\ContextMenuHandlers", "Unidades"),
    ];

    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for (base, scope_lbl) in scopes {
        let base_w: Vec<u16> = base.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_CLASSES_ROOT,
                PCWSTR(base_w.as_ptr()),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut hkey,
            )
            .is_err()
            {
                continue;
            }
            let mut idx = 0u32;
            loop {
                let mut nbuf = [0u16; 256];
                let mut nlen = nbuf.len() as u32;
                if RegEnumKeyExW(
                    hkey,
                    idx,
                    PWSTR(nbuf.as_mut_ptr()),
                    &mut nlen,
                    None,
                    PWSTR::null(),
                    None,
                    None,
                )
                .is_err()
                {
                    break;
                }
                idx += 1;
                let name = String::from_utf16_lossy(&nbuf[..nlen as usize]);
                let clsid_raw = if name.starts_with('{') && name.ends_with('}') {
                    name.clone()
                } else {
                    match read_hkcr_default_str(&format!(r"{}\{}", base, name)) {
                        Some(v) if v.starts_with('{') => v,
                        _ => continue,
                    }
                };
                let clsid = clsid_raw.to_ascii_uppercase();
                let dll_raw = read_hkcr_default_str(&format!(r"CLSID\{}\InprocServer32", clsid))
                    .unwrap_or_default();
                let dll = expand_env_path(&dll_raw);
                let dll_low = dll.to_ascii_lowercase();
                // Skip built-in Windows shell32/system32 handlers (including bare DLL names like "shell32.dll"!)
                let is_bare_sys32 = !dll.contains('\\') && {
                    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
                    std::path::Path::new(&windir)
                        .join("System32")
                        .join(dll.trim_matches('"'))
                        .exists()
                };
                if dll.is_empty()
                    || is_bare_sys32
                    || dll_low.contains(r"\windows\system32\")
                    || dll_low.contains(r"\windows\syswow64\")
                    || dll_low.contains(r"%systemroot%\system32\")
                    || dll_low.contains(r"%windir%\system32\")
                {
                    continue;
                }

                if seen.insert((clsid.clone(), scope_lbl.to_string())) {
                    let enabled = !blocked.contains(&clsid);
                    out.push(ContextMenuHandler {
                        name,
                        clsid,
                        scope: scope_lbl.to_string(),
                        dll_path: dll,
                        enabled,
                    });
                }
            }
            let _ = RegCloseKey(hkey);
        }
    }

    out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    out
}

/// Reversibly enables or disables a shell extension CLSID via Windows' official `Shell Extensions\Blocked` key.
#[cfg(windows)]
pub fn set_context_menu_enabled(clsid: &str, enable: bool) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_SET_VALUE, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let clean = clsid.trim().to_ascii_uppercase();
    if !clean.starts_with('{') || !clean.ends_with('}') {
        return Err("CLSID inválido.".into());
    }

    let sub_w: Vec<u16> = BLOCKED_KEY.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = clean.encode_utf16().chain(Some(0)).collect();

    unsafe {
        let mut hkey = HKEY::default();
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            None,
            &mut hkey,
            None,
        )
        .ok()
        .map_err(|e| format!("No se pudo abrir clave Shell Extensions\\Blocked: {e}"))?;

        let res = if enable {
            let _ = RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr()));
            Ok(())
        } else {
            let reason: Vec<u16> = "Deshabilitado por TAI Booster\0".encode_utf16().collect();
            let bytes = std::slice::from_raw_parts(reason.as_ptr() as *const u8, reason.len() * 2);
            RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), 0, REG_SZ, Some(bytes))
                .ok()
                .map_err(|e| format!("No se pudo bloquear extensión: {e}"))
        };
        let _ = RegCloseKey(hkey);
        res
    }
}

#[cfg(not(windows))]
pub fn scan_context_menu_handlers() -> Vec<ContextMenuHandler> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn set_context_menu_enabled(_clsid: &str, _enable: bool) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}
