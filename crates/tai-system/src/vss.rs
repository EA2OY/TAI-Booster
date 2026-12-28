//! Gestor de Puntos de Restauración del Sistema (VSS / `SRSetRestorePointW`).

use std::os::windows::process::CommandExt;
use std::process::Command;

use serde::{Deserialize, Serialize};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePointInfo {
    pub sequence_number: u32,
    pub description: String,
    pub creation_time: String,
}

/// Lists existing Windows System Restore points via PowerShell `Get-ComputerRestorePoint`.
pub fn list_restore_points() -> Vec<RestorePointInfo> {
    let script = "Get-ComputerRestorePoint | Select-Object SequenceNumber,Description,CreationTime | ConvertTo-Json -Compress";
    let Ok(out) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text.trim()) else {
        return Vec::new();
    };
    let arr: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => Vec::new(),
    };
    let mut out_list = Vec::new();
    for item in arr {
        let seq = item
            .get("SequenceNumber")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let desc = item
            .get("Description")
            .and_then(|v| v.as_str())
            .unwrap_or("Punto de restauración")
            .to_string();
        let raw_time = item
            .get("CreationTime")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        // Format WMI timestamp "20261228043012..." -> "2026-12-28 04:30"
        let formatted = if raw_time.len() >= 12 && raw_time.chars().take(12).all(|c| c.is_ascii_digit()) {
            format!(
                "{}-{}-{} {}:{}",
                &raw_time[0..4],
                &raw_time[4..6],
                &raw_time[6..8],
                &raw_time[8..10],
                &raw_time[10..12]
            )
        } else {
            raw_time.to_string()
        };
        out_list.push(RestorePointInfo {
            sequence_number: seq,
            description: desc,
            creation_time: formatted,
        });
    }
    out_list.sort_by(|a, b| b.sequence_number.cmp(&a.sequence_number));
    out_list
}

/// Creates a new Windows System Restore point via native `SRSetRestorePointW` (bypassing the 24h throttle cleanly).
#[cfg(windows)]
pub fn create_restore_point(description: &str) -> Result<String, String> {
    use windows::Win32::System::Restore::{
        SRSetRestorePointW, BEGIN_SYSTEM_CHANGE, END_SYSTEM_CHANGE, MODIFY_SETTINGS,
        RESTOREPOINTINFOW, STATEMGRSTATUS,
    };

    // Temporarily allow manual restore point creation within 24 hours, saving original value!
    let prev_freq = set_restore_frequency_zero();

    let mut desc_buf = [0u16; 256];
    for (i, ch) in description.encode_utf16().take(255).enumerate() {
        desc_buf[i] = ch;
    }

    let mut info = RESTOREPOINTINFOW {
        dwEventType: BEGIN_SYSTEM_CHANGE,
        dwRestorePtType: MODIFY_SETTINGS,
        llSequenceNumber: 0,
        szDescription: desc_buf,
    };
    let mut status = STATEMGRSTATUS::default();

    let res = unsafe {
        if !SRSetRestorePointW(&info, &mut status).as_bool() {
            let err_code = status.nStatus.0;
            Err(format!(
                "No se pudo crear el punto de restauración (código {}). Verifica que Protección del sistema esté habilitada en C:.",
                err_code
            ))
        } else {
            info.dwEventType = END_SYSTEM_CHANGE;
            info.llSequenceNumber = status.llSequenceNumber;
            let _ = SRSetRestorePointW(&info, &mut status);
            let seq = status.llSequenceNumber;
            Ok(format!(
                "Punto de restauración '{}' creado correctamente (#{}).",
                description, seq
            ))
        }
    };

    // Always restore or delete SystemRestorePointCreationFrequency so 24h Windows default is preserved!
    restore_frequency_value(prev_freq);
    res
}

#[cfg(windows)]
fn set_restore_frequency_zero() -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegGetValueW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, REG_OPTION_NON_VOLATILE, RRF_RT_REG_DWORD,
    };
    let sub: Vec<u16> = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let val: Vec<u16> = "SystemRestorePointCreationFrequency\0".encode_utf16().collect();
    let mut prev: Option<u32> = None;
    unsafe {
        let mut old_val = 0u32;
        let mut len = 4u32;
        if RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub.as_ptr()),
            PCWSTR(val.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut old_val as *mut u32 as *mut _),
            Some(&mut len),
        )
        .is_ok()
        {
            prev = Some(old_val);
        }
        let mut hkey = HKEY::default();
        if RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            None,
            &mut hkey,
            None,
        )
        .is_ok()
        {
            let zero = 0u32.to_le_bytes();
            let _ = RegSetValueExW(hkey, PCWSTR(val.as_ptr()), 0, REG_DWORD, Some(&zero));
            let _ = RegCloseKey(hkey);
        }
    }
    prev
}

#[cfg(windows)]
fn restore_frequency_value(prev: Option<u32>) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD,
    };
    let sub: Vec<u16> = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let val: Vec<u16> = "SystemRestorePointCreationFrequency\0".encode_utf16().collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub.as_ptr()),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
        .is_ok()
        {
            match prev {
                Some(v) => {
                    let bytes = v.to_le_bytes();
                    let _ = RegSetValueExW(hkey, PCWSTR(val.as_ptr()), 0, REG_DWORD, Some(&bytes));
                }
                None => {
                    let _ = RegDeleteValueW(hkey, PCWSTR(val.as_ptr()));
                }
            }
            let _ = RegCloseKey(hkey);
        }
    }
}

/// Enables Windows System Restore protection on `C:\`.
pub fn enable_system_restore_c() -> Result<String, String> {
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Enable-ComputerRestore -Drive 'C:\\'",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("No se pudo habilitar Restaurar Sistema: {e}"))?;
    if out.status.success() {
        Ok("Protección del sistema (VSS) habilitada en C:\\.".into())
    } else {
        Err(format!(
            "No se pudo habilitar en C:\\: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Deletes the oldest VSS shadow copy on `C:` to reclaim disk space while preserving recent restore points.
pub fn delete_oldest_restore_shadow() -> Result<String, String> {
    let out = Command::new("vssadmin.exe")
        .args(["delete", "shadows", "/for=C:", "/oldest", "/quiet"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("vssadmin falló: {e}"))?;
    if out.status.success() {
        Ok("Punto de restauración / sombra VSS más antigua eliminada en C:.".into())
    } else {
        Err("No hay sombras VSS antiguas eliminables (o requiere privilegios de Administrador).".into())
    }
}

#[cfg(not(windows))]
pub fn create_restore_point(_description: &str) -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}
