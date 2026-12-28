use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegHive {
    Hkcu,
    Hklm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StartupSource {
    RegistryRun {
        hive: RegHive,
        wow64_32: bool,
        value_name: String,
    },
    StartupFolder {
        common: bool,
        file_name: String,
        full_path: PathBuf,
    },
    ScheduledTask {
        task_path: String,
    },
}

impl StartupSource {
    pub fn kind_label(&self) -> &'static str {
        match self {
            StartupSource::RegistryRun { hive: RegHive::Hkcu, .. } => "Registro (Usuario)",
            StartupSource::RegistryRun { hive: RegHive::Hklm, wow64_32: false, .. } => "Registro (Sistema 64b)",
            StartupSource::RegistryRun { hive: RegHive::Hklm, wow64_32: true, .. } => "Registro (Sistema 32b)",
            StartupSource::StartupFolder { common: false, .. } => "Carpeta Inicio (Usuario)",
            StartupSource::StartupFolder { common: true, .. } => "Carpeta Inicio (Común)",
            StartupSource::ScheduledTask { .. } => "Tarea Programada",
        }
    }

    pub fn simple_kind(&self) -> &'static str {
        match self {
            StartupSource::RegistryRun { .. } => "Registro",
            StartupSource::StartupFolder { .. } => "Carpeta",
            StartupSource::ScheduledTask { .. } => "Tarea",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupItem {
    pub id: String,
    pub display_name: String,
    pub publisher: String,
    pub raw_command: String,
    pub resolved_exe_path: Option<PathBuf>,
    pub is_orphan: bool,
    pub is_system_sensitive: bool,
    pub enabled: bool,
    pub disabled_date_utc: Option<String>,
    pub source: StartupSource,
}

/// Decodes a 12-byte Windows `StartupApproved` binary value into `(enabled, optional_disabled_date)`.
/// Per Windows 10/11 Task Manager spec: even first byte (`0x02`/`0x00`) = enabled, odd (`0x03`) = disabled.
/// Bytes 4..12 hold a `FILETIME` (100ns ticks since 1601-01-01) when disabled.
pub fn decode_startup_approved(bytes: &[u8]) -> (bool, Option<String>) {
    if bytes.is_empty() {
        return (true, None);
    }
    let enabled = (bytes[0] % 2) == 0;
    if enabled || bytes.len() < 12 {
        return (enabled, None);
    }
    let ft = u64::from_le_bytes([
        bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
    ]);
    if ft == 0 {
        return (false, None);
    }
    // Convert FILETIME (1601) to Unix seconds (1970): offset = 11644473600 seconds
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let secs = ft / 10_000_000;
    if secs <= EPOCH_DIFF_SECS {
        return (false, None);
    }
    let unix = secs - EPOCH_DIFF_SECS;
    let (y, m, d) = unix_secs_to_ymd(unix);
    (false, Some(format!("{:04}-{:02}-{:02}", y, m, d)))
}

/// Encodes a 12-byte `StartupApproved` value (`enable = true` -> `[0x02, 0..0]`,
/// `enable = false` -> `[0x03, 0, 0, 0]` + current `FILETIME` LE).
pub fn encode_startup_approved(enable: bool, filetime_now: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    if enable {
        out[0] = 0x02;
    } else {
        out[0] = 0x03;
        out[4..12].copy_from_slice(&filetime_now.to_le_bytes());
    }
    out
}

fn unix_secs_to_ymd(secs: u64) -> (i64, u32, u32) {
    // Civil calendar from days since 1970-01-01 (Howard Hinnant algorithm)
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

/// Extracts the executable path from a Windows Run command line (handles quotes, spaces, env vars, rundll32).
pub fn extract_exe_from_command(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env_vars(trimmed);
    let s = expanded.trim();

    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            let candidate = rest[..end].trim();
            if !candidate.is_empty() {
                return Some(PathBuf::from(candidate));
            }
        }
    }

    // Unquoted path: try matching up to known executable extensions first (handles unquoted spaces like C:\Program Files\Foo\bar.exe /arg)
    let lower = s.to_ascii_lowercase();
    for ext in [".exe", ".bat", ".cmd", ".vbs", ".msc", ".com"] {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            let next_ok = s.len() == end
                || s.as_bytes()
                    .get(end)
                    .map(|b| b.is_ascii_whitespace() || *b == b'"')
                    .unwrap_or(true);
            if next_ok {
                return Some(PathBuf::from(s[..end].trim()));
            }
        }
    }

    s.split_whitespace().next().map(PathBuf::from)
}

#[cfg(windows)]
fn expand_env_vars(input: &str) -> String {
    use windows::core::PCWSTR;
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;

    if !input.contains('%') {
        return input.to_string();
    }
    let wide: Vec<u16> = input.encode_utf16().chain(Some(0)).collect();
    let mut buf = vec![0u16; 2048];
    let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
    if n > 0 && (n as usize) <= buf.len() {
        String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
    } else {
        input.to_string()
    }
}

#[cfg(not(windows))]
fn expand_env_vars(input: &str) -> String {
    input.to_string()
}

fn is_sensitive_system_entry(name: &str, exe: Option<&Path>) -> bool {
    let lower_name = name.to_ascii_lowercase();
    if lower_name.contains("securityhealth")
        || lower_name.contains("windows defender")
        || lower_name.contains("rtkaudu")
        || lower_name.contains("realtek hd audio")
        || lower_name.contains("syntpenh")
        || lower_name.contains("ctfmon")
    {
        return true;
    }
    if let Some(p) = exe {
        let lp = p.to_string_lossy().to_ascii_lowercase();
        if lp.ends_with("\\securityhealthsystray.exe")
            || lp.ends_with("\\rtkauduservice64.exe")
            || lp.ends_with("\\syntpenh.exe")
        {
            return true;
        }
    }
    false
}

/// Checks if a file path is genuinely missing on an online fixed drive (never flags disconnected USB drives!).
#[cfg(windows)]
fn check_is_orphan(exe: Option<&Path>) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    };
    use windows::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };

    let Some(path) = exe else {
        return false;
    };
    let s = path.to_string_lossy();
    // Only validate fully qualified drive paths (e.g. C:\...)
    let bytes = s.as_bytes();
    if bytes.len() < 3 || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return false;
    }
    let root: Vec<u16> = format!("{}:\\\0", bytes[0] as char).encode_utf16().collect();
    let dtype = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
    if dtype != 3 {
        // Not DRIVE_FIXED (skip USB / removable / network / disconnected drives)
        return false;
    }

    let wide: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = unsafe { GetLastError() };
        err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND
    } else {
        false
    }
}

#[cfg(not(windows))]
fn check_is_orphan(_exe: Option<&Path>) -> bool {
    false
}

/// Scans all Windows startup entries: HKCU/HKLM Run (64/32), Startup Folders, and 3rd-party Logon Tasks.
#[cfg(windows)]
pub fn scan_startup_items() -> Vec<StartupItem> {
    let mut items = Vec::new();
    // HKCU\Software\Microsoft\Windows\CurrentVersion\Run is shared (not WoW64-redirected) on 64-bit Windows
    scan_registry_run(RegHive::Hkcu, false, &mut items);
    scan_registry_run(RegHive::Hklm, false, &mut items);
    scan_registry_run(RegHive::Hklm, true, &mut items);
    scan_startup_folder(false, &mut items);
    scan_startup_folder(true, &mut items);
    scan_scheduled_logon_tasks(&mut items);

    // Sort: enabled first, non-system first, alphabetical
    items.sort_by(|a, b| {
        b.enabled
            .cmp(&a.enabled)
            .then_with(|| a.is_system_sensitive.cmp(&b.is_system_sensitive))
            .then_with(|| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            })
    });
    items
}

#[cfg(not(windows))]
pub fn scan_startup_items() -> Vec<StartupItem> {
    Vec::new()
}

/// Toggles a startup item on or off reversibly (100% compatible with Windows Task Manager!).
#[cfg(windows)]
pub fn set_startup_item_enabled(item: &StartupItem, enable: bool) -> Result<(), String> {
    match &item.source {
        StartupSource::RegistryRun {
            hive,
            wow64_32,
            value_name,
        } => set_registry_startup_approved(*hive, *wow64_32, false, value_name, enable),
        StartupSource::StartupFolder {
            common, file_name, ..
        } => {
            let hive = if *common { RegHive::Hklm } else { RegHive::Hkcu };
            set_registry_startup_approved(hive, false, true, file_name, enable)
        }
        StartupSource::ScheduledTask { task_path } => set_scheduled_task_enabled(task_path, enable),
    }
}

#[cfg(not(windows))]
pub fn set_startup_item_enabled(_item: &StartupItem, _enable: bool) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}

/// Removes an orphan Registry Run entry cleanly (creating a `.reg` backup is recommended before calling).
#[cfg(windows)]
pub fn delete_orphan_startup_entry(item: &StartupItem) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };

    match &item.source {
        StartupSource::RegistryRun {
            hive,
            wow64_32,
            value_name,
        } => {
            let root = match hive {
                RegHive::Hkcu => HKEY_CURRENT_USER,
                RegHive::Hklm => HKEY_LOCAL_MACHINE,
            };
            let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
                .encode_utf16()
                .collect();
            let val_w: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
            let sam = KEY_SET_VALUE
                | if *wow64_32 {
                    KEY_WOW64_32KEY
                } else {
                    KEY_WOW64_64KEY
                };
            unsafe {
                let mut hkey = HKEY::default();
                RegOpenKeyExW(root, PCWSTR(subkey.as_ptr()), 0, sam, &mut hkey)
                    .ok()
                    .map_err(|e| format!("No se pudo abrir clave Run: {e}"))?;
                let res = RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr())).ok();
                let _ = RegCloseKey(hkey);
                res.map_err(|e| format!("No se pudo eliminar valor huérfano: {e}"))?;

                // Also clean up any corresponding StartupApproved entry so no ghost state remains
                let app_sub = approved_subkey(*wow64_32, false);
                let app_sub_w: Vec<u16> = app_sub.encode_utf16().chain(Some(0)).collect();
                for target_root in [root, HKEY_CURRENT_USER] {
                    let mut ak = HKEY::default();
                    if RegOpenKeyExW(
                        target_root,
                        PCWSTR(app_sub_w.as_ptr()),
                        0,
                        KEY_SET_VALUE | KEY_WOW64_64KEY,
                        &mut ak,
                    )
                    .is_ok()
                    {
                        let _ = RegDeleteValueW(ak, PCWSTR(val_w.as_ptr()));
                        let _ = RegCloseKey(ak);
                    }
                }
                Ok(())
            }
        }
        StartupSource::StartupFolder { full_path, .. } => {
            std::fs::remove_file(full_path).map_err(|e| format!("No se pudo eliminar acceso directo: {e}"))
        }
        StartupSource::ScheduledTask { task_path } => delete_scheduled_task_with_backup(task_path),
    }
}

#[cfg(windows)]
fn delete_scheduled_task_with_backup(task_path: &str) -> Result<(), String> {
    use windows::core::{BSTR, VARIANT};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};

    let (folder_path, task_name) = match task_path.rfind('\\') {
        Some(pos) if pos > 0 => (&task_path[..pos], &task_path[pos + 1..]),
        Some(_) => ("\\", task_path.trim_start_matches('\\')),
        None => ("\\", task_path),
    };

    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let need_uninit = hr.is_ok();
        let res = (|| -> Result<(), String> {
            let svc: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("TaskScheduler COM error: {e}"))?;
            svc.Connect(
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
            )
            .map_err(|e| format!("TaskScheduler Connect error: {e}"))?;
            let folder = svc
                .GetFolder(&BSTR::from(folder_path))
                .map_err(|e| format!("GetFolder({}) error: {e}", folder_path))?;

            // Save XML backup before deleting!
            if let Ok(task) = folder.GetTask(&BSTR::from(task_name)) {
                if let Ok(xml) = task.Xml() {
                    let base = std::env::var("APPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_else(|_| std::env::temp_dir())
                        .join("TaiSoluciones")
                        .join("TAI-Booster")
                        .join("task-backups");
                    let _ = std::fs::create_dir_all(&base);
                    let safe_name: String = task_name
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                        .collect();
                    let _ = std::fs::write(base.join(format!("{}.xml", safe_name)), xml.to_string());
                }
            }

            folder
                .DeleteTask(&BSTR::from(task_name), 0)
                .map_err(|e| format!("No se pudo eliminar la tarea '{}': {e}", task_path))?;
            Ok(())
        })();
        if need_uninit {
            CoUninitialize();
        }
        res
    }
}

#[cfg(not(windows))]
pub fn delete_orphan_startup_entry(_item: &StartupItem) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(windows)]
fn approved_subkey(wow64_32: bool, is_folder: bool) -> &'static str {
    if is_folder {
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder"
    } else if wow64_32 {
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32"
    } else {
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run"
    }
}

#[cfg(windows)]
fn read_approved_state(hive: RegHive, wow64_32: bool, is_folder: bool, name: &str) -> (bool, Option<String>) {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let sub = approved_subkey(wow64_32, is_folder);
    // For HKLM entries, Windows Task Manager can place a per-user shadow block in HKCU!
    // Check HKCU override first when inspecting an HKLM entry.
    if hive == RegHive::Hklm {
        if let Some(bytes) = read_reg_binary(HKEY_CURRENT_USER, sub, name) {
            let (en, dt) = decode_startup_approved(&bytes);
            if !en {
                return (false, dt);
            }
        }
        if let Some(bytes) = read_reg_binary(HKEY_LOCAL_MACHINE, sub, name) {
            return decode_startup_approved(&bytes);
        }
        (true, None)
    } else if let Some(bytes) = read_reg_binary(HKEY_CURRENT_USER, sub, name) {
        decode_startup_approved(&bytes)
    } else {
        (true, None)
    }
}

#[cfg(windows)]
fn set_registry_startup_approved(
    hive: RegHive,
    wow64_32: bool,
    is_folder: bool,
    name: &str,
    enable: bool,
) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_BINARY,
        REG_OPTION_NON_VOLATILE,
    };
    use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;

    let ft_now = unsafe {
        let ft: FILETIME = GetSystemTimeAsFileTime();
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    };
    let payload = encode_startup_approved(enable, ft_now);
    let sub = approved_subkey(wow64_32, is_folder);
    let sub_w: Vec<u16> = sub.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();

    let root = match hive {
        RegHive::Hkcu => HKEY_CURRENT_USER,
        RegHive::Hklm => HKEY_LOCAL_MACHINE,
    };

    unsafe {
        let mut hkey = HKEY::default();
        RegCreateKeyExW(
            root,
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
        .map_err(|e| format!("No se pudo abrir StartupApproved: {e}"))?;

        let res = RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), 0, REG_BINARY, Some(&payload)).ok();
        let _ = RegCloseKey(hkey);
        res.map_err(|e| format!("Error guardando StartupApproved: {e}"))?;

        // When re-enabling an HKLM entry, ALSO clear any per-user shadow block in HKCU!
        if enable && hive == RegHive::Hklm {
            let mut hkcu_key = HKEY::default();
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sub_w.as_ptr()),
                0,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                &mut hkcu_key,
            )
            .is_ok()
            {
                let _ = RegDeleteValueW(hkcu_key, PCWSTR(val_w.as_ptr()));
                let _ = RegCloseKey(hkcu_key);
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn read_reg_binary(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    value: &str,
) -> Option<Vec<u8>> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_BINARY};

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let mut size = 0u32;
    unsafe {
        if RegGetValueW(
            root,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_BINARY,
            None,
            None,
            Some(&mut size),
        )
        .is_err()
            || size == 0
        {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if RegGetValueW(
            root,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_BINARY,
            None,
            Some(buf.as_mut_ptr() as *mut _),
            Some(&mut size),
        )
        .is_ok()
        {
            return Some(buf);
        }
    }
    None
}

#[cfg(windows)]
fn scan_registry_run(hive: RegHive, wow64_32: bool, out: &mut Vec<StartupItem>) {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::ERROR_NO_MORE_ITEMS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ,
    };

    let root = match hive {
        RegHive::Hkcu => HKEY_CURRENT_USER,
        RegHive::Hklm => HKEY_LOCAL_MACHINE,
    };
    let sub: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
        .encode_utf16()
        .collect();
    let sam = KEY_READ
        | if wow64_32 {
            KEY_WOW64_32KEY
        } else {
            KEY_WOW64_64KEY
        };

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sub.as_ptr()), 0, sam, &mut hkey).is_err() {
            return;
        }

        let mut max_name = 512u32;
        let mut max_val = 4096u32;
        let _ = RegQueryInfoKeyW(
            hkey,
            PWSTR::null(),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut max_name),
            Some(&mut max_val),
            None,
            None,
        );
        let mut name_buf = vec![0u16; (max_name as usize + 16).clamp(512, 32768)];
        let mut data_buf = vec![0u8; (max_val as usize + 64).clamp(2048, 262144)];

        let mut idx = 0u32;
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut val_type = 0u32;
            let mut data_len = data_buf.len() as u32;

            let err = RegEnumValueW(
                hkey,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut val_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            );
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            idx += 1;
            if err.is_err() {
                continue;
            }

            if val_type != REG_SZ.0 && val_type != REG_EXPAND_SZ.0 {
                continue;
            }
            let val_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let u16s: Vec<u16> = data_buf[..data_len as usize]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            let raw_cmd = String::from_utf16_lossy(&u16s);
            let resolved = extract_exe_from_command(&raw_cmd);
            let (desc, pub_name) = resolved
                .as_deref()
                .map(read_pe_version_info)
                .unwrap_or_default();
            let display = if !desc.is_empty() {
                desc
            } else {
                val_name.clone()
            };
            let (enabled, disabled_date) = read_approved_state(hive, wow64_32, false, &val_name);
            let is_orphan = check_is_orphan(resolved.as_deref());
            let is_sensitive = is_sensitive_system_entry(&val_name, resolved.as_deref());

            out.push(StartupItem {
                id: format!("reg:{:?}:{}:{}", hive, wow64_32, val_name),
                display_name: display,
                publisher: pub_name,
                raw_command: raw_cmd,
                resolved_exe_path: resolved,
                is_orphan,
                is_system_sensitive: is_sensitive,
                enabled,
                disabled_date_utc: disabled_date,
                source: StartupSource::RegistryRun {
                    hive,
                    wow64_32,
                    value_name: val_name,
                },
            });
        }

        let _ = RegCloseKey(hkey);
    }
}

#[cfg(windows)]
fn scan_startup_folder(common: bool, out: &mut Vec<StartupItem>) {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        FOLDERID_CommonStartup, FOLDERID_Startup, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
    };

    let folder_id = if common {
        &FOLDERID_CommonStartup
    } else {
        &FOLDERID_Startup
    };

    let dir_path = unsafe {
        let Ok(pwstr) = SHGetKnownFolderPath(folder_id, KF_FLAG_DEFAULT, None) else {
            return;
        };
        let s = pwstr.to_string().unwrap_or_default();
        CoTaskMemFree(Some(pwstr.0 as *const _));
        PathBuf::from(s)
    };

    let Ok(entries) = std::fs::read_dir(&dir_path) else {
        return;
    };

    let hive = if common { RegHive::Hklm } else { RegHive::Hkcu };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        if fname.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }

        let resolved = if fname.to_ascii_lowercase().ends_with(".lnk") {
            resolve_lnk_target_no_network(&path)
        } else {
            Some(path.clone())
        };
        let (desc, pub_name) = resolved
            .as_deref()
            .map(read_pe_version_info)
            .unwrap_or_default();
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| fname.clone());
        let display = if !desc.is_empty() { desc } else { stem };
        let (enabled, disabled_date) = read_approved_state(hive, false, true, &fname);
        let is_orphan = check_is_orphan(resolved.as_deref());
        let is_sensitive = is_sensitive_system_entry(&display, resolved.as_deref());

        out.push(StartupItem {
            id: format!("dir:{}:{}", common, fname),
            display_name: display,
            publisher: pub_name,
            raw_command: resolved
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| path.to_string_lossy().to_string()),
            resolved_exe_path: resolved,
            is_orphan,
            is_system_sensitive: is_sensitive,
            enabled,
            disabled_date_utc: disabled_date,
            source: StartupSource::StartupFolder {
                common,
                file_name: fname,
                full_path: path,
            },
        });
    }
}

/// Resolves a `.lnk` target via `IShellLinkW` + `IPersistFile::Load(STGM_READ)` WITHOUT calling
/// `IShellLinkW::Resolve`, so broken links to offline NAS drives NEVER freeze the UI.
#[cfg(windows)]
fn resolve_lnk_target_no_network(lnk: &Path) -> Option<PathBuf> {
    use windows::core::{Interface, PCWSTR};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED, STGM_READ,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let need_uninit = hr.is_ok();
        let res = (|| {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
            let pf: IPersistFile = link.cast().ok()?;
            let wide: Vec<u16> = lnk.to_string_lossy().encode_utf16().chain(Some(0)).collect();
            pf.Load(PCWSTR(wide.as_ptr()), STGM_READ).ok()?;
            let mut buf = [0u16; 1024];
            link.GetPath(&mut buf, std::ptr::null_mut(), 0).ok()?;
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            if len > 0 {
                Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
            } else {
                None
            }
        })();
        if need_uninit {
            CoUninitialize();
        }
        res
    }
}

/// Lists 3rd-party Scheduled Tasks with Logon or Boot triggers (excluding `\Microsoft\Windows\*`).
#[cfg(windows)]
fn scan_scheduled_logon_tasks(out: &mut Vec<StartupItem>) {
    use windows::core::{BSTR, Interface, VARIANT};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::System::TaskScheduler::{
        IExecAction, ITaskFolder, ITaskService, TaskScheduler, TASK_ACTION_EXEC,
        TASK_ACTION_TYPE, TASK_TRIGGER_BOOT, TASK_TRIGGER_LOGON, TASK_TRIGGER_TYPE2,
    };

    fn walk_folder(folder: &ITaskFolder, out: &mut Vec<StartupItem>) {
        unsafe {
            let folder_path = folder.Path().map(|b| b.to_string()).unwrap_or_default();
            if folder_path
                .to_ascii_lowercase()
                .starts_with("\\microsoft\\windows")
            {
                return;
            }

            if let Ok(tasks) = folder.GetTasks(0) {
                let count = tasks.Count().unwrap_or(0);
                for i in 1..=count {
                    let Ok(task) = tasks.get_Item(&VARIANT::from(i)) else {
                        continue;
                    };
                    let Ok(def) = task.Definition() else {
                        continue;
                    };
                    let Ok(triggers) = def.Triggers() else {
                        continue;
                    };
                    let mut t_cnt = 0i32;
                    let _ = triggers.Count(&mut t_cnt);
                    let mut is_logon_or_boot = false;
                    for ti in 1..=t_cnt {
                        if let Ok(trig) = triggers.get_Item(ti) {
                            let mut tt = TASK_TRIGGER_TYPE2(0);
                            if trig.Type(&mut tt).is_ok()
                                && (tt == TASK_TRIGGER_LOGON || tt == TASK_TRIGGER_BOOT)
                            {
                                is_logon_or_boot = true;
                                break;
                            }
                        }
                    }
                    if !is_logon_or_boot {
                        continue;
                    }

                    let mut exe_cmd = String::new();
                    if let Ok(actions) = def.Actions() {
                        let mut a_cnt = 0i32;
                        let _ = actions.Count(&mut a_cnt);
                        for ai in 1..=a_cnt {
                            if let Ok(act) = actions.get_Item(ai) {
                                let mut at = TASK_ACTION_TYPE(0);
                                if act.Type(&mut at).is_ok() && at == TASK_ACTION_EXEC {
                                    if let Ok(exec) = act.cast::<IExecAction>() {
                                        let mut p = BSTR::new();
                                        if exec.Path(&mut p).is_ok() {
                                            let path_s = p.to_string();
                                            let mut args_b = BSTR::new();
                                            let args_s = if exec.Arguments(&mut args_b).is_ok() {
                                                args_b.to_string()
                                            } else {
                                                String::new()
                                            };
                                            exe_cmd = if args_s.trim().is_empty() {
                                                path_s
                                            } else {
                                                format!("{} {}", path_s, args_s.trim())
                                            };
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let task_name = task.Name().map(|b| b.to_string()).unwrap_or_default();
                    let task_path = task.Path().map(|b| b.to_string()).unwrap_or_default();
                    let enabled = task.Enabled().map(|v| v.as_bool()).unwrap_or(true);
                    let resolved = extract_exe_from_command(&exe_cmd);
                    let (desc, pub_name) = resolved
                        .as_deref()
                        .map(read_pe_version_info)
                        .unwrap_or_default();
                    let display = if !desc.is_empty() {
                        desc
                    } else {
                        task_name.clone()
                    };
                    let is_orphan = check_is_orphan(resolved.as_deref());
                    let is_sensitive = is_sensitive_system_entry(&display, resolved.as_deref());

                    out.push(StartupItem {
                        id: format!("task:{}", task_path),
                        display_name: display,
                        publisher: pub_name,
                        raw_command: exe_cmd,
                        resolved_exe_path: resolved,
                        is_orphan,
                        is_system_sensitive: is_sensitive,
                        enabled,
                        disabled_date_utc: None,
                        source: StartupSource::ScheduledTask { task_path },
                    });
                }
            }

            if let Ok(subs) = folder.GetFolders(0) {
                let sc = subs.Count().unwrap_or(0);
                for i in 1..=sc {
                    if let Ok(sub) = subs.get_Item(&VARIANT::from(i)) {
                        walk_folder(&sub, out);
                    }
                }
            }
        }
    }

    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let need_uninit = hr.is_ok();
        if let Ok(svc) = CoCreateInstance::<_, ITaskService>(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
        {
            if svc
                .Connect(
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                )
                .is_ok()
            {
                if let Ok(root) = svc.GetFolder(&BSTR::from("\\")) {
                    walk_folder(&root, out);
                }
            }
        }
        if need_uninit {
            CoUninitialize();
        }
    }
}

#[cfg(windows)]
fn set_scheduled_task_enabled(task_path: &str, enable: bool) -> Result<(), String> {
    use windows::core::{BSTR, VARIANT};
    use windows::Win32::Foundation::VARIANT_BOOL;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};

    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let need_uninit = hr.is_ok();
        let res = (|| -> Result<(), String> {
            let svc: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("TaskScheduler COM error: {e}"))?;
            svc.Connect(
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
            )
            .map_err(|e| format!("TaskScheduler Connect error: {e}"))?;
            let root = svc
                .GetFolder(&BSTR::from("\\"))
                .map_err(|e| format!("GetFolder error: {e}"))?;
            let task = root
                .GetTask(&BSTR::from(task_path))
                .map_err(|e| format!("GetTask({}) error: {e}", task_path))?;
            task.SetEnabled(VARIANT_BOOL::from(enable))
                .map_err(|e| format!("SetEnabled error: {e}"))?;
            Ok(())
        })();
        if need_uninit {
            CoUninitialize();
        }
        res
    }
}

/// Reads `FileDescription` and `CompanyName` from a Windows PE executable's `VS_VERSIONINFO`.
#[cfg(windows)]
fn read_pe_version_info(path: &Path) -> (String, String) {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };

    let wide: Vec<u16> = path.to_string_lossy().encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut handle = 0u32;
        let sz = GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), Some(&mut handle));
        if sz == 0 {
            return (String::new(), String::new());
        }
        let mut buf = vec![0u8; sz as usize];
        if GetFileVersionInfoW(PCWSTR(wide.as_ptr()), 0, sz, buf.as_mut_ptr() as *mut _).is_err() {
            return (String::new(), String::new());
        }

        // Query translation table for language/codepage
        let trans_q: Vec<u16> = "\\VarFileInfo\\Translation\0".encode_utf16().collect();
        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let (lang, cp) = if VerQueryValueW(
            buf.as_ptr() as *const _,
            PCWSTR(trans_q.as_ptr()),
            &mut ptr,
            &mut len,
        )
        .as_bool()
            && !ptr.is_null()
            && len >= 4
        {
            let pair = std::slice::from_raw_parts(ptr as *const u16, 2);
            (pair[0], pair[1])
        } else {
            (0x0409, 0x04B0)
        };

        let query_str = |field: &str| -> String {
            let q: Vec<u16> = format!("\\StringFileInfo\\{:04x}{:04x}\\{}\0", lang, cp, field)
                .encode_utf16()
                .collect();
            let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
            let mut l = 0u32;
            if VerQueryValueW(buf.as_ptr() as *const _, PCWSTR(q.as_ptr()), &mut p, &mut l)
                .as_bool()
                && !p.is_null()
                && l > 1
            {
                let sl = std::slice::from_raw_parts(p as *const u16, l as usize);
                let end = sl.iter().position(|&c| c == 0).unwrap_or(sl.len());
                String::from_utf16_lossy(&sl[..end]).trim().to_string()
            } else {
                String::new()
            }
        };

        (query_str("FileDescription"), query_str("CompanyName"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_approved_12byte_roundtrip() {
        let enabled_bytes = encode_startup_approved(true, 0);
        assert_eq!(enabled_bytes[0], 0x02);
        assert_eq!(decode_startup_approved(&enabled_bytes), (true, None));

        // 2026-01-01 00:00:00 UTC in FILETIME
        let ft_2026: u64 = (1_767_225_600u64 + 11_644_473_600u64) * 10_000_000;
        let disabled_bytes = encode_startup_approved(false, ft_2026);
        assert_eq!(disabled_bytes[0], 0x03);
        let (en, dt) = decode_startup_approved(&disabled_bytes);
        assert!(!en);
        assert_eq!(dt.as_deref(), Some("2026-01-01"));
    }

    #[test]
    fn extracts_quoted_and_unquoted_exe_paths() {
        assert_eq!(
            extract_exe_from_command(r#""C:\Program Files\Discord\Update.exe" --processStart Discord.exe"#),
            Some(PathBuf::from(r"C:\Program Files\Discord\Update.exe"))
        );
        assert_eq!(
            extract_exe_from_command(r"C:\Program Files\My App\tool.exe /minimized"),
            Some(PathBuf::from(r"C:\Program Files\My App\tool.exe"))
        );
    }
}
