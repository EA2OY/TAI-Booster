//! Desinstalador Avanzado Win32 (HKLM 64/32 + HKCU) + Apps UWP/AppX con protección anti-brick.

use std::os::windows::process::CommandExt;
use std::process::Command;

use serde::{Deserialize, Serialize};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub id: String,
    pub display_name: String,
    pub publisher: String,
    pub version: String,
    pub install_location: String,
    pub uninstall_string: String,
    pub estimated_size_bytes: u64,
    pub is_uwp: bool,
    pub source_label: String,
}

/// Hardcoded anti-brick denylist for critical Windows UWP/AppX packages.
pub fn is_protected_uwp_package(name: &str, non_removable: bool, is_framework: bool, sig: &str) -> bool {
    if non_removable || is_framework || sig.eq_ignore_ascii_case("System") {
        return true;
    }
    let low = name.to_ascii_lowercase();
    const CRITICAL_FRAGMENTS: &[&str] = &[
        "windowsstore",
        "storepurchaseapp",
        "desktopappinstaller",
        "sechealthui",
        "windowsterminal",
        "vclibs",
        "ui.xaml",
        "net.native",
        "shellexperience",
        "startmenuexperience",
        "aad.brokerplugin",
        "accountsControl",
        "lockapp",
        "immersivecontrolpanel",
        "windows.photos",
        "screensketch",
        "heifimageextension",
        "webpimageextension",
        "vp9videoextensions",
        "winget",
    ];
    CRITICAL_FRAGMENTS
        .iter()
        .any(|f| low.contains(&f.to_ascii_lowercase()))
}

#[cfg(windows)]
fn read_reg_sz_hkey(
    hkey: windows::Win32::System::Registry::HKEY,
    val_name: &str,
) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegQueryValueExW, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE};

    let val_w: Vec<u16> = val_name.encode_utf16().chain(Some(0)).collect();
    let mut vtype = REG_VALUE_TYPE(0);
    let mut len = 0u32;
    unsafe {
        if RegQueryValueExW(hkey, PCWSTR(val_w.as_ptr()), None, Some(&mut vtype), None, Some(&mut len)).is_err()
            || len < 2
            || (vtype != REG_SZ && vtype != REG_EXPAND_SZ)
        {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        if RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut vtype),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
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

#[cfg(windows)]
fn read_reg_dword_hkey(hkey: windows::Win32::System::Registry::HKEY, val_name: &str) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegQueryValueExW, REG_DWORD, REG_VALUE_TYPE};

    let val_w: Vec<u16> = val_name.encode_utf16().chain(Some(0)).collect();
    let mut vtype = REG_VALUE_TYPE(0);
    let mut data = 0u32;
    let mut len = 4u32;
    unsafe {
        if RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut vtype),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut len),
        )
        .is_ok()
            && vtype == REG_DWORD
        {
            return Some(data);
        }
    }
    None
}

#[cfg(windows)]
fn scan_win32_uninstall_hive(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    source_label: &str,
    out: &mut Vec<InstalledApp>,
) {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, KEY_READ, KEY_WOW64_64KEY,
    };

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hbase = HKEY::default();
        if RegOpenKeyExW(
            root,
            PCWSTR(sub_w.as_ptr()),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hbase,
        )
        .is_err()
        {
            return;
        }
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            if RegEnumKeyExW(
                hbase,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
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
            let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let kw: Vec<u16> = key_name.encode_utf16().chain(Some(0)).collect();
            let mut hsub = HKEY::default();
            if RegOpenKeyExW(
                hbase,
                PCWSTR(kw.as_ptr()),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut hsub,
            )
            .is_err()
            {
                continue;
            }

            let is_sys = read_reg_dword_hkey(hsub, "SystemComponent").unwrap_or(0) == 1;
            let has_parent = read_reg_sz_hkey(hsub, "ParentKeyName").is_some();
            if !is_sys && !has_parent {
                if let (Some(display_name), Some(uninstall_string)) = (
                    read_reg_sz_hkey(hsub, "DisplayName"),
                    read_reg_sz_hkey(hsub, "UninstallString"),
                ) {
                    let publisher = read_reg_sz_hkey(hsub, "Publisher").unwrap_or_default();
                    let version = read_reg_sz_hkey(hsub, "DisplayVersion").unwrap_or_default();
                    let install_location =
                        read_reg_sz_hkey(hsub, "InstallLocation").unwrap_or_default();
                    let kb = read_reg_dword_hkey(hsub, "EstimatedSize").unwrap_or(0) as u64;

                    out.push(InstalledApp {
                        id: format!("win32:{}:{}", source_label, key_name),
                        display_name,
                        publisher,
                        version,
                        install_location,
                        uninstall_string,
                        estimated_size_bytes: kb * 1024,
                        is_uwp: false,
                        source_label: source_label.to_string(),
                    });
                }
            }
            let _ = RegCloseKey(hsub);
        }
        let _ = RegCloseKey(hbase);
    }
}

#[cfg(windows)]
fn scan_uwp_apps(out: &mut Vec<InstalledApp>) {
    let script = "Get-AppxPackage | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable } | Select-Object Name,PackageFullName,Publisher,Version,NonRemovable,IsFramework,SignatureKind | ConvertTo-Json -Compress";
    let Ok(res) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return;
    };
    if !res.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&res.stdout);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text.trim()) else {
        return;
    };
    let arr: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => Vec::new(),
    };
    for item in arr {
        let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("");
        let full = item
            .get("PackageFullName")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let sig = item
            .get("SignatureKind")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let non_rem = item
            .get("NonRemovable")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let is_fw = item
            .get("IsFramework")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if name.is_empty() || full.is_empty() || is_protected_uwp_package(name, non_rem, is_fw, sig) {
            continue;
        }
        let version = item
            .get("Version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let pub_raw = item
            .get("Publisher")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let publisher = pub_raw
            .split(',')
            .find_map(|part| part.trim().strip_prefix("CN="))
            .unwrap_or(pub_raw)
            .to_string();

        let pretty_name = name
            .strip_prefix("Microsoft.")
            .unwrap_or(name)
            .replace('.', " ");

        out.push(InstalledApp {
            id: format!("uwp:{}", full),
            display_name: pretty_name,
            publisher,
            version,
            install_location: String::new(),
            uninstall_string: full.to_string(),
            estimated_size_bytes: 0,
            is_uwp: true,
            source_label: "App Store (UWP)".into(),
        });
    }
}

/// Scans all installed Win32 programs (HKLM 64/32 + HKCU) and safely removable UWP/AppX apps.
#[cfg(windows)]
pub fn scan_installed_apps(include_uwp: bool) -> Vec<InstalledApp> {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let mut apps = Vec::new();
    scan_win32_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "Win32 (64-bit)",
        &mut apps,
    );
    scan_win32_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        "Win32 (32-bit)",
        &mut apps,
    );
    scan_win32_uninstall_hive(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        "Usuario",
        &mut apps,
    );
    if include_uwp {
        scan_uwp_apps(&mut apps);
    }

    apps.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
    });
    apps
}

#[cfg(windows)]
fn expand_env_str(input: &str) -> String {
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

#[cfg(windows)]
fn split_exe_and_args(cmd: &str) -> (String, String) {
    let t = cmd.trim();
    if let Some(rest) = t.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
    }
    let low = t.to_ascii_lowercase();
    for ext in [".exe", ".msi", ".bat", ".cmd"] {
        if let Some(pos) = low.find(ext) {
            let end = pos + ext.len();
            let boundary = t.len() == end
                || t.as_bytes()
                    .get(end)
                    .map(|b| b.is_ascii_whitespace())
                    .unwrap_or(true);
            if boundary {
                return (t[..end].trim().to_string(), t[end..].trim().to_string());
            }
        }
    }
    match t.split_once(char::is_whitespace) {
        Some((e, a)) => (e.to_string(), a.trim().to_string()),
        None => (t.to_string(), String::new()),
    }
}

/// Launches the official uninstaller for a Win32 app (directly via `CreateProcessW` without `cmd.exe /C`
/// quote mangling, falling back to `ShellExecuteExW` if elevation is required) or removes a safe UWP/AppX package.
#[cfg(windows)]
pub fn uninstall_app(app: &InstalledApp) -> Result<String, String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, ERROR_ELEVATION_REQUIRED, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        CreateProcessW, GetExitCodeProcess, WaitForSingleObject, INFINITE,
        PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    if app.is_uwp {
        if is_protected_uwp_package(&app.uninstall_string, false, false, "") {
            return Err("Paquete UWP protegido del sistema: bloqueado por seguridad.".into());
        }
        let script = format!(
            "Remove-AppxPackage -Package '{}'",
            app.uninstall_string.replace('\'', "''")
        );
        let out = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("No se pudo ejecutar Remove-AppxPackage: {e}"))?;
        if out.status.success() {
            Ok(format!(
                "Aplicación UWP '{}' desinstalada correctamente.",
                app.display_name
            ))
        } else {
            Err(format!(
                "Error desinstalando '{}': {}",
                app.display_name,
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    } else {
        let raw_cmd = app.uninstall_string.trim();
        if raw_cmd.is_empty() {
            return Err("Esta entrada no tiene comando de desinstalación válido.".into());
        }
        let expanded = expand_env_str(raw_cmd);
        let mut cmd_w: Vec<u16> = expanded.encode_utf16().chain(Some(0)).collect();
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();

        let create_res = unsafe {
            CreateProcessW(
                PCWSTR::null(),
                PWSTR(cmd_w.as_mut_ptr()),
                None,
                None,
                false,
                PROCESS_CREATION_FLAGS(0),
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            )
        };

        let proc_handle = match create_res {
            Ok(()) => {
                unsafe {
                    let _ = CloseHandle(pi.hThread);
                }
                pi.hProcess
            }
            Err(e) if e.code() == ERROR_ELEVATION_REQUIRED.to_hresult() => {
                // Fallback to ShellExecuteExW (handles UAC prompt when TAI Booster is not elevated)
                let (exe, args) = split_exe_and_args(&expanded);
                let exe_w: Vec<u16> = exe.encode_utf16().chain(Some(0)).collect();
                let args_w: Vec<u16> = args.encode_utf16().chain(Some(0)).collect();
                let mut sei = SHELLEXECUTEINFOW {
                    cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
                    fMask: SEE_MASK_NOCLOSEPROCESS,
                    lpFile: PCWSTR(exe_w.as_ptr()),
                    lpParameters: if args.is_empty() {
                        PCWSTR::null()
                    } else {
                        PCWSTR(args_w.as_ptr())
                    },
                    nShow: SW_SHOWNORMAL.0,
                    ..Default::default()
                };
                unsafe {
                    ShellExecuteExW(&mut sei)
                        .map_err(|se| format!("No se pudo lanzar el desinstalador: {se}"))?;
                }
                sei.hProcess
            }
            Err(e) => {
                return Err(format!(
                    "No se pudo lanzar el desinstalador de '{}': {e}",
                    app.display_name
                ));
            }
        };

        let mut exit_code = 0u32;
        if !proc_handle.is_invalid() {
            unsafe {
                let _ = WaitForSingleObject(proc_handle, INFINITE);
                let _ = GetExitCodeProcess(proc_handle, &mut exit_code);
                let _ = CloseHandle(proc_handle);
            }
        }

        if exit_code == 0 || exit_code == 3010 || exit_code == STILL_ACTIVE.0 as u32 {
            Ok(format!(
                "Desinstalador de '{}' finalizado correctamente. Puedes revisar restos ahora.",
                app.display_name
            ))
        } else if exit_code == 1602 || exit_code == 1223 {
            Err(format!(
                "Desinstalación de '{}' cancelada por el usuario.",
                app.display_name
            ))
        } else {
            Err(format!(
                "El desinstalador de '{}' finalizó con código de error {}.",
                app.display_name, exit_code
            ))
        }
    }
}

#[cfg(not(windows))]
pub fn scan_installed_apps(_include_uwp: bool) -> Vec<InstalledApp> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn uninstall_app(_app: &InstalledApp) -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uwp_antibrick_denylist_protects_critical_packages() {
        assert!(is_protected_uwp_package("Microsoft.WindowsStore", false, false, "Store"));
        assert!(is_protected_uwp_package("Microsoft.DesktopAppInstaller", false, false, "Store"));
        assert!(is_protected_uwp_package("Microsoft.SecHealthUI", false, false, "System"));
        assert!(is_protected_uwp_package("Microsoft.VCLibs.140.00", false, true, "Store"));
        assert!(!is_protected_uwp_package("Microsoft.BingNews", false, false, "Store"));
        assert!(!is_protected_uwp_package("SpotifyAB.SpotifyMusic", false, false, "Store"));
    }
}
