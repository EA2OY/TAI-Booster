//! Instalación local de paquetes `.cab` / `.inf` / `.zip` con `expand.exe` + `pnputil.exe`,
//! backup completo de controladores de terceros y diálogos nativos de selección.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverInstallResult {
    pub success: bool,
    pub reboot_required: bool,
    pub exit_code: i32,
    pub message: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverBackupResult {
    pub folder: PathBuf,
    pub exported_inf_count: usize,
    pub restore_script: PathBuf,
    pub message: String,
}

/// Decodes raw Windows CLI output that may be UTF-8, ANSI (`GetACP()` — used by `pnputil` when
/// redirected without a console!), or OEM (`GetOEMCP()` — CP850/CP437).
#[cfg(windows)]
pub fn decode_oem_bytes(bytes: &[u8]) -> String {
    use windows::Win32::Globalization::{
        GetACP, GetOEMCP, MultiByteToWideChar, MULTI_BYTE_TO_WIDE_CHAR_FLAGS,
    };

    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }
    let decode_cp = |cp: u32| -> Option<String> {
        unsafe {
            let needed = MultiByteToWideChar(cp, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None);
            if needed <= 0 {
                return None;
            }
            let mut wide = vec![0u16; needed as usize];
            let written =
                MultiByteToWideChar(cp, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, Some(&mut wide));
            if written > 0 {
                Some(String::from_utf16_lossy(&wide[..written as usize]))
            } else {
                None
            }
        }
    };
    let acp_s = decode_cp(unsafe { GetACP() });
    let oem_s = decode_cp(unsafe { GetOEMCP() });
    // On Spanish/Western Windows, pnputil redirected to pipe writes CP1252 (0xF3='ó', 0xED='í', 0xE1='á'),
    // which OEM CP850 misreads as '¾', 'Ý', 'ß'. Prefer whichever produces clean Latin accented chars!
    match (acp_s, oem_s) {
        (Some(a), Some(o)) => {
            let bad_oem = o.chars().filter(|&c| matches!(c, '¾' | 'ß' | 'Ý' | 'ð' | '¢' | '£')).count();
            let bad_acp = a.chars().filter(|&c| matches!(c, '¡' | '¢' | '£' | '¤' | '¥')).count();
            if bad_oem > bad_acp {
                a
            } else {
                o
            }
        }
        (Some(a), None) => a,
        (None, Some(o)) => o,
        (None, None) => String::from_utf8_lossy(bytes).to_string(),
    }
}

#[cfg(not(windows))]
pub fn decode_oem_bytes(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_string()
}

fn pnputil_exe() -> PathBuf {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(windir).join("System32").join("pnputil.exe")
}

fn expand_exe() -> PathBuf {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(windir).join("System32").join("expand.exe")
}

/// Installs a local driver package (`.inf`, `.cab` from Microsoft Update Catalog, or `.zip`).
pub fn install_local_driver(source: &Path) -> Result<DriverInstallResult, String> {
    if !source.exists() {
        return Err(format!("El archivo no existe: {}", source.display()));
    }
    let ext = source
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut temp_dir: Option<PathBuf> = None;

    let target_arg: String = match ext.as_str() {
        "inf" => source.to_string_lossy().to_string(),
        "cab" => {
            let dir = std::env::temp_dir().join(format!("TAI-DriverCab-{}", ts));
            std::fs::create_dir_all(&dir)
                .map_err(|e| format!("No se pudo crear carpeta temporal: {e}"))?;
            let out = Command::new(expand_exe())
                .args([
                    "-F:*",
                    &source.to_string_lossy(),
                    &dir.to_string_lossy(),
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("No se pudo ejecutar expand.exe: {e}"))?;
            if !out.status.success() {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(format!(
                    "Error extrayendo paquete .cab: {}",
                    decode_oem_bytes(&out.stdout)
                ));
            }
            let pattern = dir.join("*.inf").to_string_lossy().to_string();
            temp_dir = Some(dir);
            pattern
        }
        "zip" => {
            let dir = std::env::temp_dir().join(format!("TAI-DriverZip-{}", ts));
            std::fs::create_dir_all(&dir)
                .map_err(|e| format!("No se pudo crear carpeta temporal: {e}"))?;
            let ps_script = format!(
                "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                source.to_string_lossy().replace('\'', "''"),
                dir.to_string_lossy().replace('\'', "''")
            );
            let out = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("No se pudo descomprimir .zip: {e}"))?;
            if !out.status.success() {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(format!(
                    "Error extrayendo .zip: {}",
                    decode_oem_bytes(&out.stderr)
                ));
            }
            let pattern = dir.join("*.inf").to_string_lossy().to_string();
            temp_dir = Some(dir);
            pattern
        }
        _ => {
            return Err(
                "Formato no soportado. Selecciona un archivo .cab (Microsoft Update Catalog), .inf o .zip."
                    .into(),
            )
        }
    };

    let mut cmd = Command::new(pnputil_exe());
    cmd.arg("/add-driver").arg(&target_arg);
    if temp_dir.is_some() {
        cmd.arg("/subdirs");
    }
    cmd.arg("/install").creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("No se pudo ejecutar pnputil.exe: {e}"))?;
    let code = output.status.code().unwrap_or(-1);
    let stdout = decode_oem_bytes(&output.stdout);
    let stderr = decode_oem_bytes(&output.stderr);
    let details = format!("{}\n{}", stdout.trim(), stderr.trim())
        .trim()
        .to_string();

    // Trigger PnP rescan so newly installed drivers immediately bind to orphan devices
    let _ = Command::new(pnputil_exe())
        .arg("/scan-devices")
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    if let Some(dir) = temp_dir {
        let _ = std::fs::remove_dir_all(dir);
    }

    let success = code == 0 || code == 3010;
    let reboot_required = code == 3010;
    let message = if code == 0 {
        "Controlador instalado correctamente y hardware re-escaneado.".into()
    } else if code == 3010 {
        "Controlador instalado correctamente. Reinicia Windows para completar la activación.".into()
    } else if code == 259 {
        "El paquete se añadió al almacén de drivers, pero ningún dispositivo pendiente coincidió con él (o ya tiene un driver más reciente).".into()
    } else {
        format!(
            "pnputil finalizó con código {}. Revisa que el paquete corresponda a este dispositivo.",
            code
        )
    };

    Ok(DriverInstallResult {
        success,
        reboot_required,
        exit_code: code,
        message,
        details,
    })
}

fn count_inf_files(dir: &Path) -> usize {
    let mut total = 0usize;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total += count_inf_files(&p);
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("inf"))
            .unwrap_or(false)
        {
            total += 1;
        }
    }
    total
}

/// Exports all installed 3rd-party Windows drivers into `dest_dir` and generates `Restaurar-Drivers.bat`.
pub fn backup_all_drivers(dest_dir: &Path) -> Result<DriverBackupResult, String> {
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("No se pudo crear la carpeta de respaldo: {e}"))?;

    let output = Command::new(pnputil_exe())
        .args(["/export-driver", "*", &dest_dir.to_string_lossy()])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("No se pudo ejecutar pnputil /export-driver: {e}"))?;

    let code = output.status.code().unwrap_or(-1);
    if code != 0 {
        let details = decode_oem_bytes(&output.stdout);
        return Err(format!(
            "pnputil /export-driver falló (código {}): {}",
            code,
            details.trim()
        ));
    }

    let exported_inf_count = count_inf_files(dest_dir);
    let restore_script = dest_dir.join("Restaurar-Drivers.bat");
    let script_content = concat!(
        "@echo off\r\n",
        "echo ============================================================\r\n",
        "echo   TAI Booster - Restauracion de Drivers de Terceros\r\n",
        "echo   Ejecutar como Administrador tras reinstalar Windows\r\n",
        "echo ============================================================\r\n",
        "echo.\r\n",
        "pnputil /add-driver \"%~dp0*.inf\" /subdirs /install\r\n",
        "pnputil /scan-devices\r\n",
        "echo.\r\n",
        "echo Proceso finalizado. Reinicia el equipo si Windows lo solicita.\r\n",
        "pause\r\n"
    );
    let _ = std::fs::write(&restore_script, script_content);

    Ok(DriverBackupResult {
        folder: dest_dir.to_path_buf(),
        exported_inf_count,
        restore_script,
        message: format!(
            "Backup completado: {} controladores exportados en {}",
            exported_inf_count,
            dest_dir.display()
        ),
    })
}

/// Native Win32 file picker for `.cab`, `.inf`, `.zip` driver packages.
#[cfg(windows)]
pub fn pick_driver_file() -> Option<PathBuf> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_FILEMUSTEXIST, SIGDN_FILESYSPATH,
    };

    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let uninit = hr.is_ok();
        let result = (|| -> Option<PathBuf> {
            let dlg: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let filters = [
                COMDLG_FILTERSPEC {
                    pszName: w!("Paquetes de Drivers (*.cab;*.inf;*.zip)"),
                    pszSpec: w!("*.cab;*.inf;*.zip"),
                },
                COMDLG_FILTERSPEC {
                    pszName: w!("Todos los archivos (*.*)"),
                    pszSpec: w!("*.*"),
                },
            ];
            let _ = dlg.SetFileTypes(&filters);
            let _ = dlg.SetTitle(w!("Seleccionar paquete de driver (.cab, .inf o .zip)"));
            let opts = dlg.GetOptions().unwrap_or_default();
            let _ = dlg.SetOptions(opts | FOS_FILEMUSTEXIST);
            dlg.Show(None).ok()?;
            let item = dlg.GetResult().ok()?;
            let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            let path_str = pwstr.to_string().ok();
            CoTaskMemFree(Some(pwstr.0 as *const _));
            path_str.map(PathBuf::from)
        })();
        if uninit {
            CoUninitialize();
        }
        let _ = PCWSTR::null();
        result
    }
}

/// Native Win32 folder picker for exporting all installed Windows drivers.
#[cfg(windows)]
pub fn pick_backup_folder() -> Option<PathBuf> {
    use windows::core::w;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
    };

    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let uninit = hr.is_ok();
        let result = (|| -> Option<PathBuf> {
            let dlg: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let _ = dlg.SetTitle(w!("Seleccionar carpeta destino para backup de drivers"));
            let opts = dlg.GetOptions().unwrap_or_default();
            let _ = dlg.SetOptions(opts | FOS_PICKFOLDERS);
            dlg.Show(None).ok()?;
            let item = dlg.GetResult().ok()?;
            let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            let path_str = pwstr.to_string().ok();
            CoTaskMemFree(Some(pwstr.0 as *const _));
            path_str.map(PathBuf::from)
        })();
        if uninit {
            CoUninitialize();
        }
        result
    }
}

#[cfg(not(windows))]
pub fn pick_driver_file() -> Option<PathBuf> {
    None
}

#[cfg(not(windows))]
pub fn pick_backup_folder() -> Option<PathBuf> {
    None
}
