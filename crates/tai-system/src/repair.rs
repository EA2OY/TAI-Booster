//! Centro de Reparación del Sistema Operativo: DISM (AnalyzeComponentStore / StartComponentCleanup /
//! RestoreHealth), `sfc /scannow` con decodificador dual automático UTF-16LE / OEM, reconstrucción de
//! caché de iconos/miniaturas + reinicio no-elevado de Explorer, y detección/limpieza de `C:\Windows.old`.

use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct RepairProgressEvent {
    pub progress: Option<f32>, // 0.0..1.0 parsed from "42.0%" lines if present
    pub line: String,
}

#[cfg(windows)]
fn decode_oem(bytes: &[u8]) -> String {
    use windows::Win32::Globalization::{
        GetOEMCP, MultiByteToWideChar, MULTI_BYTE_TO_WIDE_CHAR_FLAGS,
    };
    if bytes.is_empty() {
        return String::new();
    }
    unsafe {
        let cp = GetOEMCP();
        let needed = MultiByteToWideChar(cp, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None);
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).to_string();
        }
        let mut wide = vec![0u16; needed as usize];
        let written =
            MultiByteToWideChar(cp, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, Some(&mut wide));
        if written > 0 {
            String::from_utf16_lossy(&wide[..written as usize])
        } else {
            String::from_utf8_lossy(bytes).to_string()
        }
    }
}

#[cfg(not(windows))]
fn decode_oem(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_string()
}

/// Automatically decodes CLI pipe bytes that may be UTF-16LE (`sfc.exe /scannow`!) OR Windows OEM (`dism.exe`).
pub fn decode_dual_cli_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 4 {
        let zero_odd = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let pairs = bytes.len() / 2;
        if pairs > 0 && (zero_odd * 100 / pairs) >= 40 {
            let start = if bytes.starts_with(&[0xFF, 0xFE]) { 2 } else { 0 };
            let u16s: Vec<u16> = bytes[start..]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .filter(|&c| c != 0)
                .collect();
            return String::from_utf16_lossy(&u16s);
        }
    }
    decode_oem(bytes)
}

/// Extracts percentage (0.0..1.0) from DISM/SFC status lines like `"45.0%"` or `"22 %"`.
pub fn parse_percent_from_line(line: &str) -> Option<f32> {
    let pct_pos = line.find('%')?;
    let before = line[..pct_pos].trim_end();
    let num_str: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ',')
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if num_str.is_empty() {
        return None;
    }
    let norm = num_str.replace(',', ".");
    let val = norm.parse::<f32>().ok()?;
    Some((val / 100.0).clamp(0.0, 1.0))
}

fn run_cli_streaming<F>(
    exe: &str,
    args: &[&str],
    cancel: &AtomicBool,
    mut on_event: F,
) -> Result<i32, String>
where
    F: FnMut(RepairProgressEvent),
{
    let mut child = Command::new(exe)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("No se pudo lanzar {}: {e}", exe))?;

    if let Some(mut stdout) = child.stdout.take() {
        let mut chunk = [0u8; 2048];
        let mut pending = String::new();
        let mut is_utf16_stream: Option<bool> = None;
        let mut utf16_carry: Option<u8> = None;

        loop {
            if cancel.load(Ordering::Relaxed) {
                let _ = child.kill();
                return Err("Operación cancelada por el usuario.".into());
            }
            let n = match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };

            let mut buf = Vec::with_capacity(n + 1);
            if let Some(b) = utf16_carry.take() {
                buf.push(b);
            }
            buf.extend_from_slice(&chunk[..n]);

            // Detect UTF-16LE once on the first meaningful chunk (e.g. `sfc.exe /scannow`)
            if is_utf16_stream.is_none() && buf.len() >= 4 {
                let zero_odd = buf.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
                let pairs = buf.len() / 2;
                is_utf16_stream = Some(pairs > 0 && (zero_odd * 100 / pairs) >= 40);
            }

            let decoded = if is_utf16_stream == Some(true) {
                if buf.len() % 2 == 1 {
                    utf16_carry = buf.pop();
                }
                let start = if buf.starts_with(&[0xFF, 0xFE]) { 2 } else { 0 };
                let u16s: Vec<u16> = buf[start..]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .filter(|&c| c != 0)
                    .collect();
                String::from_utf16_lossy(&u16s)
            } else {
                decode_dual_cli_bytes(&buf)
            };

            pending.push_str(&decoded);
            while let Some(pos) = pending.find(['\n', '\r']) {
                let line = pending[..pos].trim().to_string();
                pending.drain(..=pos);
                if !line.is_empty() {
                    let pct = parse_percent_from_line(&line);
                    on_event(RepairProgressEvent { progress: pct, line });
                }
            }
        }
        let tail = pending.trim().to_string();
        if !tail.is_empty() {
            let pct = parse_percent_from_line(&tail);
            on_event(RepairProgressEvent {
                progress: pct,
                line: tail,
            });
        }
    }

    let status = child.wait().map_err(|e| e.to_string())?;
    Ok(status.code().unwrap_or(-1))
}

fn sys32(name: &str) -> String {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(windir)
        .join("System32")
        .join(name)
        .to_string_lossy()
        .to_string()
}

pub fn run_dism_analyze_store<F>(cancel: &AtomicBool, on_event: F) -> Result<String, String>
where
    F: FnMut(RepairProgressEvent),
{
    let code = run_cli_streaming(
        &sys32("dism.exe"),
        &["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
        cancel,
        on_event,
    )?;
    if code == 0 {
        Ok("Análisis de WinSxS completado (revisa el detalle en la consola).".into())
    } else {
        Err(format!("DISM AnalyzeComponentStore finalizó con código {}.", code))
    }
}

pub fn run_dism_cleanup_winsxs<F>(cancel: &AtomicBool, on_event: F) -> Result<String, String>
where
    F: FnMut(RepairProgressEvent),
{
    // Intentionally WITHOUT /ResetBase so Windows updates remain uninstallable!
    let code = run_cli_streaming(
        &sys32("dism.exe"),
        &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
        cancel,
        on_event,
    )?;
    if code == 0 {
        Ok("Limpieza segura de componentes WinSxS completada.".into())
    } else {
        Err(format!("DISM StartComponentCleanup finalizó con código {}.", code))
    }
}

pub fn run_dism_restore_health<F>(cancel: &AtomicBool, on_event: F) -> Result<String, String>
where
    F: FnMut(RepairProgressEvent),
{
    let code = run_cli_streaming(
        &sys32("dism.exe"),
        &["/Online", "/Cleanup-Image", "/RestoreHealth"],
        cancel,
        on_event,
    )?;
    if code == 0 {
        Ok("DISM RestoreHealth completado correctamente.".into())
    } else {
        Err(format!("DISM RestoreHealth finalizó con código {}.", code))
    }
}

pub fn run_sfc_scannow<F>(cancel: &AtomicBool, on_event: F) -> Result<String, String>
where
    F: FnMut(RepairProgressEvent),
{
    let code = run_cli_streaming(&sys32("sfc.exe"), &["/scannow"], cancel, on_event)?;
    if code == 0 {
        Ok("Comprobación de integridad SFC (/scannow) finalizada correctamente.".into())
    } else {
        Err(format!("sfc /scannow finalizó con código {}.", code))
    }
}

/// Rebuilds Explorer IconCache & ThumbCache: stops `explorer.exe` to release file locks,
/// removes `iconcache_*.db` / `thumbcache_*.db`, runs `ie4uinit.exe -ClearIconCache`, and relaunches Explorer!
pub fn rebuild_icon_cache_and_restart_explorer() -> Result<String, String> {
    // 1. Stop Explorer cleanly so active iconcache_*.db locks are released
    let _ = Command::new("taskkill.exe")
        .args(["/F", "/IM", "explorer.exe"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    std::thread::sleep(std::time::Duration::from_millis(450));

    let mut removed = 0usize;
    if let Ok(la) = std::env::var("LOCALAPPDATA") {
        let exp_dir = PathBuf::from(&la).join(r"Microsoft\Windows\Explorer");
        if let Ok(rd) = std::fs::read_dir(&exp_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                if (n.starts_with("iconcache_") || n.starts_with("thumbcache_"))
                    && n.ends_with(".db")
                {
                    if std::fs::remove_file(e.path()).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
        let legacy = PathBuf::from(&la).join("IconCache.db");
        if legacy.exists() && std::fs::remove_file(&legacy).is_ok() {
            removed += 1;
        }
    }

    let _ = Command::new("ie4uinit.exe")
        .arg("-ClearIconCache")
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    // 2. Relaunch Explorer via explorer.exe (Windows automatically restores the user desktop shell)
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    let exp_exe = PathBuf::from(windir).join("explorer.exe");
    let _ = Command::new(&exp_exe).spawn();

    Ok(format!(
        "Caché de iconos/miniaturas reconstruida ({} archivos eliminados) y Explorador reiniciado.",
        removed
    ))
}

fn calc_dir_size_limited(dir: &Path, depth: usize) -> u64 {
    if depth > 6 {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for e in rd.flatten() {
        let p = e.path();
        if let Ok(m) = std::fs::symlink_metadata(&p) {
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                sum = sum.saturating_add(calc_dir_size_limited(&p, depth + 1));
            } else if m.is_file() {
                sum = sum.saturating_add(m.len());
            }
        }
    }
    sum
}

pub fn check_windows_old_size() -> Option<u64> {
    let p = Path::new(r"C:\Windows.old");
    if p.is_dir() {
        Some(calc_dir_size_limited(p, 0))
    } else {
        None
    }
}

pub fn clean_windows_old() -> Result<String, String> {
    let p = Path::new(r"C:\Windows.old");
    if !p.is_dir() {
        return Ok("No existe C:\\Windows.old en este equipo.".into());
    }
    // Invoke official Windows Storage Sense / cleanmgr /autoclean first (handles TrustedInstaller ACLs properly!)
    let _ = Command::new(&sys32("cleanmgr.exe"))
        .args(["/autoclean"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if !p.exists() {
        return Ok("Carpeta C:\\Windows.old eliminada correctamente mediante cleanmgr.".into());
    }
    let out = Command::new("cmd.exe")
        .args(["/C", r"rd /s /q C:\Windows.old"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Error eliminando C:\\Windows.old: {e}"))?;
    if !p.exists() || out.status.success() {
        Ok("Carpeta C:\\Windows.old eliminada correctamente.".into())
    } else {
        Err("Parte de C:\\Windows.old está protegida por TrustedInstaller. Abre Liberador de espacio en disco (cleanmgr) -> Limpiar archivos de sistema -> Instalaciones anteriores de Windows.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_cli_decoder_handles_utf16le_sfc_and_percent() {
        let sfc_line = "Comprobación 42% completada.\r\n";
        let mut utf16_bytes = Vec::new();
        for u in sfc_line.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let decoded = decode_dual_cli_bytes(&utf16_bytes);
        assert!(decoded.contains("42%"));
        assert_eq!(parse_percent_from_line(&decoded), Some(0.42));
    }
}
