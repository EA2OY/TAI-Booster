//! Borrador Seguro (Shredder) de 1 pasada con detección hardware SSD (`StorageDeviceSeekPenaltyProperty`),
//! sobrescritura aleatoria (`BCryptGenRandom`), `FlushFileBuffers` y renombrado MFT antes de borrar.

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use crate::actions::is_protected_system_path;

/// Returns `Some(true)` if the volume hosting `path` is an SSD/NVMe (no seek penalty),
/// `Some(false)` if HDD, or `None` if unknown.
#[cfg(windows)]
pub fn is_path_on_ssd(path: &Path) -> Option<bool> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{
        IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, StorageDeviceSeekPenaltyProperty,
        DEVICE_SEEK_PENALTY_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    let s = path.to_string_lossy();
    let clean = s.trim_start_matches(r"\\?\");
    let drive = clean.chars().next()?;
    if clean.as_bytes().get(1) != Some(&b':') {
        return None;
    }
    let vol_w: Vec<u16> = format!("\\\\.\\{}:", drive)
        .encode_utf16()
        .chain(Some(0))
        .collect();

    unsafe {
        let h = CreateFileW(
            PCWSTR(vol_w.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            Default::default(),
            None,
        )
        .ok()?;
        let mut q = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceSeekPenaltyProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut desc = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
        let mut bytes = 0u32;
        let ok = DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&mut q as *mut _ as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut desc as *mut _ as *mut _),
            std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            Some(&mut bytes),
            None,
        )
        .is_ok();
        let _ = CloseHandle(h);
        if ok {
            Some(!desc.IncursSeekPenalty.as_bool())
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
pub fn is_path_on_ssd(_path: &Path) -> Option<bool> {
    None
}

#[cfg(windows)]
fn fill_random(buf: &mut [u8]) {
    use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    unsafe {
        let _ = BCryptGenRandom(None, buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    }
}

#[cfg(not(windows))]
fn fill_random(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
}

/// Irreversibly overwrites a single file (1 random pass + flush + MFT rename + delete).
/// Blocks all protected OS/user root paths.
pub fn shred_file_1pass(path: &Path) -> Result<u64, String> {
    if is_protected_system_path(path) {
        return Err("Bloqueado por seguridad: ruta protegida del sistema.".into());
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("No se pudo leer archivo: {e}"))?;
    if !meta.is_file() {
        return Err("El borrador seguro solo admite archivos individuales (no carpetas).".into());
    }
    let len = meta.len();

    {
        let mut f = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("No se pudo abrir para sobrescribir (¿en uso?): {e}"))?;
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut rem = len;
        while rem > 0 {
            let chunk = (rem as usize).min(buf.len());
            fill_random(&mut buf[..chunk]);
            f.write_all(&buf[..chunk]).map_err(|e| e.to_string())?;
            rem -= chunk as u64;
        }
        f.sync_all().map_err(|e| e.to_string())?;
    }

    // Obfuscate filename in MFT before unlinking
    let final_path = if let Some(parent) = path.parent() {
        let tmp = parent.join(format!("_tai_shred_{}.tmp", std::process::id()));
        if std::fs::rename(path, &tmp).is_ok() {
            tmp
        } else {
            path.to_path_buf()
        }
    } else {
        path.to_path_buf()
    };

    std::fs::remove_file(&final_path)
        .map_err(|e| format!("Sobrescrito, pero no se pudo eliminar entrada MFT: {e}"))?;
    Ok(len)
}
