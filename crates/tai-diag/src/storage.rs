use crate::cpu::read_reg_dword;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskInfo {
    pub drive_letter: String,
    pub total_gb: f64,
    pub free_gb: f64,
    pub used_pct: f64,
    pub bus_type: String,
    pub is_ssd: bool,
    pub smart_temp_c: Option<i32>,
    pub smart_failure_predicted: Option<bool>,
    pub expected_read_mbs: f64,
    pub expected_write_mbs: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageDiagInfo {
    pub trim_enabled: bool,
    pub disks: Vec<DiskInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskBenchResult {
    pub drive_letter: String,
    pub seq_read_mbs: f64,
    pub seq_write_mbs: f64,
    pub rand_4k_read_mbs: f64,
    pub expected_read_mbs: f64,
    pub bus_type: String,
    pub verdict: String,
    pub is_healthy: bool,
}

/// Expected baseline throughput by interface (embedded reference database).
pub fn expected_speeds_for_bus(bus_type: &str, is_ssd: bool) -> (f64, f64) {
    if !is_ssd {
        return (120.0, 100.0);
    }
    if bus_type.starts_with("NVMe") {
        (2200.0, 1600.0)
    } else if bus_type == "SATA" {
        (450.0, 400.0)
    } else if bus_type == "USB" {
        (300.0, 250.0)
    } else {
        (450.0, 400.0)
    }
}

#[cfg(windows)]
pub fn inspect_storage() -> StorageDiagInfo {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
    };
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    // 0 = TRIM enabled on NTFS
    let disable_delete = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
        "NtfsDisableDeleteNotify",
    )
    .unwrap_or(0);

    let mut diag = StorageDiagInfo {
        trim_enabled: disable_delete == 0,
        disks: Vec::new(),
    };

    let mask = unsafe { GetLogicalDrives() };
    for bit in 0..26u32 {
        if (mask & (1 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root = format!("{}:\\", letter);
        let root_w: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
        let dtype = unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) };
        if dtype != 3 {
            continue; // DRIVE_FIXED == 3
        }

        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(root_w.as_ptr()),
                Some(&mut free_avail),
                Some(&mut total),
                Some(&mut total_free),
            )
            .is_ok()
        };
        if !ok || total == 0 {
            continue;
        }

        let total_gb = total as f64 / (1024.0 * 1024.0 * 1024.0);
        let free_gb = total_free as f64 / (1024.0 * 1024.0 * 1024.0);
        let used_pct = ((total - total_free) as f64 / total as f64) * 100.0;

        let (bus_type, is_ssd, smart_temp_c, smart_failure_predicted) =
            query_volume_hardware_props(letter);
        let (expected_read_mbs, expected_write_mbs) = expected_speeds_for_bus(&bus_type, is_ssd);

        diag.disks.push(DiskInfo {
            drive_letter: format!("{}:", letter),
            total_gb,
            free_gb,
            used_pct,
            bus_type,
            is_ssd,
            smart_temp_c,
            smart_failure_predicted,
            expected_read_mbs,
            expected_write_mbs,
        });
    }

    diag
}

#[cfg(windows)]
fn query_volume_hardware_props(letter: char) -> (String, bool, Option<i32>, Option<bool>) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{
        IOCTL_STORAGE_PREDICT_FAILURE, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
        StorageDeviceProperty, StorageDeviceSeekPenaltyProperty, StorageDeviceTemperatureProperty,
        DEVICE_SEEK_PENALTY_DESCRIPTOR, STORAGE_DESCRIPTOR_HEADER, STORAGE_DEVICE_DESCRIPTOR,
        STORAGE_PREDICT_FAILURE, STORAGE_PROPERTY_QUERY, STORAGE_TEMPERATURE_DATA_DESCRIPTOR,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    let vol_path: Vec<u16> = format!("\\\\.\\{}:", letter)
        .encode_utf16()
        .chain(Some(0))
        .collect();

    let mut bus_type = "Desconocido".to_string();
    let mut is_ssd = true;
    let mut temp_c = None;
    let mut fail_pred = None;

    unsafe {
        let Ok(handle) = CreateFileW(
            PCWSTR(vol_path.as_ptr()),
            0, // metadata-only access works without Admin for many properties
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            Default::default(),
            None,
        ) else {
            return (bus_type, is_ssd, temp_c, fail_pred);
        };

        // 1. Bus type (NVMe, SATA, USB, RAID...)
        let mut q = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut hdr = STORAGE_DESCRIPTOR_HEADER::default();
        let mut bytes = 0u32;
        if DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&mut q as *mut _ as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut hdr as *mut _ as *mut _),
            std::mem::size_of::<STORAGE_DESCRIPTOR_HEADER>() as u32,
            Some(&mut bytes),
            None,
        )
        .is_ok()
            && hdr.Size >= std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() as u32
        {
            let mut raw = vec![0u8; hdr.Size as usize];
            if DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                Some(&mut q as *mut _ as *const _),
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                Some(raw.as_mut_ptr() as *mut _),
                raw.len() as u32,
                Some(&mut bytes),
                None,
            )
            .is_ok()
            {
                let desc = &*(raw.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR);
                bus_type = match desc.BusType.0 {
                    17 => "NVMe".into(),
                    11 => "SATA".into(),
                    7 => "USB".into(),
                    8 => {
                        // Intel VMD/RST laptops report NVMe drives as BusType=RAID (8); check ProductId
                        let prod = read_cstr_at(&raw, desc.ProductIdOffset as usize).to_ascii_uppercase();
                        if prod.contains("NVME")
                            || prod.contains("PC SN")
                            || prod.contains("PM9")
                            || prod.contains("970")
                            || prod.contains("980")
                            || prod.contains("990")
                            || prod.contains("KC3000")
                            || prod.contains("WD_BLACK")
                            || prod.contains("KIOXIA")
                            || prod.contains("HYNIX")
                            || prod.contains("SABRENT")
                            || prod.contains("CRUCIAL P")
                        {
                            "NVMe (VMD)".into()
                        } else {
                            "RAID".into()
                        }
                    }
                    3 => "ATA".into(),
                    10 => "SAS".into(),
                    _ => format!("Bus({})", desc.BusType.0),
                };
            }
        }

        // 2. Seek Penalty (false => SSD, true => HDD)
        let mut q_seek = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceSeekPenaltyProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut seek_desc = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
        if DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&mut q_seek as *mut _ as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(&mut seek_desc as *mut _ as *mut _),
            std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            Some(&mut bytes),
            None,
        )
        .is_ok()
        {
            is_ssd = !seek_desc.IncursSeekPenalty.as_bool();
        }

        // 3. Temperature (NVMe / modern SMART) — use 512-byte buffer for multi-sensor NVMes!
        let mut q_temp = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceTemperatureProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut temp_buf = [0u64; 64]; // 512 bytes, 8-byte aligned
        if DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some(&mut q_temp as *mut _ as *const _),
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(temp_buf.as_mut_ptr() as *mut _),
            (temp_buf.len() * std::mem::size_of::<u64>()) as u32,
            Some(&mut bytes),
            None,
        )
        .is_ok()
            && bytes as usize >= std::mem::size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>()
        {
            let temp_desc = &*(temp_buf.as_ptr() as *const STORAGE_TEMPERATURE_DATA_DESCRIPTOR);
            if temp_desc.InfoCount > 0 {
                let t = temp_desc.TemperatureInfo[0].Temperature as i32;
                if t > 0 && t < 120 {
                    temp_c = Some(t);
                }
            }
        }

        // 4. SMART failure prediction
        let mut pred = STORAGE_PREDICT_FAILURE::default();
        if DeviceIoControl(
            handle,
            IOCTL_STORAGE_PREDICT_FAILURE,
            None,
            0,
            Some(&mut pred as *mut _ as *mut _),
            std::mem::size_of::<STORAGE_PREDICT_FAILURE>() as u32,
            Some(&mut bytes),
            None,
        )
        .is_ok()
        {
            fail_pred = Some(pred.PredictFailure != 0);
        }

        let _ = CloseHandle(handle);
    }

    (bus_type, is_ssd, temp_c, fail_pred)
}

#[cfg(not(windows))]
pub fn inspect_storage() -> StorageDiagInfo {
    StorageDiagInfo::default()
}

/// Fast (~1-2s) unbuffered storage micro-benchmark (`FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH`)
/// on a temporary 64 MB aligned file to bypass Windows RAM cache and measure true disk speed.
#[cfg(windows)]
pub fn run_storage_benchmark(drive_letter: &str, bus_type: &str, is_ssd: bool) -> Result<DiskBenchResult, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetDiskFreeSpaceExW, ReadFile, SetFilePointerEx, WriteFile, CREATE_ALWAYS,
        FILE_BEGIN, FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_NONE,
        OPEN_EXISTING,
    };

    let letter = drive_letter.trim_end_matches(':').trim_end_matches('\\');
    let pid = std::process::id();
    let fname = format!("tai_booster_bench_{}.taibench", pid);
    let dir = format!("{}:\\", letter);

    // Ensure at least 256 MB of free space before writing 64 MB unbuffered test file
    let dir_w: Vec<u16> = dir.encode_utf16().chain(Some(0)).collect();
    let mut free_avail = 0u64;
    if unsafe { GetDiskFreeSpaceExW(PCWSTR(dir_w.as_ptr()), Some(&mut free_avail), None, None) }
        .is_ok()
        && free_avail < 256 * 1024 * 1024
    {
        return Err(format!(
            "Espacio libre insuficiente en {}: (se requieren al menos 256 MB libres).",
            letter
        ));
    }

    let test_path = if Path::new(&dir).exists() {
        let candidate = std::env::temp_dir().join(&fname);
        if candidate
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with(&format!("{}:", letter.to_ascii_uppercase()))
        {
            candidate
        } else {
            Path::new(&dir).join(&fname)
        }
    } else {
        std::env::temp_dir().join(&fname)
    };

    // Best-effort cleanup of stale leftover benchmark files from prior interrupted runs
    if let Some(parent) = test_path.parent() {
        if let Ok(rd) = std::fs::read_dir(parent) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("tai_booster_bench") && n.ends_with(".taibench") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }

    let path_w: Vec<u16> = test_path
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();

    const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MB aligned chunks (avoids QD1 syscall overhead on NVMe)
    const TOTAL_CHUNKS: usize = 16; // 64 MB total
    const TOTAL_BYTES: f64 = (CHUNK_SIZE * TOTAL_CHUNKS) as f64;

    // 4096-byte aligned buffer via Vec<u8> with manual alignment slice
    let mut raw_buf = vec![0u8; CHUNK_SIZE + 4096];
    let offset = (4096 - (raw_buf.as_ptr() as usize % 4096)) % 4096;
    let buf = &mut raw_buf[offset..offset + CHUNK_SIZE];
    for (idx, b) in buf.iter_mut().enumerate() {
        *b = (idx.wrapping_mul(31) & 0xFF) as u8;
    }

    // 1. Sequential Write (unbuffered — MUST use GENERIC_WRITE, never FILE_GENERIC_WRITE because
    //    NTFS rejects FILE_APPEND_DATA with FILE_FLAG_NO_BUFFERING returning ERROR_INVALID_PARAMETER!)
    let write_mbs = unsafe {
        let h = CreateFileW(
            PCWSTR(path_w.as_ptr()),
            GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            None,
            CREATE_ALWAYS,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
            None,
        )
        .map_err(|e| format!("No se pudo crear archivo de test en {}: {e}", test_path.display()))?;

        let t0 = Instant::now();
        let mut written = 0u32;
        for _ in 0..TOTAL_CHUNKS {
            if WriteFile(h, Some(buf), Some(&mut written), None).is_err() {
                let _ = CloseHandle(h);
                let _ = std::fs::remove_file(&test_path);
                return Err("Error escribiendo archivo de benchmark".into());
            }
        }
        let elapsed = t0.elapsed().as_secs_f64().max(0.001);
        let _ = CloseHandle(h);
        (TOTAL_BYTES / (1024.0 * 1024.0)) / elapsed
    };

    // 2. Sequential Read + Random 4K Read (unbuffered)
    let (read_mbs, rand_4k_mbs) = unsafe {
        let h = CreateFileW(
            PCWSTR(path_w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING,
            None,
        )
        .map_err(|e| {
            let _ = std::fs::remove_file(&test_path);
            format!("No se pudo abrir archivo para lectura: {e}")
        })?;

        let t0 = Instant::now();
        let mut read_n = 0u32;
        let mut total_read = 0usize;
        for _ in 0..TOTAL_CHUNKS {
            if ReadFile(h, Some(buf), Some(&mut read_n), None).is_err() || read_n == 0 {
                let _ = CloseHandle(h);
                let _ = std::fs::remove_file(&test_path);
                return Err("Error leyendo archivo de benchmark (ReadFile falló)".into());
            }
            total_read += read_n as usize;
        }
        let seq_elapsed = t0.elapsed().as_secs_f64().max(0.001);
        let seq_read = (total_read as f64 / (1024.0 * 1024.0)) / seq_elapsed;

        // Random 4K reads (512 ops = 2 MB across the 64 MB file)
        const RAND_OPS: usize = 512;
        let small_buf = &mut buf[..4096];
        let max_blocks = (CHUNK_SIZE * TOTAL_CHUNKS) / 4096;
        let t1 = Instant::now();
        let mut seed: usize = 0x1234_5678;
        let mut rand_read_bytes = 0usize;
        for _ in 0..RAND_OPS {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            let block = (seed >> 8) % max_blocks;
            let pos = (block * 4096) as i64;
            if SetFilePointerEx(h, pos, None, FILE_BEGIN).is_ok()
                && ReadFile(h, Some(small_buf), Some(&mut read_n), None).is_ok()
            {
                rand_read_bytes += read_n as usize;
            }
        }
        let rand_elapsed = t1.elapsed().as_secs_f64().max(0.001);
        let rand_mbs = (rand_read_bytes as f64 / (1024.0 * 1024.0)) / rand_elapsed;

        let _ = CloseHandle(h);
        (seq_read, rand_mbs)
    };

    let _ = std::fs::remove_file(&test_path);

    let (expected_read_mbs, _) = expected_speeds_for_bus(bus_type, is_ssd);
    let ratio = read_mbs / expected_read_mbs.max(1.0);
    let (is_healthy, verdict) = if ratio >= 0.70 {
        (
            true,
            format!(
                "Óptimo para {} ({:.0} MB/s lec · {:.0} MB/s esc · {:.1} MB/s 4K)",
                bus_type, read_mbs, write_mbs, rand_4k_mbs
            ),
        )
    } else if ratio >= 0.40 {
        (
            false,
            format!(
                "Por debajo de lo esperado para {} ({:.0} MB/s vs >={:.0} MB/s): revisa espacio libre, temperatura o slot PCIe.",
                bus_type, read_mbs, expected_read_mbs
            ),
        )
    } else {
        (
            false,
            format!(
                "Rendimiento muy bajo para {} ({:.0} MB/s): posible bus PCIe antiguo, caché SLC saturada o degradación SMART.",
                bus_type, read_mbs
            ),
        )
    };

    Ok(DiskBenchResult {
        drive_letter: format!("{}:", letter),
        seq_read_mbs: read_mbs,
        seq_write_mbs: write_mbs,
        rand_4k_read_mbs: rand_4k_mbs,
        expected_read_mbs,
        bus_type: bus_type.to_string(),
        verdict,
        is_healthy,
    })
}

#[cfg(not(windows))]
pub fn run_storage_benchmark(_drive_letter: &str, _bus_type: &str, _is_ssd: bool) -> Result<DiskBenchResult, String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(windows)]
fn read_cstr_at(buf: &[u8], offset: usize) -> String {
    if offset == 0 || offset >= buf.len() {
        return String::new();
    }
    let slice = &buf[offset..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbuffered_storage_benchmark_runs_cleanly_on_c() {
        let res = run_storage_benchmark("C:", "NVMe", true)
            .expect("Unbuffered storage benchmark on C: must succeed");
        println!(
            "LIVE BENCH C: read={:.1} MB/s write={:.1} MB/s 4K={:.1} MB/s ({})",
            res.seq_read_mbs, res.seq_write_mbs, res.rand_4k_read_mbs, res.verdict
        );
        assert!(res.seq_read_mbs > 10.0);
        assert!(res.seq_write_mbs > 10.0);
        assert!(res.rand_4k_read_mbs > 0.5);
    }
}
