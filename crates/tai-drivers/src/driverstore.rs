//! Limpiador de DriverStore (`C:\Windows\System32\DriverStore\FileRepository`) estilo RAPR.
//!
//! - Enumera todos los paquetes de terceros vía `pnputil /enum-drivers`.
//! - Cruza con SetupAPI `DEVPKEY_Device_DriverInfPath` sobre TODOS los dispositivos instalados
//!   (presentes y desconectados, 100% agnóstico al idioma de Windows) para marcar como **ACTIVO (Protegido)**
//!   cualquier `oemXX.inf` vinculado a hardware real.
//! - Calcula el tamaño físico real en disco en `FileRepository` y solo permite marcar versiones
//!   antiguas no activas, borrando con `pnputil /delete-driver oemXX.inf` **SIN `/force`**.

use std::collections::{HashMap, HashSet};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::pnputil::decode_oem_bytes;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverStorePackage {
    pub published_name: String, // e.g. "oem42.inf"
    pub original_name: String,  // e.g. "nv_dispi.inf"
    pub provider: String,
    pub class_name: String,
    pub version_date: String,
    pub size_bytes: u64,
    pub in_use: bool,
    pub is_old_version: bool,
    pub can_delete: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DriverStoreReport {
    pub packages: Vec<DriverStorePackage>,
    pub total_bytes: u64,
    pub reclaimable_old_bytes: u64,
    pub old_count: usize,
}

/// Collects all `oemXX.inf` names currently bound to ANY installed device (present OR disconnected!)
/// via SetupAPI `DEVPKEY_Device_DriverInfPath` (language-independent!).
#[cfg(windows)]
fn collect_active_device_infs() -> HashSet<String> {
    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
        SetupDiGetDevicePropertyW, DIGCF_ALLCLASSES, SP_DEVINFO_DATA,
    };
    use windows::Win32::Devices::Properties::{DEVPROPTYPE, DEVPROPKEY};

    // DEVPKEY_Device_DriverInfPath = {a8b865dd-2e3d-4094-ad97-e593a70c75d6}, pid 5
    const DEVPKEY_DRIVER_INF_PATH: DEVPROPKEY = DEVPROPKEY {
        fmtid: GUID::from_u128(0xa8b865dd_2e3d_4094_ad97_e593a70c75d6),
        pid: 5,
    };
    // DEVPKEY_Device_DriverExtendedInfs = {a8b865dd-2e3d-4094-ad97-e593a70c75d6}, pid 25 (DCH Extension INFs!)
    const DEVPKEY_DRIVER_EXTENDED_INFS: DEVPROPKEY = DEVPROPKEY {
        fmtid: GUID::from_u128(0xa8b865dd_2e3d_4094_ad97_e593a70c75d6),
        pid: 25,
    };

    let mut active = HashSet::new();
    unsafe {
        let Ok(hdev) = SetupDiGetClassDevsW(None, PCWSTR::null(), None, DIGCF_ALLCLASSES) else {
            return active;
        };
        let mut idx = 0u32;
        let mut buf = vec![0u8; 2048];
        loop {
            let mut dev = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            if SetupDiEnumDeviceInfo(hdev, idx, &mut dev).is_err() {
                break;
            }
            idx += 1;

            let mut prop_type = DEVPROPTYPE(0);
            let mut req = 0u32;
            if SetupDiGetDevicePropertyW(
                hdev,
                &dev,
                &DEVPKEY_DRIVER_INF_PATH,
                &mut prop_type,
                Some(&mut buf),
                Some(&mut req),
                0,
            )
            .is_ok()
                && req >= 2
            {
                let wide: Vec<u16> = buf[..(req as usize).min(buf.len())]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&c| c != 0)
                    .collect();
                let s = String::from_utf16_lossy(&wide).trim().to_ascii_lowercase();
                if !s.is_empty() {
                    active.insert(s);
                }
            }

            // Also protect all active DCH Extension INFs (MULTI_SZ list separated by NULs)
            let mut ext_req = 0u32;
            if SetupDiGetDevicePropertyW(
                hdev,
                &dev,
                &DEVPKEY_DRIVER_EXTENDED_INFS,
                &mut prop_type,
                Some(&mut buf),
                Some(&mut ext_req),
                0,
            )
            .is_ok()
                && ext_req >= 2
            {
                let wide: Vec<u16> = buf[..(ext_req as usize).min(buf.len())]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                for part in wide.split(|&c| c == 0) {
                    if !part.is_empty() {
                        let s = String::from_utf16_lossy(part).trim().to_ascii_lowercase();
                        if !s.is_empty() {
                            active.insert(s);
                        }
                    }
                }
            }
        }
        let _ = SetupDiDestroyDeviceInfoList(hdev);
    }
    active
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut sum = 0u64;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    for e in rd.flatten() {
        let p = e.path();
        if let Ok(m) = std::fs::symlink_metadata(&p) {
            if m.is_dir() && !m.file_type().is_symlink() {
                sum = sum.saturating_add(dir_size_bytes(&p));
            } else if m.is_file() {
                sum = sum.saturating_add(m.len());
            }
        }
    }
    sum
}

/// Maps `original_inf_name` (lowercased) -> total bytes of matching folder(s) in `FileRepository`.
fn index_file_repository_sizes() -> HashMap<String, Vec<u64>> {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    let repo = PathBuf::from(windir)
        .join("System32")
        .join("DriverStore")
        .join("FileRepository");
    let mut map: HashMap<String, Vec<u64>> = HashMap::new();
    let Ok(rd) = std::fs::read_dir(&repo) else {
        return map;
    };
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let fname = e.file_name().to_string_lossy().to_ascii_lowercase();
        if let Some(pos) = fname.find(".inf_") {
            let inf_key = fname[..pos + 4].to_string();
            let sz = dir_size_bytes(&p);
            map.entry(inf_key).or_default().push(sz);
        }
    }
    map
}

fn parse_version_tuple(version_line: &str) -> (u64, u64, u64, u64) {
    // Handles strings like "08/14/2024 32.0.15.6094" or "32.0.15.6094"
    for tok in version_line.split_whitespace().rev() {
        let parts: Vec<u64> = tok.split('.').filter_map(|p| p.parse::<u64>().ok()).collect();
        if parts.len() >= 2 {
            return (
                *parts.first().unwrap_or(&0),
                *parts.get(1).unwrap_or(&0),
                *parts.get(2).unwrap_or(&0),
                *parts.get(3).unwrap_or(&0),
            );
        }
    }
    (0, 0, 0, 0)
}

/// Scans all 3rd-party driver packages in Windows DriverStore and flags safely removable old versions.
#[cfg(windows)]
pub fn scan_driverstore_packages() -> Result<DriverStoreReport, String> {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    let pnputil = PathBuf::from(windir).join("System32").join("pnputil.exe");

    let out = Command::new(&pnputil)
        .arg("/enum-drivers")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("No se pudo ejecutar pnputil /enum-drivers: {e}"))?;

    let text = decode_oem_bytes(&out.stdout);
    let active_infs = collect_active_device_infs();
    let mut repo_sizes = index_file_repository_sizes();

    let mut packages: Vec<DriverStorePackage> = Vec::new();
    let mut cur_pub = String::new();
    let mut cur_orig = String::new();
    let mut cur_prov = String::new();
    let mut cur_class = String::new();
    let mut cur_ver = String::new();

    let flush_pkg = |packages: &mut Vec<DriverStorePackage>,
                     repo_sizes: &mut HashMap<String, Vec<u64>>,
                     pub_n: &mut String,
                     orig_n: &mut String,
                     prov: &mut String,
                     class: &mut String,
                     ver: &mut String| {
        if !pub_n.is_empty() && pub_n.to_ascii_lowercase().starts_with("oem") {
            let pub_low = pub_n.to_ascii_lowercase();
            let orig_low = orig_n.to_ascii_lowercase();
            let in_use = active_infs.contains(&pub_low);
            let sz = repo_sizes
                .get_mut(&orig_low)
                .and_then(|v| {
                    if v.len() > 1 {
                        v.pop()
                    } else {
                        v.first().copied()
                    }
                })
                .unwrap_or(0);
            packages.push(DriverStorePackage {
                published_name: std::mem::take(pub_n),
                original_name: std::mem::take(orig_n),
                provider: std::mem::take(prov),
                class_name: std::mem::take(class),
                version_date: std::mem::take(ver),
                size_bytes: sz,
                in_use,
                is_old_version: false,
                can_delete: false,
            });
        } else {
            pub_n.clear();
            orig_n.clear();
            prov.clear();
            class.clear();
            ver.clear();
        }
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush_pkg(
                &mut packages,
                &mut repo_sizes,
                &mut cur_pub,
                &mut cur_orig,
                &mut cur_prov,
                &mut cur_class,
                &mut cur_ver,
            );
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            continue;
        };
        let k = k_raw.trim().to_ascii_lowercase();
        let v = v_raw.trim().to_string();

        // Language-agnostic matching (English + Spanish Windows pnputil headers)
        if k.contains("published") || k.contains("publicado") {
            cur_pub = v;
        } else if k.contains("original") {
            cur_orig = v;
        } else if k.contains("provider") || k.contains("proveedor") {
            cur_prov = v;
        } else if (k.contains("class name") || k.contains("nombre de clase"))
            && !k.contains("guid")
        {
            cur_class = v;
        } else if k.contains("driver version")
            || (k.starts_with("versi") && k.contains("controlador"))
        {
            cur_ver = v;
        }
    }
    flush_pkg(
        &mut packages,
        &mut repo_sizes,
        &mut cur_pub,
        &mut cur_orig,
        &mut cur_prov,
        &mut cur_class,
        &mut cur_ver,
    );

    // Group by (original_name, provider, class_name) to identify truly superseded OLD versions
    let mut best_ver_by_group: HashMap<(String, String), (u64, u64, u64, u64)> = HashMap::new();
    let mut group_counts: HashMap<(String, String), usize> = HashMap::new();
    for p in &packages {
        let key = (
            p.original_name.to_ascii_lowercase(),
            p.provider.to_ascii_lowercase(),
        );
        *group_counts.entry(key.clone()).or_insert(0) += 1;
        let vt = parse_version_tuple(&p.version_date);
        best_ver_by_group
            .entry(key)
            .and_modify(|e| {
                if vt > *e {
                    *e = vt;
                }
            })
            .or_insert(vt);
    }

    let mut total_bytes = 0u64;
    let mut reclaimable_old_bytes = 0u64;
    let mut old_count = 0usize;

    for p in &mut packages {
        total_bytes = total_bytes.saturating_add(p.size_bytes);
        let key = (
            p.original_name.to_ascii_lowercase(),
            p.provider.to_ascii_lowercase(),
        );
        let count = *group_counts.get(&key).unwrap_or(&1);
        let best = *best_ver_by_group.get(&key).unwrap_or(&(0, 0, 0, 0));
        let mine = parse_version_tuple(&p.version_date);

        if !p.in_use && count > 1 && mine < best {
            p.is_old_version = true;
            p.can_delete = true;
            reclaimable_old_bytes = reclaimable_old_bytes.saturating_add(p.size_bytes);
            old_count += 1;
        } else if !p.in_use {
            // Unused package (e.g. unplugged old printer/GPU), still deletable manually but not auto-marked old
            p.can_delete = true;
        }
    }

    // Sort: old reclaimable first, then largest first
    packages.sort_by(|a, b| {
        b.is_old_version
            .cmp(&a.is_old_version)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
    });

    Ok(DriverStoreReport {
        packages,
        total_bytes,
        reclaimable_old_bytes,
        old_count,
    })
}

/// Safely removes an unused DriverStore package via `pnputil /delete-driver oemXX.inf` (NEVER uses `/force`!).
#[cfg(windows)]
pub fn delete_driverstore_package(published_name: &str) -> Result<String, String> {
    let trimmed = published_name.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("oem") || !lower.ends_with(".inf") {
        return Err("Solo se permite eliminar paquetes oemXX.inf de terceros.".into());
    }
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    let pnputil = PathBuf::from(windir).join("System32").join("pnputil.exe");

    let out = Command::new(&pnputil)
        .args(["/delete-driver", trimmed])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("No se pudo ejecutar pnputil /delete-driver: {e}"))?;

    let details = decode_oem_bytes(&out.stdout);
    if out.status.success() {
        Ok(format!("Paquete {} eliminado del DriverStore.", trimmed))
    } else {
        Err(format!(
            "Windows protegió {} (en uso por un dispositivo): {}",
            trimmed,
            details.trim()
        ))
    }
}

#[cfg(not(windows))]
pub fn scan_driverstore_packages() -> Result<DriverStoreReport, String> {
    Ok(DriverStoreReport::default())
}

#[cfg(not(windows))]
pub fn delete_driverstore_package(_published_name: &str) -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}
