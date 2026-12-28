//! Enumeración local Plug & Play (SetupAPI + CfgMgr32) 100% offline.
//! Detecta dispositivos viudos (Código 28 sin driver), controladores con error (Código 1, 10, 43...)
//! y separa limpiamente los dispositivos deshabilitados manualmente por el usuario (Código 22).

use serde::{Deserialize, Serialize};

use crate::vendor_db::{decode_hardware_ids, DecodedHardware};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PnpProblemKind {
    /// CM_PROB_FAILED_INSTALL (Code 28): Sin controlador instalado ("dispositivo viudo").
    MissingDriver,
    /// CM_PROB_NOT_CONFIGURED (1), FAILED_START (10), REINSTALL (18), FAILED_POST_START (43), etc.
    DriverError,
    /// CM_PROB_DISABLED (22): Deshabilitado voluntariamente por el usuario.
    DisabledByUser,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PnpDeviceInfo {
    pub instance_id: String,
    pub display_name: String,
    pub manufacturer: String,
    pub device_class: String,
    pub problem_code: u32,
    pub problem_kind: PnpProblemKind,
    pub problem_summary: String,
    pub hardware_ids: Vec<String>,
    pub compatible_ids: Vec<String>,
    pub decoded: DecodedHardware,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PnpScanReport {
    pub total_devices: usize,
    pub orphan_devices: Vec<PnpDeviceInfo>,
    pub error_devices: Vec<PnpDeviceInfo>,
    pub disabled_devices: Vec<PnpDeviceInfo>,
}

pub fn describe_cm_problem(code: u32) -> (&'static str, PnpProblemKind) {
    match code {
        28 => (
            "Sin controlador instalado (Código 28 — Dispositivo viudo)",
            PnpProblemKind::MissingDriver,
        ),
        22 => (
            "Deshabilitado manualmente por el usuario (Código 22)",
            PnpProblemKind::DisabledByUser,
        ),
        1 => (
            "Dispositivo no configurado correctamente (Código 1)",
            PnpProblemKind::DriverError,
        ),
        10 => (
            "El dispositivo no pudo iniciarse (Código 10)",
            PnpProblemKind::DriverError,
        ),
        12 => (
            "Sin suficientes recursos libres (Código 12)",
            PnpProblemKind::DriverError,
        ),
        14 => (
            "Requiere reiniciar el equipo para completar instalación (Código 14)",
            PnpProblemKind::DriverError,
        ),
        18 => (
            "Requiere reinstalar los controladores (Código 18)",
            PnpProblemKind::MissingDriver,
        ),
        19 => (
            "Error en configuración de registro del controlador (Código 19)",
            PnpProblemKind::DriverError,
        ),
        31 => (
            "Windows no pudo cargar los controladores requeridos (Código 31)",
            PnpProblemKind::DriverError,
        ),
        37 => (
            "No se pudo inicializar el controlador de dispositivo (Código 37)",
            PnpProblemKind::DriverError,
        ),
        39 => (
            "Controlador dañado o ausente (Código 39)",
            PnpProblemKind::DriverError,
        ),
        43 => (
            "El dispositivo notificó un fallo y fue detenido (Código 43)",
            PnpProblemKind::DriverError,
        ),
        52 => (
            "Windows no puede comprobar la firma digital del controlador (Código 52)",
            PnpProblemKind::DriverError,
        ),
        _ => (
            "Dispositivo con error de controlador",
            PnpProblemKind::DriverError,
        ),
    }
}

#[cfg(windows)]
fn get_device_reg_string(
    hdev: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    devinfo: &windows::Win32::Devices::DeviceAndDriverInstallation::SP_DEVINFO_DATA,
    prop: windows::Win32::Devices::DeviceAndDriverInstallation::SETUP_DI_REGISTRY_PROPERTY,
) -> Option<String> {
    use windows::Win32::Devices::DeviceAndDriverInstallation::SetupDiGetDeviceRegistryPropertyW;

    unsafe {
        let mut req_bytes = 0u32;
        let _ = SetupDiGetDeviceRegistryPropertyW(
            hdev,
            devinfo,
            prop,
            None,
            None,
            Some(&mut req_bytes),
        );
        if req_bytes == 0 || req_bytes > 65536 {
            return None;
        }
        let mut buf = vec![0u8; req_bytes as usize];
        if SetupDiGetDeviceRegistryPropertyW(
            hdev,
            devinfo,
            prop,
            None,
            Some(&mut buf),
            Some(&mut req_bytes),
        )
        .is_ok()
        {
            let wide: Vec<u16> = buf
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
            let s = String::from_utf16_lossy(&wide[..len]).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
        None
    }
}

#[cfg(windows)]
fn get_device_reg_multi_sz(
    hdev: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    devinfo: &windows::Win32::Devices::DeviceAndDriverInstallation::SP_DEVINFO_DATA,
    prop: windows::Win32::Devices::DeviceAndDriverInstallation::SETUP_DI_REGISTRY_PROPERTY,
) -> Vec<String> {
    use windows::Win32::Devices::DeviceAndDriverInstallation::SetupDiGetDeviceRegistryPropertyW;

    unsafe {
        let mut req_bytes = 0u32;
        let _ = SetupDiGetDeviceRegistryPropertyW(
            hdev,
            devinfo,
            prop,
            None,
            None,
            Some(&mut req_bytes),
        );
        if req_bytes == 0 || req_bytes > 65536 {
            return Vec::new();
        }
        let mut buf = vec![0u8; req_bytes as usize];
        if SetupDiGetDeviceRegistryPropertyW(
            hdev,
            devinfo,
            prop,
            None,
            Some(&mut buf),
            Some(&mut req_bytes),
        )
        .is_ok()
        {
            let wide: Vec<u16> = buf
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return wide
                .split(|&c| c == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf16_lossy(s))
                .collect();
        }
        Vec::new()
    }
}

/// Scans all present Plug & Play devices on the local machine (0 network traffic).
#[cfg(windows)]
pub fn scan_pnp_devices() -> Result<PnpScanReport, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_Status, CM_Get_Device_IDW, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, CM_DEVNODE_STATUS_FLAGS, CM_PROB, CR_SUCCESS,
        DIGCF_ALLCLASSES, DIGCF_PRESENT, DN_HAS_PROBLEM, SPDRP_CLASS, SPDRP_COMPATIBLEIDS,
        SPDRP_DEVICEDESC, SPDRP_FRIENDLYNAME, SPDRP_HARDWAREID, SPDRP_MFG, SP_DEVINFO_DATA,
    };

    let mut report = PnpScanReport::default();

    unsafe {
        let hdev = SetupDiGetClassDevsW(
            None,
            PCWSTR::null(),
            None,
            DIGCF_PRESENT | DIGCF_ALLCLASSES,
        )
        .map_err(|e| format!("SetupDiGetClassDevsW falló: {e}"))?;

        let mut idx = 0u32;
        loop {
            let mut devinfo = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            if SetupDiEnumDeviceInfo(hdev, idx, &mut devinfo).is_err() {
                break;
            }
            idx += 1;
            report.total_devices += 1;

            let mut status = CM_DEVNODE_STATUS_FLAGS(0);
            let mut problem = CM_PROB(0);
            if CM_Get_DevNode_Status(&mut status, &mut problem, devinfo.DevInst, 0) != CR_SUCCESS {
                continue;
            }

            let has_problem = (status.0 & DN_HAS_PROBLEM.0) != 0 && problem.0 != 0;
            if !has_problem {
                continue;
            }

            let mut id_buf = [0u16; 512];
            let instance_id = if CM_Get_Device_IDW(devinfo.DevInst, &mut id_buf, 0) == CR_SUCCESS {
                let len = id_buf.iter().position(|&c| c == 0).unwrap_or(id_buf.len());
                String::from_utf16_lossy(&id_buf[..len])
            } else {
                String::new()
            };

            let friendly = get_device_reg_string(hdev, &devinfo, SPDRP_FRIENDLYNAME);
            let desc = get_device_reg_string(hdev, &devinfo, SPDRP_DEVICEDESC);
            let mfg = get_device_reg_string(hdev, &devinfo, SPDRP_MFG).unwrap_or_default();
            let class = get_device_reg_string(hdev, &devinfo, SPDRP_CLASS).unwrap_or_default();
            let hwids = get_device_reg_multi_sz(hdev, &devinfo, SPDRP_HARDWAREID);
            let compat = get_device_reg_multi_sz(hdev, &devinfo, SPDRP_COMPATIBLEIDS);

            let decoded = decode_hardware_ids(&hwids, &compat);
            let (base_summary, kind) = describe_cm_problem(problem.0);
            let problem_summary = if matches!(problem.0, 1 | 10 | 12 | 14 | 18 | 19 | 22 | 28 | 31 | 37 | 39 | 43 | 52) {
                base_summary.to_string()
            } else {
                format!("{} (Código {})", base_summary, problem.0)
            };

            let raw_name = friendly
                .or(desc)
                .unwrap_or_else(|| "Dispositivo desconocido".to_string());
            let display_name = if raw_name.eq_ignore_ascii_case("Unknown device")
                || raw_name.eq_ignore_ascii_case("Dispositivo desconocido")
            {
                if !decoded.category_hint.is_empty() && !decoded.vendor_name.is_empty() {
                    format!("{} — {}", decoded.vendor_name, decoded.category_hint)
                } else if !decoded.category_hint.is_empty() {
                    decoded.category_hint.clone()
                } else if !decoded.vendor_name.is_empty() {
                    format!("Dispositivo {} ({})", decoded.vendor_name, decoded.bus_type)
                } else {
                    raw_name
                }
            } else {
                raw_name
            };

            let manufacturer = if !mfg.is_empty() && !mfg.starts_with('(') {
                mfg
            } else if !decoded.vendor_name.is_empty() {
                decoded.vendor_name.clone()
            } else {
                "Desconocido".into()
            };

            let info = PnpDeviceInfo {
                instance_id,
                display_name,
                manufacturer,
                device_class: class,
                problem_code: problem.0,
                problem_kind: kind,
                problem_summary,
                hardware_ids: hwids,
                compatible_ids: compat,
                decoded,
            };

            match kind {
                PnpProblemKind::MissingDriver => report.orphan_devices.push(info),
                PnpProblemKind::DriverError => report.error_devices.push(info),
                PnpProblemKind::DisabledByUser => report.disabled_devices.push(info),
            }
        }

        let _ = SetupDiDestroyDeviceInfoList(hdev);
    }

    Ok(report)
}

#[cfg(not(windows))]
pub fn scan_pnp_devices() -> Result<PnpScanReport, String> {
    Ok(PnpScanReport::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_offline_pnp_scan_works() {
        let report = scan_pnp_devices().expect("PnP scan should succeed without elevation");
        assert!(report.total_devices > 10, "Expected real PnP devices on host");
        println!(
            "PnP total={}, orphans={}, errors={}, disabled={}",
            report.total_devices,
            report.orphan_devices.len(),
            report.error_devices.len(),
            report.disabled_devices.len()
        );
    }
}
