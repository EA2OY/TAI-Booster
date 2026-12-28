//! Gestor de Servicios de Terceros + Modo "Sleep" Reversible (estilo CCleaner Performance Optimizer).
//!
//! Cambia servicios de terceros de `Automático` a `Manual (Sleep)` para que NO arranquen con Windows
//! ni consuman RAM en segundo plano, pero sigan funcionando normalmente cuando abres su aplicación.
//! Guarda snapshot JSON del estado original para restaurar todo en 1 clic.

use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThirdPartyServiceInfo {
    pub service_name: String,
    pub display_name: String,
    pub binary_path: String,
    pub is_running: bool,
    pub start_type: u32, // 2=Auto, 3=Manual(Sleep), 4=Disabled
    pub is_slept: bool,
}

fn snapshot_path() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join("TaiSoluciones").join("TAI-Booster");
    let _ = std::fs::create_dir_all(&dir);
    dir.join("services_sleep_snapshot.json")
}

fn load_snapshot() -> HashMap<String, u32> {
    std::fs::read_to_string(snapshot_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_snapshot(map: &HashMap<String, u32>) {
    if let Ok(json) = serde_json::to_string_pretty(map) {
        let _ = std::fs::write(snapshot_path(), json);
    }
}

fn is_protected_service_binary(bin: &str, svc_name: &str) -> bool {
    let low = bin.to_ascii_lowercase();
    let sname = svc_name.to_ascii_lowercase();
    if low.is_empty()
        || low.contains(r"\windows\")
        || low.contains(r"%systemroot%")
        || low.contains("svchost.exe")
        || low.contains("defender")
        || low.contains("mpdefender")
        || low.contains("securityhealth")
        || sname.contains("windefend")
        || sname.contains("wscsvc")
        || sname.contains("tailscale")
        || sname.contains("wireguard")
    {
        return true;
    }
    false
}

/// Lists non-Microsoft Win32 third-party services (excluding Windows core, drivers, antivirus).
#[cfg(windows)]
pub fn scan_third_party_services() -> Vec<ThirdPartyServiceInfo> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
        QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW,
        SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_DEMAND_START,
        SERVICE_QUERY_CONFIG, SERVICE_RUNNING, SERVICE_STATE_ALL, SERVICE_WIN32,
    };

    let mut out = Vec::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) else {
            return out;
        };
        let mut needed = 0u32;
        let mut count = 0u32;
        let mut resume = 0u32;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            None,
            &mut needed,
            &mut count,
            Some(&mut resume),
            PCWSTR::null(),
        );
        if needed == 0 {
            let _ = CloseServiceHandle(scm);
            return out;
        }
        let mut buf = vec![0u8; needed as usize + 4096];
        resume = 0;
        if EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            Some(&mut buf),
            &mut needed,
            &mut count,
            Some(&mut resume),
            PCWSTR::null(),
        )
        .is_ok()
        {
            let slice = std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count as usize,
            );
            for st in slice {
                let svc_name = st.lpServiceName.to_string().unwrap_or_default();
                let disp_name = st.lpDisplayName.to_string().unwrap_or_default();
                let is_running = st.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;

                let Ok(hsvc) = OpenServiceW(scm, st.lpServiceName, SERVICE_QUERY_CONFIG) else {
                    continue;
                };
                let mut cfg_needed = 0u32;
                let _ = QueryServiceConfigW(hsvc, None, 0, &mut cfg_needed);
                if cfg_needed > 0 && cfg_needed < 65536 {
                    let mut cbuf = vec![0u8; cfg_needed as usize];
                    if QueryServiceConfigW(
                        hsvc,
                        Some(cbuf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                        cfg_needed,
                        &mut cfg_needed,
                    )
                    .is_ok()
                    {
                        let cfg = &*(cbuf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                        let bin = cfg.lpBinaryPathName.to_string().unwrap_or_default();
                        if !is_protected_service_binary(&bin, &svc_name) {
                            let start_type = cfg.dwStartType.0;
                            out.push(ThirdPartyServiceInfo {
                                service_name: svc_name,
                                display_name: disp_name,
                                binary_path: bin,
                                is_running,
                                start_type,
                                is_slept: start_type == SERVICE_DEMAND_START.0,
                            });
                        }
                    }
                }
                let _ = CloseServiceHandle(hsvc);
            }
        }
        let _ = CloseServiceHandle(scm);
    }

    out.sort_by(|a, b| {
        b.is_running
            .cmp(&a.is_running)
            .then_with(|| a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()))
    });
    out
}

/// Switches a third-party service between Automatic (`sleep = false`) and Manual/Sleep (`sleep = true`),
/// recording original start type in `services_sleep_snapshot.json` for 1-click full restore.
#[cfg(windows)]
pub fn set_service_sleep_mode(service_name: &str, sleep: bool) -> Result<String, String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW,
        QueryServiceConfigW, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_AUTO_START,
        SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
        SERVICE_QUERY_CONFIG, SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STOP,
    };

    let name_w: Vec<u16> = service_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW falló (requiere Admin): {e}"))?;
        let hsvc = OpenServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_STOP,
        )
        .map_err(|e| {
            let _ = CloseServiceHandle(scm);
            format!("No se pudo abrir servicio '{}': {e}", service_name)
        })?;

        // Read original start type and save to snapshot on first modification
        let mut needed = 0u32;
        let _ = QueryServiceConfigW(hsvc, None, 0, &mut needed);
        let mut orig_start = SERVICE_AUTO_START.0;
        if needed > 0 && needed < 65536 {
            let mut cbuf = vec![0u8; needed as usize];
            if QueryServiceConfigW(
                hsvc,
                Some(cbuf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                needed,
                &mut needed,
            )
            .is_ok()
            {
                let cfg = &*(cbuf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                orig_start = cfg.dwStartType.0;
            }
        }

        let mut snap = load_snapshot();
        snap.entry(service_name.to_string()).or_insert(orig_start);
        save_snapshot(&snap);

        let target_start = if sleep {
            SERVICE_DEMAND_START
        } else {
            SERVICE_AUTO_START
        };
        let res = ChangeServiceConfigW(
            hsvc,
            windows::Win32::System::Services::ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(target_start.0),
            windows::Win32::System::Services::SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        );

        if res.is_ok() && sleep {
            let mut status = SERVICE_STATUS::default();
            let _ = ControlService(hsvc, SERVICE_CONTROL_STOP, &mut status);
        }

        let _ = CloseServiceHandle(hsvc);
        let _ = CloseServiceHandle(scm);

        res.map_err(|e| format!("Error cambiando inicio de '{}': {e}", service_name))?;
        Ok(if sleep {
            format!("Servicio '{}' puesto en Modo Sleep (Manual).", service_name)
        } else {
            format!("Servicio '{}' reactivado en inicio Automático.", service_name)
        })
    }
}

/// Restores all services modified by Sleep Mode back to their original startup types.
#[cfg(windows)]
pub fn restore_all_slept_services() -> Result<usize, String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW,
        SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_NO_CHANGE, SERVICE_START_TYPE,
    };

    let snap = load_snapshot();
    if snap.is_empty() {
        return Ok(0);
    }

    let mut restored = 0usize;
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW falló: {e}"))?;
        for (svc, orig_type) in &snap {
            let w: Vec<u16> = svc.encode_utf16().chain(Some(0)).collect();
            if let Ok(hsvc) = OpenServiceW(scm, PCWSTR(w.as_ptr()), SERVICE_CHANGE_CONFIG) {
                if ChangeServiceConfigW(
                    hsvc,
                    windows::Win32::System::Services::ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                    SERVICE_START_TYPE(*orig_type),
                    windows::Win32::System::Services::SERVICE_ERROR(SERVICE_NO_CHANGE),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )
                .is_ok()
                {
                    restored += 1;
                }
                let _ = CloseServiceHandle(hsvc);
            }
        }
        let _ = CloseServiceHandle(scm);
    }
    let _ = std::fs::remove_file(snapshot_path());
    Ok(restored)
}

#[cfg(not(windows))]
pub fn scan_third_party_services() -> Vec<ThirdPartyServiceInfo> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn set_service_sleep_mode(_service_name: &str, _sleep: bool) -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(not(windows))]
pub fn restore_all_slept_services() -> Result<usize, String> {
    Ok(0)
}
