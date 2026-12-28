//! Integración oficial bajo demanda con Windows Update Agent (`IUpdateSearcher` / `IWindowsDriverUpdate`).
//!
//! - CERO tráfico de red automático: solo se invoca cuando el usuario hace clic explícito.
//! - Verifica antes si `wuauserv` está deshabilitado (muy habitual en Windows LTSC).
//! - Búsqueda asíncrona `BeginSearch` con timeout de 60 s y cancelación cooperativa (`RequestAbort`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WuaServiceState {
    Available,
    Disabled,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WuaDriverMatch {
    pub update_id: String,
    pub title: String,
    pub driver_hwid: String,
    pub driver_class: String,
    pub manufacturer: String,
    pub model: String,
    pub size_bytes: u64,
    pub matched_device_instance: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WuaSearchOutcome {
    ServiceDisabled(String),
    Cancelled,
    TimedOut,
    Completed(Vec<WuaDriverMatch>),
    Error(String),
}

/// Checks whether the Windows Update service (`wuauserv`) is enabled or disabled (e.g. on LTSC).
#[cfg(windows)]
pub fn check_wua_service_status() -> WuaServiceState {
    use windows::core::w;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_DISABLED, SERVICE_QUERY_CONFIG,
    };

    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) else {
            return WuaServiceState::Unknown;
        };
        let Ok(svc) = OpenServiceW(scm, w!("wuauserv"), SERVICE_QUERY_CONFIG) else {
            let _ = CloseServiceHandle(scm);
            return WuaServiceState::Unknown;
        };

        let mut needed = 0u32;
        let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
        let state = if needed > 0 && needed < 32768 {
            let mut buf = vec![0u8; needed as usize];
            if QueryServiceConfigW(
                svc,
                Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                needed,
                &mut needed,
            )
            .is_ok()
            {
                let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                if cfg.dwStartType == SERVICE_DISABLED {
                    WuaServiceState::Disabled
                } else {
                    WuaServiceState::Available
                }
            } else {
                WuaServiceState::Unknown
            }
        } else {
            WuaServiceState::Unknown
        };

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        state
    }
}

#[cfg(not(windows))]
pub fn check_wua_service_status() -> WuaServiceState {
    WuaServiceState::Unknown
}

#[cfg(windows)]
fn decimal_to_u64(d: windows::Win32::Foundation::DECIMAL) -> u64 {
    let scale = unsafe { d.Anonymous1.Anonymous.scale } as u32;
    let raw = ((d.Hi32 as u128) << 64) | (unsafe { d.Anonymous2.Lo64 } as u128);
    (raw / 10u128.pow(scale.min(28))) as u64
}

/// Searches official Microsoft Windows Update catalog via WUA COM (`BeginSearch`) for pending drivers.
/// `orphan_hwids` is a list of `(instance_id, hwids_and_compat_ids)` to tag direct matches.
#[cfg(windows)]
pub fn search_wua_drivers(
    orphan_hwids: &[(String, Vec<String>)],
    cancel: &AtomicBool,
) -> WuaSearchOutcome {
    use windows::core::{Interface, BSTR, VARIANT};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::System::UpdateAgent::{
        IUpdateSession, IWindowsDriverUpdate, UpdateSession,
    };

    if check_wua_service_status() == WuaServiceState::Disabled {
        return WuaSearchOutcome::ServiceDisabled(
            "El servicio Windows Update (wuauserv) está deshabilitado en este equipo (habitual en Windows LTSC). Puedes usar 'Buscar en Microsoft Update Catalog' e instalar el archivo .cab/.inf localmente."
                .into(),
        );
    }

    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let should_uninit = hr.is_ok();

        let res = (|| -> WuaSearchOutcome {
            let session: IUpdateSession =
                match CoCreateInstance(&UpdateSession, None, CLSCTX_INPROC_SERVER) {
                    Ok(s) => s,
                    Err(e) => {
                        return WuaSearchOutcome::Error(format!(
                            "No se pudo iniciar Windows Update Agent: {e}"
                        ))
                    }
                };

            let searcher = match session.CreateUpdateSearcher() {
                Ok(s) => s,
                Err(e) => {
                    return WuaSearchOutcome::Error(format!(
                        "No se pudo crear IUpdateSearcher: {e}"
                    ))
                }
            };

            let criteria = BSTR::from("IsInstalled = 0 and Type = 'Driver' and IsHidden = 0");
            let job = match searcher.BeginSearch(&criteria, None, &VARIANT::default()) {
                Ok(j) => j,
                Err(e) => {
                    return WuaSearchOutcome::Error(format!(
                        "Windows Update rechazó la búsqueda (¿sin red o servicio detenido?): {e}"
                    ))
                }
            };

            let start = Instant::now();
            let timeout = Duration::from_secs(60);
            loop {
                if cancel.load(Ordering::Relaxed) {
                    let _ = job.RequestAbort();
                    let _ = job.CleanUp();
                    return WuaSearchOutcome::Cancelled;
                }
                match job.IsCompleted() {
                    Ok(v) if v.as_bool() => break,
                    Ok(_) => {}
                    Err(e) => {
                        let _ = job.RequestAbort();
                        return WuaSearchOutcome::Error(format!("Error consultando progreso WUA: {e}"));
                    }
                }
                if start.elapsed() > timeout {
                    let _ = job.RequestAbort();
                    let _ = job.CleanUp();
                    return WuaSearchOutcome::TimedOut;
                }
                std::thread::sleep(Duration::from_millis(250));
            }

            let search_res = match searcher.EndSearch(&job) {
                Ok(r) => r,
                Err(e) => {
                    return WuaSearchOutcome::Error(format!(
                        "Error al finalizar búsqueda en Windows Update: {e}"
                    ))
                }
            };

            let updates = match search_res.Updates() {
                Ok(u) => u,
                Err(e) => {
                    return WuaSearchOutcome::Error(format!("No se pudo leer lista de drivers: {e}"))
                }
            };

            let count = updates.Count().unwrap_or(0);
            let mut out = Vec::new();

            for i in 0..count {
                let Ok(upd) = updates.get_Item(i) else {
                    continue;
                };
                let title = upd.Title().map(|b| b.to_string()).unwrap_or_default();
                let update_id = upd
                    .Identity()
                    .and_then(|id| id.UpdateID())
                    .map(|b| b.to_string())
                    .unwrap_or_default();
                let size_bytes = upd.MaxDownloadSize().map(decimal_to_u64).unwrap_or(0);

                let (driver_hwid, driver_class, manufacturer, model) =
                    if let Ok(drv) = upd.cast::<IWindowsDriverUpdate>() {
                        (
                            drv.DriverHardwareID()
                                .map(|b| b.to_string())
                                .unwrap_or_default(),
                            drv.DriverClass()
                                .map(|b| b.to_string())
                                .unwrap_or_default(),
                            drv.DriverManufacturer()
                                .map(|b| b.to_string())
                                .unwrap_or_default(),
                            drv.DriverModel()
                                .map(|b| b.to_string())
                                .unwrap_or_default(),
                        )
                    } else {
                        (String::new(), String::new(), String::new(), String::new())
                    };

                let hwid_lower = driver_hwid.to_ascii_lowercase();
                let matched_device_instance = if !hwid_lower.is_empty() {
                    orphan_hwids.iter().find_map(|(inst, ids)| {
                        if ids.iter().any(|id| {
                            let low = id.to_ascii_lowercase();
                            low == hwid_lower || low.contains(&hwid_lower) || hwid_lower.contains(&low)
                        }) {
                            Some(inst.clone())
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };

                out.push(WuaDriverMatch {
                    update_id,
                    title,
                    driver_hwid,
                    driver_class,
                    manufacturer,
                    model,
                    size_bytes,
                    matched_device_instance,
                });
            }

            WuaSearchOutcome::Completed(out)
        })();

        if should_uninit {
            CoUninitialize();
        }
        res
    }
}

/// Downloads and installs a specific driver update by its WUA `update_id` via official Windows Update Agent.
#[cfg(windows)]
pub fn install_wua_driver(target_update_id: &str) -> Result<String, String> {
    use windows::core::BSTR;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::System::UpdateAgent::{
        IUpdateCollection, IUpdateSession, UpdateCollection, UpdateSession, orcSucceeded,
        orcSucceededWithErrors,
    };

    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let should_uninit = hr.is_ok();

        let res = (|| -> Result<String, String> {
            let session: IUpdateSession =
                CoCreateInstance(&UpdateSession, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("No se pudo abrir UpdateSession: {e}"))?;
            let searcher = session
                .CreateUpdateSearcher()
                .map_err(|e| format!("CreateUpdateSearcher falló: {e}"))?;
            let criteria = BSTR::from("IsInstalled = 0 and Type = 'Driver' and IsHidden = 0");
            let search_res = searcher
                .Search(&criteria)
                .map_err(|e| format!("Búsqueda WUA falló: {e}"))?;
            let updates = search_res
                .Updates()
                .map_err(|e| format!("Updates() falló: {e}"))?;

            let to_install: IUpdateCollection =
                CoCreateInstance(&UpdateCollection, None, CLSCTX_INPROC_SERVER)
                    .map_err(|e| format!("UpdateCollection falló: {e}"))?;

            let mut found_title = None;
            let count = updates.Count().unwrap_or(0);
            for i in 0..count {
                if let Ok(upd) = updates.get_Item(i) {
                    let uid = upd
                        .Identity()
                        .and_then(|id| id.UpdateID())
                        .map(|b| b.to_string())
                        .unwrap_or_default();
                    if uid.eq_ignore_ascii_case(target_update_id) {
                        found_title = Some(upd.Title().map(|b| b.to_string()).unwrap_or_default());
                        if !upd.EulaAccepted().map(|b| b.as_bool()).unwrap_or(true) {
                            let _ = upd.AcceptEula();
                        }
                        to_install
                            .Add(&upd)
                            .map_err(|e| format!("No se pudo añadir el driver a la cola: {e}"))?;
                        break;
                    }
                }
            }

            let Some(title) = found_title else {
                return Err("No se encontró ese driver en Windows Update.".into());
            };

            let downloader = session
                .CreateUpdateDownloader()
                .map_err(|e| format!("CreateUpdateDownloader falló: {e}"))?;
            downloader
                .SetUpdates(&to_install)
                .map_err(|e| format!("SetUpdates downloader falló: {e}"))?;
            let dl_res = downloader
                .Download()
                .map_err(|e| format!("Error descargando el driver oficial: {e}"))?;
            let dl_code = dl_res
                .ResultCode()
                .map_err(|e| format!("No se pudo leer resultado de descarga: {e}"))?;
            if dl_code != orcSucceeded && dl_code != orcSucceededWithErrors {
                return Err(format!(
                    "Windows Update no pudo descargar '{}' (código WUA {}).",
                    title, dl_code.0
                ));
            }

            let installer = session
                .CreateUpdateInstaller()
                .map_err(|e| format!("CreateUpdateInstaller falló: {e}"))?;
            installer
                .SetUpdates(&to_install)
                .map_err(|e| format!("SetUpdates installer falló: {e}"))?;
            let inst_res = installer
                .Install()
                .map_err(|e| format!("Error instalando el driver oficial: {e}"))?;
            let inst_code = inst_res
                .ResultCode()
                .map_err(|e| format!("No se pudo leer resultado de instalación: {e}"))?;
            if inst_code != orcSucceeded && inst_code != orcSucceededWithErrors {
                return Err(format!(
                    "Windows Update falló al instalar '{}' (código WUA {}, HR 0x{:08X}).",
                    title,
                    inst_code.0,
                    inst_res.HResult().unwrap_or(0) as u32
                ));
            }

            let reboot = inst_res
                .RebootRequired()
                .map(|b| b.as_bool())
                .unwrap_or(false);
            if reboot {
                Ok(format!(
                    "Driver '{}' instalado correctamente. Se recomienda reiniciar el equipo.",
                    title
                ))
            } else {
                Ok(format!("Driver '{}' instalado correctamente.", title))
            }
        })();

        if should_uninit {
            CoUninitialize();
        }
        res
    }
}

#[cfg(not(windows))]
pub fn search_wua_drivers(
    _orphan_hwids: &[(String, Vec<String>)],
    _cancel: &AtomicBool,
) -> WuaSearchOutcome {
    WuaSearchOutcome::Error("Solo disponible en Windows".into())
}

#[cfg(not(windows))]
pub fn install_wua_driver(_target_update_id: &str) -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}
