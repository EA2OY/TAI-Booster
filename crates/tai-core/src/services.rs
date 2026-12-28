use std::collections::HashSet;
use std::time::{Duration, Instant};

/// Safe, well-known non-essential background/telemetry/updater/bloat Windows services
/// that can be cleanly stopped via SCM (`SERVICE_CONTROL_STOP`) and resumed on restore.
pub const PAUSABLE_SERVICES: &[&str] = &[
    "DiagTrack",        // Connected User Experiences and Telemetry
    "SysMain",          // Superfetch / SysMain
    "WSearch",          // Windows Search Indexer
    "WerSvc",           // Windows Error Reporting
    "PcaSvc",           // Program Compatibility Assistant
    "DoSvc",            // Delivery Optimization
    "UsoSvc",           // Update Orchestrator Service
    "MapsBroker",       // Downloaded Maps Manager
    "edgeupdate",       // Microsoft Edge Update Service
    "edgeupdatem",      // Microsoft Edge Update Service (manual)
    "gupdate",          // Google Update Service
    "gupdatem",         // Google Update Service (manual)
    "AdobeARMservice",  // Adobe Acrobat Update Service
    "ClickToRunSvc",    // Microsoft Office Click-to-Run
    "TeamViewer",       // TeamViewer Service
    "AnyDesk",          // AnyDesk Service
    "Tailscale",        // Tailscale VPN Service
    "spacedeskService", // spacedesk Virtual Display Service
    "HPSysInfoCap",     // HP System Info HSA Service
    "HPNetworkCap",     // HP Network HSA Service
    "HPAppHelperCap",   // HP App Helper HSA Service
    "XTU3SERVICE",      // Intel XTU Service
    "GamingServices",   // Xbox Gaming Services
    "GamingServicesNet",// Xbox Gaming Services Net
    "GameInputSvc",     // GameInput Redistributable Service
    "XblAuthManager",   // Xbox Live Auth Manager
    "XblGameSave",      // Xbox Live Game Save
    "XboxNetApiSvc",    // Xbox Live Networking
    "Spooler",          // Print Spooler
];

/// Stops running services from `PAUSABLE_SERVICES` PLUS any active Win32 service whose
/// `dwProcessId` matches `target_pids` (discovered dynamically via `EnumServicesStatusExW`),
/// while strictly respecting `skip_services` (services the user chose to keep alive!).
#[cfg(windows)]
pub fn pause_services_smart(
    keep_gaming_services: bool,
    target_pids: &HashSet<u32>,
    skip_services: &HashSet<String>,
) -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, ControlService, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
        QueryServiceStatus, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO,
        SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_CONTROL_STOP,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
        SERVICE_WIN32,
    };

    let is_skipped = |name: &str| {
        let lower = name.to_ascii_lowercase();
        skip_services.iter().any(|pat| {
            let p = pat.to_ascii_lowercase();
            if let Some(prefix) = p.strip_suffix('*') {
                lower.starts_with(prefix)
            } else {
                lower == p
            }
        })
    };

    let mut names_to_stop: Vec<String> = PAUSABLE_SERVICES
        .iter()
        .filter(|&&s| {
            !is_skipped(s)
                && !(keep_gaming_services
                    && matches!(
                        s,
                        "GamingServices"
                            | "GamingServicesNet"
                            | "GameInputSvc"
                            | "XblAuthManager"
                            | "XblGameSave"
                            | "XboxNetApiSvc"
                    ))
        })
        .map(|s| s.to_string())
        .collect();

    let mut stopped_handles = Vec::new();
    let mut stopped_names = Vec::new();

    unsafe {
        let Ok(scm) = OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        ) else {
            return stopped_names;
        };

        // Dynamically discover active Win32 services owning any of `target_pids`
        if !target_pids.is_empty() {
            let mut bytes_needed = 0u32;
            let mut count = 0u32;
            let mut resume = 0u32;
            let _ = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                None,
                &mut bytes_needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            );
            if bytes_needed > 0 {
                let u64_len = (bytes_needed as usize).div_ceil(8) + 8;
                let mut buf = vec![0u64; u64_len];
                let byte_slice = std::slice::from_raw_parts_mut(
                    buf.as_mut_ptr() as *mut u8,
                    u64_len * 8,
                );
                resume = 0;
                if EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_ACTIVE,
                    Some(byte_slice),
                    &mut bytes_needed,
                    &mut count,
                    Some(&mut resume),
                    PCWSTR::null(),
                )
                .is_ok()
                {
                    let entries = std::slice::from_raw_parts(
                        buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                        count as usize,
                    );
                    for entry in entries {
                        let pid = entry.ServiceStatusProcess.dwProcessId;
                        if pid != 0 && target_pids.contains(&pid) && !entry.lpServiceName.is_null()
                        {
                            if let Ok(svc_name) = entry.lpServiceName.to_string() {
                                if !is_skipped(&svc_name)
                                    && !names_to_stop
                                        .iter()
                                        .any(|existing| existing.eq_ignore_ascii_case(&svc_name))
                                {
                                    names_to_stop.push(svc_name);
                                }
                            }
                        }
                    }
                }
            }
        }

        for svc_name in &names_to_stop {
            let name_w: Vec<u16> = svc_name.encode_utf16().chain(Some(0)).collect();
            let Ok(svc) = OpenServiceW(
                scm,
                PCWSTR(name_w.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_STOP,
            ) else {
                continue;
            };

            let mut status = SERVICE_STATUS::default();
            if QueryServiceStatus(svc, &mut status).is_ok()
                && status.dwCurrentState == SERVICE_RUNNING
            {
                let mut new_status = SERVICE_STATUS::default();
                if ControlService(svc, SERVICE_CONTROL_STOP, &mut new_status).is_ok() {
                    stopped_names.push(svc_name.clone());
                    stopped_handles.push(svc);
                    continue;
                }
            }
            let _ = CloseServiceHandle(svc);
        }

        // Wait up to 1.8s for stopped services to actually reach SERVICE_STOPPED
        let deadline = Instant::now() + Duration::from_millis(1800);
        while Instant::now() < deadline && !stopped_handles.is_empty() {
            let mut all_stopped = true;
            for &svc in &stopped_handles {
                let mut status = SERVICE_STATUS::default();
                if QueryServiceStatus(svc, &mut status).is_ok()
                    && status.dwCurrentState != SERVICE_STOPPED
                {
                    all_stopped = false;
                    break;
                }
            }
            if all_stopped {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        for svc in stopped_handles {
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
    }
    stopped_names
}

/// Restarts services previously paused by `pause_services_smart()`.
#[cfg(windows)]
pub fn resume_paused_services(names: &[String]) -> usize {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT,
        SERVICE_START,
    };

    let mut resumed = 0usize;
    if names.is_empty() {
        return 0;
    }

    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return 0;
        };

        for svc_name in names {
            let name_w: Vec<u16> = svc_name.encode_utf16().chain(Some(0)).collect();
            if let Ok(svc) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_START) {
                if StartServiceW(svc, None).is_ok() {
                    resumed += 1;
                }
                let _ = CloseServiceHandle(svc);
            }
        }

        let _ = CloseServiceHandle(scm);
    }
    resumed
}

#[cfg(not(windows))]
pub fn pause_services_smart(
    _keep_gaming_services: bool,
    _target_pids: &HashSet<u32>,
    _skip_services: &HashSet<String>,
) -> Vec<String> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn resume_paused_services(_names: &[String]) -> usize {
    0
}
