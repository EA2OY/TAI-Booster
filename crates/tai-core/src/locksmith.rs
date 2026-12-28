//! Inspector de Archivos Bloqueados (LockHunter / File Locksmith) usando Windows Restart Manager API
//! (`RmStartSession`, `RmRegisterResources`, `RmGetList`, `RmEndSession`).

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockingAppType {
    Application,
    Service,
    Explorer,
    CriticalSystem,
    Other,
}

impl LockingAppType {
    pub fn label(self) -> &'static str {
        match self {
            LockingAppType::Application => "Aplicación",
            LockingAppType::Service => "Servicio SCM",
            LockingAppType::Explorer => "Explorer Shell",
            LockingAppType::CriticalSystem => "Crítico SO (Protegido)",
            LockingAppType::Other => "Proceso",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockingProcess {
    pub pid: u32,
    pub app_name: String,
    pub exe_path: String,
    pub app_type: LockingAppType,
    pub can_terminate: bool,
}

/// Queries Windows Restart Manager for all processes currently holding open handles to `paths`.
#[cfg(windows)]
pub fn find_locking_processes<P: AsRef<Path>>(paths: &[P]) -> Result<Vec<LockingProcess>, String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows::Win32::System::RestartManager::{
        RmCritical, RmEndSession, RmExplorer, RmGetList, RmMainWindow, RmOtherWindow,
        RmRegisterResources, RmService, RmStartSession, CCH_RM_SESSION_KEY, RM_PROCESS_INFO,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if paths.is_empty() {
        return Ok(Vec::new());
    }

    let wide_paths: Vec<Vec<u16>> = paths
        .iter()
        .take(64)
        .map(|p| {
            p.as_ref()
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .encode_utf16()
                .chain(Some(0))
                .collect()
        })
        .collect();
    let ptrs: Vec<PCWSTR> = wide_paths.iter().map(|w| PCWSTR(w.as_ptr())).collect();

    unsafe {
        let mut session = 0u32;
        let mut key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
        let err = RmStartSession(&mut session, 0, PWSTR(key.as_mut_ptr()));
        if err != ERROR_SUCCESS {
            return Err(format!("RmStartSession falló (código {}).", err.0));
        }

        let res = (|| -> Result<Vec<LockingProcess>, String> {
            let reg_err = RmRegisterResources(session, Some(&ptrs), None, None);
            if reg_err != ERROR_SUCCESS {
                return Err(format!("RmRegisterResources falló (código {}).", reg_err.0));
            }

            let mut needed = 0u32;
            let mut count = 0u32;
            let mut reasons = 0u32;
            let first = RmGetList(session, &mut needed, &mut count, None, &mut reasons);
            if first == ERROR_SUCCESS && needed == 0 {
                return Ok(Vec::new());
            }
            if first != ERROR_MORE_DATA && first != ERROR_SUCCESS {
                return Err(format!("RmGetList falló (código {}).", first.0));
            }

            let mut infos = vec![RM_PROCESS_INFO::default(); (needed as usize).max(1) + 4];
            count = infos.len() as u32;
            let second = RmGetList(
                session,
                &mut needed,
                &mut count,
                Some(infos.as_mut_ptr()),
                &mut reasons,
            );
            if second != ERROR_SUCCESS {
                return Err(format!("RmGetList(2) falló (código {}).", second.0));
            }

            let my_pid = std::process::id();
            let mut out = Vec::new();
            for info in infos.into_iter().take(count as usize) {
                let pid = info.Process.dwProcessId;
                let name_len = info
                    .strAppName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(info.strAppName.len());
                let app_name = String::from_utf16_lossy(&info.strAppName[..name_len])
                    .trim()
                    .to_string();

                let mut exe_path = String::new();
                if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                    let mut pbuf = [0u16; 1024];
                    let mut plen = pbuf.len() as u32;
                    if QueryFullProcessImageNameW(
                        h,
                        PROCESS_NAME_FORMAT(0),
                        PWSTR(pbuf.as_mut_ptr()),
                        &mut plen,
                    )
                    .is_ok()
                    {
                        exe_path = String::from_utf16_lossy(&pbuf[..plen as usize]);
                    }
                    let _ = CloseHandle(h);
                }

                let exe_name = Path::new(&exe_path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| app_name.clone());

                let app_type = if info.ApplicationType == RmCritical {
                    LockingAppType::CriticalSystem
                } else if info.ApplicationType == RmService {
                    LockingAppType::Service
                } else if info.ApplicationType == RmExplorer {
                    LockingAppType::Explorer
                } else if info.ApplicationType == RmMainWindow
                    || info.ApplicationType == RmOtherWindow
                {
                    LockingAppType::Application
                } else {
                    LockingAppType::Other
                };

                let is_protected = pid <= 4
                    || pid == my_pid
                    || app_type == LockingAppType::CriticalSystem
                    || app_type == LockingAppType::Explorer
                    || crate::whitelist::is_windows_core(&exe_name);

                out.push(LockingProcess {
                    pid,
                    app_name: if app_name.is_empty() {
                        exe_name
                    } else {
                        app_name
                    },
                    exe_path,
                    app_type,
                    can_terminate: !is_protected,
                });
            }
            Ok(out)
        })();

        let _ = RmEndSession(session);
        res
    }
}

/// Safely closes a non-critical locking process (tries graceful WM_CLOSE first, then TerminateProcess).
/// Anti-TOCTOU & anti-BSOD: verifies the executable name directly on the opened process handle before terminating.
#[cfg(windows)]
pub fn terminate_locking_pid(pid: u32) -> Result<String, String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, LPARAM, WPARAM};
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    if pid <= 4 || pid == std::process::id() {
        return Err("Proceso protegido del sistema: no se puede terminar.".into());
    }

    unsafe {
        let Ok(h) = OpenProcess(
            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        ) else {
            return Err(format!(
                "No se pudo abrir el proceso PID {} (ya cerrado o protegido).",
                pid
            ));
        };

        // Verify executable identity directly on the opened HANDLE to prevent TOCTOU/PID-reuse BSOD!
        let mut path_buf = [0u16; 512];
        let mut len = path_buf.len() as u32;
        if QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_FORMAT(0),
            PWSTR(path_buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
        {
            let full = String::from_utf16_lossy(&path_buf[..len as usize]);
            let exe = Path::new(&full)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if crate::whitelist::is_windows_core(&exe) || exe.eq_ignore_ascii_case("explorer.exe") {
                let _ = CloseHandle(h);
                return Err(format!(
                    "Bloqueado por seguridad anti-BSOD: '{}' es un proceso crítico de Windows.",
                    exe
                ));
            }
        }

        // Try graceful WM_CLOSE on top-level windows belonging to `pid`
        unsafe extern "system" fn enum_cb(
            hwnd: windows::Win32::Foundation::HWND,
            lparam: LPARAM,
        ) -> windows::Win32::Foundation::BOOL {
            let target_pid = lparam.0 as u32;
            let mut wpid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut wpid));
            if wpid == target_pid {
                let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            true.into()
        }
        let _ = EnumWindows(Some(enum_cb), LPARAM(pid as isize));

        let wait = WaitForSingleObject(h, 900);
        if wait.0 == 0 {
            let _ = CloseHandle(h);
            return Ok(format!("Proceso PID {} cerrado suavemente.", pid));
        }
        let ok = TerminateProcess(h, 1).is_ok();
        let _ = CloseHandle(h);
        if ok {
            Ok(format!("Proceso PID {} terminado correctamente.", pid))
        } else {
            Err(format!("Windows denegó terminar el proceso PID {}.", pid))
        }
    }
}

#[cfg(not(windows))]
pub fn find_locking_processes<P: AsRef<Path>>(_paths: &[P]) -> Result<Vec<LockingProcess>, String> {
    Ok(Vec::new())
}

#[cfg(not(windows))]
pub fn terminate_locking_pid(_pid: u32) -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn restart_manager_detects_open_file_handle_in_current_process() {
        let tmp = std::env::temp_dir().join(format!("tai_lock_test_{}.tmp", std::process::id()));
        let mut f = std::fs::File::create(&tmp).expect("create temp lock test file");
        let _ = f.write_all(b"lock test");
        let procs = find_locking_processes(&[&tmp]).expect("RmGetList should succeed");
        drop(f);
        let _ = std::fs::remove_file(&tmp);

        let my_pid = std::process::id();
        let found = procs.iter().find(|p| p.pid == my_pid);
        assert!(found.is_some(), "Expected Restart Manager to detect our own PID holding the file");
        assert!(!found.unwrap().can_terminate, "Current process must be marked non-terminable");
    }
}
