/// Relaunches the current executable with Administrator privileges via Windows UAC (`runas`).
#[cfg(windows)]
pub fn relaunch_as_admin() -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_w: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();

    unsafe {
        let res = ShellExecuteW(
            None,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        if (res.0 as isize) > 32 {
            Ok(())
        } else {
            Err("Elevación UAC cancelada o rechazada.".into())
        }
    }
}

#[cfg(windows)]
fn find_explorer_pid() -> Option<u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

    unsafe {
        let mut shell_pid = 0u32;
        let shell_hwnd = GetShellWindow();
        if !shell_hwnd.0.is_null() {
            GetWindowThreadProcessId(shell_hwnd, Some(&mut shell_pid));
            if shell_pid != 0 {
                return Some(shell_pid);
            }
        }

        // Fallback: find explorer.exe running in the current interactive session
        let mut my_sess = 0u32;
        let _ = ProcessIdToSessionId(std::process::id(), &mut my_sess);
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return None;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = None;
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if name.eq_ignore_ascii_case("explorer.exe") {
                    let mut sess = 0u32;
                    if ProcessIdToSessionId(entry.th32ProcessID, &mut sess).is_ok()
                        && sess == my_sess
                    {
                        found = Some(entry.th32ProcessID);
                        break;
                    }
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        found
    }
}

/// Spawns a process with standard (unelevated) user token by inheriting `explorer.exe`'s parent
/// via `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` (works on ALL Windows 10 LTSC / Win11 builds even
/// when `seclogon` is disabled!), with proper working directory and optional `CREATE_SUSPENDED`.
#[cfg(windows)]
fn spawn_with_explorer_parent(
    exe_path: &str,
    args: &str,
    create_suspended: bool,
    allow_elevated_fallback: bool,
) -> Result<Option<(windows::Win32::Foundation::HANDLE, windows::Win32::Foundation::HANDLE)>, String> {
    use std::path::Path;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
        OpenProcess, UpdateProcThreadAttribute, CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT,
        LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_CREATE_PROCESS, PROCESS_CREATION_FLAGS,
        PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, STARTUPINFOEXW, STARTUPINFOW,
    };

    // Resolve well-known shell binaries cleanly so CreateProcessW never depends on PATH or empty dir
    let resolved_exe = if exe_path.eq_ignore_ascii_case("explorer.exe") {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{}\explorer.exe", windir)
    } else if exe_path.eq_ignore_ascii_case("notepad.exe") {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{}\System32\notepad.exe", windir)
    } else {
        exe_path.to_string()
    };

    // CRITICAL FIX: Path::new("explorer.exe").parent() returns Some("") in Rust stdlib, and
    // passing L"" to CreateProcessW lpCurrentDirectory fails 100% of the time with ERROR_DIRECTORY (267)!
    let parent_dir = Path::new(&resolved_exe)
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && p.is_dir())
        .map(|p| p.to_string_lossy().to_string());

    let lower = resolved_exe.to_ascii_lowercase();
    let cmd_str = if lower.ends_with(".bat") || lower.ends_with(".cmd") {
        if args.trim().is_empty() {
            format!("cmd.exe /c \"{}\"", resolved_exe)
        } else {
            format!("cmd.exe /c \"\"{}\" {}\"", resolved_exe, args.trim())
        }
    } else if args.trim().is_empty() {
        format!("\"{}\"", resolved_exe)
    } else {
        format!("\"{}\" {}", resolved_exe, args.trim())
    };
    let mut cmd_w: Vec<u16> = cmd_str.encode_utf16().chain(Some(0)).collect();
    let dir_w: Option<Vec<u16>> = parent_dir
        .as_ref()
        .map(|d| d.encode_utf16().chain(Some(0)).collect());

    unsafe {
        if let Some(shell_pid) = find_explorer_pid() {
            if let Ok(mut shell_proc) = OpenProcess(PROCESS_CREATE_PROCESS, false, shell_pid) {
                let mut attr_size = 0usize;
                let _ = InitializeProcThreadAttributeList(
                    LPPROC_THREAD_ATTRIBUTE_LIST::default(),
                    1,
                    0,
                    &mut attr_size,
                );
                if attr_size > 0 {
                    let mut attr_buf = vec![0u8; attr_size];
                    let attr_list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_buf.as_mut_ptr() as *mut _);
                    if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size).is_ok() {
                        let upd_ok = UpdateProcThreadAttribute(
                            attr_list,
                            0,
                            PROC_THREAD_ATTRIBUTE_PARENT_PROCESS as usize,
                            Some(&mut shell_proc as *mut HANDLE as *const _),
                            std::mem::size_of::<HANDLE>(),
                            None,
                            None,
                        )
                        .is_ok();

                        if upd_ok {
                            let mut siex = STARTUPINFOEXW::default();
                            siex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
                            siex.lpAttributeList = attr_list;
                            let mut pi = PROCESS_INFORMATION::default();

                            let mut flags = EXTENDED_STARTUPINFO_PRESENT;
                            if create_suspended {
                                flags |= CREATE_SUSPENDED;
                            }

                            let ok = CreateProcessW(
                                PCWSTR::null(),
                                PWSTR(cmd_w.as_mut_ptr()),
                                None,
                                None,
                                false,
                                flags,
                                None,
                                dir_w
                                    .as_ref()
                                    .map(|v| PCWSTR(v.as_ptr()))
                                    .unwrap_or(PCWSTR::null()),
                                &siex.StartupInfo,
                                &mut pi,
                            )
                            .is_ok();

                            DeleteProcThreadAttributeList(attr_list);
                            let _ = CloseHandle(shell_proc);

                            if ok {
                                return Ok(Some((pi.hProcess, pi.hThread)));
                            }
                        } else {
                            DeleteProcThreadAttributeList(attr_list);
                            let _ = CloseHandle(shell_proc);
                        }
                    } else {
                        let _ = CloseHandle(shell_proc);
                    }
                } else {
                    let _ = CloseHandle(shell_proc);
                }
            }
        }

        if !allow_elevated_fallback {
            return Err(
                "No se pudo lanzar sin privilegios de Administrador (explorer.exe no disponible)."
                    .into(),
            );
        }

        // Direct CreateProcessW fallback (ONLY when explicitly permitted, e.g. Launcher JobObject)
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let flags = if create_suspended {
            CREATE_SUSPENDED
        } else {
            PROCESS_CREATION_FLAGS(0)
        };
        CreateProcessW(
            PCWSTR::null(),
            PWSTR(cmd_w.as_mut_ptr()),
            None,
            None,
            false,
            flags,
            None,
            dir_w
                .as_ref()
                .map(|v| PCWSTR(v.as_ptr()))
                .unwrap_or(PCWSTR::null()),
            &si,
            &mut pi,
        )
        .map_err(|e| format!("No se pudo lanzar {}: {e}", resolved_exe))?;

        Ok(Some((pi.hProcess, pi.hThread)))
    }
}

/// Spawns an application unelevated (inheriting `explorer.exe` user token) with proper working dir.
#[cfg(windows)]
pub fn spawn_unelevated(
    exe_path: &str,
    args: &str,
) -> Result<Option<windows::Win32::Foundation::HANDLE>, String> {
    use windows::Win32::Foundation::CloseHandle;
    match spawn_with_explorer_parent(exe_path, args, false, false)? {
        Some((h_proc, h_thread)) => {
            unsafe {
                let _ = CloseHandle(h_thread);
            }
            Ok(Some(h_proc))
        }
        None => Ok(None),
    }
}

/// Opens an HTTPS/HTTP URL in the user's default browser WITHOUT inheriting Administrator privileges.
#[cfg(windows)]
pub fn open_url_unelevated(url: &str) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err("Solo se permiten URLs http:// o https://".into());
    }
    let arg = format!("\"{}\"", trimmed);
    if let Some(h) = spawn_unelevated("explorer.exe", &arg)? {
        unsafe {
            let _ = CloseHandle(h);
        }
    }
    Ok(())
}

/// Opens Windows Explorer at `path` (selecting the file/folder when `select_item` is true) unelevated.
#[cfg(windows)]
pub fn open_in_explorer_unelevated(path: &str, select_item: bool) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    let clean = path.trim().trim_start_matches(r"\\?\");
    let arg = if select_item {
        format!("/select,\"{}\"", clean)
    } else {
        format!("\"{}\"", clean)
    };
    if let Some(h) = spawn_unelevated("explorer.exe", &arg)? {
        unsafe {
            let _ = CloseHandle(h);
        }
    }
    Ok(())
}

/// Opens or executes a local file or folder with the default Windows association WITHOUT Admin rights.
#[cfg(windows)]
pub fn open_file_unelevated(path: &str) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    let clean = path.trim().trim_start_matches(r"\\?\");
    let arg = format!("\"{}\"", clean);
    if let Some(h) = spawn_unelevated("explorer.exe", &arg)? {
        unsafe {
            let _ = CloseHandle(h);
        }
    }
    Ok(())
}

/// Opens a text/log file in Notepad WITHOUT inheriting Administrator privileges.
#[cfg(windows)]
pub fn open_notepad_unelevated(path: &str) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    let clean = path.trim().trim_start_matches(r"\\?\");
    let arg = format!("\"{}\"", clean);
    if let Some(h) = spawn_unelevated("notepad.exe", &arg)? {
        unsafe {
            let _ = CloseHandle(h);
        }
    }
    Ok(())
}

/// Launches `exe_path` unelevated in `CREATE_SUSPENDED` state, assigns it to a Win32 Job Object
/// BEFORE resuming (zero race condition on intermediate launchers!), applies CPU Sets & priority,
/// and waits until ALL processes in the job tree exit OR `cancel_wait` is signalled (restoring
/// the user's session immediately without killing the running app/game!).
#[cfg(windows)]
pub fn launch_in_job_cancellable(
    exe_path: &str,
    args: &str,
    boost_priority: bool,
    cpu_policy: crate::cpu_sets::CpuPolicy,
    cancel_wait: &std::sync::atomic::AtomicBool,
) -> Result<bool, String> {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
        QueryInformationJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    };
    use windows::Win32::System::Threading::{
        ResumeThread, SetPriorityClass, WaitForSingleObject, HIGH_PRIORITY_CLASS,
    };

    let Some((proc_handle, thread_handle)) = spawn_with_explorer_parent(exe_path, args, true, true)?
    else {
        return Ok(false);
    };

    let mut cancelled_early = false;
    unsafe {
        if cpu_policy != crate::cpu_sets::CpuPolicy::Auto {
            let _ = crate::cpu_sets::apply_cpu_policy_to_handle(proc_handle, cpu_policy);
        } else if boost_priority {
            let _ = SetPriorityClass(proc_handle, HIGH_PRIORITY_CLASS);
        }

        let job = CreateJobObjectW(None, None).ok();
        let assigned = job
            .map(|j| AssignProcessToJobObject(j, proc_handle).is_ok())
            .unwrap_or(false);

        ResumeThread(thread_handle);
        let _ = CloseHandle(thread_handle);

        if let (Some(j), true) = (job, assigned) {
            let _ = CloseHandle(proc_handle);
            loop {
                if cancel_wait.load(Ordering::Relaxed) {
                    cancelled_early = true;
                    break;
                }
                let mut acct = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
                let ok = QueryInformationJobObject(
                    j,
                    JobObjectBasicAccountingInformation,
                    &mut acct as *mut _ as *mut _,
                    std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    None,
                )
                .is_ok();
                if !ok || acct.ActiveProcesses == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(350));
            }
            let _ = CloseHandle(j);
            return Ok(cancelled_early);
        }

        if let Some(j) = job {
            let _ = CloseHandle(j);
        }
        loop {
            if cancel_wait.load(Ordering::Relaxed) {
                cancelled_early = true;
                break;
            }
            if WaitForSingleObject(proc_handle, 350).0 == 0 {
                break;
            }
        }
        let _ = CloseHandle(proc_handle);
    }

    Ok(cancelled_early)
}

/// Backward-compatible wrapper waiting for full Job Object exit.
#[cfg(windows)]
pub fn launch_in_job_and_wait(
    exe_path: &str,
    args: &str,
    boost_priority: bool,
) -> Result<(), String> {
    let never = std::sync::atomic::AtomicBool::new(false);
    launch_in_job_cancellable(
        exe_path,
        args,
        boost_priority,
        crate::cpu_sets::CpuPolicy::Auto,
        &never,
    )?;
    Ok(())
}

/// Simple quote-aware CLI argument splitter.
pub fn split_cli_args(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}
