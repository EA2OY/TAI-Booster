use crate::cleaner::Profile;
use crate::config::AppConfig;
use crate::vram::{query_per_pid_vram, query_system_vram};
use crate::whitelist::{compute_ancestor_pids, is_windows_core};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionReason {
    None,
    WindowsCore,
    SessionZero,
    SelfOrAncestor,
    ProfileProtected,
    UserWhitelist,
}

impl ProtectionReason {
    pub fn is_system_protected(self) -> bool {
        matches!(
            self,
            ProtectionReason::WindowsCore
                | ProtectionReason::SessionZero
                | ProtectionReason::SelfOrAncestor
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            ProtectionReason::None => "Cerrable",
            ProtectionReason::WindowsCore => "Núcleo Windows",
            ProtectionReason::SessionZero => "Servicio Windows",
            ProtectionReason::SelfOrAncestor => "TAI Booster / Padre",
            ProtectionReason::ProfileProtected => "Protegido (Perfil)",
            ProtectionReason::UserWhitelist => "En lista blanca",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub session_id: u32,
    pub has_visible_window: bool,
    pub ram_bytes: u64,
    pub vram_bytes: u64,
    pub protection: ProtectionReason,
}

#[derive(Debug, Clone)]
pub struct AppGroup {
    pub display_name: String,
    pub exe_name: String,
    pub exe_path: Option<String>,
    pub session_id: u32,
    pub has_visible_window: bool,
    pub pids: Vec<u32>,
    pub total_ram_bytes: u64,
    pub total_vram_bytes: u64,
    pub protection: ProtectionReason,
    pub is_user_whitelisted: bool,
}

impl AppGroup {
    pub fn is_system_protected(&self) -> bool {
        self.protection.is_system_protected()
    }

    /// True if this app group will be closed under the given profile and whitelist settings.
    pub fn will_be_closed(&self, profile: Profile) -> bool {
        if !profile.closes_processes() || self.is_system_protected() {
            return false;
        }
        if is_protected_by_profile(&self.exe_name, profile) {
            return false;
        }
        if !profile.ignores_user_whitelist() && self.is_user_whitelisted {
            return false;
        }
        true
    }

    /// True ONLY if this group is a genuine visible interactive desktop application
    /// (excludes System32 binaries, WindowsApps MSIX internals, CLI tools, and helper daemons).
    pub fn is_restorable_desktop_app(&self) -> bool {
        if self.session_id == 0 || !self.has_visible_window {
            return false;
        }
        let Some(ref path) = self.exe_path else {
            return false;
        };
        let lp = path.to_ascii_lowercase();
        let sys_root = std::env::var("SystemRoot")
            .unwrap_or_else(|_| "C:\\Windows".to_string())
            .to_ascii_lowercase();
        if lp.starts_with(&sys_root) || lp.contains("\\windowsapps\\") {
            return false;
        }
        let lower = self.exe_name.to_ascii_lowercase();
        const NON_RESTORABLE: &[&str] = &[
            "msedgewebview2.exe",
            "searchhost.exe",
            "searchapp.exe",
            "shellhost.exe",
            "widgets.exe",
            "lockapp.exe",
            "phoneexperiencehost.exe",
            "gamebar.exe",
            "gamebarftserver.exe",
            "backgroundtaskhost.exe",
            "crashpad_handler.exe",
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "conhost.exe",
            "python.exe",
            "node.exe",
            "bash.exe",
            "taskmgr.exe",
        ];
        !NON_RESTORABLE.contains(&lower.as_str())
    }
}

/// Profile-specific smart protection:
/// - Gaming protects active game launchers & anti-cheats so the player isn't kicked.
/// - AiLocal protects active local LLM engines (Strata, llama-server, Ollama) if already running.
/// - CleanTest protects nothing extra (pure bare-metal before/after test).
pub fn is_protected_by_profile(exe_name: &str, profile: Profile) -> bool {
    let lower = exe_name.to_ascii_lowercase();
    match profile {
        Profile::Gaming => matches!(
            lower.as_str(),
            "steam.exe"
                | "steamservice.exe"
                | "epicgameslauncher.exe"
                | "gamingservices.exe"
                | "gamingservicesnet.exe"
                | "easyanticheat.exe"
                | "easyanticheat_eos.exe"
                | "beservice.exe"
                | "vgc.exe"
                | "vgtray.exe"
        ),
        Profile::AiLocal => matches!(
            lower.as_str(),
            "strata.exe" | "ollama.exe" | "ollama_llama_server.exe" | "llama-server.exe"
        ),
        Profile::QuickClean | Profile::CleanTest => false,
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ReclaimEstimate {
    pub app_count: usize,
    pub process_count: usize,
    pub ram_bytes: u64,
    pub vram_bytes: u64,
}

pub fn estimate_reclaim(groups: &[AppGroup], profile: Profile) -> ReclaimEstimate {
    let mut est = ReclaimEstimate::default();
    for g in groups {
        if g.will_be_closed(profile) {
            est.app_count += 1;
            est.process_count += g.pids.len();
            est.ram_bytes += g.total_ram_bytes;
            est.vram_bytes += g.total_vram_bytes;
        }
    }
    est
}

pub fn friendly_name(exe_name: &str) -> String {
    let stem = exe_name
        .strip_suffix(".exe")
        .or_else(|| exe_name.strip_suffix(".EXE"))
        .unwrap_or(exe_name);
    let mut chars = stem.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => exe_name.to_string(),
    }
}

#[cfg(windows)]
pub fn scan_app_groups(config: &AppConfig) -> Vec<AppGroup> {
    let procs = scan_processes(config);
    group_processes(procs, config)
}

#[cfg(windows)]
pub fn scan_processes(config: &AppConfig) -> Vec<ProcessInfo> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let sys_vram = query_system_vram();
    let vram_map = query_per_pid_vram(sys_vram.adapter_luid_tag.as_deref());
    let visible_pids = collect_visible_window_pids();
    let self_pid = unsafe { GetCurrentProcessId() };
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| "C:\\Windows".to_string())
        .to_ascii_lowercase();

    let mut raw_entries: Vec<(u32, u32, String)> = Vec::new();
    let mut parent_map: HashMap<u32, u32> = HashMap::new();
    let mut name_map: HashMap<u32, String> = HashMap::new();

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return Vec::new();
        };
        if snap == INVALID_HANDLE_VALUE {
            return Vec::new();
        }

        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                parent_map.insert(pid, ppid);
                name_map.insert(pid, name.clone());
                raw_entries.push((pid, ppid, name));

                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }

    let ancestors = compute_ancestor_pids(self_pid, &parent_map, &name_map);
    let mut result = Vec::with_capacity(raw_entries.len());

    for (pid, parent_pid, name) in raw_entries {
        if pid == 0 || pid == 4 {
            continue;
        }

        let mut session_id = 0u32;
        unsafe {
            let _ = ProcessIdToSessionId(pid, &mut session_id);
        }

        let mut ram_bytes = 0u64;
        let mut exe_path: Option<String> = None;

        unsafe {
            if let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                let mut pmc = PROCESS_MEMORY_COUNTERS_EX::default();
                let cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
                if K32GetProcessMemoryInfo(handle, &mut pmc as *mut _ as *mut _, cb).as_bool() {
                    // Use PrivateUsage capped by WorkingSetSize to avoid double-counting shared DLLs
                    // across multi-process browsers while keeping Win10 LTSC 1809/21H2 compatibility.
                    let ws = pmc.WorkingSetSize as u64;
                    let priv_u = pmc.PrivateUsage as u64;
                    ram_bytes = if priv_u > 0 { priv_u.min(ws) } else { ws };
                }

                let mut buf = vec![0u16; 512];
                let mut size = buf.len() as u32;
                if QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut size,
                )
                .is_ok()
                {
                    exe_path = Some(String::from_utf16_lossy(&buf[..size as usize]));
                }
                let _ = CloseHandle(handle);
            }
        }

        let is_windows_system_service =
            session_id == 0 && is_windows_os_service_binary(&name, exe_path.as_deref(), &sys_root);

        let protection = if ancestors.contains(&pid) {
            ProtectionReason::SelfOrAncestor
        } else if is_windows_core(&name) {
            ProtectionReason::WindowsCore
        } else if is_windows_system_service {
            ProtectionReason::SessionZero
        } else if config.is_whitelisted(&name) {
            ProtectionReason::UserWhitelist
        } else {
            ProtectionReason::None
        };

        let vram_bytes = vram_map.get(&pid).copied().unwrap_or(0);

        result.push(ProcessInfo {
            pid,
            parent_pid,
            name,
            exe_path,
            session_id,
            has_visible_window: visible_pids.contains(&pid),
            ram_bytes,
            vram_bytes,
            protection,
        });
    }

    result
}

pub fn group_processes(procs: Vec<ProcessInfo>, config: &AppConfig) -> Vec<AppGroup> {
    let mut map: HashMap<String, AppGroup> = HashMap::new();

    for p in procs {
        let key = p.name.to_ascii_lowercase();
        let entry = map.entry(key).or_insert_with(|| AppGroup {
            display_name: friendly_name(&p.name),
            exe_name: p.name.clone(),
            exe_path: p.exe_path.clone(),
            session_id: p.session_id,
            has_visible_window: p.has_visible_window,
            pids: Vec::new(),
            total_ram_bytes: 0,
            total_vram_bytes: 0,
            protection: p.protection,
            is_user_whitelisted: config.is_whitelisted(&p.name),
        });

        entry.pids.push(p.pid);
        entry.total_ram_bytes += p.ram_bytes;
        entry.total_vram_bytes += p.vram_bytes;
        if p.has_visible_window {
            entry.has_visible_window = true;
        }
        if p.session_id > 0 {
            entry.session_id = p.session_id;
        }
        if entry.exe_path.is_none() {
            entry.exe_path = p.exe_path;
        }
        if p.protection.is_system_protected() && !entry.protection.is_system_protected() {
            entry.protection = p.protection;
        }
    }

    let mut groups: Vec<AppGroup> = map.into_values().collect();
    groups.sort_by(|a, b| {
        a.is_system_protected()
            .cmp(&b.is_system_protected())
            .then_with(|| {
                (b.total_ram_bytes + b.total_vram_bytes)
                    .cmp(&(a.total_ram_bytes + a.total_vram_bytes))
            })
    });
    groups
}

#[cfg(windows)]
fn collect_visible_window_pids() -> std::collections::HashSet<u32> {
    use std::collections::HashSet;
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextLengthW, GetWindowThreadProcessId, IsWindowVisible,
    };

    unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd).as_bool() && GetWindowTextLengthW(hwnd) > 0 {
            let set = &mut *(lparam.0 as *mut HashSet<u32>);
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid != 0 {
                set.insert(pid);
            }
        }
        BOOL(1)
    }

    let mut set = HashSet::new();
    unsafe {
        let _ = EnumWindows(Some(cb), LPARAM(&mut set as *mut _ as isize));
    }
    set
}

#[cfg(not(windows))]
pub fn scan_app_groups(_config: &AppConfig) -> Vec<AppGroup> {
    Vec::new()
}

/// Returns true ONLY for genuine core Windows OS binaries running in Session 0
/// (`%SystemRoot%\System32\`, `%SystemRoot%\SysWOW64\`, or PPL/inaccessible SYSTEM binaries),
/// excluding known heavy/dispensable Windows background workers like SearchIndexer/MoUsoCoreWorker.
/// Third-party Session 0 services (TeamViewer, AnyDesk, HP SysInfoCap, OfficeClickToRun,
/// XtuService, gamingservices, tailscaled, etc.) return false so TAI Booster can close them.
#[cfg(windows)]
fn is_windows_os_service_binary(exe_name: &str, exe_path: Option<&str>, sys_root: &str) -> bool {
    let lower_name = exe_name.to_ascii_lowercase();
    const KILLABLE_SYSTEM32_WORKERS: &[&str] = &[
        "searchindexer.exe",
        "searchprotocolhost.exe",
        "searchfilterhost.exe",
        "mousocoreworker.exe",
        "compattelrunner.exe",
        "diagtrack.exe",
        "tiworker.exe",
        "trustedinstaller.exe",
        "spoolsv.exe",
        "wmpnetwk.exe",
    ];
    if KILLABLE_SYSTEM32_WORKERS.contains(&lower_name.as_str()) {
        return false;
    }
    match exe_path {
        Some(path) => {
            let lp = path.to_ascii_lowercase();
            let sys32 = format!("{}\\system32\\", sys_root);
            let syswow = format!("{}\\syswow64\\", sys_root);
            (lp.starts_with(&sys32) || lp.starts_with(&syswow)) && !lp.contains("\\spool\\")
        }
        // If even with SeDebugPrivilege we cannot open/query the path of a Session 0 binary,
        // it is PPL/SYSTEM-protected (e.g. SecurityHealthService, SgrmBroker): protect it!
        None => true,
    }
}
