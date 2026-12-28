use std::collections::{HashMap, HashSet};

/// Minimal "bare Windows" core whitelist: ONLY the strictly mandatory processes required
/// so Windows 10/11 stays stable (no BSOD, display/desktop/input/audio alive) and can launch
/// any user app (Strata, llama.cpp, games). Everything else (Widgets, Search, trays, updaters,
/// browsers, Electron apps, launchers, etc.) is closeable unless added by the user to their whitelist.
pub const WINDOWS_CORE_WHITELIST: &[&str] = &[
    // Kernel & Critical Session (killing these causes BSOD or forced logout)
    "system",
    "system idle process",
    "idle",
    "registry",
    "memory compression",
    "secure system",
    "ntoskrnl.exe",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "lsm.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "conhost.exe",
    "wudfhost.exe",
    "dashost.exe",
    "audiodg.exe",
    // Minimal Desktop / Shell so user can interact and launch apps
    "explorer.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "runtimebroker.exe",
    // PPL-protected core security (cannot be terminated anyway)
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    // Minimal Display & Laptop Touchpad Driver Core (not overlays/trays, only display + touchpad input)
    "nvdisplay.container.exe",
    "amdrsserv.exe",
    "igfxem.exe",
    "igfxhk.exe",
    "syntpenh.exe",
    "syntphelper.exe",
    "etdctrl.exe",
    "etdctrlhelper.exe",
    // Self protection
    "tai-booster.exe",
    "tai_booster.exe",
];

/// Returns true if the executable name (case-insensitive) is in the hardcoded bare-Windows core list.
pub fn is_windows_core(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    WINDOWS_CORE_WHITELIST.iter().any(|&w| w == lower)
}

/// Computes the set of ancestor PIDs starting from `self_pid` up to the root (stopping at explorer.exe).
/// Guarantees TAI Booster never kills itself or the terminal/IDE/harness that launched it.
pub fn compute_ancestor_pids(
    self_pid: u32,
    parent_map: &HashMap<u32, u32>,
    name_map: &HashMap<u32, String>,
) -> HashSet<u32> {
    let mut ancestors = HashSet::new();
    let mut current = self_pid;
    for _ in 0..32 {
        if !ancestors.insert(current) {
            break;
        }
        match parent_map.get(&current) {
            Some(&ppid) if ppid != 0 && ppid != current => {
                if let Some(pname) = name_map.get(&ppid) {
                    if pname.eq_ignore_ascii_case("explorer.exe") {
                        ancestors.insert(ppid);
                        break;
                    }
                }
                current = ppid;
            }
            _ => break,
        }
    }
    ancestors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_windows_core_only() {
        assert!(is_windows_core("csrss.exe"));
        assert!(is_windows_core("Explorer.EXE"));
        assert!(is_windows_core("DWM.exe"));
        assert!(is_windows_core("tai-booster.exe"));
        // Non-essential apps/bloatware MUST be closeable by default
        assert!(!is_windows_core("chrome.exe"));
        assert!(!is_windows_core("discord.exe"));
        assert!(!is_windows_core("widgets.exe"));
        assert!(!is_windows_core("searchhost.exe"));
        assert!(!is_windows_core("onedrive.exe"));
    }

    #[test]
    fn ancestor_chain_stops_at_explorer() {
        let mut parents = HashMap::new();
        let mut names = HashMap::new();
        parents.insert(100, 50);
        parents.insert(50, 20);
        parents.insert(20, 10);
        names.insert(100, "tai-booster.exe".to_string());
        names.insert(50, "powershell.exe".to_string());
        names.insert(20, "code.exe".to_string());
        names.insert(10, "explorer.exe".to_string());

        let anc = compute_ancestor_pids(100, &parents, &names);
        assert!(anc.contains(&100));
        assert!(anc.contains(&50));
        assert!(anc.contains(&20));
        assert!(anc.contains(&10));
    }
}
