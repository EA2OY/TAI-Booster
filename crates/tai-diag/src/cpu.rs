use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CpuPowerInfo {
    pub cpu_name: String,
    pub physical_cores: u32,
    pub p_cores: u32,
    pub e_cores: u32,
    pub logical_cores: u32,
    pub base_mhz: u32,
    pub is_hybrid_cpu: bool,
    pub is_dual_ccd_x3d: bool,
    pub on_battery_dc: bool,
    pub active_power_plan_guid: String,
    pub active_power_plan_name: String,
    pub is_power_saver: bool,
    pub is_high_performance: bool,
    pub max_processor_state_pct: Option<u32>,
    pub vbs_enabled: bool,
    pub hvci_enabled: bool,
}

#[cfg(windows)]
pub fn inspect_cpu_and_power() -> CpuPowerInfo {
    use windows::core::GUID;
    use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows::Win32::System::Power::{
        GetSystemPowerStatus, PowerGetActiveScheme, PowerReadACValueIndex, PowerReadDCValueIndex,
        PowerReadFriendlyName, SYSTEM_POWER_STATUS,
    };
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    let logical = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let (phys, p_cores, e_cores, is_hybrid) = inspect_core_topology(logical);

    let mut info = CpuPowerInfo {
        physical_cores: phys,
        p_cores,
        e_cores,
        logical_cores: logical,
        is_hybrid_cpu: is_hybrid,
        ..Default::default()
    };

    // 1. CPU Name & Base MHz from registry
    if let Some(name) = read_reg_string(
        HKEY_LOCAL_MACHINE,
        "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        "ProcessorNameString",
    ) {
        info.cpu_name = name.trim().to_string();
        let upper = info.cpu_name.to_ascii_uppercase();
        info.is_dual_ccd_x3d = upper.contains("X3D") && info.physical_cores >= 12;
    }
    if let Some(mhz) = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        "~MHz",
    ) {
        info.base_mhz = mhz;
    }

    // 2. Check AC vs Battery (DC) status
    unsafe {
        let mut pwr = SYSTEM_POWER_STATUS::default();
        if GetSystemPowerStatus(&mut pwr).is_ok() {
            info.on_battery_dc = pwr.ACLineStatus == 0;
        }
    }

    // 3. Active Power Plan + Friendly Name + PROCTHROTTLEMAX (AC or DC depending on plug state!)
    const SUB_PROCESSOR: GUID = GUID::from_u128(0x54533251_82be_4824_96c1_47b60b740d00);
    const PROCTHROTTLEMAX: GUID = GUID::from_u128(0xbc5038f7_23e0_4960_96da_33abaf5935ec);

    unsafe {
        let mut active_ptr: *mut GUID = std::ptr::null_mut();
        if PowerGetActiveScheme(None, &mut active_ptr).is_ok() && !active_ptr.is_null() {
            let active_guid = *active_ptr;
            let guid_str = format_guid(&active_guid);
            let guid_lower = guid_str.to_ascii_lowercase();

            let mut buf_size = 0u32;
            let _ = PowerReadFriendlyName(None, Some(&active_guid), None, None, None, &mut buf_size);
            let mut friendly = String::new();
            if buf_size >= 2 {
                let mut buf = vec![0u8; buf_size as usize];
                if PowerReadFriendlyName(
                    None,
                    Some(&active_guid),
                    None,
                    None,
                    Some(buf.as_mut_ptr()),
                    &mut buf_size,
                )
                .is_ok()
                {
                    let u16s: Vec<u16> = buf
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&c| c != 0)
                        .collect();
                    friendly = String::from_utf16_lossy(&u16s);
                }
            }
            if friendly.is_empty() {
                friendly = guid_str.clone();
            }

            let lower = friendly.to_ascii_lowercase();
            info.is_power_saver = guid_lower == "a1841308-3541-4fab-bc81-f71556f20b4a"
                || lower.contains("ahorro")
                || lower.contains("power saver")
                || lower.contains("economizador");
            info.is_high_performance = guid_lower == "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
                || guid_lower == "e9a42b02-d5df-448d-aa00-03f14749eb61"
                || lower.contains("alto rendimiento")
                || lower.contains("high performance")
                || lower.contains("máximo rendimiento")
                || lower.contains("ultimate performance");
            info.active_power_plan_guid = guid_str;
            info.active_power_plan_name = friendly;

            let mut max_pct = 0u32;
            let ok = if info.on_battery_dc {
                PowerReadDCValueIndex(
                    None,
                    Some(&active_guid),
                    Some(&SUB_PROCESSOR),
                    Some(&PROCTHROTTLEMAX),
                    &mut max_pct,
                ) == 0
            } else {
                PowerReadACValueIndex(
                    None,
                    Some(&active_guid),
                    Some(&SUB_PROCESSOR),
                    Some(&PROCTHROTTLEMAX),
                    &mut max_pct,
                ) == ERROR_SUCCESS
            };
            if ok {
                info.max_processor_state_pct = Some(max_pct);
            }

            let _ = LocalFree(windows::Win32::Foundation::HLOCAL(active_ptr as *mut _));
        }
    }

    // 4. VBS & HVCI (Memory Integrity) from Registry
    info.vbs_enabled = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
        "EnableVirtualizationBasedSecurity",
    )
    .unwrap_or(0)
        != 0;

    info.hvci_enabled = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    )
    .unwrap_or(0)
        != 0;

    info
}

#[cfg(not(windows))]
pub fn inspect_cpu_and_power() -> CpuPowerInfo {
    CpuPowerInfo::default()
}

/// Switches Windows to Ultimate/High Performance (respecting AMD dual-CCD X3D CPUs which require Balanced!).
/// Reuses any existing Ultimate Performance plan instead of creating duplicate power schemes.
#[cfg(windows)]
pub fn activate_high_performance_plan() -> Result<String, String> {
    use windows::core::GUID;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::System::Power::{
        PowerDuplicateScheme, PowerEnumerate, PowerReadFriendlyName, PowerSetActiveScheme,
        ACCESS_SCHEME,
    };

    let cpu = inspect_cpu_and_power();
    if cpu.is_dual_ccd_x3d {
        return Err("CPU Ryzen X3D dual-CCD detectada: AMD recomienda mantener «Equilibrado» para el aparcado correcto del CCD 3D V-Cache.".into());
    }

    let prev = cpu.active_power_plan_guid;
    const HIGH_PERF: GUID = GUID::from_u128(0x8c5e7fda_e8bf_4a96_9a85_a6e23a8c635c);
    const ULTIMATE: GUID = GUID::from_u128(0xe9a42b02_d5df_448d_aa00_03f14749eb61);

    unsafe {
        if PowerSetActiveScheme(None, Some(&ULTIMATE)).is_ok() {
            return Ok(prev);
        }

        // Reuse any previously created Ultimate Performance plan before duplicating again!
        let mut idx = 0u32;
        loop {
            let mut guid = GUID::zeroed();
            let mut gsz = std::mem::size_of::<GUID>() as u32;
            let err = PowerEnumerate(
                None,
                None,
                None,
                ACCESS_SCHEME,
                idx,
                Some(&mut guid as *mut GUID as *mut u8),
                &mut gsz,
            );
            if err.is_err() {
                break;
            }
            idx += 1;

            let mut name_bytes = 0u32;
            let _ = PowerReadFriendlyName(None, Some(&guid), None, None, None, &mut name_bytes);
            if name_bytes >= 2 && name_bytes < 4096 {
                let mut buf = vec![0u8; name_bytes as usize];
                if PowerReadFriendlyName(
                    None,
                    Some(&guid),
                    None,
                    None,
                    Some(buf.as_mut_ptr()),
                    &mut name_bytes,
                )
                .is_ok()
                {
                    let wide: Vec<u16> = buf
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&c| c != 0)
                        .collect();
                    let name = String::from_utf16_lossy(&wide).to_ascii_lowercase();
                    if name.contains("ultimate")
                        || name.contains("máximo rendimiento")
                        || name.contains("maximo rendimiento")
                    {
                        if PowerSetActiveScheme(None, Some(&guid)).is_ok() {
                            return Ok(prev);
                        }
                    }
                }
            }
        }

        if PowerSetActiveScheme(None, Some(&HIGH_PERF)).is_ok() {
            return Ok(prev);
        }
        let mut new_guid_ptr: *mut GUID = std::ptr::null_mut();
        if PowerDuplicateScheme(None, &ULTIMATE, &mut new_guid_ptr).is_ok()
            && !new_guid_ptr.is_null()
        {
            let new_guid = *new_guid_ptr;
            let _ = LocalFree(windows::Win32::Foundation::HLOCAL(new_guid_ptr as *mut _));
            if PowerSetActiveScheme(None, Some(&new_guid)).is_ok() {
                return Ok(prev);
            }
        }
    }
    Err("No se pudo activar Alto/Máximo Rendimiento (política Modern Standby).".into())
}

#[cfg(not(windows))]
pub fn activate_high_performance_plan() -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(windows)]
pub fn restore_power_plan(guid_str: &str) -> bool {
    use windows::Win32::System::Power::PowerSetActiveScheme;
    let Some(guid) = parse_guid(guid_str) else {
        return false;
    };
    unsafe { PowerSetActiveScheme(None, Some(&guid)).is_ok() }
}

#[cfg(not(windows))]
pub fn restore_power_plan(_guid: &str) -> bool {
    false
}

/// Inspects physical cores and separates P-cores vs E-cores on Intel 12th-15th Gen hybrid CPUs.
#[cfg(windows)]
fn inspect_core_topology(logical_fallback: u32) -> (u32, u32, u32, bool) {
    use windows::Win32::System::SystemInformation::{
        GetLogicalProcessorInformationEx, RelationProcessorCore,
        SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
    };

    let fallback_phys = (logical_fallback / 2).max(1);
    unsafe {
        let mut len = 0u32;
        let _ = GetLogicalProcessorInformationEx(RelationProcessorCore, None, &mut len);
        if len == 0 {
            return (fallback_phys, fallback_phys, 0, false);
        }
        let mut buf = vec![0u8; len as usize];
        if GetLogicalProcessorInformationEx(
            RelationProcessorCore,
            Some(buf.as_mut_ptr() as *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX),
            &mut len,
        )
        .is_err()
        {
            return (fallback_phys, fallback_phys, 0, false);
        }

        let mut classes: Vec<u8> = Vec::new();
        let mut offset = 0usize;
        while offset < len as usize {
            let entry = &*(buf.as_ptr().add(offset) as *const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX);
            if entry.Size == 0 {
                break;
            }
            if entry.Relationship == RelationProcessorCore {
                classes.push(entry.Anonymous.Processor.EfficiencyClass);
            }
            offset += entry.Size as usize;
        }

        let total = classes.len() as u32;
        if total == 0 {
            return (fallback_phys, fallback_phys, 0, false);
        }
        let max_eff = *classes.iter().max().unwrap_or(&0);
        let min_eff = *classes.iter().min().unwrap_or(&0);
        if max_eff > min_eff {
            let p = classes.iter().filter(|&&c| c == max_eff).count() as u32;
            let e = total.saturating_sub(p);
            (total, p, e, true)
        } else {
            (total, total, 0, false)
        }
    }
}

#[cfg(windows)]
fn format_guid(g: &windows::core::GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}

#[cfg(windows)]
fn parse_guid(s: &str) -> Option<windows::core::GUID> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let v = u128::from_str_radix(&hex, 16).ok()?;
    Some(windows::core::GUID::from_u128(v))
}

#[cfg(windows)]
pub(crate) fn read_reg_string(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    value: &str,
) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_SZ};

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let mut size = 0u32;
    unsafe {
        if RegGetValueW(
            root,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size),
        )
        .is_err()
            || size < 2
        {
            return None;
        }
        let mut buf = vec![0u16; (size as usize / 2) + 1];
        if RegGetValueW(
            root,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut _),
            Some(&mut size),
        )
        .is_ok()
        {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            return Some(String::from_utf16_lossy(&buf[..len]));
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn read_reg_multi_sz(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    value: &str,
) -> Option<Vec<String>> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_MULTI_SZ};

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let mut size = 0u32;
    unsafe {
        if RegGetValueW(
            root,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_MULTI_SZ,
            None,
            None,
            Some(&mut size),
        )
        .is_err()
            || size < 2
        {
            return None;
        }
        let mut buf = vec![0u16; (size as usize / 2) + 2];
        if RegGetValueW(
            root,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_MULTI_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut _),
            Some(&mut size),
        )
        .is_ok()
        {
            let count = (size as usize / 2).min(buf.len());
            let mut lines = Vec::new();
            let mut cur = Vec::new();
            for &ch in &buf[..count] {
                if ch == 0 {
                    if !cur.is_empty() {
                        lines.push(String::from_utf16_lossy(&cur));
                        cur.clear();
                    }
                } else {
                    cur.push(ch);
                }
            }
            return Some(lines);
        }
    }
    None
}

#[cfg(windows)]
pub(crate) fn read_reg_dword(
    root: windows::Win32::System::Registry::HKEY,
    subkey: &str,
    value: &str,
) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_DWORD};

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    let mut data = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    unsafe {
        if RegGetValueW(
            root,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut data as *mut _ as *mut _),
            Some(&mut size),
        )
        .is_ok()
        {
            return Some(data);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_power_inspect_runs_cleanly() {
        let info = inspect_cpu_and_power();
        assert!(info.logical_cores >= 1);
        assert!(info.physical_cores >= 1);
    }
}
