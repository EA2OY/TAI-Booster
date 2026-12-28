//! Topología CPU moderna (`GetSystemCpuSetInformation`) y políticas de afinidad por CPU Sets
//! (`SetProcessDefaultCpuSets` — compatible con anti-cheats, P-Cores vs E-Cores y AMD Ryzen X3D CCD0).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CpuPolicy {
    Auto = 0,
    /// Prefer high-performance P-Cores (EfficiencyClass max) when hybrid CPU is present.
    PerformanceCores = 1,
    /// Pin to first L3 cache group (CCD0 on dual-CCD AMD Ryzen X3D CPUs).
    FirstCacheCcd0 = 2,
    /// Offload background app to E-Cores (EfficiencyClass min) + BelowNormal priority.
    EfficiencyCores = 3,
}

impl CpuPolicy {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::PerformanceCores,
            2 => Self::FirstCacheCcd0,
            3 => Self::EfficiencyCores,
            _ => Self::Auto,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Automático (Windows)",
            Self::PerformanceCores => "Solo P-Cores (Máx. rendimiento)",
            Self::FirstCacheCcd0 => "CCD0 / Caché L3 Principal (Ryzen X3D)",
            Self::EfficiencyCores => "Solo E-Cores (Eco / 2º plano)",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CpuSetTopology {
    pub total_logical: usize,
    pub p_core_ids: Vec<u32>,
    pub e_core_ids: Vec<u32>,
    pub ccd0_ids: Vec<u32>,
    pub is_hybrid: bool,
    pub has_multi_l3: bool,
}

#[cfg(windows)]
pub fn inspect_cpu_sets() -> CpuSetTopology {
    use windows::Win32::System::SystemInformation::{
        CpuSetInformation, GetSystemCpuSetInformation, SYSTEM_CPU_SET_INFORMATION,
    };

    let mut topo = CpuSetTopology::default();
    unsafe {
        let mut req_bytes = 0u32;
        let _ = GetSystemCpuSetInformation(None, 0, &mut req_bytes, None, 0);
        if req_bytes == 0 {
            return topo;
        }
        let mut buf = vec![0u8; req_bytes as usize];
        if !GetSystemCpuSetInformation(
            Some(buf.as_mut_ptr() as *mut SYSTEM_CPU_SET_INFORMATION),
            req_bytes,
            &mut req_bytes,
            None,
            0,
        )
        .as_bool()
        {
            return topo;
        }

        let mut entries: Vec<(u32, u8, u8)> = Vec::new(); // (id, efficiency_class, last_level_cache)
        let mut offset = 0usize;
        while offset + std::mem::size_of::<SYSTEM_CPU_SET_INFORMATION>() <= req_bytes as usize {
            let info = &*(buf.as_ptr().add(offset) as *const SYSTEM_CPU_SET_INFORMATION);
            if info.Size == 0 {
                break;
            }
            if info.Type == CpuSetInformation {
                let cs = info.Anonymous.CpuSet;
                entries.push((cs.Id, cs.EfficiencyClass, cs.LastLevelCacheIndex));
            }
            offset += info.Size as usize;
        }

        topo.total_logical = entries.len();
        if entries.is_empty() {
            return topo;
        }

        let max_eff = entries.iter().map(|e| e.1).max().unwrap_or(0);
        let min_eff = entries.iter().map(|e| e.1).min().unwrap_or(0);
        topo.is_hybrid = max_eff > min_eff;

        let min_l3 = entries.iter().map(|e| e.2).min().unwrap_or(0);
        let max_l3 = entries.iter().map(|e| e.2).max().unwrap_or(0);
        topo.has_multi_l3 = max_l3 > min_l3;

        for (id, eff, l3) in entries {
            if !topo.is_hybrid || eff == max_eff {
                topo.p_core_ids.push(id);
            } else {
                topo.e_core_ids.push(id);
            }
            if l3 == min_l3 {
                topo.ccd0_ids.push(id);
            }
        }
    }
    topo
}

#[cfg(not(windows))]
pub fn inspect_cpu_sets() -> CpuSetTopology {
    CpuSetTopology::default()
}

/// Applies a modern CPU Set policy to an open process handle (`PROCESS_SET_LIMITED_INFORMATION`).
#[cfg(windows)]
pub fn apply_cpu_policy_to_handle(
    proc_handle: windows::Win32::Foundation::HANDLE,
    policy: CpuPolicy,
) -> Result<String, String> {
    use windows::Win32::System::Threading::{
        SetPriorityClass, SetProcessDefaultCpuSets, BELOW_NORMAL_PRIORITY_CLASS,
        HIGH_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
    };

    let topo = inspect_cpu_sets();
    unsafe {
        match policy {
            CpuPolicy::Auto => {
                let ok1 = SetProcessDefaultCpuSets(proc_handle, None).as_bool();
                let ok2 = SetPriorityClass(proc_handle, NORMAL_PRIORITY_CLASS).is_ok();
                if ok1 || ok2 {
                    Ok("Política CPU restaurada a Automático.".into())
                } else {
                    Err("Windows rechazó restaurar la política de CPU.".into())
                }
            }
            CpuPolicy::PerformanceCores => {
                if topo.is_hybrid && !topo.p_core_ids.is_empty() {
                    let ok1 = SetProcessDefaultCpuSets(proc_handle, Some(&topo.p_core_ids)).as_bool();
                    let ok2 = SetPriorityClass(proc_handle, HIGH_PRIORITY_CLASS).is_ok();
                    if ok1 || ok2 {
                        Ok(format!(
                            "Asignado a P-Cores ({} hilos) + prioridad Alta.",
                            topo.p_core_ids.len()
                        ))
                    } else {
                        Err("Windows rechazó fijar P-Cores en este proceso.".into())
                    }
                } else {
                    // On symmetric/non-hybrid multi-CCD CPUs, keep ALL cores unrestricted + High priority!
                    let _ = SetProcessDefaultCpuSets(proc_handle, None);
                    if SetPriorityClass(proc_handle, HIGH_PRIORITY_CLASS).is_ok() {
                        Ok(format!(
                            "CPU simétrica ({} hilos libres) + prioridad Alta.",
                            topo.total_logical
                        ))
                    } else {
                        Err("Windows rechazó cambiar la prioridad de este proceso.".into())
                    }
                }
            }
            CpuPolicy::FirstCacheCcd0 => {
                let ok1 = if !topo.ccd0_ids.is_empty() {
                    SetProcessDefaultCpuSets(proc_handle, Some(&topo.ccd0_ids)).as_bool()
                } else {
                    false
                };
                let ok2 = SetPriorityClass(proc_handle, HIGH_PRIORITY_CLASS).is_ok();
                if ok1 || ok2 {
                    Ok(format!(
                        "Asignado a CCD0 / L3 principal ({} hilos) + prioridad Alta.",
                        topo.ccd0_ids.len()
                    ))
                } else {
                    Err("Windows rechazó asignar afinidad CCD0 en este proceso.".into())
                }
            }
            CpuPolicy::EfficiencyCores => {
                let ok1 = if topo.is_hybrid && !topo.e_core_ids.is_empty() {
                    SetProcessDefaultCpuSets(proc_handle, Some(&topo.e_core_ids)).as_bool()
                } else {
                    false
                };
                let ok2 = SetPriorityClass(proc_handle, BELOW_NORMAL_PRIORITY_CLASS).is_ok();
                if ok1 || ok2 {
                    Ok(if topo.is_hybrid {
                        format!(
                            "Modo Eco aplicado: E-Cores ({} hilos) + prioridad Baja.",
                            topo.e_core_ids.len()
                        )
                    } else {
                        "Modo Eco aplicado: prioridad Por debajo de lo normal.".into()
                    })
                } else {
                    Err("Windows rechazó aplicar Modo Eco a este proceso.".into())
                }
            }
        }
    }
}

/// Applies a CPU Set policy to an existing PID.
#[cfg(windows)]
pub fn apply_cpu_policy_to_pid(pid: u32, policy: CpuPolicy) -> Result<String, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_INFORMATION, PROCESS_SET_LIMITED_INFORMATION,
    };

    unsafe {
        let h = OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_SET_LIMITED_INFORMATION,
            false,
            pid,
        )
        .map_err(|e| format!("No se pudo abrir PID {}: {e}", pid))?;
        let res = apply_cpu_policy_to_handle(h, policy);
        let _ = CloseHandle(h);
        res
    }
}

#[cfg(not(windows))]
pub fn apply_cpu_policy_to_pid(_pid: u32, _policy: CpuPolicy) -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_set_topology_detects_host_cores() {
        let topo = inspect_cpu_sets();
        assert!(topo.total_logical >= 2, "Expected at least 2 logical CPUs");
        assert!(!topo.p_core_ids.is_empty());
        assert!(!topo.ccd0_ids.is_empty());
        println!(
            "CPU Sets: total={}, P={}, E={}, CCD0={}, hybrid={}, multi_l3={}",
            topo.total_logical,
            topo.p_core_ids.len(),
            topo.e_core_ids.len(),
            topo.ccd0_ids.len(),
            topo.is_hybrid,
            topo.has_multi_l3
        );
    }
}
