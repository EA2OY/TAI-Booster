use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct SystemVramInfo {
    pub adapter_name: String,
    pub adapter_luid_tag: Option<String>,
    pub total_bytes: u64,
    pub used_bytes: u64,
}

/// Queries total dedicated GPU VRAM (via DXGI) and real system-wide used VRAM
/// (via Windows PDH `\GPU Adapter Memory(*)\Dedicated Usage`, matching Task Manager).
#[cfg(windows)]
pub fn query_system_vram() -> SystemVramInfo {
    use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory4};

    let mut best = SystemVramInfo::default();

    unsafe {
        if let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory4>() {
            let mut idx = 0u32;
            while let Ok(adapter1) = factory.EnumAdapters1(idx) {
                idx += 1;
                let Ok(desc) = adapter1.GetDesc1() else {
                    continue;
                };
                if (desc.Flags & 2) != 0 {
                    continue; // skip software renderer
                }
                let dedicated = desc.DedicatedVideoMemory as u64;
                if dedicated > best.total_bytes {
                    let name = String::from_utf16_lossy(
                        &desc.Description[..desc
                            .Description
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(desc.Description.len())],
                    );
                    let luid_tag = format!(
                        "luid_0x{:08x}_0x{:08x}",
                        desc.AdapterLuid.HighPart as u32, desc.AdapterLuid.LowPart
                    );
                    best = SystemVramInfo {
                        adapter_name: name,
                        adapter_luid_tag: Some(luid_tag),
                        total_bytes: dedicated,
                        used_bytes: 0,
                    };
                }
            }
        }
    }

    let adapter_usage = query_pdh_counter_array("\\GPU Adapter Memory(*)\\Dedicated Usage");
    if !adapter_usage.is_empty() {
        if let Some(ref tag) = best.adapter_luid_tag {
            if let Some((_, val)) = adapter_usage
                .iter()
                .find(|(inst, _)| inst.to_ascii_lowercase().contains(tag))
            {
                best.used_bytes = *val;
            }
        }
        if best.used_bytes == 0 {
            if let Some((_, max_val)) = adapter_usage.iter().max_by_key(|(_, v)| *v) {
                best.used_bytes = *max_val;
            }
        }
    }

    if best.used_bytes == 0 && best.total_bytes > 0 {
        let sum: u64 = query_per_pid_vram(best.adapter_luid_tag.as_deref())
            .values()
            .sum();
        best.used_bytes = sum.min(best.total_bytes);
    }

    best
}

/// Queries per-PID dedicated VRAM usage (bytes) via Windows PDH GPU Process Memory counters.
/// When `luid_filter` is provided (e.g. primary dGPU LUID), avoids mixing iGPU memory with dGPU VRAM.
#[cfg(windows)]
pub fn query_per_pid_vram(luid_filter: Option<&str>) -> HashMap<u32, u64> {
    let mut map: HashMap<u32, u64> = HashMap::new();
    for (inst_name, val) in query_pdh_counter_array("\\GPU Process Memory(*)\\Dedicated Usage") {
        if val == 0 {
            continue;
        }
        if let Some(tag) = luid_filter {
            if !inst_name.to_ascii_lowercase().contains(tag) {
                continue;
            }
        }
        if let Some(pid) = parse_pid_from_gpu_instance(&inst_name) {
            *map.entry(pid).or_insert(0) += val;
        }
    }
    map
}

#[cfg(windows)]
fn query_pdh_counter_array(english_counter_path: &str) -> Vec<(String, u64)> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Performance::{
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
        PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_LARGE,
    };

    let mut results = Vec::new();

    unsafe {
        let mut query = 0isize;
        if PdhOpenQueryW(PCWSTR::null(), 0, &mut query) != 0 {
            return results;
        }

        let counter_path: Vec<u16> = english_counter_path
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut counter = 0isize;
        if PdhAddEnglishCounterW(query, PCWSTR(counter_path.as_ptr()), 0, &mut counter) != 0 {
            let _ = PdhCloseQuery(query);
            return results;
        }

        if PdhCollectQueryData(query) != 0 {
            let _ = PdhCloseQuery(query);
            return results;
        }

        let mut buf_size = 0u32;
        let mut item_count = 0u32;
        let _ = PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_LARGE,
            &mut buf_size,
            &mut item_count,
            None,
        );

        if buf_size > 0 && item_count > 0 {
            let u64_len = (buf_size as usize).div_ceil(std::mem::size_of::<u64>()) + 4;
            let mut raw = vec![0u64; u64_len];
            let items_ptr = raw.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
            let mut actual_buf_size = (u64_len * std::mem::size_of::<u64>()) as u32;

            if PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_LARGE,
                &mut actual_buf_size,
                &mut item_count,
                Some(items_ptr),
            ) == 0
            {
                let items = std::slice::from_raw_parts(items_ptr, item_count as usize);
                for item in items {
                    if item.szName.is_null() {
                        continue;
                    }
                    let inst_name = item.szName.to_string().unwrap_or_default();
                    let val = item.FmtValue.Anonymous.largeValue;
                    if val > 0 {
                        results.push((inst_name, val as u64));
                    }
                }
            }
        }

        let _ = PdhCloseQuery(query);
    }

    results
}

#[cfg(not(windows))]
pub fn query_system_vram() -> SystemVramInfo {
    SystemVramInfo::default()
}

#[cfg(not(windows))]
pub fn query_per_pid_vram(_luid_filter: Option<&str>) -> HashMap<u32, u64> {
    HashMap::new()
}

fn parse_pid_from_gpu_instance(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("pid_")?;
    let digits = rest.split('_').next()?;
    digits.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pdh_gpu_instance_pid() {
        assert_eq!(
            parse_pid_from_gpu_instance("pid_14820_luid_0x00000000_0x00010A2B_phys_0"),
            Some(14820)
        );
        assert_eq!(parse_pid_from_gpu_instance("invalid"), None);
    }

    #[test]
    fn system_vram_query_runs_cleanly() {
        let info = query_system_vram();
        if info.total_bytes > 0 {
            assert!(info.used_bytes <= info.total_bytes);
        }
    }
}
