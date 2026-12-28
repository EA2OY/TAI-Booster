use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RamModuleInfo {
    pub locator: String,
    pub size_mb: u64,
    pub mem_type: String,
    pub rated_mts: u32,
    pub configured_mts: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryDiagInfo {
    pub total_ram_gb: f64,
    pub total_slots: usize,
    pub populated_slots: usize,
    pub mem_type: String,
    pub effective_mts: u32,
    pub max_rated_mts: u32,
    pub is_laptop: bool,
    pub is_single_channel_likely: bool,
    pub xmp_likely_disabled: bool,
    pub pagefile_total_gb: f64,
    pub pagefile_system_managed: bool,
    pub modules: Vec<RamModuleInfo>,
}

/// Inspects physical RAM geometry, speed (MT/s), chassis type (laptop vs desktop via SMBIOS Type 3),
/// Dual/Single Channel, XMP/EXPO status & Pagefile configuration directly from SMBIOS + Win32.
#[cfg(windows)]
pub fn inspect_memory() -> MemoryDiagInfo {
    use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    use windows::Win32::System::SystemInformation::{
        GetSystemFirmwareTable, GlobalMemoryStatusEx, FIRMWARE_TABLE_PROVIDER, MEMORYSTATUSEX,
    };

    let mut info = MemoryDiagInfo::default();

    unsafe {
        let mut status = MEMORYSTATUSEX::default();
        status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status).is_ok() {
            info.total_ram_gb = status.ullTotalPhys as f64 / (1024.0 * 1024.0 * 1024.0);
            let pf = status.ullTotalPageFile.saturating_sub(status.ullTotalPhys);
            info.pagefile_total_gb = pf as f64 / (1024.0 * 1024.0 * 1024.0);
        }

        // Detect battery presence as secondary laptop signal
        let mut pwr = SYSTEM_POWER_STATUS::default();
        if GetSystemPowerStatus(&mut pwr).is_ok() {
            // BatteryFlag 128 = No system battery, 255 = Unknown
            if pwr.BatteryFlag != 128 && pwr.BatteryFlag != 255 {
                info.is_laptop = true;
            }
        }

        // 'RSMB' = 0x52534D42 (SMBIOS table: parse Type 3 Chassis + Type 17 Memory Devices)
        let provider = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
        let needed = GetSystemFirmwareTable(provider, 0, None);
        if needed > 8 {
            let mut buf = vec![0u8; needed as usize];
            let written = GetSystemFirmwareTable(provider, 0, Some(&mut buf));
            if written as usize >= 8 {
                parse_smbios_tables(&buf[8..written as usize], &mut info);
            }
        }
    }

    // Detect if Windows Pagefile is "System Managed" (default `?:\pagefile.sys 0 0`)
    if let Some(pf_cfg) = crate::cpu::read_reg_multi_sz(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
        "PagingFiles",
    ) {
        info.pagefile_system_managed = pf_cfg.iter().any(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            parts.len() >= 3 && parts[1] == "0" && parts[2] == "0"
        });
    }

    finalize_memory_flags(&mut info);
    info
}

#[cfg(not(windows))]
pub fn inspect_memory() -> MemoryDiagInfo {
    MemoryDiagInfo::default()
}

fn smbios_mem_type_name(code: u8) -> &'static str {
    match code {
        0x18 => "DDR3",
        0x1A => "DDR4",
        0x1B => "LPDDR",
        0x1C => "LPDDR2",
        0x1D => "LPDDR3",
        0x1E => "LPDDR4",
        0x22 => "DDR5",
        0x23 => "LPDDR5",
        _ => "RAM",
    }
}

/// DMTF SMBIOS-compliant parser for Type 3 (Chassis) & Type 17 (Memory Device).
/// Properly handles empty leading strings without losing structure alignment.
pub(crate) fn parse_smbios_tables(table: &[u8], info: &mut MemoryDiagInfo) {
    let mut i = 0usize;
    while i + 4 <= table.len() {
        let rec_type = table[i];
        let rec_len = table[i + 1] as usize;
        if rec_len < 4 || i + rec_len > table.len() {
            break;
        }
        let body = &table[i..i + rec_len];

        // Parse string table strictly up to double-NUL terminator (\0\0)
        let mut s_end = i + rec_len;
        let mut strings: Vec<String> = Vec::new();
        if s_end + 1 < table.len() && table[s_end] == 0 && table[s_end + 1] == 0 {
            s_end += 2;
        } else {
            while s_end < table.len() {
                let start = s_end;
                while s_end < table.len() && table[s_end] != 0 {
                    s_end += 1;
                }
                strings.push(
                    String::from_utf8_lossy(&table[start..s_end])
                        .trim()
                        .to_string(),
                );
                if s_end < table.len() {
                    s_end += 1; // consume NUL ending this string
                }
                // A second NUL immediately following terminates the entire SMBIOS structure
                if s_end < table.len() && table[s_end] == 0 {
                    s_end += 1;
                    break;
                }
            }
        }

        // Type 3: System Enclosure / Chassis Type
        if rec_type == 3 && rec_len >= 6 {
            let chassis = body[0x05] & 0x7F;
            // 8=Portable, 9=Laptop, 10=Notebook, 11=Hand Held, 14=Sub Notebook, 30=Tablet, 31=Convertible, 32=Detachable
            if matches!(chassis, 0x08..=0x0B | 0x0E | 0x1E..=0x20) {
                info.is_laptop = true;
            }
        }

        // Type 17: Physical Memory Device
        if rec_type == 17 && rec_len >= 0x1B {
            let mem_type_code = body[0x12];
            // Ignore non-RAM entries (BIOS SPI Flash, ROM, Cache)
            if matches!(mem_type_code, 0x06..=0x11 | 0x13) {
                i = s_end;
                continue;
            }
            info.total_slots += 1;
            let raw_size = u16::from_le_bytes([body[0x0C], body[0x0D]]);
            let size_mb = if raw_size == 0 || raw_size == 0xFFFF {
                0u64
            } else if raw_size == 0x7FFF && rec_len >= 0x20 {
                (u32::from_le_bytes([body[0x1C], body[0x1D], body[0x1E], body[0x1F]]) & 0x7FFF_FFFF)
                    as u64
            } else if (raw_size & 0x8000) != 0 {
                (raw_size & 0x7FFF) as u64 / 1024
            } else {
                raw_size as u64
            };

            if size_mb >= 512 {
                let loc_idx = body[0x10] as usize;
                let locator = if loc_idx > 0 && loc_idx <= strings.len() {
                    strings[loc_idx - 1].clone()
                } else {
                    format!("DIMM {}", info.populated_slots + 1)
                };
                let mem_type = smbios_mem_type_name(mem_type_code).to_string();

                let mut rated_mts = u16::from_le_bytes([body[0x15], body[0x16]]) as u32;
                if rated_mts == 0xFFFF && rec_len >= 0x58 {
                    rated_mts = u32::from_le_bytes([body[0x54], body[0x55], body[0x56], body[0x57]]);
                }
                let mut configured_mts = if rec_len >= 0x22 {
                    u16::from_le_bytes([body[0x20], body[0x21]]) as u32
                } else {
                    rated_mts
                };
                if configured_mts == 0xFFFF && rec_len >= 0x5C {
                    configured_mts =
                        u32::from_le_bytes([body[0x58], body[0x59], body[0x5A], body[0x5B]]);
                }

                // Older BIOSes occasionally report real MHz (e.g. 1333) instead of MT/s (2666) for DDR4
                if mem_type == "DDR4" && configured_mts >= 800 && configured_mts <= 1800 {
                    configured_mts *= 2;
                }
                if mem_type == "DDR4" && rated_mts >= 800 && rated_mts <= 1800 {
                    rated_mts *= 2;
                }

                info.populated_slots += 1;
                info.modules.push(RamModuleInfo {
                    locator,
                    size_mb,
                    mem_type,
                    rated_mts,
                    configured_mts,
                });
            }
        }

        if rec_type == 127 {
            break;
        }
        i = s_end;
    }
}

fn finalize_memory_flags(info: &mut MemoryDiagInfo) {
    if let Some(first) = info.modules.first() {
        info.mem_type = first.mem_type.clone();
    }
    let mut min_cfg = u32::MAX;
    let mut max_rated = 0u32;
    for m in &info.modules {
        let cfg = if m.configured_mts > 0 && m.configured_mts != 0xFFFF {
            m.configured_mts
        } else {
            m.rated_mts
        };
        if cfg > 0 && cfg != 0xFFFF {
            min_cfg = min_cfg.min(cfg);
        }
        if m.rated_mts > 0 && m.rated_mts != 0xFFFF {
            max_rated = max_rated.max(m.rated_mts);
        }
    }
    if min_cfg != u32::MAX {
        info.effective_mts = min_cfg;
    }
    info.max_rated_mts = max_rated;

    let is_lpddr = info.mem_type.starts_with("LPDDR");
    info.is_single_channel_likely = !is_lpddr && info.populated_slots == 1 && info.total_slots >= 2;

    // Never falsely ask laptop users to "enable XMP in BIOS" when running standard mobile JEDEC speeds
    // (laptop BIOSes rarely expose XMP and mobile IMCs like i7-8750H cap DDR4 at 2666 MT/s).
    let ddr5_4dimm = info.mem_type == "DDR5" && info.populated_slots >= 4;
    if info.is_laptop || is_lpddr || ddr5_4dimm {
        info.xmp_likely_disabled = false;
    } else {
        info.xmp_likely_disabled = (info.max_rated_mts > 0
            && info.effective_mts > 0
            && info.effective_mts + 200 < info.max_rated_mts)
            || (info.mem_type == "DDR4" && info.effective_mts > 0 && info.effective_mts <= 2400)
            || (info.mem_type == "DDR5" && info.effective_mts > 0 && info.effective_mts <= 4800);
    }
}
