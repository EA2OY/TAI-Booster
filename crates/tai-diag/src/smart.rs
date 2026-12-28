//! Lectura de salud SMART avanzada para SSD NVMe (Log Page `0x02` vía `IOCTL_STORAGE_QUERY_PROPERTY`
//! + `STORAGE_PROTOCOL_SPECIFIC_DATA`) con degradación limpia en discos SATA / RAID.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmartHealthDetail {
    pub drive_letter: String,
    pub protocol: String,
    pub available: bool,
    pub temperature_c: Option<i32>,
    pub percentage_used: Option<u8>,
    pub available_spare_pct: Option<u8>,
    pub tb_written: Option<f64>,
    pub tb_read: Option<f64>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub media_errors: Option<u64>,
    pub critical_warning: u8,
    pub summary: String,
}

#[cfg(windows)]
fn u128_from_le16(slice: &[u8]) -> u128 {
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&slice[..16]);
    u128::from_le_bytes(arr)
}

/// Reads NVMe SMART / Health Information Log Page (`0x02`, 512 bytes) for the volume `drive_letter` (e.g. `"C:"`).
#[cfg(windows)]
pub fn query_nvme_smart_health(drive_letter: &str) -> SmartHealthDetail {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{
        IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, ProtocolTypeNvme,
        StorageAdapterProtocolSpecificProperty, StorageDeviceProtocolSpecificProperty,
        STORAGE_PROPERTY_QUERY, STORAGE_PROTOCOL_DATA_DESCRIPTOR, STORAGE_PROTOCOL_SPECIFIC_DATA,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    let letter = drive_letter.trim_end_matches('\\').trim_end_matches(':');
    let mut detail = SmartHealthDetail {
        drive_letter: format!("{}:", letter),
        protocol: "NVMe / SATA".into(),
        summary: "SMART detallado no expuesto por la controladora (ej. RAID/VMD o sin Admin).".into(),
        ..Default::default()
    };

    let vol_w: Vec<u16> = format!("\\\\.\\{}:", letter)
        .encode_utf16()
        .chain(Some(0))
        .collect();

    unsafe {
        // NVMe passthrough requires GENERIC_READ | GENERIC_WRITE (or falls back gracefully if denied)
        let handle = CreateFileW(
            PCWSTR(vol_w.as_ptr()),
            0x8000_0000 | 0x4000_0000, // GENERIC_READ | GENERIC_WRITE
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            Default::default(),
            None,
        )
        .or_else(|_| {
            CreateFileW(
                PCWSTR(vol_w.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                Default::default(),
                None,
            )
        });
        let Ok(h) = handle else {
            return detail;
        };

        // Build STORAGE_PROPERTY_QUERY + STORAGE_PROTOCOL_SPECIFIC_DATA + 512-byte NVMe Log Page 0x02 buffer
        // Try both StorageAdapterProtocolSpecificProperty (SubValue 0 & 0xFFFFFFFF) and StorageDeviceProtocolSpecificProperty!
        const NVME_LOG_SIZE: usize = 512;
        let query_hdr_offset = std::mem::offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);
        let proto_size = std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
        let total_size = query_hdr_offset + proto_size + NVME_LOG_SIZE;
        let mut buf = vec![0u8; total_size];
        let mut ok = false;
        let mut returned = 0u32;

        for (prop_id, sub_val) in [
            (StorageAdapterProtocolSpecificProperty, 0u32),
            (StorageDeviceProtocolSpecificProperty, 0u32),
            (StorageAdapterProtocolSpecificProperty, 0xFFFF_FFFFu32),
            (StorageDeviceProtocolSpecificProperty, 0xFFFF_FFFFu32),
        ] {
            buf.fill(0);
            let q = &mut *(buf.as_mut_ptr() as *mut STORAGE_PROPERTY_QUERY);
            q.PropertyId = prop_id;
            q.QueryType = PropertyStandardQuery;

            let proto = &mut *(buf.as_mut_ptr().add(query_hdr_offset)
                as *mut STORAGE_PROTOCOL_SPECIFIC_DATA);
            proto.ProtocolType = ProtocolTypeNvme;
            proto.DataType = 2; // NVMeDataTypeLogPage
            proto.ProtocolDataRequestValue = 0x02; // NVME_LOG_PAGE_HEALTH_INFO
            proto.ProtocolDataRequestSubValue = sub_val;
            proto.ProtocolDataOffset = proto_size as u32;
            proto.ProtocolDataLength = NVME_LOG_SIZE as u32;

            returned = 0;
            if DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                Some(buf.as_ptr() as *const _),
                buf.len() as u32,
                Some(buf.as_mut_ptr() as *mut _),
                buf.len() as u32,
                Some(&mut returned),
                None,
            )
            .is_ok()
                && (returned as usize) >= std::mem::size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>()
            {
                let desc = &*(buf.as_ptr() as *const STORAGE_PROTOCOL_DATA_DESCRIPTOR);
                if desc.ProtocolSpecificData.ProtocolDataLength >= 192 {
                    ok = true;
                    break;
                }
            }
        }
        let _ = CloseHandle(h);

        if !ok || (returned as usize) < std::mem::size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>() {
            return detail;
        }

        let desc = &*(buf.as_ptr() as *const STORAGE_PROTOCOL_DATA_DESCRIPTOR);
        let data_off = std::mem::offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData)
            + desc.ProtocolSpecificData.ProtocolDataOffset as usize;
        let data_len = desc.ProtocolSpecificData.ProtocolDataLength as usize;
        if data_len < 192 || data_off + data_len > buf.len() {
            return detail;
        }

        let log = &buf[data_off..data_off + data_len];
        // NVMe 1.4 Health Information Log Page (0x02) layout:
        // byte 0: Critical Warning
        // bytes 1..3: Composite Temperature (Kelvin, LE u16)
        // byte 3: Available Spare (%)
        // byte 5: Percentage Used (%)
        // bytes 32..48: Data Units Read (each unit = 512,000 bytes)
        // bytes 48..64: Data Units Written (each unit = 512,000 bytes)
        // bytes 112..128: Power Cycles
        // bytes 128..144: Power On Hours
        // bytes 160..176: Media and Data Integrity Errors
        let critical_warning = log[0];
        let temp_k = u16::from_le_bytes([log[1], log[2]]) as i32;
        let temp_c = if temp_k > 200 && temp_k < 450 {
            Some(temp_k - 273)
        } else {
            None
        };
        let avail_spare = log[3];
        let pct_used = log[5];
        let units_read = u128_from_le16(&log[32..48]);
        let units_written = u128_from_le16(&log[48..64]);
        let power_cycles = u128_from_le16(&log[112..128]) as u64;
        let power_on_hours = u128_from_le16(&log[128..144]) as u64;
        let media_errors = u128_from_le16(&log[160..176]) as u64;

        let tb_read = (units_read as f64 * 512_000.0) / 1e12;
        let tb_written = (units_written as f64 * 512_000.0) / 1e12;
        let health_remaining = 100u8.saturating_sub(pct_used.min(100));

        detail.protocol = "NVMe SMART (Log 0x02)".into();
        detail.available = true;
        detail.critical_warning = critical_warning;
        detail.temperature_c = temp_c;
        detail.available_spare_pct = Some(avail_spare);
        detail.percentage_used = Some(pct_used);
        detail.tb_read = Some(tb_read);
        detail.tb_written = Some(tb_written);
        detail.power_cycles = Some(power_cycles);
        detail.power_on_hours = Some(power_on_hours);
        detail.media_errors = Some(media_errors);
        detail.summary = format!(
            "Vida restante: {}% (desgaste {}%) · Escritos: {:.1} TB · Horas: {} h · Temp: {} · Errores medios: {}",
            health_remaining,
            pct_used,
            tb_written,
            power_on_hours,
            temp_c.map(|t| format!("{}°C", t)).unwrap_or_else(|| "N/D".into()),
            media_errors
        );
    }

    detail
}

#[cfg(not(windows))]
pub fn query_nvme_smart_health(drive_letter: &str) -> SmartHealthDetail {
    SmartHealthDetail {
        drive_letter: drive_letter.to_string(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvme_smart_query_runs_without_panicking() {
        let info = query_nvme_smart_health("C:");
        println!("SMART C: avail={} -> {}", info.available, info.summary);
        assert_eq!(info.drive_letter, "C:");
    }
}
