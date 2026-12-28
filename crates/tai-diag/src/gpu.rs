use crate::cpu::read_reg_dword;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GpuDiagInfo {
    pub adapter_name: String,
    pub vendor_id: u32,
    pub dgpu_count: usize,
    pub vram_total_gb: f64,
    pub total_all_dgpus_vram_gb: f64,
    pub shared_gpu_mem_gb: f64,
    pub is_laptop_gpu: bool,
    pub current_pcie_gen: Option<u32>,
    pub max_pcie_gen: Option<u32>,
    pub root_port_max_gen: Option<u32>,
    pub current_pcie_lanes: Option<u32>,
    pub max_pcie_lanes: Option<u32>,
    pub root_port_max_lanes: Option<u32>,
    pub pcie_lanes_bottleneck_severe: bool,
    pub pcie_lanes_reduced_minor: bool,
    pub pcie_gen_aspm_idle: bool,
    pub rebar_supported_by_arch: bool,
    pub rebar_is_critical_for_arch: bool,
    pub rebar_detected: Option<bool>,
    pub hags_enabled: Option<bool>,
}

/// Checks whether the GPU architecture actually supports Resizable BAR / Smart Access Memory
/// in hardware (NVIDIA RTX 30xx+, AMD RX 6000+, Intel Arc discrete).
/// Prevents false-positive BIOS warnings on Pascal (GTX 10xx), Turing (GTX 16xx/RTX 20xx),
/// Polaris/Vega/RDNA1, and Intel UHD/Iris iGPUs!
pub fn gpu_supports_rebar(vendor_id: u32, name: &str) -> (bool, bool) {
    let u = name.to_ascii_uppercase();
    match vendor_id {
        // NVIDIA (0x10DE): ReBAR introduced in Ampere (RTX 30xx / 40xx / 50xx / A-series / L-series)
        0x10DE => {
            if u.contains("GTX")
                || u.contains("RTX 20")
                || u.contains("MX")
                || u.contains("QUADRO P")
                || u.contains("QUADRO M")
                || u.contains("QUADRO RTX")
                || u.contains("TITAN X")
                || u.contains("TITAN V")
            {
                (false, false)
            } else if u.contains("RTX 30")
                || u.contains("RTX 40")
                || u.contains("RTX 50")
                || u.contains("RTX A")
                || u.contains("RTX 4000 ADA")
                || u.contains("RTX 5000 ADA")
                || u.contains("RTX 6000 ADA")
            {
                (true, false)
            } else {
                (false, false)
            }
        }
        // AMD (0x1002): SAM / ReBAR introduced in RDNA 2 (RX 6000 / 7000 / 8000 / 9000 / W6000+)
        0x1002 => {
            if u.contains("RX 6")
                || u.contains("RX 7")
                || u.contains("RX 8")
                || u.contains("RX 9")
                || u.contains("PRO W6")
                || u.contains("PRO W7")
            {
                (true, false)
            } else {
                (false, false)
            }
        }
        // Intel (0x8086): Discrete Intel Arc (A-series / B-series) REQUIRES ReBAR!
        0x8086 => {
            if u.contains("ARC") && (u.contains(" A") || u.contains(" B")) {
                (true, true)
            } else {
                (false, false)
            }
        }
        _ => (false, false),
    }
}

#[cfg(windows)]
pub fn inspect_gpu(is_laptop_chassis: bool) -> GpuDiagInfo {
    use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory4};
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    let mut info = GpuDiagInfo::default();
    let mut best_vendor_id = 0u32;
    let mut best_device_id = 0u32;
    let mut best_vram = 0u64;

    unsafe {
        if let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory4>() {
            let mut idx = 0u32;
            while let Ok(adapter) = factory.EnumAdapters1(idx) {
                idx += 1;
                if let Ok(desc) = adapter.GetDesc1() {
                    if (desc.Flags & 2) != 0 {
                        continue; // skip Microsoft Basic Render Driver
                    }
                    let vram = desc.DedicatedVideoMemory as u64;
                    let shared = desc.SharedSystemMemory as u64;
                    if vram >= 1024 * 1024 * 1024 {
                        info.dgpu_count += 1;
                        info.total_all_dgpus_vram_gb += vram as f64 / (1024.0 * 1024.0 * 1024.0);
                    }
                    if vram > best_vram {
                        best_vram = vram;
                        best_vendor_id = desc.VendorId;
                        best_device_id = desc.DeviceId;
                        let len = desc
                            .Description
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(desc.Description.len());
                        info.adapter_name = String::from_utf16_lossy(&desc.Description[..len]);
                        info.vendor_id = best_vendor_id;
                        info.vram_total_gb = vram as f64 / (1024.0 * 1024.0 * 1024.0);
                        info.shared_gpu_mem_gb = shared as f64 / (1024.0 * 1024.0 * 1024.0);
                    }
                }
            }
        }
    }

    let name_lower = info.adapter_name.to_ascii_lowercase();
    info.is_laptop_gpu = is_laptop_chassis
        || name_lower.contains("max-q")
        || name_lower.contains("laptop")
        || name_lower.contains("mobile");

    let (rebar_sup, rebar_crit) = gpu_supports_rebar(info.vendor_id, &info.adapter_name);
    info.rebar_supported_by_arch = rebar_sup;
    info.rebar_is_critical_for_arch = rebar_crit;

    if let Some(hw_sch) = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
        "HwSchMode",
    ) {
        info.hags_enabled = Some(hw_sch == 2);
    }

    if best_vendor_id != 0 {
        query_gpu_pcie_properties(best_vendor_id, best_device_id, &mut info);
    }

    // Evaluate PCIe lanes accurately considering Laptop motherboard design + Root Port physical width!
    if let (Some(cur_w), Some(max_w)) = (info.current_pcie_lanes, info.max_pcie_lanes) {
        if info.is_laptop_gpu && cur_w >= 8 {
            // x8 is standard physical motherboard routing on gaming laptops (sharing CPU lanes with NVMe)
        } else {
            let board_max_w = info.root_port_max_lanes.unwrap_or(max_w).min(max_w);
            if cur_w > 0 && board_max_w > 0 && cur_w < board_max_w {
                if cur_w <= 4 {
                    info.pcie_lanes_bottleneck_severe = true;
                } else {
                    info.pcie_lanes_reduced_minor = true;
                }
            } else if !info.is_laptop_gpu && cur_w > 0 && max_w > 0 && cur_w < max_w {
                if cur_w <= 4 {
                    info.pcie_lanes_bottleneck_severe = true;
                } else {
                    info.pcie_lanes_reduced_minor = true;
                }
            }
        }
    }

    // PCIe Gen lower than max in idle (e.g. Gen 1.1 on Gen 3/4/5 card) is normal ASPM power saving!
    if let (Some(cur_g), Some(max_g)) = (info.current_pcie_gen, info.max_pcie_gen) {
        let cap_g = info.root_port_max_gen.unwrap_or(max_g).min(max_g);
        if cur_g > 0 && cap_g > 0 && cur_g < cap_g {
            info.pcie_gen_aspm_idle = true;
        }
    }

    info
}

#[cfg(windows)]
fn query_gpu_pcie_properties(vendor_id: u32, device_id: u32, info: &mut GpuDiagInfo) {
    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_PropertyW, CM_Get_Parent, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
        SetupDiGetDevicePropertyW, CR_SUCCESS, DIGCF_ALLCLASSES, DIGCF_PRESENT, SP_DEVINFO_DATA,
    };
    use windows::Win32::Devices::Properties::{DEVPROPKEY, DEVPROPTYPE};

    const PCI_PROP_GUID: GUID = GUID::from_u128(0x3ab22e31_8264_4b4e_9af5_a8d2d8e33e62);
    const DEVPKEY_PCI_CURRENT_LINK_SPEED: DEVPROPKEY = DEVPROPKEY { fmtid: PCI_PROP_GUID, pid: 9 };
    const DEVPKEY_PCI_CURRENT_LINK_WIDTH: DEVPROPKEY = DEVPROPKEY { fmtid: PCI_PROP_GUID, pid: 10 };
    const DEVPKEY_PCI_MAX_LINK_SPEED: DEVPROPKEY = DEVPROPKEY { fmtid: PCI_PROP_GUID, pid: 11 };
    const DEVPKEY_PCI_MAX_LINK_WIDTH: DEVPROPKEY = DEVPROPKEY { fmtid: PCI_PROP_GUID, pid: 12 };

    let target_sub = format!("VEN_{:04X}&DEV_{:04X}", vendor_id, device_id);
    let pci_enum: Vec<u16> = "PCI\0".encode_utf16().collect();

    unsafe {
        let Ok(dev_info) = SetupDiGetClassDevsW(
            None,
            PCWSTR(pci_enum.as_ptr()),
            None,
            DIGCF_PRESENT | DIGCF_ALLCLASSES,
        ) else {
            return;
        };

        let mut idx = 0u32;
        let mut dev_data = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };

        while SetupDiEnumDeviceInfo(dev_info, idx, &mut dev_data).is_ok() {
            idx += 1;
            let mut id_buf = [0u16; 512];
            if SetupDiGetDeviceInstanceIdW(dev_info, &dev_data, Some(&mut id_buf), None).is_ok() {
                let len = id_buf.iter().position(|&c| c == 0).unwrap_or(id_buf.len());
                let inst_id = String::from_utf16_lossy(&id_buf[..len]).to_ascii_uppercase();
                if inst_id.contains(&target_sub) {
                    let read_u32 = |key: &DEVPROPKEY| -> Option<u32> {
                        let mut prop_type = DEVPROPTYPE::default();
                        let mut val = 0u32;
                        let buf = std::slice::from_raw_parts_mut(
                            &mut val as *mut u32 as *mut u8,
                            std::mem::size_of::<u32>(),
                        );
                        if SetupDiGetDevicePropertyW(
                            dev_info,
                            &dev_data,
                            key,
                            &mut prop_type,
                            Some(buf),
                            None,
                            0,
                        )
                        .is_ok()
                        {
                            Some(val)
                        } else {
                            None
                        }
                    };

                    info.current_pcie_gen = read_u32(&DEVPKEY_PCI_CURRENT_LINK_SPEED);
                    info.max_pcie_gen = read_u32(&DEVPKEY_PCI_MAX_LINK_SPEED);
                    info.current_pcie_lanes = read_u32(&DEVPKEY_PCI_CURRENT_LINK_WIDTH);
                    info.max_pcie_lanes = read_u32(&DEVPKEY_PCI_MAX_LINK_WIDTH);
                    info.rebar_detected = detect_rebar_for_devinst(dev_data.DevInst);

                    // Read parent PCIe Root Port's physical wired link width & speed!
                    let mut parent_inst = 0u32;
                    if CM_Get_Parent(&mut parent_inst, dev_data.DevInst, 0) == CR_SUCCESS {
                        let read_cm_u32 = |key: &DEVPROPKEY| -> Option<u32> {
                            let mut prop_type = DEVPROPTYPE::default();
                            let mut val = 0u32;
                            let mut sz = std::mem::size_of::<u32>() as u32;
                            if CM_Get_DevNode_PropertyW(
                                parent_inst,
                                key,
                                &mut prop_type,
                                Some(&mut val as *mut u32 as *mut u8),
                                &mut sz,
                                0,
                            ) == CR_SUCCESS
                            {
                                Some(val)
                            } else {
                                None
                            }
                        };
                        info.root_port_max_gen = read_cm_u32(&DEVPKEY_PCI_MAX_LINK_SPEED);
                        info.root_port_max_lanes = read_cm_u32(&DEVPKEY_PCI_MAX_LINK_WIDTH);
                    }
                    break;
                }
            }
        }

        let _ = SetupDiDestroyDeviceInfoList(dev_info);
    }
}

#[cfg(windows)]
fn detect_rebar_for_devinst(devinst: u32) -> Option<bool> {
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Free_Log_Conf_Handle, CM_Free_Res_Des_Handle, CM_Get_First_Log_Conf,
        CM_Get_Next_Res_Des, CM_Get_Res_Des_Data, CM_Get_Res_Des_Data_Size, ALLOC_LOG_CONF,
        CM_RESTYPE, CR_SUCCESS, MEM_LARGE_RESOURCE, MEM_RESOURCE, ResType_Mem, ResType_MemLarge,
    };

    unsafe {
        let mut log_conf = 0usize;
        if CM_Get_First_Log_Conf(Some(&mut log_conf), devinst, ALLOC_LOG_CONF) != CR_SUCCESS {
            return None;
        }

        let mut max_bar_bytes = 0u64;
        let mut cur_res = log_conf;
        loop {
            let mut next_res = 0usize;
            let mut res_type = CM_RESTYPE(0);
            if CM_Get_Next_Res_Des(&mut next_res, cur_res, CM_RESTYPE(0), Some(&mut res_type), 0)
                != CR_SUCCESS
            {
                break;
            }
            if cur_res != log_conf {
                let _ = CM_Free_Res_Des_Handle(cur_res);
            }
            cur_res = next_res;

            let mut data_sz = 0u32;
            if CM_Get_Res_Des_Data_Size(&mut data_sz, cur_res, 0) != CR_SUCCESS || data_sz == 0 {
                continue;
            }
            let mut buf = vec![0u8; data_sz as usize];
            if CM_Get_Res_Des_Data(cur_res, buf.as_mut_ptr() as *mut _, data_sz, 0) != CR_SUCCESS {
                continue;
            }

            if res_type == ResType_MemLarge
                && buf.len() >= std::mem::size_of::<MEM_LARGE_RESOURCE>()
            {
                let mr = &*(buf.as_ptr() as *const MEM_LARGE_RESOURCE);
                let span = mr
                    .MEM_LARGE_Header
                    .MLD_Alloc_End
                    .saturating_sub(mr.MEM_LARGE_Header.MLD_Alloc_Base)
                    .saturating_add(1);
                max_bar_bytes = max_bar_bytes.max(span);
            } else if res_type == ResType_Mem && buf.len() >= std::mem::size_of::<MEM_RESOURCE>() {
                let mr = &*(buf.as_ptr() as *const MEM_RESOURCE);
                let span = mr
                    .MEM_Header
                    .MD_Alloc_End
                    .saturating_sub(mr.MEM_Header.MD_Alloc_Base)
                    .saturating_add(1);
                max_bar_bytes = max_bar_bytes.max(span);
            }
        }

        if cur_res != log_conf {
            let _ = CM_Free_Res_Des_Handle(cur_res);
        }
        let _ = CM_Free_Log_Conf_Handle(log_conf);

        if max_bar_bytes > 0 {
            Some(max_bar_bytes >= 512 * 1024 * 1024)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
pub fn inspect_gpu(_is_laptop_chassis: bool) -> GpuDiagInfo {
    GpuDiagInfo::default()
}
