//! Base de datos offline estática para decodificar `PCI\VEN_XXXX&DEV_YYYY`, `USB\VID_XXXX&PID_YYYY`,
//! subsistemas OEM (`SUBSYS_`), clases PCI (`CC_XXXX`) y dispositivos `ACPI\*` frecuentes en instalaciones limpias.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedHardware {
    pub bus_type: String,
    pub vendor_id: String,
    pub device_id: String,
    pub vendor_name: String,
    pub oem_name: String,
    pub category_hint: String,
    pub short_catalog_hwid: String,
    pub catalog_url: String,
}

/// RFC 3986 percent-encoding for Microsoft Update Catalog search query parameters.
pub fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Extracts a clean 2-segment search ID for Microsoft Update Catalog
/// (e.g. `PCI\VEN_8086&DEV_A323&SUBSYS_84DA103C&REV_10` -> `PCI\VEN_8086&DEV_A323`).
pub fn shorten_hwid_for_catalog(hwid: &str) -> String {
    let trimmed = hwid.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("PCI\\") || upper.starts_with("USB\\") || upper.starts_with("HID\\") {
        let mut parts = trimmed.split('&');
        let p1 = parts.next().unwrap_or(trimmed);
        if let Some(p2) = parts.next() {
            return format!("{}&{}", p1, p2);
        }
    }
    if let Some(rest) = trimmed.strip_prefix('*') {
        if rest.len() >= 4 && rest.chars().all(|c| c.is_ascii_alphanumeric()) {
            return format!("ACPI\\{}", rest.to_ascii_uppercase());
        }
    }
    trimmed.to_string()
}

pub fn build_catalog_url(short_hwid: &str) -> String {
    format!(
        "https://www.catalog.update.microsoft.com/Search.aspx?q={}",
        percent_encode_query(short_hwid)
    )
}

pub fn lookup_pci_vendor(ven: &str) -> Option<&'static str> {
    match ven.to_ascii_uppercase().as_str() {
        "8086" => Some("Intel Corporation"),
        "10DE" => Some("NVIDIA Corporation"),
        "1002" => Some("AMD / ATI Technologies"),
        "1022" => Some("AMD (Advanced Micro Devices)"),
        "10EC" => Some("Realtek Semiconductor"),
        "14C3" => Some("MediaTek"),
        "17CB" | "168C" | "1969" | "5143" => Some("Qualcomm / Atheros"),
        "14E4" => Some("Broadcom"),
        "1B21" => Some("ASMedia Technology"),
        "1912" => Some("Renesas Technology"),
        "1106" => Some("VIA Technologies"),
        "144D" => Some("Samsung Electronics"),
        "15B7" => Some("Western Digital / SanDisk"),
        "1E0F" => Some("Kioxia / Toshiba"),
        "C0A9" | "1344" => Some("Crucial / Micron"),
        "2646" => Some("Kingston Technology"),
        "1987" => Some("Phison Electronics"),
        "1CC1" => Some("ADATA Technology"),
        "126F" => Some("Silicon Motion"),
        "1C5C" => Some("SK hynix"),
        "1D97" => Some("Lexar / Longsys"),
        "1E4B" => Some("Maxio Technology"),
        "1180" => Some("Ricoh"),
        "1217" => Some("O2 Micro"),
        "104C" => Some("Texas Instruments"),
        "15AD" => Some("VMware"),
        "1AF4" => Some("Red Hat / VirtIO"),
        "1414" => Some("Microsoft"),
        "1AB8" => Some("Parallels"),
        "80EE" => Some("Oracle VirtualBox"),
        "103C" => Some("HP Inc."),
        "1028" => Some("Dell"),
        "1043" => Some("ASUS"),
        "1462" => Some("MSI"),
        "1458" => Some("Gigabyte"),
        "1849" => Some("ASRock"),
        "17AA" => Some("Lenovo"),
        "1025" => Some("Acer"),
        "1179" => Some("Toshiba"),
        "1558" => Some("Clevo"),
        "1A58" => Some("Razer"),
        "1B4B" => Some("Marvell"),
        "1000" => Some("Broadcom / LSI Logic"),
        "10DF" => Some("Emulex"),
        "1077" => Some("QLogic"),
        "15B3" => Some("NVIDIA Mellanox"),
        "1102" => Some("Creative Labs"),
        "13F6" => Some("C-Media"),
        "1013" => Some("Cirrus Logic"),
        "14F1" => Some("Conexant / Synaptics"),
        "1095" => Some("Silicon Image"),
        "10B9" => Some("ULi / ALi"),
        "1033" => Some("NEC Corporation"),
        "197B" => Some("JMicron Technology"),
        "1D6A" => Some("Aquantia / Marvell Multi-Gig"),
        "1F4B" => Some("Realtek / Killer"),
        "1D0F" => Some("Amazon AWS"),
        "1014" => Some("IBM"),
        "1055" => Some("Microchip / SMSC"),
        "1AE0" => Some("Google"),
        _ => None,
    }
}

pub fn lookup_usb_vendor(vid: &str) -> Option<&'static str> {
    match vid.to_ascii_uppercase().as_str() {
        "046D" => Some("Logitech"),
        "1532" => Some("Razer"),
        "1038" => Some("SteelSeries"),
        "1B1C" => Some("Corsair"),
        "0951" => Some("Kingston / HyperX"),
        "045E" => Some("Microsoft"),
        "05AC" => Some("Apple"),
        "04E8" => Some("Samsung"),
        "054C" => Some("Sony"),
        "057E" => Some("Nintendo"),
        "0BDA" => Some("Realtek"),
        "8087" => Some("Intel (Bluetooth / Wireless)"),
        "0CF3" => Some("Qualcomm Atheros"),
        "13D3" => Some("IMC Networks / AzureWave"),
        "0489" => Some("Foxconn / Hon Hai"),
        "04F2" => Some("Chicony (Cámara / Teclado)"),
        "5986" => Some("Acer / Bison Webcam"),
        "0C45" => Some("Microdia / Sonix Webcam"),
        "1BCF" => Some("Sunplus Webcam"),
        "04CA" => Some("Lite-On"),
        "06CB" => Some("Synaptics (Touchpad / Huella)"),
        "04F3" => Some("ELAN Microelectronics (Touchpad / Huella)"),
        "27C6" => Some("Goodix (Lector de huellas)"),
        "138A" => Some("Validity / Synaptics (Lector de huellas)"),
        "0A5C" => Some("Broadcom Bluetooth"),
        "0B05" => Some("ASUS"),
        "1462" => Some("MSI"),
        "048D" => Some("ITE Tech (RGB / Controlador embebido)"),
        "1A86" => Some("QinHeng CH340 (Adaptador Serie USB)"),
        "10C4" => Some("Silicon Labs CP210x (Adaptador Serie USB)"),
        "0403" => Some("FTDI (Adaptador Serie USB)"),
        "067B" => Some("Prolific PL2303 (Adaptador Serie USB)"),
        "2341" => Some("Arduino"),
        "2E8A" => Some("Raspberry Pi"),
        "18D1" => Some("Google / Android ADB"),
        "0BB4" => Some("HTC"),
        "22B8" => Some("Motorola"),
        "2717" => Some("Xiaomi"),
        "12D1" => Some("Huawei"),
        "0781" => Some("SanDisk"),
        "090C" => Some("Silicon Motion"),
        "0930" => Some("Toshiba"),
        "0BC2" => Some("Seagate"),
        "1058" => Some("Western Digital"),
        "174C" => Some("ASMedia (Puente USB-SATA/NVMe)"),
        "152D" => Some("JMicron (Puente USB-SATA/NVMe)"),
        "05E3" => Some("Genesys Logic (Hub / Lector SD)"),
        "2109" => Some("VIA Labs (Hub USB)"),
        "0424" => Some("Microchip / SMSC (Hub USB)"),
        "04A9" => Some("Canon"),
        "04B8" => Some("Epson"),
        "03F0" => Some("HP Inc."),
        "04F9" => Some("Brother"),
        "1235" => Some("Focusrite Audio"),
        "0763" => Some("M-Audio"),
        "047F" => Some("Plantronics / Poly"),
        "0D8C" => Some("C-Media USB Audio"),
        "0FD9" => Some("Elgato"),
        "1E7D" => Some("ROCCAT / Turtle Beach"),
        "2516" => Some("Cooler Master"),
        "3434" => Some("Keychron"),
        "0451" => Some("Texas Instruments"),
        "0E8D" => Some("MediaTek"),
        "0B95" => Some("ASIX (Adaptador USB Ethernet)"),
        "2357" => Some("TP-Link"),
        "148F" => Some("Ralink / MediaTek Wi-Fi"),
        "056A" => Some("Wacom (Tableta gráfica)"),
        "28DE" => Some("Valve (Steam Controller / Deck)"),
        _ => None,
    }
}

pub fn lookup_subsys_oem(subsys_vendor: &str) -> Option<&'static str> {
    match subsys_vendor.to_ascii_uppercase().as_str() {
        "103C" => Some("HP"),
        "1028" => Some("Dell"),
        "1043" => Some("ASUS"),
        "1462" => Some("MSI"),
        "1458" => Some("Gigabyte"),
        "1849" => Some("ASRock"),
        "17AA" => Some("Lenovo"),
        "1025" => Some("Acer"),
        "1558" => Some("Clevo"),
        "1A58" => Some("Razer"),
        "144D" => Some("Samsung"),
        "104D" => Some("Sony"),
        "1179" => Some("Toshiba"),
        "10CF" => Some("Fujitsu"),
        "1D72" => Some("Xiaomi"),
        "19E5" => Some("Huawei"),
        "1B0A" => Some("Pegatron"),
        "152D" => Some("Quanta"),
        "14C0" => Some("Compal"),
        "8086" => Some("Intel"),
        "10DE" => Some("NVIDIA"),
        "1002" => Some("AMD"),
        _ => None,
    }
}

pub fn lookup_pci_class(cc_prefix: &str) -> Option<&'static str> {
    let cc = cc_prefix.to_ascii_uppercase();
    let code = cc.get(0..4).unwrap_or(&cc);
    match code {
        "0108" => Some("Controladora NVMe (Almacenamiento)"),
        "0106" => Some("Controladora SATA AHCI"),
        "0104" => Some("Controladora RAID / Almacenamiento"),
        "0101" | "0180" => Some("Controladora de almacenamiento"),
        "0200" => Some("Tarjeta de red Ethernet"),
        "0280" => Some("Adaptador Wi-Fi / Red inalámbrica"),
        "0300" => Some("Tarjeta gráfica (GPU / VGA)"),
        "0302" => Some("Controladora 3D / GPU secundaria"),
        "0403" => Some("Audio HD (High Definition Audio)"),
        "0401" | "0480" => Some("Dispositivo Multimedia / Audio"),
        "0600" | "0601" | "0604" | "0680" => Some("Chipset / Puente del sistema"),
        "0780" => Some("Controladora de comunicaciones (Intel ME / Chipset)"),
        "0805" => Some("Lector de tarjetas SD"),
        "0880" => Some("Periférico base de sistema (Chipset / DMA)"),
        "0C03" => Some("Controladora USB (xHCI / EHCI)"),
        "0C05" => Some("Controladora SMBus (Chipset placa base)"),
        "0C80" => Some("Controladora Serial IO (I2C / SPI / UART)"),
        "0D11" => Some("Adaptador Bluetooth"),
        "1080" => Some("Coprocesador criptográfico (AMD PSP / Seguridad)"),
        "1180" => Some("Sensores térmicos / Intel DPTF (Chipset)"),
        _ => None,
    }
}

pub fn lookup_acpi_id(id: &str) -> Option<(&'static str, &'static str)> {
    let u = id.to_ascii_uppercase();
    // Strip ACPI\VEN_ or ACPI\ prefix
    let core = u
        .strip_prefix("ACPI\\VEN_")
        .or_else(|| u.strip_prefix("ACPI\\"))
        .unwrap_or(&u);

    if core.starts_with("INT340") || core.starts_with("INT3400") {
        return Some((
            "Intel",
            "Intel Dynamic Platform & Thermal Framework (DPTF / Gestión térmica)",
        ));
    }
    if core.starts_with("INTC104") || core.starts_with("INTC106") || core.starts_with("INTC10A") {
        return Some((
            "Intel",
            "Intel Innovation Platform Framework (IPF / Gestión térmica)",
        ));
    }
    if core.starts_with("INTC105") || core.starts_with("INT34B") || core.starts_with("INT34C") {
        return Some(("Intel", "Intel Serial IO (GPIO / I2C / UART Chipset)"));
    }
    if core.starts_with("INT33D5") {
        return Some(("Intel", "Intel HID Event Filter (Botones / Teclas función)"));
    }
    if core.starts_with("INT33A1") {
        return Some(("Intel", "Intel Power Engine Plugin"));
    }
    if core.starts_with("AMDI0010") || core.starts_with("AMD0010") {
        return Some(("AMD", "AMD I2C Controller (Driver Chipset AMD)"));
    }
    if core.starts_with("AMDI0020") {
        return Some(("AMD", "AMD UART Controller (Driver Chipset AMD)"));
    }
    if core.starts_with("AMDI0030") {
        return Some(("AMD", "AMD GPIO Controller (Driver Chipset AMD)"));
    }
    if core.starts_with("AMDI0051") || core.starts_with("AMDI0052") || core.starts_with("AMDI010") {
        return Some((
            "AMD",
            "AMD Platform Management Framework (PMF / Gestión de energía)",
        ));
    }
    if core.starts_with("HPQ6007") {
        return Some(("HP", "HP 3D DriveGuard / Sensor acelerómetro"));
    }
    if core.starts_with("HPQ6001") || core.starts_with("HPQ8001") || core.starts_with("HPQ") {
        return Some(("HP", "HP Hotkey / OMEN System Event Utility"));
    }
    if core.starts_with("ASUS2018")
        || core.starts_with("ATK0100")
        || core.starts_with("ATK0110")
        || core.starts_with("ASUS")
    {
        return Some(("ASUS", "ASUS System Control Interface / ATK ACPI"));
    }
    if core.starts_with("VPC2004") || core.starts_with("LEN0100") || core.starts_with("LEN0268") {
        return Some(("Lenovo", "Lenovo Energy Management / Intelligent Thermal"));
    }
    if core.starts_with("DELL") || core.starts_with("DLLK") {
        return Some(("Dell", "Dell System / Free Fall Sensor ACPI"));
    }
    if core.starts_with("SMO8800") || core.starts_with("SMO8810") || core.starts_with("SMO8830") {
        return Some((
            "STMicroelectronics",
            "Sensor acelerómetro / Protección caída libre",
        ));
    }
    if core.starts_with("ELAN") {
        return Some(("ELAN", "Touchpad / Pantalla táctil ELAN"));
    }
    if core.starts_with("SYNA") || core.starts_with("SYN") {
        return Some(("Synaptics", "Touchpad / Dispositivo apuntador Synaptics"));
    }
    if core.starts_with("GDX") {
        return Some(("Goodix", "Lector de huellas / Táctil Goodix"));
    }
    if core.starts_with("MSFT0101") {
        return Some(("Microsoft", "Módulo de plataforma segura (TPM 2.0)"));
    }
    if core.starts_with("PNP0C14") {
        return Some(("Microsoft", "Interfaz WMI ACPI del sistema"));
    }
    None
}

fn extract_hex_token(upper: &str, prefix: &str, len: usize) -> Option<String> {
    let idx = upper.find(prefix)?;
    let rest = &upper[idx + prefix.len()..];
    let tok: String = rest
        .chars()
        .take(len)
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if tok.len() == len {
        Some(tok)
    } else {
        None
    }
}

/// Decodes a device's Hardware IDs and Compatible IDs completely offline.
pub fn decode_hardware_ids(hwids: &[String], compat_ids: &[String]) -> DecodedHardware {
    // Prefer clean ACPI\XXXX (without '&') over *XXXX or ACPI\VEN_... for Microsoft Update Catalog
    let catalog_candidate = hwids
        .iter()
        .find(|id| {
            let u = id.to_ascii_uppercase();
            u.starts_with("ACPI\\") && !u.contains('&')
        })
        .or_else(|| hwids.first())
        .or_else(|| compat_ids.first())
        .cloned()
        .unwrap_or_default();
    let short_hwid = shorten_hwid_for_catalog(&catalog_candidate);
    let catalog_url = build_catalog_url(&short_hwid);

    let mut bus_type = "Desconocido".to_string();
    let mut vendor_id = String::new();
    let mut device_id = String::new();
    let mut vendor_name = String::new();
    let mut oem_name = String::new();
    let mut category_hint = String::new();

    for id in hwids.iter().chain(compat_ids.iter()) {
        let up = id.to_ascii_uppercase();

        if up.starts_with("PCI\\") {
            if bus_type == "Desconocido" {
                bus_type = "PCI / PCIe".into();
            }
            if vendor_id.is_empty() {
                if let Some(ven) = extract_hex_token(&up, "VEN_", 4) {
                    if let Some(name) = lookup_pci_vendor(&ven) {
                        vendor_name = name.to_string();
                    }
                    vendor_id = ven;
                }
            }
            if device_id.is_empty() {
                if let Some(dev) = extract_hex_token(&up, "DEV_", 4) {
                    device_id = dev;
                }
            }
            if oem_name.is_empty() {
                if let Some(subsys) = extract_hex_token(&up, "SUBSYS_", 8) {
                    // Last 4 hex chars of SUBSYS are the Subsystem Vendor ID (OEM)
                    let sub_ven = &subsys[4..8];
                    if let Some(oem) = lookup_subsys_oem(sub_ven) {
                        oem_name = oem.to_string();
                    }
                }
            }
            if category_hint.is_empty() {
                if let Some(cc) = extract_hex_token(&up, "CC_", 4) {
                    if let Some(cat) = lookup_pci_class(&cc) {
                        category_hint = cat.to_string();
                    }
                }
            }
        } else if up.starts_with("USB\\") || up.starts_with("HID\\") {
            if bus_type == "Desconocido" {
                bus_type = if up.starts_with("USB\\") {
                    "USB".into()
                } else {
                    "HID".into()
                };
            }
            if vendor_id.is_empty() {
                if let Some(vid) = extract_hex_token(&up, "VID_", 4) {
                    if let Some(name) = lookup_usb_vendor(&vid) {
                        vendor_name = name.to_string();
                    }
                    vendor_id = vid;
                }
            }
            if device_id.is_empty() {
                if let Some(pid) = extract_hex_token(&up, "PID_", 4) {
                    device_id = pid;
                }
            }
        } else if up.starts_with("ACPI\\") || up.starts_with('*') {
            if bus_type == "Desconocido" {
                bus_type = "ACPI / Placa base".into();
            }
            if category_hint.is_empty() {
                let normalized = up.strip_prefix('*').unwrap_or(&up);
                if let Some((ven, hint)) = lookup_acpi_id(normalized) {
                    if vendor_name.is_empty() {
                        vendor_name = ven.to_string();
                    }
                    category_hint = hint.to_string();
                }
            }
        } else if up.starts_with("HDAUDIO\\") && bus_type == "Desconocido" {
            bus_type = "HD Audio".into();
            if category_hint.is_empty() {
                category_hint = "Códec de Audio HD".into();
            }
            if let Some(ven) = extract_hex_token(&up, "VEN_", 4) {
                if let Some(name) = lookup_pci_vendor(&ven) {
                    vendor_name = name.to_string();
                }
                vendor_id = ven;
            }
        } else if up.starts_with("BTHENUM\\") && bus_type == "Desconocido" {
            bus_type = "Bluetooth".into();
            if category_hint.is_empty() {
                category_hint = "Dispositivo / Perfil Bluetooth".into();
            }
        }
    }

    if vendor_name.is_empty() && !vendor_id.is_empty() {
        vendor_name = format!("Fabricante 0x{}", vendor_id);
    }

    DecodedHardware {
        bus_type,
        vendor_id,
        device_id,
        vendor_name,
        oem_name,
        category_hint,
        short_catalog_hwid: short_hwid,
        catalog_url,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_intel_smbus_and_hp_subsys() {
        let hwids = vec![
            "PCI\\VEN_8086&DEV_A323&SUBSYS_84DA103C&REV_10".to_string(),
            "PCI\\VEN_8086&DEV_A323".to_string(),
        ];
        let compat = vec!["PCI\\CC_0C0500".to_string()];
        let dec = decode_hardware_ids(&hwids, &compat);
        assert_eq!(dec.vendor_id, "8086");
        assert_eq!(dec.device_id, "A323");
        assert_eq!(dec.vendor_name, "Intel Corporation");
        assert_eq!(dec.oem_name, "HP");
        assert!(dec.category_hint.contains("SMBus"));
        assert_eq!(dec.short_catalog_hwid, "PCI\\VEN_8086&DEV_A323");
        assert!(dec
            .catalog_url
            .ends_with("Search.aspx?q=PCI%5CVEN_8086%26DEV_A323"));
    }

    #[test]
    fn decodes_usb_and_acpi_orphans() {
        let usb = decode_hardware_ids(&["USB\\VID_1038&PID_12AD&MI_00".into()], &[]);
        assert_eq!(usb.vendor_name, "SteelSeries");
        assert_eq!(usb.short_catalog_hwid, "USB\\VID_1038&PID_12AD");

        let acpi = decode_hardware_ids(&["ACPI\\VEN_INT&DEV_3400".into(), "ACPI\\INT3400".into()], &[]);
        assert_eq!(acpi.vendor_name, "Intel");
        assert!(acpi.category_hint.contains("DPTF"));
    }
}
