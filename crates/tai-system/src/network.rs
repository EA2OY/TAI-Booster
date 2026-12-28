//! Kit de Reparación y Optimización de Red: Flush DNS nativo (`dnsapi.dll!DnsFlushResolverCache`),
//! Reset Winsock/IP y Toggle reversible de Algoritmo Nagle (`TcpAckFrequency` / `TCPNoDelay`).

use std::os::windows::process::CommandExt;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Flushes the Windows DNS Resolver Cache directly via `dnsapi.dll!DnsFlushResolverCache` (with ipconfig fallback).
#[cfg(windows)]
pub fn flush_dns_cache() -> Result<String, String> {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    unsafe {
        if let Ok(lib) = LoadLibraryW(w!("dnsapi.dll")) {
            if let Some(proc) = GetProcAddress(lib, s!("DnsFlushResolverCache")) {
                type FlushFn = unsafe extern "system" fn() -> i32;
                let func: FlushFn = std::mem::transmute(proc);
                let ok = func() != 0;
                let _ = FreeLibrary(lib);
                if ok {
                    return Ok("Caché DNS de Windows vaciada correctamente (dnsapi.dll).".into());
                }
            } else {
                let _ = FreeLibrary(lib);
            }
        }
    }

    let out = Command::new("ipconfig.exe")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("ipconfig /flushdns falló: {e}"))?;
    if out.status.success() {
        Ok("Caché DNS de Windows vaciada correctamente.".into())
    } else {
        Err("No se pudo vaciar la caché DNS.".into())
    }
}

/// Resets Winsock catalog and TCP/IP stack (requires Windows reboot to take full effect).
pub fn reset_winsock_and_ip() -> Result<String, String> {
    let out1 = Command::new("netsh.exe")
        .args(["winsock", "reset"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("netsh winsock reset falló: {e}"))?;
    let out2 = Command::new("netsh.exe")
        .args(["int", "ip", "reset"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("netsh int ip reset falló: {e}"))?;

    if out1.status.success() || out2.status.success() {
        Ok("Catálogo Winsock y pila TCP/IP restablecidos. Reinicia el equipo para aplicar los cambios.".into())
    } else {
        Err("Error restableciendo Winsock/IP (requiere Administrador).".into())
    }
}

/// Checks if Nagle's algorithm is currently disabled (`TCPNoDelay = 1`) on active TCP/IP interfaces.
#[cfg(windows)]
pub fn get_nagle_disabled() -> bool {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, KEY_WOW64_64KEY, RRF_RT_REG_DWORD,
    };

    let base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    let base_w: Vec<u16> = base.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = "TCPNoDelay\0".encode_utf16().collect();

    unsafe {
        let mut hbase = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(base_w.as_ptr()),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hbase,
        )
        .is_err()
        {
            return false;
        }
        let mut idx = 0u32;
        let mut found = false;
        loop {
            let mut buf = [0u16; 128];
            let mut len = buf.len() as u32;
            if RegEnumKeyExW(
                hbase,
                idx,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
                None,
                PWSTR::null(),
                None,
                None,
            )
            .is_err()
            {
                break;
            }
            idx += 1;
            let guid = String::from_utf16_lossy(&buf[..len as usize]);
            let sub_w: Vec<u16> = format!(r"{}\{}", base, guid)
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let mut d = 0u32;
            let mut dlen = 4u32;
            if RegGetValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(sub_w.as_ptr()),
                PCWSTR(val_w.as_ptr()),
                RRF_RT_REG_DWORD,
                None,
                Some(&mut d as *mut u32 as *mut _),
                Some(&mut dlen),
            )
            .is_ok()
                && d == 1
            {
                found = true;
                break;
            }
        }
        let _ = RegCloseKey(hbase);
        found
    }
}

/// Reversibly disables (`disable = true`) or restores (`disable = false`) TCP Nagle algorithm
/// on all interfaces that have a configured IP address.
#[cfg(windows)]
pub fn set_nagle_disabled(disable: bool) -> Result<String, String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY,
        REG_DWORD,
    };

    let base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    let base_w: Vec<u16> = base.encode_utf16().chain(Some(0)).collect();
    let dhcp_w: Vec<u16> = "DhcpIPAddress\0".encode_utf16().collect();
    let stat_w: Vec<u16> = "IPAddress\0".encode_utf16().collect();
    let ack_w: Vec<u16> = "TcpAckFrequency\0".encode_utf16().collect();
    let nod_w: Vec<u16> = "TCPNoDelay\0".encode_utf16().collect();

    let mut touched = 0usize;
    unsafe {
        let mut hbase = HKEY::default();
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(base_w.as_ptr()),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hbase,
        )
        .ok()
        .map_err(|e| format!("No se pudo abrir Tcpip\\Interfaces: {e}"))?;

        let mut idx = 0u32;
        loop {
            let mut buf = [0u16; 128];
            let mut len = buf.len() as u32;
            if RegEnumKeyExW(
                hbase,
                idx,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
                None,
                PWSTR::null(),
                None,
                None,
            )
            .is_err()
            {
                break;
            }
            idx += 1;
            let guid = String::from_utf16_lossy(&buf[..len as usize]);
            let sub_w: Vec<u16> = format!(r"{}\{}", base, guid)
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let mut hsub = HKEY::default();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(sub_w.as_ptr()),
                0,
                KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
                &mut hsub,
            )
            .is_err()
            {
                continue;
            }

            if !disable {
                // Symmetric restore: clean TCPNoDelay / TcpAckFrequency on ALL interfaces (even offline ones!)
                let d1 = RegDeleteValueW(hsub, PCWSTR(ack_w.as_ptr())).is_ok();
                let d2 = RegDeleteValueW(hsub, PCWSTR(nod_w.as_ptr())).is_ok();
                if d1 || d2 {
                    touched += 1;
                }
            } else {
                let mut dummy = 0u32;
                let has_ip = RegQueryValueExW(hsub, PCWSTR(dhcp_w.as_ptr()), None, None, None, Some(&mut dummy)).is_ok()
                    || RegQueryValueExW(hsub, PCWSTR(stat_w.as_ptr()), None, None, None, Some(&mut dummy)).is_ok();
                if has_ip {
                    let one = 1u32.to_le_bytes();
                    let _ = RegSetValueExW(hsub, PCWSTR(ack_w.as_ptr()), 0, REG_DWORD, Some(&one));
                    let _ = RegSetValueExW(hsub, PCWSTR(nod_w.as_ptr()), 0, REG_DWORD, Some(&one));
                    touched += 1;
                }
            }
            let _ = RegCloseKey(hsub);
        }
        let _ = RegCloseKey(hbase);
    }

    Ok(if disable {
        format!(
            "Algoritmo Nagle desactivado en {} interfaz(ces) TCP/IP (menor latencia en juegos; reinicio recomendado).",
            touched
        )
    } else {
        format!(
            "Algoritmo Nagle restaurado a valores predeterminados en {} interfaz(ces).",
            touched
        )
    })
}

#[cfg(not(windows))]
pub fn flush_dns_cache() -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}

#[cfg(not(windows))]
pub fn get_nagle_disabled() -> bool {
    false
}

#[cfg(not(windows))]
pub fn set_nagle_disabled(_disable: bool) -> Result<String, String> {
    Err("Solo disponible en Windows".into())
}
