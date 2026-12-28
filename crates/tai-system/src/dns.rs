//! Benchmark real de servidores DNS públicos vía paquete UDP RFC 1035 en Rust puro
//! + cambio en 1 clic por adaptador y restauración a DHCP automático.

use std::net::UdpSocket;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAdapterInfo {
    pub friendly_name: String,
    pub description: String,
    pub is_up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsBenchResult {
    pub id: String,
    pub name: String,
    pub primary_ip: String,
    pub secondary_ip: String,
    pub avg_ms: Option<f64>,
    pub verdict: String,
}

/// Builds a minimal standards-compliant RFC 1035 DNS A-record query for `one.one.one.one`.
pub fn build_dns_query_packet(tx_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(48);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // Standard recursive query
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in ["one", "one", "one", "one"] {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // root terminator
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    pkt
}

/// Validates that a received UDP payload is a DNS response matching `tx_id`.
pub fn is_valid_dns_response(buf: &[u8], tx_id: u16) -> bool {
    if buf.len() < 12 {
        return false;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let qr_bit = (buf[2] & 0x80) != 0;
    id == tx_id && qr_bit
}

fn probe_dns_ip_ms(ip: &str, samples: usize) -> Option<f64> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(850)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(850)));
    let target = format!("{}:53", ip);
    let mut sum_ms = 0.0f64;
    let mut ok_cnt = 0usize;
    let mut recv_buf = [0u8; 512];

    for i in 0..samples {
        let tx_id = 0x5441u16.wrapping_add(i as u16);
        let pkt = build_dns_query_packet(tx_id);
        let t0 = Instant::now();
        if sock.send_to(&pkt, &target).is_ok() {
            if let Ok((n, _)) = sock.recv_from(&mut recv_buf) {
                if is_valid_dns_response(&recv_buf[..n], tx_id) {
                    sum_ms += t0.elapsed().as_secs_f64() * 1000.0;
                    ok_cnt += 1;
                }
            }
        }
    }

    if ok_cnt > 0 {
        Some(sum_ms / ok_cnt as f64)
    } else {
        None
    }
}

/// Benchmarks 5 major public DNS resolvers via real UDP queries (ONLY triggered on explicit user click!).
pub fn benchmark_dns_providers() -> Vec<DnsBenchResult> {
    let providers = [
        ("cloudflare", "Cloudflare (Rápido / Privacidad)", "1.1.1.1", "1.0.0.1"),
        ("google", "Google Public DNS", "8.8.8.8", "8.8.4.4"),
        ("quad9", "Quad9 (Bloqueo Malware)", "9.9.9.9", "149.112.112.112"),
        ("adguard", "AdGuard DNS (Bloqueo Anuncios)", "94.140.14.14", "94.140.15.15"),
        ("opendns", "Cisco OpenDNS", "208.67.222.222", "208.67.220.220"),
    ];

    let mut results: Vec<DnsBenchResult> = providers
        .iter()
        .map(|&(id, name, p1, p2)| {
            let avg = probe_dns_ip_ms(p1, 3);
            let verdict = match avg {
                Some(ms) if ms < 15.0 => format!("{:.1} ms (Ultra rápido)", ms),
                Some(ms) if ms < 35.0 => format!("{:.1} ms (Bueno)", ms),
                Some(ms) => format!("{:.1} ms (Moderado)", ms),
                None => "Sin respuesta (firewall/offline)".into(),
            };
            DnsBenchResult {
                id: id.into(),
                name: name.into(),
                primary_ip: p1.into(),
                secondary_ip: p2.into(),
                avg_ms: avg,
                verdict,
            }
        })
        .collect();

    results.sort_by(|a, b| {
        let av = a.avg_ms.unwrap_or(9999.0);
        let bv = b.avg_ms.unwrap_or(9999.0);
        av.partial_cmp(&bv).unwrap_or(std::cmp::Ordering::Equal)
    });
    results
}

/// Lists active physical/virtual IPv4 network adapters via Win32 `GetAdaptersAddresses`.
#[cfg(windows)]
pub fn list_network_adapters() -> Vec<NetworkAdapterInfo> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut out = Vec::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 16_384u32;
    let mut buf = vec![0u8; size as usize];

    unsafe {
        let mut rc = GetAdaptersAddresses(
            AF_INET.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        );
        if rc == 111 {
            // ERROR_BUFFER_OVERFLOW
            buf.resize(size as usize, 0);
            rc = GetAdaptersAddresses(
                AF_INET.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            );
        }
        if rc != 0 {
            return out;
        }
        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            let ad = &*ptr;
            if ad.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                let friendly = ad.FriendlyName.to_string().unwrap_or_default();
                let desc = ad.Description.to_string().unwrap_or_default();
                let is_up = ad.OperStatus.0 == 1; // IfOperStatusUp
                if !friendly.is_empty() {
                    out.push(NetworkAdapterInfo {
                        friendly_name: friendly,
                        description: desc,
                        is_up,
                    });
                }
            }
            ptr = ad.Next;
        }
    }

    out.sort_by(|a, b| b.is_up.cmp(&a.is_up).then_with(|| a.friendly_name.cmp(&b.friendly_name)));
    out
}

#[cfg(not(windows))]
pub fn list_network_adapters() -> Vec<NetworkAdapterInfo> {
    Vec::new()
}

/// Applies primary and secondary IPv4 DNS servers to `adapter_name` via `netsh`.
pub fn apply_dns_for_adapter(
    adapter_name: &str,
    primary_ip: &str,
    secondary_ip: &str,
) -> Result<String, String> {
    // Do NOT embed quotes inside `name=` — Rust's `Command::args` automatically quotes arguments with spaces!
    let name_arg = format!("name={}", adapter_name);
    let addr_arg = format!("addr={}", primary_ip);
    let out1 = Command::new("netsh.exe")
        .args(["interface", "ipv4", "set", "dnsservers", &name_arg, "static", &addr_arg, "primary"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("netsh falló: {e}"))?;
    if !out1.status.success() {
        return Err(format!(
            "No se pudo configurar DNS primario en '{}'. Verifica privilegios de Administrador.",
            adapter_name
        ));
    }

    let mut sec_note = String::new();
    if !secondary_ip.is_empty() {
        let addr2 = format!("addr={}", secondary_ip);
        let ok2 = Command::new("netsh.exe")
            .args(["interface", "ipv4", "add", "dnsservers", &name_arg, &addr2, "index=2"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok2 {
            sec_note = " (aviso: no se pudo añadir DNS secundario)".into();
        }
    }
    let _ = crate::network::flush_dns_cache();
    Ok(format!(
        "DNS aplicado en '{}': {} / {} (caché DNS vaciada){}.",
        adapter_name, primary_ip, secondary_ip, sec_note
    ))
}

/// Restores automatic DHCP DNS on `adapter_name`.
pub fn restore_dns_dhcp(adapter_name: &str) -> Result<String, String> {
    let name_arg = format!("name={}", adapter_name);
    let out = Command::new("netsh.exe")
        .args(["interface", "ipv4", "set", "dnsservers", &name_arg, "dhcp"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("netsh falló: {e}"))?;
    if out.status.success() {
        let _ = crate::network::flush_dns_cache();
        Ok(format!(
            "DNS de '{}' restaurado a Automático (DHCP).",
            adapter_name
        ))
    } else {
        Err(format!("No se pudo restaurar DHCP en '{}'.", adapter_name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_rfc1035_packet_header_and_validation() {
        let pkt = build_dns_query_packet(0xABCD);
        assert!(pkt.len() >= 33);
        assert_eq!(pkt[0], 0xAB);
        assert_eq!(pkt[1], 0xCD);
        let mut fake_resp = pkt.clone();
        fake_resp[2] |= 0x80; // Set QR response bit
        assert!(is_valid_dns_response(&fake_resp, 0xABCD));
        assert!(!is_valid_dns_response(&fake_resp, 0x1234));
    }
}
