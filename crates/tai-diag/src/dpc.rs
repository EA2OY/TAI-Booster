//! Monitor en vivo de latencia DPC / Interrupciones (estilo LatencyMon ligero)
//! usando contadores PDH en inglés (`PdhAddEnglishCounterW` — funciona en cualquier idioma de Windows).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DpcSample {
    pub dpc_time_pct: f64,
    pub interrupt_time_pct: f64,
    pub dpc_rate_per_sec: f64,
    pub severity: u8, // 0=Óptimo (<2%), 1=Atención (2-5%), 2=Alto/Stutter (>5%)
    pub verdict: String,
}

#[cfg(windows)]
pub struct DpcMonitor {
    query: isize,
    c_dpc_pct: isize,
    c_int_pct: isize,
    c_dpc_rate: isize,
    primed: bool,
}

#[cfg(windows)]
impl DpcMonitor {
    pub fn new() -> Result<Self, String> {
        use windows::core::w;
        use windows::Win32::System::Performance::{
            PdhAddEnglishCounterW, PdhCollectQueryData, PdhOpenQueryW,
        };

        unsafe {
            let mut query = 0isize;
            let st = PdhOpenQueryW(None, 0, &mut query);
            if st != 0 {
                return Err(format!("PdhOpenQueryW falló (0x{:08X})", st));
            }

            let mut c_dpc_pct = 0isize;
            let mut c_int_pct = 0isize;
            let mut c_dpc_rate = 0isize;
            let _ = PdhAddEnglishCounterW(
                query,
                w!(r"\Processor(_Total)\% DPC Time"),
                0,
                &mut c_dpc_pct,
            );
            let _ = PdhAddEnglishCounterW(
                query,
                w!(r"\Processor(_Total)\% Interrupt Time"),
                0,
                &mut c_int_pct,
            );
            let _ = PdhAddEnglishCounterW(
                query,
                w!(r"\Processor(_Total)\DPC Rate"),
                0,
                &mut c_dpc_rate,
            );
            if c_dpc_pct == 0 && c_int_pct == 0 {
                let _ = windows::Win32::System::Performance::PdhCloseQuery(query);
                return Err("Contadores PDH de procesador no disponibles en este equipo (prueba `lodctr /r`).".into());
            }
            let _ = PdhCollectQueryData(query);

            Ok(Self {
                query,
                c_dpc_pct,
                c_int_pct,
                c_dpc_rate,
                primed: true,
            })
        }
    }

    pub fn sample(&mut self) -> DpcSample {
        use windows::Win32::System::Performance::{
            PdhCollectQueryData, PdhGetFormattedCounterValue, PDH_FMT_COUNTERVALUE, PDH_FMT_DOUBLE,
        };

        if !self.primed {
            return DpcSample::default();
        }
        unsafe {
            let _ = PdhCollectQueryData(self.query);

            let read_val = |counter: isize| -> f64 {
                if counter == 0 {
                    return 0.0;
                }
                let mut val = PDH_FMT_COUNTERVALUE::default();
                if PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, None, &mut val) == 0 {
                    val.Anonymous.doubleValue.max(0.0)
                } else {
                    0.0
                }
            };

            let dpc_time_pct = read_val(self.c_dpc_pct);
            let interrupt_time_pct = read_val(self.c_int_pct);
            let dpc_rate_per_sec = read_val(self.c_dpc_rate);
            let total = dpc_time_pct + interrupt_time_pct;

            let (severity, verdict) = if total >= 5.0 {
                (
                    2,
                    "Latencia DPC/ISR alta: posible causa de micro-stuttering o chasquidos de audio (revisa drivers de red/Wi-Fi/GPU/RGB).".into(),
                )
            } else if total >= 2.0 {
                (
                    1,
                    "Actividad DPC moderada: aceptable, vigila si notas tirones en juegos o audio en tiempo real.".into(),
                )
            } else {
                (
                    0,
                    "Latencia DPC/ISR excelente: sistema muy limpio para gaming competitivo y audio en tiempo real.".into(),
                )
            };

            DpcSample {
                dpc_time_pct,
                interrupt_time_pct,
                dpc_rate_per_sec,
                severity,
                verdict,
            }
        }
    }
}

#[cfg(windows)]
impl Drop for DpcMonitor {
    fn drop(&mut self) {
        use windows::Win32::System::Performance::PdhCloseQuery;
        if self.query != 0 {
            unsafe {
                let _ = PdhCloseQuery(self.query);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpc_pdh_monitor_samples_cleanly() {
        let mut mon = DpcMonitor::new().expect("DpcMonitor::new should succeed");
        std::thread::sleep(std::time::Duration::from_millis(180));
        let s = mon.sample();
        println!(
            "DPC={:.2}% ISR={:.2}% Rate={:.0}/s ({})",
            s.dpc_time_pct, s.interrupt_time_pct, s.dpc_rate_per_sec, s.verdict
        );
        assert!(s.dpc_time_pct >= 0.0 && s.dpc_time_pct <= 100.0);
    }
}
