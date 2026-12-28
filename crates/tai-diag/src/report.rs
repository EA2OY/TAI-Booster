use crate::cpu::CpuPowerInfo;
use crate::gpu::GpuDiagInfo;
use crate::memory::MemoryDiagInfo;
use crate::storage::{DiskBenchResult, StorageDiagInfo};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    #[default]
    Ok,
    Warn,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Ok => "ÓPTIMO",
            Severity::Warn => "MEJORABLE",
            Severity::Critical => "CUELLO DE BOTELLA",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagFinding {
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub simple_advice: String,
    pub tech_detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiagReport {
    pub score: u32,
    pub overall_severity: Severity,
    pub cpu: CpuPowerInfo,
    pub memory: MemoryDiagInfo,
    pub gpu: GpuDiagInfo,
    pub storage: StorageDiagInfo,
    pub bench: Option<DiskBenchResult>,
    pub findings: Vec<DiagFinding>,
}

pub fn build_report(
    cpu: CpuPowerInfo,
    memory: MemoryDiagInfo,
    gpu: GpuDiagInfo,
    storage: StorageDiagInfo,
    bench: Option<DiskBenchResult>,
) -> DiagReport {
    let mut findings = Vec::new();
    let mut score: i32 = 100;

    // 1. CPU, Power Plan & AC/Battery
    if cpu.on_battery_dc {
        score -= 20;
        findings.push(DiagFinding {
            severity: Severity::Warn,
            category: "Energía / Batería".into(),
            title: "Portátil funcionando en batería (sin cargador)".into(),
            simple_advice: "Conecta el cargador para desbloquear el TDP completo de CPU y GPU en juegos e IA local.".into(),
            tech_detail: format!("Plan activo: {} · Límite CPU DC: {:?}%", cpu.active_power_plan_name, cpu.max_processor_state_pct),
        });
    } else if cpu.is_power_saver {
        score -= 25;
        findings.push(DiagFinding {
            severity: Severity::Critical,
            category: "CPU / Energía".into(),
            title: format!("Plan de energía limitando rendimiento ({})", cpu.active_power_plan_name),
            simple_advice: "Tu PC está en modo Ahorro de energía. Pulsa «Alto Rendimiento» antes de usar IA local o jugar.".into(),
            tech_detail: format!("GUID: {} · {} ({}F/{}H)", cpu.active_power_plan_guid, cpu.cpu_name, cpu.physical_cores, cpu.logical_cores),
        });
    } else if let Some(max_pct) = cpu.max_processor_state_pct {
        if max_pct < 100 {
            score -= 20;
            findings.push(DiagFinding {
                severity: Severity::Critical,
                category: "CPU / Turbo".into(),
                title: format!("Turbo Boost limitado al {}%", max_pct),
                simple_advice: "El estado máximo del procesador está por debajo del 100%, desactivando el Turbo Boost.".into(),
                tech_detail: format!("PROCTHROTTLEMAX = {}% en plan «{}»", max_pct, cpu.active_power_plan_name),
            });
        } else {
            let core_desc = if cpu.is_hybrid_cpu {
                format!("{}P+{}E / {} hilos", cpu.p_cores, cpu.e_cores, cpu.logical_cores)
            } else {
                format!("{} núcleos / {} hilos", cpu.physical_cores, cpu.logical_cores)
            };
            findings.push(DiagFinding {
                severity: Severity::Ok,
                category: "CPU / Energía".into(),
                title: format!("CPU sin límite artificial ({} · 100%)", cpu.active_power_plan_name),
                simple_advice: "El plan de energía permite alcanzar la frecuencia Turbo completa.".into(),
                tech_detail: format!("{} ({} · {} MHz base)", cpu.cpu_name, core_desc, cpu.base_mhz),
            });
        }
    }

    if cpu.hvci_enabled || cpu.vbs_enabled {
        score -= 5;
        findings.push(DiagFinding {
            severity: Severity::Warn,
            category: "Windows / VBS".into(),
            title: "Integridad de memoria (VBS/HVCI) activa".into(),
            simple_advice: "Aumenta la seguridad, pero puede restar un 5-15% de rendimiento en juegos y cargas intensivas.".into(),
            tech_detail: format!("VBS={}, HVCI={}", cpu.vbs_enabled, cpu.hvci_enabled),
        });
    }

    // 2. RAM (Channels, Speed, Laptop-aware XMP & Smart Pagefile)
    if memory.is_single_channel_likely {
        score -= 20;
        findings.push(DiagFinding {
            severity: Severity::Critical,
            category: "RAM / Ancho de banda".into(),
            title: "RAM probablemente en Single Channel (1 solo módulo)".into(),
            simple_advice: "En IA local (Strata/llama.cpp), Single Channel reduce casi a la mitad los tokens/segundo al repartir pesos en RAM.".into(),
            tech_detail: format!("{} de {} slots ocupados · {:.1} GB {}", memory.populated_slots, memory.total_slots, memory.total_ram_gb, memory.mem_type),
        });
    }

    if memory.xmp_likely_disabled {
        score -= 15;
        findings.push(DiagFinding {
            severity: Severity::Warn,
            category: "RAM / XMP-EXPO".into(),
            title: format!("RAM a velocidad base JEDEC ({} MT/s)", memory.effective_mts),
            simple_advice: "Activa XMP/EXPO en la BIOS de tu placa base para desbloquear todo el ancho de banda de tu RAM.".into(),
            tech_detail: format!("{} · Actual: {} MT/s · Nominal: {} MT/s · {} módulos", memory.mem_type, memory.effective_mts, memory.max_rated_mts, memory.populated_slots),
        });
    } else if memory.effective_mts > 0 {
        let form = if memory.is_laptop { "Portátil" } else { "Sobremesa" };
        findings.push(DiagFinding {
            severity: Severity::Ok,
            category: "RAM".into(),
            title: format!("{:.0} GB {} a {} MT/s ({} módulos · {})", memory.total_ram_gb, memory.mem_type, memory.effective_mts, memory.populated_slots, form),
            simple_advice: "Velocidad y canales de memoria correctos para IA local y gaming.".into(),
            tech_detail: format!(
                "Slots: {}/{} · Pagefile: {:.1} GB ({})",
                memory.populated_slots,
                memory.total_slots,
                memory.pagefile_total_gb,
                if memory.pagefile_system_managed { "Auto-expandible" } else { "Fijo" }
            ),
        });
    }

    // Only warn about small Pagefile if NOT system-managed (Windows auto-expands on 64GB+ PCs!)
    if !memory.pagefile_system_managed && memory.pagefile_total_gb < 8.0 && memory.total_ram_gb >= 16.0 {
        score -= 10;
        findings.push(DiagFinding {
            severity: Severity::Warn,
            category: "RAM / Pagefile".into(),
            title: format!("Archivo de paginación fijo muy bajo ({:.1} GB)", memory.pagefile_total_gb),
            simple_advice: "Déjalo en «Administrado por el sistema» o >= 16 GB para evitar errores de Commit Limit en Strata/llama.cpp/ComfyUI.".into(),
            tech_detail: format!("Pagefile fijo: {:.1} GB · RAM: {:.1} GB", memory.pagefile_total_gb, memory.total_ram_gb),
        });
    }

    // 3. GPU, PCIe Link (ASPM-aware + Laptop Root Port aware!) & Architecture-aware ReBAR
    if !gpu.adapter_name.is_empty() {
        let cap_gen = gpu
            .root_port_max_gen
            .or(gpu.max_pcie_gen)
            .zip(gpu.max_pcie_gen)
            .map(|(a, b)| a.min(b))
            .or(gpu.max_pcie_gen);

        let pcie_str = match (gpu.current_pcie_gen, gpu.current_pcie_lanes, cap_gen, gpu.max_pcie_lanes) {
            (Some(cg), Some(cl), Some(mg), Some(ml)) => {
                if cg < mg {
                    format!("PCIe {}.0 x{} (Gen {}.0 en reposo ASPM · chip x{})", mg, cl, cg, ml)
                } else {
                    format!("PCIe {}.0 x{} (máx. chip x{})", cg, cl, ml)
                }
            }
            _ => "Enlace PCIe no expuesto por driver".into(),
        };

        let rebar_str = if !gpu.rebar_supported_by_arch {
            "ReBAR: No aplicable (arquitectura)"
        } else {
            match gpu.rebar_detected {
                Some(true) => "ReBAR/SAM: Activo",
                Some(false) => "ReBAR/SAM: Desactivado",
                None => "ReBAR/SAM: N/D",
            }
        };
        let hags_str = match gpu.hags_enabled {
            Some(true) => "HAGS: Activo",
            Some(false) => "HAGS: Inactivo",
            None => "HAGS: N/D",
        };

        if gpu.pcie_lanes_bottleneck_severe {
            score -= 20;
            findings.push(DiagFinding {
                severity: Severity::Critical,
                category: "GPU / Bus PCIe".into(),
                title: format!("GPU con muy pocos carriles PCIe: {}", pcie_str),
                simple_advice: "Tu GPU está operando a x4 o menos. Comprueba que esté en el slot PCIe principal más cercano a la CPU.".into(),
                tech_detail: format!("{} ({:.1} GB VRAM) · {} · {}", gpu.adapter_name, gpu.vram_total_gb, rebar_str, hags_str),
            });
        } else if gpu.pcie_lanes_reduced_minor {
            score -= 5;
            findings.push(DiagFinding {
                severity: Severity::Warn,
                category: "GPU / Bus PCIe".into(),
                title: format!("GPU en enlace reducido: {}", pcie_str),
                simple_advice: "Probablemente compartiendo carriles con un segundo SSD M.2. Impacto leve (<2-4% en juegos; algo más al mover pesos de IA).".into(),
                tech_detail: format!("{} ({:.1} GB VRAM) · {} · {}", gpu.adapter_name, gpu.vram_total_gb, rebar_str, hags_str),
            });
        } else if gpu.rebar_supported_by_arch && gpu.rebar_detected == Some(false) {
            let sev = if gpu.rebar_is_critical_for_arch {
                score -= 20;
                Severity::Critical
            } else {
                score -= 5;
                Severity::Warn
            };
            findings.push(DiagFinding {
                severity: sev,
                category: "GPU / ReBAR".into(),
                title: format!("{} · Resizable BAR (ReBAR/SAM) desactivado", gpu.adapter_name),
                simple_advice: if gpu.rebar_is_critical_for_arch {
                    "Las GPUs Intel Arc pierden un 25-40% de rendimiento sin ReBAR. Actívalo en la BIOS urgentemente.".into()
                } else {
                    "Tu GPU soporta ReBAR/SAM. Activarlo en BIOS mejora transferencias PCIe en IA local y FPS.".into()
                },
                tech_detail: format!("{} · VRAM: {:.1} GB · {}", pcie_str, gpu.vram_total_gb, hags_str),
            });
        } else {
            let laptop_note = if gpu.is_laptop_gpu && gpu.current_pcie_lanes == Some(8) {
                " Enlace x8 nativo por diseño de placa base de portátil (óptimo)."
            } else {
                ""
            };
            findings.push(DiagFinding {
                severity: Severity::Ok,
                category: "GPU / Bus PCIe".into(),
                title: format!("{} ({:.1} GB VRAM)", gpu.adapter_name, gpu.vram_total_gb),
                simple_advice: format!("{}.{}", pcie_str, laptop_note),
                tech_detail: format!("{} · {} · GPUs dedicadas: {}", rebar_str, hags_str, gpu.dgpu_count.max(1)),
            });
        }
    }

    // 3b. Local AI Capacity & Tuning Guide (Strata / llama.cpp / Ollama)
    {
        let channels = if memory.is_single_channel_likely {
            1u32
        } else if memory.populated_slots >= 2 {
            2u32
        } else {
            1u32
        };
        let ram_bw_gbs = if memory.effective_mts > 0 {
            (memory.effective_mts as f64 * 8.0 * channels as f64) / 1000.0
        } else {
            0.0
        };
        let total_gpu_vram = if gpu.total_all_dgpus_vram_gb >= 1.0 {
            gpu.total_all_dgpus_vram_gb
        } else {
            gpu.vram_total_gb.max(gpu.shared_gpu_mem_gb * 0.5)
        };
        let vram_usable = (total_gpu_vram - 1.0).max(0.0);
        let max_b_vram = (vram_usable / 0.65).floor() as u32;
        let hybrid_usable = (vram_usable + (memory.total_ram_gb - 5.0).max(0.0)).max(0.0);
        let max_b_hybrid = (hybrid_usable / 0.65).floor() as u32;

        let rec_threads = cpu.p_cores.max(1);
        let thread_label = if cpu.is_hybrid_cpu {
            format!("{} (solo tus P-cores, evitando E-cores lentos)", rec_threads)
        } else {
            format!("{} (tus núcleos físicos reales)", rec_threads)
        };
        let bw_text = if ram_bw_gbs > 0.0 {
            format!(" · Ancho de banda RAM est.: ~{:.0} GB/s", ram_bw_gbs)
        } else {
            String::new()
        };
        findings.push(DiagFinding {
            severity: Severity::Ok,
            category: "Guía IA Local (Strata / llama.cpp)".into(),
            title: format!(
                "Hasta ~{}B (Q4) 100% en GPU · hasta ~{}B en híbrido RAM+VRAM",
                max_b_vram, max_b_hybrid
            ),
            simple_advice: format!(
                "Usa -t {} y --flash-attn on{}.",
                thread_label, bw_text
            ),
            tech_detail: format!(
                "P-cores: {} / E-cores: {} / Hilos: {} · VRAM total dGPU: {:.1} GB · RAM: {:.1} GB",
                cpu.p_cores, cpu.e_cores, cpu.logical_cores, total_gpu_vram, memory.total_ram_gb
            ),
        });
    }

    // 4. Storage, TRIM, Space & SMART
    if !storage.trim_enabled {
        score -= 10;
        findings.push(DiagFinding {
            severity: Severity::Warn,
            category: "SSD / TRIM".into(),
            title: "TRIM de NTFS desactivado".into(),
            simple_advice: "Activar TRIM mantiene la velocidad de escritura de tus SSD/NVMe y alarga su vida útil.".into(),
            tech_detail: "NtfsDisableDeleteNotify != 0".into(),
        });
    }

    for d in &storage.disks {
        if d.smart_failure_predicted == Some(true) {
            score -= 30;
            findings.push(DiagFinding {
                severity: Severity::Critical,
                category: format!("Disco {} ({})", d.drive_letter, d.bus_type),
                title: "Alerta SMART: fallo inminente detectado".into(),
                simple_advice: "Haz copia de seguridad de este disco inmediatamente.".into(),
                tech_detail: format!("SMART PredictFailure=true · {:.0}/{:.0} GB", d.free_gb, d.total_gb),
            });
        } else if d.is_ssd && d.used_pct >= 88.0 {
            score -= 15;
            findings.push(DiagFinding {
                severity: Severity::Warn,
                category: format!("Disco {} ({})", d.drive_letter, d.bus_type),
                title: format!("SSD casi lleno ({:.0}% usado — {:.1} GB libres)", d.used_pct, d.free_gb),
                simple_advice: "Por encima del 85-90%, los SSD se quedan sin caché SLC y la carga de modelos/juegos se desploma.".into(),
                tech_detail: format!("Tipo: {} SSD · Temp SMART: {:?}", d.bus_type, d.smart_temp_c),
            });
        } else if let Some(t) = d.smart_temp_c {
            if t >= 70 {
                score -= 10;
                findings.push(DiagFinding {
                    severity: Severity::Warn,
                    category: format!("Disco {} ({})", d.drive_letter, d.bus_type),
                    title: format!("Temperatura NVMe/SSD elevada ({}°C)", t),
                    simple_advice: "Posible thermal throttling en lecturas largas. Revisa flujo de aire o disipador M.2.".into(),
                    tech_detail: format!("SMART Temp = {}°C · Libre: {:.1} GB ({:.0}% usado)", t, d.free_gb, d.used_pct),
                });
            } else {
                findings.push(DiagFinding {
                    severity: Severity::Ok,
                    category: format!("Disco {} ({})", d.drive_letter, d.bus_type),
                    title: format!("{} {} sano ({:.0} GB libres · {}°C)", d.bus_type, if d.is_ssd { "SSD" } else { "HDD" }, d.free_gb, t),
                    simple_advice: "Espacio libre y temperatura correctos.".into(),
                    tech_detail: format!("Usado: {:.0}% de {:.0} GB · TRIM: {}", d.used_pct, d.total_gb, if storage.trim_enabled { "Sí" } else { "No" }),
                });
            }
        } else {
            findings.push(DiagFinding {
                severity: Severity::Ok,
                category: format!("Disco {} ({})", d.drive_letter, d.bus_type),
                title: format!("{} {} ({:.0} GB libres de {:.0} GB)", d.bus_type, if d.is_ssd { "SSD" } else { "HDD" }, d.free_gb, d.total_gb),
                simple_advice: "Capacidad disponible correcta. Ejecuta el test de velocidad para verificar el bus.".into(),
                tech_detail: format!("Usado: {:.0}% · TRIM: {}", d.used_pct, if storage.trim_enabled { "Sí" } else { "No" }),
            });
        }
    }

    if let Some(ref b) = bench {
        if !b.is_healthy {
            score -= 15;
        }
        findings.insert(
            0,
            DiagFinding {
                severity: if b.is_healthy { Severity::Ok } else { Severity::Warn },
                category: format!("Test Velocidad {}", b.drive_letter),
                title: format!(
                    "Lec: {:.0} MB/s · Esc: {:.0} MB/s · 4K: {:.1} MB/s",
                    b.seq_read_mbs, b.seq_write_mbs, b.rand_4k_read_mbs
                ),
                simple_advice: b.verdict.clone(),
                tech_detail: format!("Interfaz: {} · Esperado >= {:.0} MB/s (sin caché OS)", b.bus_type, b.expected_read_mbs),
            },
        );
    }

    // Sort so Critical & Warn always appear right at the top!
    findings.sort_by_key(|f| match f.severity {
        Severity::Critical => 0,
        Severity::Warn => 1,
        Severity::Ok => 2,
    });

    let final_score = score.clamp(0, 100) as u32;
    let overall_severity = if findings.iter().any(|f| f.severity == Severity::Critical) {
        Severity::Critical
    } else if findings.iter().any(|f| f.severity == Severity::Warn) {
        Severity::Warn
    } else {
        Severity::Ok
    };

    DiagReport {
        score: final_score,
        overall_severity,
        cpu,
        memory,
        gpu,
        storage,
        bench,
        findings,
    }
}

impl DiagReport {
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# Diagnóstico de Hardware — TAI Booster (Tai Soluciones)\n\n");
        out.push_str(&format!(
            "- **Puntuación de salud:** {}/100 ({})\n",
            self.score,
            self.overall_severity.label()
        ));
        out.push_str(&format!(
            "- **CPU:** {} ({}F / {}H) · Plan: `{}`\n",
            self.cpu.cpu_name,
            self.cpu.physical_cores,
            self.cpu.logical_cores,
            self.cpu.active_power_plan_name
        ));
        out.push_str(&format!(
            "- **RAM:** {:.1} GB {} @ {} MT/s ({}/{} slots · {})\n",
            self.memory.total_ram_gb,
            self.memory.mem_type,
            self.memory.effective_mts,
            self.memory.populated_slots,
            self.memory.total_slots,
            if self.memory.is_laptop { "Portátil" } else { "Sobremesa" }
        ));
        out.push_str(&format!(
            "- **GPU:** {} ({:.1} GB VRAM)\n",
            self.gpu.adapter_name, self.gpu.vram_total_gb
        ));
        out.push_str("\n## Hallazgos\n");
        for f in &self.findings {
            out.push_str(&format!(
                "- **[{}] {} — {}**: {} _({})_\n",
                f.severity.label(),
                f.category,
                f.title,
                f.simple_advice,
                f.tech_detail
            ));
        }
        out.push_str("\n_Generado 100% offline por TAI Booster · Tai Soluciones (taisoluciones@gmail.com)_\n");
        out
    }
}

#[cfg(windows)]
pub fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    use windows::Win32::Foundation::{GlobalFree, HANDLE};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

    const CF_UNICODETEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let bytes = wide.len() * 2;

    unsafe {
        let mut opened = false;
        for _ in 0..5 {
            if OpenClipboard(None).is_ok() {
                opened = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        if !opened {
            return Err("El portapapeles está ocupado por otra aplicación.".into());
        }
        let _ = EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes).map_err(|e| {
            let _ = CloseClipboard();
            format!("GlobalAlloc falló: {e}")
        })?;
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err("GlobalLock falló".into());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        let _ = GlobalUnlock(hmem);
        let res = SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0));
        if res.is_err() {
            let _ = GlobalFree(hmem);
        }
        let _ = CloseClipboard();
        res.map(|_| ()).map_err(|e| format!("SetClipboardData falló: {e}"))
    }
}

#[cfg(not(windows))]
pub fn copy_text_to_clipboard(_text: &str) -> Result<(), String> {
    Err("Solo disponible en Windows".into())
}
