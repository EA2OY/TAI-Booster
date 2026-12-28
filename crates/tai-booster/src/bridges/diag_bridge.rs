use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use slint::{ComponentHandle, SharedString};
use tai_diag::dpc::DpcMonitor;
use tai_diag::smart::query_nvme_smart_health;

use crate::bridges::feedback_bridge::FeedbackHub;
use crate::{DiagProBridge, MainWindow};

pub fn refresh_nvme_smart_card(ui_weak: slint::Weak<MainWindow>, drive_letter: &str) {
    let letter = drive_letter.to_string();
    std::thread::spawn(move || {
        let s = query_nvme_smart_health(&letter);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let g = ui.global::<DiagProBridge>();
                if s.available {
                    let life_pct = s.percentage_used.map(|u| 100u8.saturating_sub(u));
                    g.set_smart_available(true);
                    g.set_smart_title(SharedString::from(format!(
                        "SMART NVMe Avanzado (Log Page 0x02 · {})",
                        s.drive_letter
                    )));
                    g.set_smart_summary(SharedString::from(s.summary));
                    g.set_smart_life_pct(SharedString::from(
                        life_pct
                            .map(|p| format!("{}%", p))
                            .unwrap_or_else(|| "—".into()),
                    ));
                    g.set_smart_tbw(SharedString::from(
                        s.tb_written
                            .map(|t| format!("{:.1} TB", t))
                            .unwrap_or_else(|| "—".into()),
                    ));
                    g.set_smart_hours(SharedString::from(
                        s.power_on_hours
                            .map(|h| format!("{} h", h))
                            .unwrap_or_else(|| "—".into()),
                    ));
                    g.set_smart_errors(SharedString::from(
                        s.media_errors
                            .map(|e| format!("{}", e))
                            .unwrap_or_else(|| "0".into()),
                    ));
                } else {
                    g.set_smart_available(false);
                }
            }
        });
    });
}

pub fn wire_diag_bridge(ui: &MainWindow, hub: Arc<FeedbackHub>) {
    // Load NVMe SMART Log 0x02 card in background at startup
    refresh_nvme_smart_card(ui.as_weak(), "C:");

    let dpc_running = Arc::new(AtomicBool::new(false));
    let dpc_gen = Arc::new(AtomicU64::new(0));
    let dp = ui.global::<DiagProBridge>();

    {
        let ui_weak = ui.as_weak();
        let running = Arc::clone(&dpc_running);
        let gen_counter = Arc::clone(&dpc_gen);
        let h = Arc::clone(&hub);
        dp.on_toggle_dpc_monitor(move || {
            if running.load(Ordering::Relaxed) {
                running.store(false, Ordering::Relaxed);
                gen_counter.fetch_add(1, Ordering::Relaxed);
                if let Some(ui) = ui_weak.upgrade() {
                    let g = ui.global::<DiagProBridge>();
                    g.set_dpc_monitoring(false);
                    g.set_dpc_verdict(SharedString::from(
                        "Monitor DPC detenido (0% uso de CPU en reposo).",
                    ));
                    g.set_dpc_severity(0);
                }
                h.push_log(&ui_weak, 0, "DPC MON", "Monitor de latencia DPC/ISR detenido.", "");
                return;
            }

            let my_gen = gen_counter.fetch_add(1, Ordering::Relaxed) + 1;
            running.store(true, Ordering::Relaxed);
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<DiagProBridge>().set_dpc_monitoring(true);
            }
            h.push_log(&ui_weak, 0, "DPC MON", "Monitor de latencia DPC/ISR iniciado (1 Hz).", "");

            let run_th = Arc::clone(&running);
            let gen_th = Arc::clone(&gen_counter);
            let ui_th = ui_weak.clone();
            std::thread::spawn(move || {
                let mut mon = match DpcMonitor::new() {
                    Ok(m) => m,
                    Err(e) => {
                        if gen_th.load(Ordering::Relaxed) == my_gen {
                            run_th.store(false, Ordering::Relaxed);
                        }
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_th.upgrade() {
                                let g = ui.global::<DiagProBridge>();
                                g.set_dpc_monitoring(false);
                                g.set_dpc_verdict(SharedString::from(e));
                                g.set_dpc_severity(2);
                            }
                        });
                        return;
                    }
                };

                while run_th.load(Ordering::Relaxed) && gen_th.load(Ordering::Relaxed) == my_gen {
                    std::thread::sleep(Duration::from_secs(1));
                    if !run_th.load(Ordering::Relaxed) || gen_th.load(Ordering::Relaxed) != my_gen {
                        break;
                    }
                    let sample = mon.sample();
                    let ui_c = ui_th.clone();
                    let alive = Arc::new(AtomicBool::new(true));
                    let alive_c = Arc::clone(&alive);
                    if slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_c.upgrade() {
                            let g = ui.global::<DiagProBridge>();
                            g.set_dpc_pct_text(SharedString::from(format!("{:.2}%", sample.dpc_time_pct)));
                            g.set_isr_pct_text(SharedString::from(format!("{:.2}%", sample.interrupt_time_pct)));
                            g.set_dpc_rate_text(SharedString::from(format!("{:.0} /s", sample.dpc_rate_per_sec)));
                            g.set_dpc_verdict(SharedString::from(sample.verdict));
                            g.set_dpc_severity(sample.severity as i32);
                            g.set_dpc_bar_ratio((sample.dpc_time_pct as f32 / 15.0).clamp(0.0, 1.0));
                            g.set_isr_bar_ratio((sample.interrupt_time_pct as f32 / 15.0).clamp(0.0, 1.0));
                        } else {
                            alive_c.store(false, Ordering::Relaxed);
                        }
                    })
                    .is_err()
                        || !alive.load(Ordering::Relaxed)
                    {
                        break;
                    }
                }
            });
        });
    }
}
