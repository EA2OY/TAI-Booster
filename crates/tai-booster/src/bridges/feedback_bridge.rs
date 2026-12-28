use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(not(windows))]
use std::time::{SystemTime, UNIX_EPOCH};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use tai_core::locksmith::{find_locking_processes, terminate_locking_pid};
use tai_core::uac::open_in_explorer_unelevated;
use tai_diag::copy_text_to_clipboard;

use crate::{FeedbackBridge, LockingProcRow, LogLineData, MainWindow};

#[derive(Clone)]
struct LogEntry {
    timestamp: String,
    level: i32,
    tag: String,
    message: String,
    target_path: String,
}

pub struct FeedbackHub {
    logs: Mutex<Vec<LogEntry>>,
    cancel_flag: Mutex<Arc<AtomicBool>>,
    last_report: Mutex<String>,
    lock_target: Mutex<String>,
}

#[cfg(windows)]
fn now_hms() -> String {
    use windows::Win32::System::SystemInformation::GetLocalTime;
    let st = unsafe { GetLocalTime() };
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

#[cfg(not(windows))]
fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day = secs % 86400;
    format!("{:02}:{:02}:{:02}", day / 3600, (day % 3600) / 60, day % 60)
}

impl FeedbackHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            logs: Mutex::new(Vec::new()),
            cancel_flag: Mutex::new(Arc::new(AtomicBool::new(false))),
            last_report: Mutex::new(String::new()),
            lock_target: Mutex::new(String::new()),
        })
    }

    pub fn new_cancel_token(&self) -> Arc<AtomicBool> {
        let tok = Arc::new(AtomicBool::new(false));
        *self.cancel_flag.lock().unwrap() = Arc::clone(&tok);
        tok
    }

    pub fn cancel_active(&self) {
        self.cancel_flag.lock().unwrap().store(true, Ordering::Relaxed);
    }

    pub fn set_last_report(&self, text: impl Into<String>) {
        *self.last_report.lock().unwrap() = text.into();
    }

    /// Thread-safe helper to push a live line to the bottom Activity Console from any worker thread.
    pub fn push_log(
        self: &Arc<Self>,
        ui_weak: &Weak<MainWindow>,
        level: i32,
        tag: impl Into<String>,
        message: impl Into<String>,
        target_path: impl Into<String>,
    ) {
        let entry = LogEntry {
            timestamp: now_hms(),
            level,
            tag: tag.into(),
            message: message.into(),
            target_path: target_path.into(),
        };
        let preview = format!("[{}] {}", entry.tag, entry.message);
        let lvl = entry.level;

        let snapshot: Vec<LogEntry> = {
            let mut guard = self.logs.lock().unwrap();
            guard.push(entry);
            if guard.len() > 350 {
                let excess = guard.len() - 350;
                guard.drain(0..excess);
            }
            guard.clone()
        };

        let ui_c = ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_c.upgrade() {
                let fb = ui.global::<FeedbackBridge>();
                fb.set_latest_line_preview(SharedString::from(preview));
                fb.set_latest_line_level(lvl);
                // Show newest entries at top so the user sees activity immediately without scrolling
                let rows: Vec<LogLineData> = snapshot
                    .iter()
                    .rev()
                    .map(|e| LogLineData {
                        timestamp: SharedString::from(e.timestamp.as_str()),
                        level: e.level,
                        tag: SharedString::from(e.tag.as_str()),
                        message: SharedString::from(e.message.as_str()),
                        target_path: SharedString::from(e.target_path.as_str()),
                    })
                    .collect();
                fb.set_activity_log(ModelRc::new(VecModel::from(rows)));
            }
        });
    }

    pub fn set_busy(
        &self,
        ui_weak: &Weak<MainWindow>,
        busy: bool,
        progress: f32,
        action: impl Into<String>,
        path: impl Into<String>,
        counter: impl Into<String>,
        can_cancel: bool,
    ) {
        let action = action.into();
        let path = path.into();
        let counter = counter.into();
        let ui_c = ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_c.upgrade() {
                let fb = ui.global::<FeedbackBridge>();
                fb.set_busy(busy);
                fb.set_progress(progress);
                fb.set_current_action(SharedString::from(action));
                fb.set_current_path(SharedString::from(path));
                fb.set_live_counter(SharedString::from(counter));
                fb.set_can_cancel(can_cancel);
            }
        });
    }

    pub fn set_summary(
        &self,
        ui_weak: &Weak<MainWindow>,
        title: impl Into<String>,
        before: impl Into<String>,
        after: impl Into<String>,
        delta: impl Into<String>,
        copyable_report: impl Into<String>,
    ) {
        self.set_last_report(copyable_report);
        let title = title.into();
        let before = before.into();
        let after = after.into();
        let delta = delta.into();
        let ui_c = ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_c.upgrade() {
                let fb = ui.global::<FeedbackBridge>();
                fb.set_has_summary(true);
                fb.set_summary_title(SharedString::from(title));
                fb.set_before_label(SharedString::from(before));
                fb.set_after_label(SharedString::from(after));
                fb.set_delta_badge(SharedString::from(delta));
            }
        });
    }

    pub fn expand_console(&self, ui_weak: &Weak<MainWindow>) {
        let ui_c = ui_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_c.upgrade() {
                ui.global::<FeedbackBridge>().set_drawer_expanded(true);
            }
        });
    }

    pub fn inspect_locks_for_path(self: &Arc<Self>, ui_weak: &Weak<MainWindow>, path: String) {
        *self.lock_target.lock().unwrap() = path.clone();
        let ui_open = ui_weak.clone();
        let path_open = path.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_open.upgrade() {
                let fb = ui.global::<FeedbackBridge>();
                fb.set_lock_target_path(SharedString::from(path_open));
                fb.set_lock_status(SharedString::from(
                    "Consultando Windows Restart Manager (RmGetList)...",
                ));
                fb.set_lock_procs(ModelRc::new(VecModel::<LockingProcRow>::default()));
                fb.set_lock_modal_visible(true);
            }
        });

        let ui_th = ui_weak.clone();
        let hub = Arc::clone(self);
        std::thread::spawn(move || {
            let res = find_locking_processes(&[&path]);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_th.upgrade() {
                    let fb = ui.global::<FeedbackBridge>();
                    match res {
                        Ok(procs) => {
                            let n = procs.len();
                            let rows: Vec<LockingProcRow> = procs
                                .into_iter()
                                .map(|p| LockingProcRow {
                                    pid: p.pid as i32,
                                    app_name: SharedString::from(p.app_name),
                                    exe_path: SharedString::from(p.exe_path),
                                    app_type_label: SharedString::from(p.app_type.label()),
                                    can_terminate: p.can_terminate,
                                })
                                .collect();
                            fb.set_lock_procs(ModelRc::new(VecModel::from(rows)));
                            fb.set_lock_status(SharedString::from(if n == 0 {
                                "Archivo libre (ningún proceso registrado en Restart Manager)."
                                    .to_string()
                            } else {
                                format!(
                                    "{} proceso(s) manteniendo abierto este recurso.",
                                    n
                                )
                            }));
                        }
                        Err(e) => {
                            fb.set_lock_status(SharedString::from(e.clone()));
                            hub.push_log(&ui_th, 2, "LOCKSMITH", e, "");
                        }
                    }
                }
            });
        });
    }
}

pub fn wire_feedback_bridge(ui: &MainWindow, hub: Arc<FeedbackHub>) {
    let fb = ui.global::<FeedbackBridge>();

    // Cancel active task
    {
        let h = Arc::clone(&hub);
        let ui_weak = ui.as_weak();
        fb.on_cancel_current_task(move || {
            h.cancel_active();
            h.push_log(&ui_weak, 2, "SISTEMA", "Cancelación solicitada por el usuario...", "");
        });
    }

    // Copy last report
    {
        let h = Arc::clone(&hub);
        let ui_weak = ui.as_weak();
        fb.on_copy_report_clicked(move || {
            let txt = h.last_report.lock().unwrap().clone();
            if txt.is_empty() {
                return;
            }
            match copy_text_to_clipboard(&txt) {
                Ok(()) => h.push_log(&ui_weak, 1, "REPORTE", "Reporte detallado copiado al portapapeles.", ""),
                Err(e) => h.push_log(&ui_weak, 3, "REPORTE", format!("No se pudo copiar: {e}"), ""),
            }
        });
    }

    // Clear console log
    {
        let h = Arc::clone(&hub);
        let ui_weak = ui.as_weak();
        fb.on_clear_activity_log(move || {
            h.logs.lock().unwrap().clear();
            if let Some(ui) = ui_weak.upgrade() {
                let fb = ui.global::<FeedbackBridge>();
                fb.set_activity_log(ModelRc::new(VecModel::<LogLineData>::default()));
                fb.set_latest_line_preview(SharedString::from("Consola limpiada."));
                fb.set_latest_line_level(0);
            }
        });
    }

    // Copy entire activity console log
    {
        let h = Arc::clone(&hub);
        let ui_weak = ui.as_weak();
        fb.on_copy_activity_log(move || {
            let text: String = h
                .logs
                .lock()
                .unwrap()
                .iter()
                .map(|e| format!("[{}] [{}] {}", e.timestamp, e.tag, e.message))
                .collect::<Vec<_>>()
                .join("\r\n");
            match copy_text_to_clipboard(&text) {
                Ok(()) => h.push_log(&ui_weak, 1, "CONSOLA", "Log completo copiado al portapapeles.", ""),
                Err(e) => h.push_log(&ui_weak, 3, "CONSOLA", format!("Error copiando log: {e}"), ""),
            }
        });
    }

    // Inspect locks via Restart Manager
    {
        let h = Arc::clone(&hub);
        let ui_weak = ui.as_weak();
        fb.on_inspect_lock_on_path(move |path| {
            let p = path.to_string();
            if !p.is_empty() {
                h.inspect_locks_for_path(&ui_weak, p);
            }
        });
    }

    // Close Locksmith modal
    {
        let ui_weak = ui.as_weak();
        fb.on_close_lock_modal(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.global::<FeedbackBridge>().set_lock_modal_visible(false);
            }
        });
    }

    // Terminate locking PID & refresh modal
    {
        let h = Arc::clone(&hub);
        let ui_weak = ui.as_weak();
        fb.on_terminate_locking_pid(move |pid| {
            let target = h.lock_target.lock().unwrap().clone();
            let h_th = Arc::clone(&h);
            let ui_th = ui_weak.clone();
            std::thread::spawn(move || {
                match terminate_locking_pid(pid as u32) {
                    Ok(msg) => {
                        h_th.push_log(&ui_th, 1, "LOCKSMITH", msg, "");
                    }
                    Err(e) => {
                        h_th.push_log(&ui_th, 3, "LOCKSMITH", e, "");
                    }
                }
                if !target.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    h_th.inspect_locks_for_path(&ui_th, target);
                }
            });
        });
    }

    // Open path in Explorer unelevated
    {
        let h = Arc::clone(&hub);
        let ui_weak = ui.as_weak();
        fb.on_open_path_in_explorer(move |path| {
            let p = path.to_string();
            let select = std::path::Path::new(&p).is_file();
            if let Err(e) = open_in_explorer_unelevated(&p, select) {
                h.push_log(&ui_weak, 3, "EXPLORADOR", e, "");
            }
        });
    }

    hub.push_log(
        &ui.as_weak(),
        0,
        "TAI 3.0",
        "Suite iniciada (0 MB VRAM · 100% offline hasta que tú pulses un botón online).",
        "",
    );
}
