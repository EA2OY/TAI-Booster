use std::sync::{Arc, Mutex};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use tai_core::uac::open_in_explorer_unelevated;
use tai_startup::{
    delete_orphan_startup_entry, scan_startup_items, set_startup_item_enabled, StartupItem,
};

use crate::{MainWindow, StartupRowData};

struct StartupState {
    items: Vec<StartupItem>,
    filter: String,
    show_system: bool,
}

fn set_startup_toast(ui: &MainWindow, msg: impl Into<String>, level: i32) {
    ui.set_startup_toast(SharedString::from(msg.into()));
    ui.set_startup_toast_level(level);
}

fn sync_startup_ui(ui: &MainWindow, sst: &StartupState) {
    let active_count = sst
        .items
        .iter()
        .filter(|i| i.enabled && !i.is_system_sensitive)
        .count();
    let disabled_count = sst
        .items
        .iter()
        .filter(|i| !i.enabled && !i.is_system_sensitive)
        .count();
    let orphan_count = sst.items.iter().filter(|i| i.is_orphan).count();

    ui.set_badge_startup(SharedString::from(format!("{}", active_count)));
    ui.set_startup_summary(SharedString::from(format!(
        "{} programas activos al arrancar · {} deshabilitados (reversibles) · {} huérfanos. 100% sincronizado con el Administrador de Tareas.",
        active_count, disabled_count, orphan_count
    )));

    let q = sst.filter.trim().to_ascii_lowercase();
    let rows: Vec<StartupRowData> = sst
        .items
        .iter()
        .filter(|it| sst.show_system || !it.is_system_sensitive)
        .filter(|it| {
            q.is_empty()
                || it.display_name.to_ascii_lowercase().contains(&q)
                || it.publisher.to_ascii_lowercase().contains(&q)
                || it.raw_command.to_ascii_lowercase().contains(&q)
        })
        .map(|it| StartupRowData {
            id: SharedString::from(it.id.as_str()),
            display_name: SharedString::from(it.display_name.as_str()),
            publisher: SharedString::from(it.publisher.as_str()),
            source_label: SharedString::from(it.source.kind_label()),
            command_short: SharedString::from(it.raw_command.as_str()),
            enabled: it.enabled,
            is_orphan: it.is_orphan,
            is_system: it.is_system_sensitive,
            disabled_date: SharedString::from(it.disabled_date_utc.as_deref().unwrap_or("")),
        })
        .collect();

    ui.set_startup_rows(ModelRc::new(VecModel::from(rows)));
}

pub fn wire_startup_bridge(ui: &MainWindow) {
    let sstate = Arc::new(Mutex::new(StartupState {
        items: Vec::new(),
        filter: String::new(),
        show_system: false,
    }));

    {
        let ui_weak = ui.as_weak();
        let ss = Arc::clone(&sstate);
        std::thread::spawn(move || {
            let items = scan_startup_items();
            {
                ss.lock().unwrap().items = items;
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    let st = ss.lock().unwrap();
                    sync_startup_ui(&ui, &st);
                }
            });
        });
    }

    // Refresh
    {
        let ui_weak = ui.as_weak();
        let ss = Arc::clone(&sstate);
        ui.on_startup_refresh_clicked(move || {
            let ui_th = ui_weak.clone();
            let ss_th = Arc::clone(&ss);
            std::thread::spawn(move || {
                let items = scan_startup_items();
                {
                    ss_th.lock().unwrap().items = items;
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_th.upgrade() {
                        set_startup_toast(&ui, "Lista de inicio actualizada.", 0);
                        let st = ss_th.lock().unwrap();
                        sync_startup_ui(&ui, &st);
                    }
                });
            });
        });
    }

    // Filter
    {
        let ui_weak = ui.as_weak();
        let ss = Arc::clone(&sstate);
        ui.on_startup_filter_changed(move |q| {
            let mut st = ss.lock().unwrap();
            st.filter = q.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                sync_startup_ui(&ui, &st);
            }
        });
    }

    // Show system toggle
    {
        let ui_weak = ui.as_weak();
        let ss = Arc::clone(&sstate);
        ui.on_startup_show_system_changed(move |show| {
            let mut st = ss.lock().unwrap();
            st.show_system = show;
            if let Some(ui) = ui_weak.upgrade() {
                sync_startup_ui(&ui, &st);
            }
        });
    }

    // Toggle startup enabled (reversible 12-byte StartupApproved / Task Scheduler)
    {
        let ui_weak = ui.as_weak();
        let ss = Arc::clone(&sstate);
        ui.on_startup_toggle_enabled(move |id, enable| {
            let item_opt = ss
                .lock()
                .unwrap()
                .items
                .iter()
                .find(|i| i.id == id.as_str())
                .cloned();
            let Some(item) = item_opt else {
                return;
            };

            let res = set_startup_item_enabled(&item, enable);
            let mut st = ss.lock().unwrap();
            let (toast, lvl) = match res {
                Ok(()) => {
                    if let Some(entry) = st.items.iter_mut().find(|i| i.id == id.as_str()) {
                        entry.enabled = enable;
                        if enable {
                            entry.disabled_date_utc = None;
                        }
                    }
                    if enable {
                        (format!("Activado en el inicio de Windows: {}", item.display_name), 0)
                    } else {
                        (
                            format!(
                                "Deshabilitado de forma reversible: {} (sincronizado con Administrador de Tareas).",
                                item.display_name
                            ),
                            0,
                        )
                    }
                }
                Err(e) => (
                    format!("No se pudo modificar '{}': {}", item.display_name, e),
                    2,
                ),
            };
            if let Some(ui) = ui_weak.upgrade() {
                set_startup_toast(&ui, toast, lvl);
                sync_startup_ui(&ui, &st);
            }
        });
    }

    // Delete orphan startup entry (with XML backup for Scheduled Tasks + StartupApproved cleanup)
    {
        let ui_weak = ui.as_weak();
        let ss = Arc::clone(&sstate);
        ui.on_startup_delete_orphan(move |id| {
            let item_opt = ss
                .lock()
                .unwrap()
                .items
                .iter()
                .find(|i| i.id == id.as_str())
                .cloned();
            let Some(item) = item_opt else {
                return;
            };
            let res = delete_orphan_startup_entry(&item);
            let mut st = ss.lock().unwrap();
            let (toast, lvl) = match res {
                Ok(()) => {
                    st.items.retain(|i| i.id != id.as_str());
                    (format!("Entrada huérfana eliminada: {}", item.display_name), 0)
                }
                Err(e) => (format!("No se pudo eliminar entrada huérfana: {e}"), 2),
            };
            if let Some(ui) = ui_weak.upgrade() {
                set_startup_toast(&ui, toast, lvl);
                sync_startup_ui(&ui, &st);
            }
        });
    }

    // Open executable location in Explorer unelevated (Technical Mode)
    {
        let ui_weak = ui.as_weak();
        let ss = Arc::clone(&sstate);
        ui.on_startup_open_folder(move |id| {
            let path = ss
                .lock()
                .unwrap()
                .items
                .iter()
                .find(|i| i.id == id.as_str())
                .and_then(|i| i.resolved_exe_path.clone());
            if let Some(p) = path {
                if let Err(e) = open_in_explorer_unelevated(&p.to_string_lossy(), true) {
                    if let Some(ui) = ui_weak.upgrade() {
                        set_startup_toast(&ui, e, 2);
                    }
                }
            } else if let Some(ui) = ui_weak.upgrade() {
                set_startup_toast(&ui, "No se pudo resolver la ruta del ejecutable.", 1);
            }
        });
    }
}
