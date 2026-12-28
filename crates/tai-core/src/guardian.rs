use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

static TIMER_REF_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Reference-counted 0.5ms kernel timer acquisition so Guardian and Auto-Boost Launcher
/// never accidentally cancel each other's timer resolution!
pub fn acquire_half_ms_timer() -> bool {
    if TIMER_REF_COUNT.fetch_add(1, Ordering::SeqCst) == 0 {
        if set_kernel_timer_half_ms(true).is_none() {
            TIMER_REF_COUNT.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
    }
    true
}

pub fn release_half_ms_timer() {
    let prev = TIMER_REF_COUNT.load(Ordering::SeqCst);
    if prev == 0 {
        return;
    }
    if TIMER_REF_COUNT.fetch_sub(1, Ordering::SeqCst) == 1 {
        let _ = set_kernel_timer_half_ms(false);
    }
}

/// Authentic ISLC-style live Guardian:
/// - Uses a monotonic generation counter (0 leaked threads on rapid OFF/ON toggles).
/// - Triggers a silent Standby-only purge (`cmd = 4`, NO disk-flushing Modified purge!)
///   ONLY when true free+zero RAM drops below `max(1 GB, 4% RAM)` AND Standby >= 1 GB,
///   preserving `.gguf` model caches on 64 GB systems when plenty of free RAM exists.
/// - Holds ref-counted 0.5 ms kernel timer resolution while active.
pub struct GuardianController {
    running: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    purge_count: Arc<AtomicU32>,
    last_freed_mb: Arc<AtomicU64>,
    timer_held: Arc<AtomicBool>,
}

impl Default for GuardianController {
    fn default() -> Self {
        Self::new()
    }
}

impl GuardianController {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
            purge_count: Arc::new(AtomicU32::new(0)),
            last_freed_mb: Arc::new(AtomicU64::new(0)),
            timer_held: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn purge_count(&self) -> u32 {
        self.purge_count.load(Ordering::Relaxed)
    }

    pub fn last_freed_mb(&self) -> u64 {
        self.last_freed_mb.load(Ordering::Relaxed)
    }

    pub fn start(&self, enable_half_ms_timer: bool) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let my_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;

        if enable_half_ms_timer && acquire_half_ms_timer() {
            self.timer_held.store(true, Ordering::SeqCst);
        }

        let running = Arc::clone(&self.running);
        let generation = Arc::clone(&self.generation);
        let purge_count = Arc::clone(&self.purge_count);
        let last_freed_mb = Arc::clone(&self.last_freed_mb);

        std::thread::spawn(move || {
            let mut ticks_since_purge: u32 = 10;
            while running.load(Ordering::Relaxed) && generation.load(Ordering::SeqCst) == my_gen {
                std::thread::sleep(Duration::from_secs(3));
                if !running.load(Ordering::Relaxed) || generation.load(Ordering::SeqCst) != my_gen {
                    break;
                }
                ticks_since_purge = ticks_since_purge.saturating_add(1);

                if ticks_since_purge < 5 || !crate::cleaner::is_elevated() {
                    continue;
                }

                let snap = crate::cleaner::capture_memory_snapshot();
                let free_threshold = (snap.ram_total_bytes / 25).max(1024 * 1024 * 1024); // max(1 GB, 4% RAM)
                let standby_min = 1024 * 1024 * 1024; // 1 GB

                // Authentic ISLC condition: true Free+Zero is low AND Standby has >= 1 GB to reclaim
                if snap.free_zero_bytes < free_threshold && snap.standby_bytes >= standby_min {
                    let before_standby = snap.standby_bytes;
                    if crate::cleaner::purge_standby_only() {
                        ticks_since_purge = 0;
                        let (_, after_standby) = query_memory_lists();
                        let freed_mb = before_standby.saturating_sub(after_standby) / (1024 * 1024);
                        purge_count.fetch_add(1, Ordering::Relaxed);
                        last_freed_mb.store(freed_mb, Ordering::Relaxed);
                    }
                }
            }
        });
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
        if self.timer_held.swap(false, Ordering::SeqCst) {
            release_half_ms_timer();
        }
    }
}

impl Drop for GuardianController {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
pub fn set_kernel_timer_half_ms(enable: bool) -> Option<f32> {
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    unsafe {
        let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let ntdll = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())).ok()?;
        let proc = GetProcAddress(ntdll, PCSTR(b"NtSetTimerResolution\0".as_ptr()))?;

        type NtSetTimerResolutionFn = unsafe extern "system" fn(u32, u8, *mut u32) -> i32;
        let func: NtSetTimerResolutionFn = std::mem::transmute(proc);

        let mut actual_100ns = 0u32;
        let status = func(5000, if enable { 1 } else { 0 }, &mut actual_100ns);
        if status == 0 && actual_100ns > 0 {
            Some(actual_100ns as f32 / 10_000.0)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
pub fn set_kernel_timer_half_ms(_enable: bool) -> Option<f32> {
    None
}

/// Queries live OS `(free_zero_bytes, standby_bytes)` in <0.2ms via `NtQuerySystemInformation(80)`.
#[cfg(windows)]
pub fn query_memory_lists() -> (u64, u64) {
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    #[repr(C)]
    #[derive(Default)]
    struct SystemMemoryListInformation {
        zero_page_count: usize,
        free_page_count: usize,
        modified_page_count: usize,
        modified_no_write_page_count: usize,
        bad_page_count: usize,
        page_count_by_priority: [usize; 8],
        repurposed_pages_by_priority: [usize; 8],
        modified_page_count_page_file: usize,
    }

    unsafe {
        let ntdll_w: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let Ok(ntdll) = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())) else {
            return (0, 0);
        };
        let Some(proc) = GetProcAddress(ntdll, PCSTR(b"NtQuerySystemInformation\0".as_ptr())) else {
            return (0, 0);
        };
        type NtQuerySystemInformationFn =
            unsafe extern "system" fn(u32, *mut core::ffi::c_void, u32, *mut u32) -> i32;
        let func: NtQuerySystemInformationFn = std::mem::transmute(proc);

        let mut info = SystemMemoryListInformation::default();
        let mut ret_len = 0u32;
        const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
        if func(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &mut info as *mut _ as *mut _,
            std::mem::size_of::<SystemMemoryListInformation>() as u32,
            &mut ret_len,
        ) != 0
        {
            return (0, 0);
        }

        let mut si = SYSTEM_INFO::default();
        GetSystemInfo(&mut si);
        let page_size = (si.dwPageSize as u64).max(4096);
        let free_zero = ((info.zero_page_count + info.free_page_count) as u64).saturating_mul(page_size);
        let standby_pages: u64 = info
            .page_count_by_priority
            .iter()
            .map(|&p| p as u64)
            .sum();
        let standby = standby_pages.saturating_mul(page_size);
        (free_zero, standby)
    }
}

#[cfg(not(windows))]
pub fn query_memory_lists() -> (u64, u64) {
    (0, 0)
}
