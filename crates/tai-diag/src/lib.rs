pub mod cpu;
pub mod dpc;
pub mod gpu;
pub mod memory;
pub mod report;
pub mod smart;
pub mod storage;

pub use cpu::{activate_high_performance_plan, restore_power_plan, CpuPowerInfo};
pub use dpc::{DpcMonitor, DpcSample};
pub use gpu::GpuDiagInfo;
pub use memory::{MemoryDiagInfo, RamModuleInfo};
pub use report::{copy_text_to_clipboard, DiagFinding, DiagReport, Severity};
pub use smart::{query_nvme_smart_health, SmartHealthDetail};
pub use storage::{run_storage_benchmark, DiskBenchResult, DiskInfo, StorageDiagInfo};

/// Runs a complete, fast (<300ms) hardware & Windows configuration diagnostic
/// (excludes the 2-second disk speed benchmark, which is triggered on demand).
pub fn run_full_diagnostic() -> DiagReport {
    let cpu = cpu::inspect_cpu_and_power();
    let memory = memory::inspect_memory();
    let gpu = gpu::inspect_gpu(memory.is_laptop);
    let storage = storage::inspect_storage();
    report::build_report(cpu, memory, gpu, storage, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_host_diagnostic_prints_clean_report() {
        let rep = run_full_diagnostic();
        println!("\n{}", rep.to_markdown());
        assert!(rep.score <= 100);
    }
}
