pub mod analysis;
pub mod eventlog;
pub mod models;
pub mod processes;
pub mod recommendations;
pub mod reconstruct;
pub mod startup;
pub mod storage;
pub mod system;
pub mod xml;

pub use analysis::{aggregate_culprits, compare_boots, compute_history_stats};
pub use models::{
    BootDiff, BootRecord, BootType, BottleneckCategory, BottleneckItem, CulpritAggregate,
    CulpritChangeKind, CulpritDelta, DiagPerfSummary, HistoryStats, HistoryStore, PhaseBreakdown,
    ProcessSnapshot, ServiceIssue, Severity, StartupEntry, SyncReport, TelemetryAccess,
    TelemetryDepth, format_delta_ms, format_ms,
};
pub use processes::collect_processes;
pub use recommendations::{
    OptimizationReport, RecommendationItem, RecommendationPriority, generate_recommendations,
};
pub use startup::collect_startup_inventory;
pub use storage::{
    export_history_csv, export_history_json, history_file_path, load_store, save_store,
    storage_dir, update_record_note,
};
pub use system::{
    AUTOCOLLECT_TASK_NAME, install_autocollect_task, is_autocollect_task_installed,
    is_process_elevated, locate_cli_executable, open_in_shell, relaunch_as_admin,
    system_uptime_ms, uninstall_autocollect_task,
};

use std::io;

/// Полная синхронизация:
/// 1. Читает все доступные журналы Windows (`System`, `Winlogon`, `Shell-Core`, `Diagnostics-Performance`).
/// 2. Реконструирует все найденные загрузки с фазами и виновниками.
/// 3. К самой свежей (текущей) загрузке прикрепляет снимок настроенной автозагрузки и активных процессов.
/// 4. Сливает с локальной постоянной базой истории (не теряя старые детальные логи при ротации Windows!) и сохраняет на диск.
pub fn sync_and_save(max_boots: usize) -> io::Result<(HistoryStore, SyncReport)> {
    let is_elevated = is_process_elevated();
    let logs = eventlog::collect_all_boot_logs(max_boots);

    let access = TelemetryAccess {
        is_elevated,
        system_log_ok: logs.system_ok,
        winlogon_log_ok: logs.winlogon_ok,
        shell_core_log_ok: logs.shell_core_ok,
        diag_perf_access_denied: logs.diag_perf_access_denied,
        diag_perf_ok: logs.diag_perf_ok,
        diag_perf_events_found: logs.diag_perf_events.len(),
    };

    let mut fresh = reconstruct::reconstruct_boot_records(&logs);

    // К самой последней (текущей) загрузке прикрепляем живой снимок автозагрузки и процессов!
    if let Some(latest) = fresh.first_mut() {
        latest.startup_inventory = startup::collect_startup_inventory();
        latest.processes = processes::collect_processes(Some(latest.boot_start_utc), 80);
    }

    let mut store = storage::load_store().unwrap_or_default();
    let (newly_added, updated_existing) = storage::merge_records(&mut store, fresh);
    let storage_path = storage::save_store(&store)?;

    let report = SyncReport {
        total_in_history: store.records.len(),
        newly_added,
        updated_existing,
        access,
        storage_path,
    };

    Ok((store, report))
}

/// Загружает сохранённую историю без повторного опроса Event Log.
pub fn load_history() -> io::Result<Vec<BootRecord>> {
    Ok(storage::load_store()?.records)
}
