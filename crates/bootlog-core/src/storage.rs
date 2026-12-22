use crate::models::{BootRecord, HistoryStore};
use crate::reconstruct::sort_bottlenecks;
use chrono::Utc;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub fn storage_dir() -> io::Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("Переменная LOCALAPPDATA не задана"))?;
    let dir = base.join("BootLogRust");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn history_file_path() -> io::Result<PathBuf> {
    Ok(storage_dir()?.join("history_v2.json"))
}

pub fn load_store() -> io::Result<HistoryStore> {
    let path = history_file_path()?;
    if !path.exists() {
        return Ok(HistoryStore::default());
    }
    let text = fs::read_to_string(&path)?;
    match serde_json::from_str::<HistoryStore>(&text) {
        Ok(mut store) => {
            store
                .records
                .sort_by(|a, b| b.boot_start_utc.cmp(&a.boot_start_utc));
            Ok(store)
        }
        Err(_) => Ok(HistoryStore::default()),
    }
}

/// Атомарная запись хранилища на диск через временный файл.
pub fn save_store(store: &HistoryStore) -> io::Result<PathBuf> {
    let path = history_file_path()?;
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(store)
        .map_err(|e| io::Error::other(format!("JSON serialize error: {e}")))?;
    fs::write(&tmp, json)?;
    if path.exists() {
        let _ = fs::remove_file(&path);
    }
    fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Умно объединяет свежесобранные загрузки из журналов Windows с постоянной локальной базой.
/// Возвращает `(newly_added, updated_existing)`.
pub fn merge_records(store: &mut HistoryStore, incoming: Vec<BootRecord>) -> (usize, usize) {
    let mut newly_added = 0usize;
    let mut updated_existing = 0usize;

    for inc in incoming {
        let match_idx = store.records.iter().position(|existing| {
            existing.key == inc.key
                || (existing.boot_id.is_some() && existing.boot_id == inc.boot_id)
                || (existing.boot_start_utc - inc.boot_start_utc)
                    .num_seconds()
                    .abs()
                    <= 20
        });

        if let Some(idx) = match_idx {
            let ex = &mut store.records[idx];
            let mut changed = false;

            // Сохраняем boot_id и версию ОС, если раньше отсутствовали
            if ex.boot_id.is_none() && inc.boot_id.is_some() {
                ex.boot_id = inc.boot_id;
                changed = true;
            }
            if ex.os_version.is_none() && inc.os_version.is_some() {
                ex.os_version = inc.os_version;
                changed = true;
            }

            // Никогда не деградируем глубину телеметрии, если Windows уже ротировала Shell-Core/Winlogon!
            if inc.telemetry_depth >= ex.telemetry_depth {
                if inc.phases.bios_firmware_ms.is_some() && ex.phases.bios_firmware_ms.is_none() {
                    ex.phases.bios_firmware_ms = inc.phases.bios_firmware_ms;
                    changed = true;
                }
                if inc.phases.bootloader_ms.is_some() && ex.phases.bootloader_ms.is_none() {
                    ex.phases.bootloader_ms = inc.phases.bootloader_ms;
                    changed = true;
                }
                if inc.phases.kernel_to_winlogon_ms.is_some() {
                    ex.phases.kernel_to_winlogon_ms = inc.phases.kernel_to_winlogon_ms;
                }
                if inc.phases.user_auth_wait_ms.is_some() {
                    ex.phases.user_auth_wait_ms = inc.phases.user_auth_wait_ms;
                }
                if inc.phases.winlogon_profile_ms.is_some() {
                    ex.phases.winlogon_profile_ms = inc.phases.winlogon_profile_ms;
                }
                if inc.phases.explorer_shell_ms.is_some() {
                    ex.phases.explorer_shell_ms = inc.phases.explorer_shell_ms;
                }
                if inc.phases.post_shell_delay_ms.is_some() {
                    ex.phases.post_shell_delay_ms = inc.phases.post_shell_delay_ms;
                }
                if inc.phases.startup_apps_ms.is_some() {
                    ex.phases.startup_apps_ms = inc.phases.startup_apps_ms;
                }
                if inc.phases.diag_perf.is_some() {
                    ex.phases.diag_perf = inc.phases.diag_perf;
                    changed = true;
                }
                if inc.telemetry_depth > ex.telemetry_depth {
                    ex.telemetry_depth = inc.telemetry_depth;
                    changed = true;
                }
                if inc.bottlenecks.len() >= ex.bottlenecks.len() && !inc.bottlenecks.is_empty() {
                    ex.bottlenecks = inc.bottlenecks;
                    sort_bottlenecks(&mut ex.bottlenecks);
                    changed = true;
                }
                if inc.service_issues.len() > ex.service_issues.len() {
                    ex.service_issues = inc.service_issues;
                    changed = true;
                }
            } else if inc.phases.diag_perf.is_some() && ex.phases.diag_perf.is_none() {
                ex.phases.diag_perf = inc.phases.diag_perf;
                ex.telemetry_depth = crate::models::TelemetryDepth::Full;
                changed = true;
            }

            // Обновляем снимки автозагрузки/процессов, если они пришли (для самой свежей загрузки)
            if !inc.startup_inventory.is_empty() {
                ex.startup_inventory = inc.startup_inventory;
                changed = true;
            }
            if !inc.processes.is_empty() {
                ex.processes = inc.processes;
                changed = true;
            }

            if changed {
                ex.last_updated_utc = Utc::now();
                updated_existing += 1;
            }
        } else {
            store.records.push(inc);
            newly_added += 1;
        }
    }

    store
        .records
        .sort_by(|a, b| b.boot_start_utc.cmp(&a.boot_start_utc));
    // Храним до 500 последних загрузок в файле истории
    if store.records.len() > 500 {
        store.records.truncate(500);
    }

    (newly_added, updated_existing)
}

pub fn update_record_note(key: &str, note: String) -> io::Result<bool> {
    let mut store = load_store()?;
    let mut found = false;
    for rec in &mut store.records {
        if rec.key == key {
            rec.note = note;
            rec.last_updated_utc = Utc::now();
            found = true;
            break;
        }
    }
    if found {
        save_store(&store)?;
    }
    Ok(found)
}

fn csv_escape(s: &str) -> String {
    if s.contains([';', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}

/// Экспортирует историю загрузок в CSV (UTF-8 BOM, разделитель `;` для русского Excel).
pub fn export_history_csv(records: &[BootRecord], path: &Path) -> io::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(&[0xEF, 0xBB, 0xBF])?;
    writeln!(
        file,
        "BootID;Дата и время;Тип загрузки;Версия ОС;Глубина телеметрии;BIOS+BootMgr (мс);Чистая ОС (мс);Полная с BIOS (мс);Ожидание входа (мс);Ядро (мс);Профиль (мс);Explorer (мс);Автозагрузка (мс);Главный виновник;Длительность виновника (мс);Ошибки служб;Заметка"
    )?;
    for r in records {
        let top = r.top_culprit();
        writeln!(
            file,
            "{};{};{};{};{};{};{};{};{};{};{};{};{};{};{};{};{}",
            r.boot_id.map(|v| v.to_string()).unwrap_or_default(),
            csv_escape(&r.local_time_str()),
            csv_escape(r.boot_type.label_ru()),
            csv_escape(r.os_version.as_deref().unwrap_or("")),
            csv_escape(r.telemetry_depth.label_ru()),
            r.phases.firmware_total_ms().map(|v| v.to_string()).unwrap_or_default(),
            r.primary_os_ms().map(|v| v.to_string()).unwrap_or_default(),
            r.total_with_bios_ms().map(|v| v.to_string()).unwrap_or_default(),
            r.phases.user_auth_wait_ms.map(|v| v.to_string()).unwrap_or_default(),
            r.phases.kernel_to_winlogon_ms.map(|v| v.to_string()).unwrap_or_default(),
            r.phases.winlogon_profile_ms.map(|v| v.to_string()).unwrap_or_default(),
            r.phases.explorer_shell_ms.map(|v| v.to_string()).unwrap_or_default(),
            r.phases.startup_apps_ms.map(|v| v.to_string()).unwrap_or_default(),
            csv_escape(top.map(|c| c.name.as_str()).unwrap_or("")),
            top.map(|c| c.duration_ms.to_string()).unwrap_or_default(),
            r.service_issues.len(),
            csv_escape(&r.note),
        )?;
    }
    Ok(())
}

/// Экспортирует полную историю в JSON.
pub fn export_history_json(records: &[BootRecord], path: &Path) -> io::Result<()> {
    let json = serde_json::to_string_pretty(records)
        .map_err(|e| io::Error::other(format!("JSON export error: {e}")))?;
    fs::write(path, json)
}
