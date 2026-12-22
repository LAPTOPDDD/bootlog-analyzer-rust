use crate::models::{
    BootDiff, BootRecord, BottleneckItem, CulpritAggregate, CulpritChangeKind, CulpritDelta,
    HistoryStats, Severity, StartupEntry,
};
use std::collections::{HashMap, HashSet};

fn median_u64(values: &mut [u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) / 2)
    }
}

/// Вычисляет сводную статистику, медиану, тренд и коэффициенты аномалий по всей истории.
pub fn compute_history_stats(records: &[BootRecord]) -> HistoryStats {
    let mut stats = HistoryStats {
        total_records: records.len(),
        detailed_records: records
            .iter()
            .filter(|r| r.telemetry_depth.has_os_breakdown())
            .count(),
        ..Default::default()
    };

    let mut os_samples: Vec<u64> = records.iter().filter_map(|r| r.primary_os_ms()).collect();
    let mut total_samples: Vec<u64> = records
        .iter()
        .filter_map(|r| r.total_with_bios_ms())
        .collect();
    let mut bios_samples: Vec<u64> = records
        .iter()
        .filter_map(|r| r.phases.firmware_total_ms())
        .collect();

    if !os_samples.is_empty() {
        let sum: u64 = os_samples.iter().sum();
        stats.avg_os_ms = Some(sum / os_samples.len() as u64);
        stats.min_os_ms = os_samples.iter().copied().min();
        stats.max_os_ms = os_samples.iter().copied().max();
        stats.median_os_ms = median_u64(&mut os_samples);
    }

    stats.median_total_ms = median_u64(&mut total_samples);
    stats.median_bios_ms = median_u64(&mut bios_samples);

    // Тренд: среднее последних 3 подробных загрузок минус среднее предыдущих 3 (записи от новых к старым!)
    let chronological_os: Vec<u64> = records.iter().filter_map(|r| r.primary_os_ms()).collect();
    if chronological_os.len() >= 4 {
        let k = (chronological_os.len() / 2).min(4);
        let recent_avg = (chronological_os[..k].iter().sum::<u64>() / k as u64) as i64;
        let older_avg = (chronological_os[k..k * 2].iter().sum::<u64>() / k as u64) as i64;
        stats.recent_trend_ms = Some(recent_avg - older_avg);
    }

    if let Some(med) = stats.median_os_ms
        && med > 0
    {
        for rec in records {
            if let Some(v) = rec.primary_os_ms() {
                stats.anomaly_ratios.insert(rec.key.clone(), v as f64 / med as f64);
            }
        }
    }

    // Медианная длительность по каждому виновнику в истории
    let mut by_culprit: HashMap<String, Vec<u64>> = HashMap::new();
    for rec in records {
        for b in &rec.bottlenecks {
            by_culprit
                .entry(b.normalized_key())
                .or_default()
                .push(b.duration_ms);
        }
    }
    for (k, mut vals) in by_culprit {
        if let Some(m) = median_u64(&mut vals) {
            stats.culprit_medians.insert(k, m);
        }
    }

    stats
}

fn opt_delta(cur: Option<u64>, base: Option<u64>) -> Option<i64> {
    Some(cur? as i64 - base? as i64)
}

/// Детально сравнивает две загрузки: `current` против `baseline` (что изменилось в системе и скорости).
pub fn compare_boots(current: &BootRecord, baseline: &BootRecord) -> BootDiff {
    let mut diff = BootDiff {
        baseline_key: baseline.key.clone(),
        baseline_label: baseline.local_time_str(),
        current_key: current.key.clone(),
        current_label: current.local_time_str(),
        os_delta_ms: opt_delta(current.primary_os_ms(), baseline.primary_os_ms()),
        total_delta_ms: opt_delta(current.total_with_bios_ms(), baseline.total_with_bios_ms()),
        bios_delta_ms: opt_delta(
            current.phases.firmware_total_ms(),
            baseline.phases.firmware_total_ms(),
        ),
        kernel_delta_ms: opt_delta(
            current.phases.kernel_to_winlogon_ms,
            baseline.phases.kernel_to_winlogon_ms,
        ),
        winlogon_delta_ms: opt_delta(
            current.phases.winlogon_profile_ms,
            baseline.phases.winlogon_profile_ms,
        ),
        explorer_delta_ms: opt_delta(
            current.phases.explorer_shell_ms,
            baseline.phases.explorer_shell_ms,
        ),
        startup_apps_delta_ms: opt_delta(
            current.phases.startup_apps_ms,
            baseline.phases.startup_apps_ms,
        ),
        ..Default::default()
    };

    if current.os_version != baseline.os_version
        && let (Some(b), Some(c)) = (&baseline.os_version, &current.os_version)
    {
        diff.os_version_changed = Some((b.clone(), c.clone()));
    }

    if current.boot_type != baseline.boot_type {
        diff.boot_type_changed = Some((baseline.boot_type, current.boot_type));
    }

    // Сравнение виновников / процессов запуска
    let base_map: HashMap<String, &BottleneckItem> = baseline
        .bottlenecks
        .iter()
        .map(|b| (b.normalized_key(), b))
        .collect();
    let cur_map: HashMap<String, &BottleneckItem> = current
        .bottlenecks
        .iter()
        .map(|b| (b.normalized_key(), b))
        .collect();

    for (k, cur_item) in &cur_map {
        if let Some(base_item) = base_map.get(k) {
            let delta = cur_item.duration_ms as i64 - base_item.duration_ms as i64;
            if delta.abs() >= 250 {
                diff.culprit_changes.push(CulpritDelta {
                    name: cur_item.name.clone(),
                    category: cur_item.category,
                    kind: if delta > 0 {
                        CulpritChangeKind::Slower
                    } else {
                        CulpritChangeKind::Faster
                    },
                    baseline_ms: Some(base_item.duration_ms),
                    current_ms: Some(cur_item.duration_ms),
                    delta_ms: delta,
                });
            }
        } else {
            diff.culprit_changes.push(CulpritDelta {
                name: cur_item.name.clone(),
                category: cur_item.category,
                kind: CulpritChangeKind::Added,
                baseline_ms: None,
                current_ms: Some(cur_item.duration_ms),
                delta_ms: cur_item.duration_ms as i64,
            });
        }
    }

    for (k, base_item) in &base_map {
        if !cur_map.contains_key(k) {
            diff.culprit_changes.push(CulpritDelta {
                name: base_item.name.clone(),
                category: base_item.category,
                kind: CulpritChangeKind::Removed,
                baseline_ms: Some(base_item.duration_ms),
                current_ms: None,
                delta_ms: -(base_item.duration_ms as i64),
            });
        }
    }

    diff.culprit_changes
        .sort_by(|a, b| b.delta_ms.abs().cmp(&a.delta_ms.abs()));

    // Сравнение снимков автозагрузки (если у обеих записей есть снимок!)
    if !current.startup_inventory.is_empty() && !baseline.startup_inventory.is_empty() {
        let base_st: HashMap<String, &StartupEntry> = baseline
            .startup_inventory
            .iter()
            .map(|e| (e.identity_key(), e))
            .collect();
        let cur_st: HashMap<String, &StartupEntry> = current
            .startup_inventory
            .iter()
            .map(|e| (e.identity_key(), e))
            .collect();

        for (k, c) in &cur_st {
            match base_st.get(k) {
                None => diff.startup_added.push((*c).clone()),
                Some(b) if b.enabled != c.enabled => {
                    diff.startup_toggled.push(((*c).clone(), b.enabled));
                }
                _ => {}
            }
        }
        for (k, b) in &base_st {
            if !cur_st.contains_key(k) {
                diff.startup_removed.push((*b).clone());
            }
        }
    }

    // Сравнение ошибок служб SCM
    let base_svcs: HashSet<String> = baseline
        .service_issues
        .iter()
        .map(|s| format!("{} ({})", s.service_or_driver, s.event_id))
        .collect();
    let cur_svcs: HashSet<String> = current
        .service_issues
        .iter()
        .map(|s| format!("{} ({})", s.service_or_driver, s.event_id))
        .collect();

    for s in cur_svcs.difference(&base_svcs) {
        diff.new_service_issues.push(s.clone());
    }
    for s in base_svcs.difference(&cur_svcs) {
        diff.resolved_service_issues.push(s.clone());
    }
    diff.new_service_issues.sort();
    diff.resolved_service_issues.sort();

    diff
}

/// Строит агрегированный рейтинг всех процессов/служб/драйверов, тормозивших ПК за всю историю.
pub fn aggregate_culprits(records: &[BootRecord]) -> Vec<CulpritAggregate> {
    struct Acc {
        name: String,
        category: crate::models::BottleneckCategory,
        detail_path: Option<String>,
        samples: Vec<(chrono::DateTime<chrono::Utc>, u64, Severity)>,
    }

    let mut map: HashMap<String, Acc> = HashMap::new();
    for rec in records {
        for b in &rec.bottlenecks {
            let key = b.normalized_key();
            let entry = map.entry(key).or_insert_with(|| Acc {
                name: b.name.clone(),
                category: b.category,
                detail_path: b.detail_path.clone(),
                samples: Vec::new(),
            });
            if entry.detail_path.is_none() && b.detail_path.is_some() {
                entry.detail_path = b.detail_path.clone();
            }
            entry.samples.push((rec.boot_start_utc, b.duration_ms, b.severity));
        }
    }

    let mut result = Vec::with_capacity(map.len());
    for (_, mut acc) in map {
        acc.samples.sort_by_key(|(t, _, _)| *t);
        let occurrences = acc.samples.len();
        let critical_hits = acc
            .samples
            .iter()
            .filter(|(_, _, s)| *s == Severity::Critical)
            .count();
        let warning_hits = acc
            .samples
            .iter()
            .filter(|(_, _, s)| *s == Severity::Warning)
            .count();
        let max_severity = acc
            .samples
            .iter()
            .map(|(_, _, s)| *s)
            .max()
            .unwrap_or(Severity::Info);
        let total_ms: u64 = acc.samples.iter().map(|(_, d, _)| *d).sum();
        let avg_ms = total_ms / occurrences.max(1) as u64;
        let max_ms = acc.samples.iter().map(|(_, d, _)| *d).max().unwrap_or(0);
        let mut durs: Vec<u64> = acc.samples.iter().map(|(_, d, _)| *d).collect();
        let median_ms = median_u64(&mut durs).unwrap_or(avg_ms);
        let last_seen_utc = acc
            .samples
            .last()
            .map(|(t, _, _)| *t)
            .unwrap_or_else(chrono::Utc::now);

        let trend_ms = if occurrences >= 4 {
            let mid = occurrences / 2;
            let early_avg =
                (acc.samples[..mid].iter().map(|(_, d, _)| *d).sum::<u64>() / mid as u64) as i64;
            let late_avg = (acc.samples[mid..].iter().map(|(_, d, _)| *d).sum::<u64>()
                / (occurrences - mid) as u64) as i64;
            Some(late_avg - early_avg)
        } else {
            None
        };

        result.push(CulpritAggregate {
            name: acc.name,
            category: acc.category,
            detail_path: acc.detail_path,
            occurrences,
            critical_hits,
            warning_hits,
            avg_ms,
            median_ms,
            max_ms,
            total_ms,
            last_seen_utc,
            trend_ms,
            max_severity,
        });
    }

    // Сортируем по суммарному вкладу критичности и потерянного времени
    result.sort_by(|a, b| {
        b.max_severity
            .cmp(&a.max_severity)
            .then_with(|| b.total_ms.cmp(&a.total_ms))
            .then_with(|| b.avg_ms.cmp(&a.avg_ms))
    });
    result
}
