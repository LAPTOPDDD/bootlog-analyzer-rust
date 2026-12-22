use crate::eventlog::CollectedEventLogs;
use crate::models::{
    BootRecord, BootType, BottleneckCategory, BottleneckItem, DiagPerfSummary, PhaseBreakdown,
    ServiceIssue, Severity, TelemetryDepth,
};
use crate::xml::ParsedEvent;
use chrono::{DateTime, Duration, Utc};
use std::collections::{HashMap, HashSet};

/// Чистит команду Shell-Core (например `Type.exe"` или `"setup.exe" --args...`)
/// и возвращает `(короткое_имя, полная_команда_если_отличается)`.
fn parse_shell_command(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return ("unknown".to_owned(), None);
    }

    // Если строка начинается с кавычки в исходнике `"setup.exe" --flag`, после trim_matches('"')
    // она может стать `setup.exe" --flag`. Найдём токен исполняемого файла.
    let raw_t = raw.trim();
    let (exe_token, full_clean) = if let Some(rest) = raw_t.strip_prefix('"') {
        if let Some(end_q) = rest.find('"') {
            let exe = rest[..end_q].trim();
            let clean = raw_t.trim_matches('"').replace("\" ", " ").trim().to_owned();
            (exe.to_owned(), clean)
        } else {
            let clean = rest.trim_matches('"').trim().to_owned();
            let first = clean.split_whitespace().next().unwrap_or(&clean).to_owned();
            (first, clean)
        }
    } else {
        // Иногда в Windows приходит `Type.exe"` (без открывающей кавычки!) или `setup.exe" --arg`
        let normalized = raw_t.replace('"', "");
        let first = normalized
            .split_whitespace()
            .next()
            .unwrap_or(&normalized)
            .to_owned();
        (first, normalized.trim().to_owned())
    };

    let short = exe_token
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&exe_token)
        .trim_matches('"')
        .to_owned();

    let detail = if full_clean.eq_ignore_ascii_case(&short) {
        None
    } else {
        Some(full_clean)
    };

    (if short.is_empty() { trimmed.to_owned() } else { short }, detail)
}

fn diff_ms(from: DateTime<Utc>, to: DateTime<Utc>) -> Option<u64> {
    let ms = (to - from).num_milliseconds();
    if ms >= 0 { Some(ms as u64) } else { None }
}

fn classify_startup_severity(duration_ms: u64) -> (Severity, String) {
    if duration_ms >= 4_000 {
        (
            Severity::Critical,
            format!(
                "Задержал запуск рабочего стола на {:.2} с (порог ≥ 4.0 с)",
                duration_ms as f64 / 1000.0
            ),
        )
    } else if duration_ms >= 1_200 {
        (
            Severity::Warning,
            format!(
                "Заметная задержка автозагрузки ({:.2} с)",
                duration_ms as f64 / 1000.0
            ),
        )
    } else {
        (Severity::Info, "Быстрый штатный запуск".to_owned())
    }
}

fn classify_winlogon_severity(subscriber: &str, duration_ms: u64) -> (Severity, String) {
    if duration_ms >= 4_000 {
        (
            Severity::Critical,
            format!(
                "Подписчик Winlogon <{subscriber}> тормозил вход {:.2} с",
                duration_ms as f64 / 1000.0
            ),
        )
    } else if duration_ms >= 1_500 {
        (
            Severity::Warning,
            format!(
                "Долгая обработка Winlogon <{subscriber}> ({:.2} с)",
                duration_ms as f64 / 1000.0
            ),
        )
    } else {
        (
            Severity::Info,
            format!("Штатная обработка Winlogon <{subscriber}>"),
        )
    }
}

fn explain_win32_error_code(raw: &str) -> String {
    let trimmed = raw.trim();
    let code_str = trimmed.strip_prefix("%%").unwrap_or(trimmed);
    match code_str {
        "2" => "файл не найден (%%2)".to_owned(),
        "3" => "путь не найден (%%3)".to_owned(),
        "5" => "отказано в доступе (%%5)".to_owned(),
        "50" => "запрос не поддерживается (%%50)".to_owned(),
        "87" => "неверный параметр (%%87)".to_owned(),
        "1053" => "служба не ответила своевременно (%%1053)".to_owned(),
        "1058" => "служба отключена (%%1058)".to_owned(),
        "1068" => "не запущена дочерняя/зависимая служба (%%1068)".to_owned(),
        "1075" => "служба-зависимость не существует (%%1075)".to_owned(),
        "1114" => "сбой инициализации DLL (%%1114)".to_owned(),
        "" => "неизвестная ошибка".to_owned(),
        _ => format!("код {trimmed}"),
    }
}

fn format_scm_issue(ev: &ParsedEvent, boot_start: DateTime<Utc>) -> Option<ServiceIssue> {
    let p1 = ev.data("param1").unwrap_or("").trim();
    let p2 = ev.data("param2").unwrap_or("").trim();
    let offset_from_boot_ms = diff_ms(boot_start, ev.time_created);

    match ev.event_id {
        7009 => {
            let timeout = p1.parse::<u64>().ok();
            let svc = if p2.is_empty() { "Неизвестная служба" } else { p2 };
            Some(ServiceIssue {
                event_id: 7009,
                time_utc: ev.time_created,
                offset_from_boot_ms,
                service_or_driver: svc.to_owned(),
                summary: format!(
                    "Таймаут ожидания службы «{svc}» ({} мс) — прямое торможение загрузки!",
                    timeout.unwrap_or(30_000)
                ),
                timeout_ms: Some(timeout.unwrap_or(30_000)),
                severity: Severity::Critical,
            })
        }
        7011 => {
            let timeout = p1.parse::<u64>().ok();
            let svc = if p2.is_empty() { "Неизвестная служба" } else { p2 };
            Some(ServiceIssue {
                event_id: 7011,
                time_utc: ev.time_created,
                offset_from_boot_ms,
                service_or_driver: svc.to_owned(),
                summary: format!(
                    "Таймаут ответа транзакции службы «{svc}» ({} мс)",
                    timeout.unwrap_or(30_000)
                ),
                timeout_ms: Some(timeout.unwrap_or(30_000)),
                severity: Severity::Critical,
            })
        }
        7022 => {
            let svc = if p1.is_empty() { "Неизвестная служба" } else { p1 };
            Some(ServiceIssue {
                event_id: 7022,
                time_utc: ev.time_created,
                offset_from_boot_ms,
                service_or_driver: svc.to_owned(),
                summary: format!("Служба «{svc}» зависла при запуске"),
                timeout_ms: Some(30_000),
                severity: Severity::Critical,
            })
        }
        7000 => {
            let svc = if p1.is_empty() { "Неизвестная служба" } else { p1 };
            Some(ServiceIssue {
                event_id: 7000,
                time_utc: ev.time_created,
                offset_from_boot_ms,
                service_or_driver: svc.to_owned(),
                summary: format!(
                    "Сбой запуска службы «{svc}»: {}",
                    explain_win32_error_code(p2)
                ),
                timeout_ms: None,
                severity: Severity::Warning,
            })
        }
        7001 => {
            let svc = if p1.is_empty() { "Неизвестная служба" } else { p1 };
            Some(ServiceIssue {
                event_id: 7001,
                time_utc: ev.time_created,
                offset_from_boot_ms,
                service_or_driver: svc.to_owned(),
                summary: format!("Служба «{svc}» не стартовала из-за зависимости от «{p2}»"),
                timeout_ms: None,
                severity: Severity::Warning,
            })
        }
        7023 | 7024 => {
            let svc = if p1.is_empty() { "Неизвестная служба" } else { p1 };
            Some(ServiceIssue {
                event_id: ev.event_id,
                time_utc: ev.time_created,
                offset_from_boot_ms,
                service_or_driver: svc.to_owned(),
                summary: format!(
                    "Служба «{svc}» завершилась с ошибкой: {}",
                    explain_win32_error_code(p2)
                ),
                timeout_ms: None,
                severity: Severity::Warning,
            })
        }
        7026 => {
            let drivers: Vec<&str> = p1
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            let list = if drivers.is_empty() {
                "не указаны".to_owned()
            } else {
                drivers.join(", ")
            };
            Some(ServiceIssue {
                event_id: 7026,
                time_utc: ev.time_created,
                offset_from_boot_ms,
                service_or_driver: list.clone(),
                summary: format!("Не загрузились драйверы запуска системы: {list}"),
                timeout_ms: None,
                severity: Severity::Warning,
            })
        }
        7031 | 7034 => {
            let svc = if p1.is_empty() { "Неизвестная служба" } else { p1 };
            Some(ServiceIssue {
                event_id: ev.event_id,
                time_utc: ev.time_created,
                offset_from_boot_ms,
                service_or_driver: svc.to_owned(),
                summary: format!("Аварийное завершение службы «{svc}» во время старта"),
                timeout_ms: None,
                severity: Severity::Warning,
            })
        }
        _ => None,
    }
}

/// Реконструирует список `BootRecord` (отсортированных от новых к старым) из собранных журналов Windows.
pub fn reconstruct_boot_records(logs: &CollectedEventLogs) -> Vec<BootRecord> {
    // 1. Берём все старты ядра (Kernel-General 12) в хронологическом порядке (от старых к новым)
    let mut starts: Vec<&ParsedEvent> = logs.kernel_starts.iter().collect();
    starts.sort_by_key(|e| e.data_datetime("StartTime").unwrap_or(e.time_created));

    // Убираем возможные дубликаты в пределах 15 секунд
    let mut unique_starts: Vec<(&ParsedEvent, DateTime<Utc>)> = Vec::new();
    for ev in starts {
        let t = ev.data_datetime("StartTime").unwrap_or(ev.time_created);
        if let Some((_, prev_t)) = unique_starts.last()
            && (t - *prev_t).num_seconds().abs() < 15
        {
            continue;
        }
        unique_starts.push((ev, t));
    }

    // Отсортируем вспомогательные массивы по времени (возрастание) для быстрого сканирования
    let mut winlogon_sorted: Vec<&ParsedEvent> = logs.winlogon_events.iter().collect();
    winlogon_sorted.sort_by_key(|e| (e.time_created, e.record_id));

    let mut shell_sorted: Vec<&ParsedEvent> = logs.shell_core_events.iter().collect();
    shell_sorted.sort_by_key(|e| (e.time_created, e.record_id));

    let mut shell_tasks_sorted: Vec<&ParsedEvent> = logs.shell_logon_tasks.iter().collect();
    shell_tasks_sorted.sort_by_key(|e| (e.time_created, e.record_id));

    let mut scm_sorted: Vec<&ParsedEvent> = logs.scm_issues.iter().collect();
    scm_sorted.sort_by_key(|e| (e.time_created, e.record_id));

    let mut records: Vec<BootRecord> = Vec::with_capacity(unique_starts.len());
    let now = Utc::now();

    for (idx, (kg_ev, boot_start)) in unique_starts.iter().enumerate() {
        let next_boot_start = unique_starts
            .get(idx + 1)
            .map(|(_, t)| *t)
            .unwrap_or_else(|| *boot_start + Duration::hours(24));

        // Версия Windows из Kernel-General 12
        let os_version = match (
            kg_ev.data("MajorVersion"),
            kg_ev.data("MinorVersion"),
            kg_ev.data("BuildVersion"),
            kg_ev.data("QfeVersion"),
        ) {
            (Some(maj), Some(min), Some(bld), Some(qfe)) => {
                Some(format!("{maj}.{min}.{bld}.{qfe}"))
            }
            (Some(maj), Some(min), Some(bld), None) => Some(format!("{maj}.{min}.{bld}")),
            _ => None,
        };

        // 2. Kernel-Boot метаданные в окне [boot_start - 5s .. boot_start + 30s]
        let meta_lo = *boot_start - Duration::seconds(5);
        let meta_hi = (*boot_start + Duration::seconds(30)).min(next_boot_start);

        let mut boot_id: Option<u32> = None;
        let mut last_shutdown_clean: Option<bool> = None;
        let mut boot_type = BootType::ColdBoot;
        let mut phases = PhaseBreakdown::default();

        for ev in &logs.kernel_boot_meta {
            if ev.time_created < meta_lo || ev.time_created > meta_hi {
                continue;
            }
            match ev.event_id {
                20 => {
                    if boot_id.is_none() {
                        boot_id = ev.data_u32("LastBootId");
                    }
                    if last_shutdown_clean.is_none() {
                        last_shutdown_clean = ev.data_bool("LastShutdownGood");
                    }
                }
                27 => {
                    if let Some(raw) = ev.data_u32("BootType") {
                        boot_type = BootType::from_raw(raw);
                    }
                }
                30 => {
                    let load_os = ev.data_u64("LoadOSImageStart");
                    let exit_bs = ev
                        .data_u64("ExitBootServicesExit")
                        .or_else(|| ev.data_u64("ExitBootServicesEntry"));
                    if let Some(bios) = load_os {
                        phases.bios_firmware_ms = Some(bios);
                        if let Some(total_fw) = exit_bs {
                            phases.bootloader_ms = Some(total_fw.saturating_sub(bios));
                        }
                    } else if let Some(total_fw) = exit_bs {
                        phases.bios_firmware_ms = Some(total_fw);
                    }
                }
                32 => {
                    let wait = ev
                        .data_u64("BitlockerUserInputTime")
                        .or_else(|| ev.data_u64("BootMenuUserInputTime"));
                    if let Some(w) = wait {
                        phases.boot_menu_wait_ms = Some(w);
                    }
                }
                _ => {}
            }
        }

        // Проверка аварийного выключения перед этой загрузкой (Kernel-Power 41 / EventLog 6008)
        let unexp_hi = (*boot_start + Duration::seconds(90)).min(next_boot_start);
        let unexpected_shutdown_before = logs
            .unexpected_shutdowns
            .iter()
            .any(|e| e.time_created >= meta_lo && e.time_created <= unexp_hi)
            || last_shutdown_clean == Some(false);

        // 3. Ошибки и таймауты служб SCM в первые 3 минуты после старта
        let scm_hi = (*boot_start + Duration::seconds(180)).min(next_boot_start);
        let mut service_issues = Vec::new();
        let mut bottlenecks = Vec::new();
        let mut seen_scm_keys: HashSet<(u32, String)> = HashSet::new();

        for ev in &scm_sorted {
            if ev.time_created < *boot_start {
                continue;
            }
            if ev.time_created > scm_hi {
                break;
            }
            if let Some(issue) = format_scm_issue(ev, *boot_start) {
                let dedup_key = (issue.event_id, issue.service_or_driver.to_ascii_lowercase());
                if seen_scm_keys.insert(dedup_key) {
                    // Таймауты служб (7009, 7011, 7022) добавляем также в список главных виновников!
                    if let Some(t_ms) = issue.timeout_ms {
                        bottlenecks.push(BottleneckItem {
                            name: issue.service_or_driver.clone(),
                            detail_path: None,
                            category: BottleneckCategory::ServiceTimeoutOrError,
                            duration_ms: t_ms,
                            degradation_ms: Some(t_ms),
                            offset_from_boot_ms: issue.offset_from_boot_ms,
                            pid: None,
                            source: format!("SCM {}", issue.event_id),
                            severity: Severity::Critical,
                            reason: issue.summary.clone(),
                        });
                    }
                    service_issues.push(issue);
                }
            }
        }

        // 4. Winlogon/Operational — первая волна загрузки (разрешаем до 15 мин на ожидание пароля)
        let wl_hi = (*boot_start + Duration::minutes(15)).min(next_boot_start);
        let mut first_create_session: Option<DateTime<Utc>> = None;
        let mut auth_start: Option<DateTime<Utc>> = None;
        let mut auth_stop: Option<DateTime<Utc>> = None;
        let mut first_logon_start: Option<DateTime<Utc>> = None;
        let mut last_startshell_end: Option<DateTime<Utc>> = None;
        let mut postshell_time: Option<DateTime<Utc>> = None;

        // Храним незавершённые 811 -> ждём 812 по ключу (event_code, subscriber_name)
        let mut open_subscribers: HashMap<(String, String), DateTime<Utc>> = HashMap::new();
        let mut subscriber_totals: HashMap<String, (u64, Option<u64>)> = HashMap::new();
        let mut saw_logon_wave = false;
        let mut logon_wave_cutoff: Option<DateTime<Utc>> = None;

        for ev in &winlogon_sorted {
            if ev.time_created < *boot_start {
                continue;
            }
            if ev.time_created > wl_hi {
                break;
            }
            if let Some(cut) = logon_wave_cutoff
                && ev.time_created > cut
            {
                break;
            }

            match ev.event_id {
                1 => {
                    if auth_start.is_none() && !saw_logon_wave {
                        auth_start = Some(ev.time_created);
                    }
                }
                2 => {
                    if auth_stop.is_none() && !saw_logon_wave {
                        auth_stop = Some(ev.time_created);
                        // Даём максимум 120 секунд после аутентификации на завершение Logon/StartShell/PostShell
                        logon_wave_cutoff = Some(ev.time_created + Duration::seconds(120));
                    }
                }
                811 | 812 => {
                    let ev_code = ev.data("Event").unwrap_or("").trim().to_owned();
                    let sub = ev.data("SubscriberName").unwrap_or("Unknown").trim().to_owned();

                    // Event 0 = CreateSession (система готова к показу экрана входа)
                    if ev_code == "0" && first_create_session.is_none() {
                        first_create_session = Some(ev.time_created);
                    }

                    // Event 2 = Logon, 12 = StartShell, 14 = PostShell
                    if ev_code == "2" {
                        if first_logon_start.is_none() {
                            first_logon_start = Some(ev.time_created);
                            saw_logon_wave = true;
                            if logon_wave_cutoff.is_none() {
                                logon_wave_cutoff = Some(ev.time_created + Duration::seconds(120));
                            }
                        }
                    }

                    if ev.event_id == 811 {
                        open_subscribers.insert((ev_code.clone(), sub.clone()), ev.time_created);
                    } else if ev.event_id == 812 {
                        if let Some(start_t) = open_subscribers.remove(&(ev_code.clone(), sub.clone()))
                            && let Some(dur) = diff_ms(start_t, ev.time_created)
                        {
                            // Учитываем только события входной волны (0, 2, 12, 14)
                            if matches!(ev_code.as_str(), "0" | "2" | "12" | "14") {
                                let entry = subscriber_totals
                                    .entry(sub.clone())
                                    .or_insert((0, diff_ms(*boot_start, start_t)));
                                entry.0 = entry.0.saturating_add(dur);
                            }
                        }
                        if ev_code == "12" {
                            last_startshell_end = Some(ev.time_created);
                        } else if ev_code == "14" && postshell_time.is_none() {
                            postshell_time = Some(ev.time_created);
                            // PostShell завершил первую волну — дальше могут идти только разблокировки экрана
                            logon_wave_cutoff = Some(ev.time_created + Duration::seconds(3));
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(cs) = first_create_session {
            phases.kernel_to_winlogon_ms = diff_ms(*boot_start, cs);
        } else if let Some(ls) = first_logon_start {
            phases.kernel_to_winlogon_ms = diff_ms(*boot_start, ls);
        }

        // Отделяем человеческое ожидание ввода пароля/PIN от чистого времени загрузки ОС
        let logon_begin = auth_stop.or(first_logon_start);
        if let (Some(cs), Some(lb)) = (first_create_session, logon_begin) {
            if let Some(wait) = diff_ms(cs, lb) {
                // Если автологин (<1.5 с), всё равно честно фиксируем как auth_wait
                phases.user_auth_wait_ms = Some(wait);
            }
        } else if let (Some(a0), Some(a1)) = (auth_start, auth_stop) {
            phases.user_auth_wait_ms = diff_ms(a0, a1);
        }

        if let (Some(lb), Some(ss_end)) = (logon_begin, last_startshell_end) {
            phases.winlogon_profile_ms = diff_ms(lb, ss_end);
        }

        // Добавляем заметных подписчиков Winlogon (>= 400 мс) в список виновников
        for (sub_name, (dur_ms, offset_ms)) in &subscriber_totals {
            if *dur_ms >= 400 {
                let (sev, reason) = classify_winlogon_severity(sub_name, *dur_ms);
                bottlenecks.push(BottleneckItem {
                    name: format!("Winlogon: {sub_name}"),
                    detail_path: None,
                    category: BottleneckCategory::WinlogonSubscriber,
                    duration_ms: *dur_ms,
                    degradation_ms: None,
                    offset_from_boot_ms: *offset_ms,
                    pid: None,
                    source: "Winlogon 811/812".to_owned(),
                    severity: sev,
                    reason,
                });
            }
        }

        // 5. Shell-Core/Operational: Explorer + автозагрузка Run (9707->9708) и UWP (62408->62409)
        let shell_lo = last_startshell_end.or(first_logon_start).unwrap_or(*boot_start);
        let shell_hi = (shell_lo + Duration::seconds(210)).min(next_boot_start);

        let mut first_run_enum: Option<DateTime<Utc>> = None;
        let mut first_startup_cmd: Option<DateTime<Utc>> = None;
        let mut last_startup_cmd_end: Option<DateTime<Utc>> = None;
        let mut app_resolver_ready: Option<DateTime<Utc>> = None;

        let mut open_run_cmds: HashMap<String, DateTime<Utc>> = HashMap::new();
        let mut open_uwp_cmds: HashMap<String, DateTime<Utc>> = HashMap::new();
        let mut startup_sum_ms: u64 = 0;
        let mut saw_shell_events = false;

        for ev in &shell_sorted {
            if ev.time_created < shell_lo {
                continue;
            }
            if ev.time_created > shell_hi {
                break;
            }
            // Если после завершения автозагрузки уже прошло >45 сек, не цепляем более поздние события AppResolver
            if let Some(last_end) = last_startup_cmd_end
                && (ev.time_created - last_end).num_seconds() > 45
            {
                break;
            }

            match ev.event_id {
                28018 | 28019 => {
                    if app_resolver_ready.is_none() {
                        app_resolver_ready = Some(ev.time_created);
                        saw_shell_events = true;
                    }
                }
                9705 => {
                    if first_run_enum.is_none() {
                        first_run_enum = Some(ev.time_created);
                        saw_shell_events = true;
                    }
                }
                9707 => {
                    let raw_cmd = ev.data("Command").unwrap_or("").trim().to_owned();
                    if !raw_cmd.is_empty() {
                        if first_startup_cmd.is_none() {
                            first_startup_cmd = Some(ev.time_created);
                        }
                        open_run_cmds.insert(raw_cmd, ev.time_created);
                        saw_shell_events = true;
                    }
                }
                9708 => {
                    let raw_cmd = ev.data("Command").unwrap_or("").trim().to_owned();
                    let pid = ev.data_u32("PID");
                    if let Some(start_t) = open_run_cmds.remove(&raw_cmd)
                        && let Some(dur) = diff_ms(start_t, ev.time_created)
                    {
                        last_startup_cmd_end = Some(ev.time_created);
                        startup_sum_ms = startup_sum_ms.saturating_add(dur);
                        let (name, detail_path) = parse_shell_command(&raw_cmd);
                        let (severity, reason) = classify_startup_severity(dur);
                        bottlenecks.push(BottleneckItem {
                            name,
                            detail_path,
                            category: BottleneckCategory::StartupApp,
                            duration_ms: dur,
                            degradation_ms: None,
                            offset_from_boot_ms: diff_ms(*boot_start, start_t),
                            pid,
                            source: "Shell-Core 9707/9708".to_owned(),
                            severity,
                            reason,
                        });
                    }
                }
                62408 => {
                    let raw_cmd = ev.data("Command").unwrap_or("").trim().to_owned();
                    if !raw_cmd.is_empty() {
                        if first_startup_cmd.is_none() {
                            first_startup_cmd = Some(ev.time_created);
                        }
                        open_uwp_cmds.insert(raw_cmd, ev.time_created);
                        saw_shell_events = true;
                    }
                }
                62409 => {
                    let raw_cmd = ev.data("Command").unwrap_or("").trim().to_owned();
                    let pid = ev.data_u32("PID");
                    if let Some(start_t) = open_uwp_cmds.remove(&raw_cmd)
                        && let Some(dur) = diff_ms(start_t, ev.time_created)
                    {
                        last_startup_cmd_end = Some(ev.time_created);
                        startup_sum_ms = startup_sum_ms.saturating_add(dur);
                        let (name, detail_path) = parse_shell_command(&raw_cmd);
                        let (severity, reason) = classify_startup_severity(dur);
                        bottlenecks.push(BottleneckItem {
                            name,
                            detail_path,
                            category: BottleneckCategory::UwpStartupApp,
                            duration_ms: dur,
                            degradation_ms: None,
                            offset_from_boot_ms: diff_ms(*boot_start, start_t),
                            pid,
                            source: "Shell-Core 62408/62409".to_owned(),
                            severity,
                            reason,
                        });
                    }
                }
                _ => {}
            }
        }

        // 5b. Shell-Core 62170/62171: задачи инициализации рабочего стола (исключаем агрегаторы-обёртки)
        const SHELL_TASK_CONTAINERS: &[&str] = &[
            "AllLogonTasks",
            "PreRoamingTasks",
            "PreShellTasks",
            "ShellInitTasks",
            "PreStartTasks",
            "PostStartTasks",
        ];
        let mut open_shell_tasks: HashMap<String, DateTime<Utc>> = HashMap::new();
        let mut slow_shell_tasks: HashMap<String, (u64, Option<u64>)> = HashMap::new();
        let task_hi = (shell_lo + Duration::seconds(90)).min(next_boot_start);
        for ev in &shell_tasks_sorted {
            if ev.time_created < shell_lo {
                continue;
            }
            if ev.time_created > task_hi {
                break;
            }
            let Some(tname) = ev.data("TaskName").map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            if SHELL_TASK_CONTAINERS
                .iter()
                .any(|c| c.eq_ignore_ascii_case(tname))
            {
                continue;
            }
            if ev.event_id == 62170 {
                open_shell_tasks.insert(tname.to_owned(), ev.time_created);
            } else if ev.event_id == 62171
                && let Some(start_t) = open_shell_tasks.remove(tname)
                && let Some(dur) = diff_ms(start_t, ev.time_created)
                && dur >= 1_500
            {
                let entry = slow_shell_tasks
                    .entry(tname.to_owned())
                    .or_insert((0, diff_ms(*boot_start, start_t)));
                if dur > entry.0 {
                    entry.0 = dur;
                }
            }
        }
        for (tname, (dur, off)) in slow_shell_tasks {
            let sev = if dur >= 5_000 {
                Severity::Critical
            } else {
                Severity::Warning
            };
            bottlenecks.push(BottleneckItem {
                name: format!("Shell: {tname}"),
                detail_path: None,
                category: BottleneckCategory::OsSubsystem,
                duration_ms: dur,
                degradation_ms: None,
                offset_from_boot_ms: off,
                pid: None,
                source: "Shell-Core 62170/62171".to_owned(),
                severity: sev,
                reason: format!(
                    "Задача инициализации рабочего стола «{tname}» заняла {:.2} с",
                    dur as f64 / 1000.0
                ),
            });
        }

        // Вычисляем фазу инициализации Explorer / Shell (до готовности рабочего стола PostShell / AppResolver)
        // и отдельно отложенную паузу перед очередью Run (post_shell_delay_ms)
        let shell_anchor = last_startshell_end.or(first_logon_start);
        let run_start = first_run_enum.or(first_startup_cmd);
        let desktop_ready = postshell_time.or(app_resolver_ready);

        if let Some(a) = shell_anchor {
            match (desktop_ready, run_start) {
                (Some(dr), Some(rs)) => {
                    if rs <= dr {
                        // RunOnce стартовал до PostShell (например, очистка EdgeWebView)
                        phases.explorer_shell_ms = diff_ms(a, rs);
                    } else {
                        phases.explorer_shell_ms = diff_ms(a, dr);
                        phases.post_shell_delay_ms = diff_ms(dr, rs);
                    }
                }
                (Some(dr), None) => {
                    // Только если реально видели события Shell-Core, иначе это WinlogonOnly
                    if saw_shell_events {
                        phases.explorer_shell_ms = diff_ms(a, dr);
                    }
                }
                (None, Some(rs)) => {
                    phases.explorer_shell_ms = diff_ms(a, rs);
                }
                (None, None) => {}
            }
        }

        // Фаза автозагрузки (стеночное время от первой до последней команды, либо сумма)
        if let (Some(s0), Some(s1)) = (first_startup_cmd.or(first_run_enum), last_startup_cmd_end) {
            if let Some(wall) = diff_ms(s0, s1) {
                phases.startup_apps_ms = Some(wall.max(startup_sum_ms));
            }
        } else if startup_sum_ms > 0 {
            phases.startup_apps_ms = Some(startup_sum_ms);
        }

        let telemetry_depth = if saw_shell_events
            && (phases.startup_apps_ms.is_some() || phases.explorer_shell_ms.is_some())
        {
            TelemetryDepth::Detailed
        } else if phases.kernel_to_winlogon_ms.is_some() || phases.winlogon_profile_ms.is_some() {
            TelemetryDepth::WinlogonOnly
        } else {
            TelemetryDepth::BasicSystemOnly
        };

        let key = if let Some(id) = boot_id {
            format!("boot-{id}")
        } else {
            format!("ts-{}", boot_start.timestamp())
        };

        records.push(BootRecord {
            key,
            boot_id,
            boot_start_utc: *boot_start,
            last_updated_utc: now,
            boot_type,
            os_version,
            last_shutdown_clean,
            unexpected_shutdown_before,
            telemetry_depth,
            phases,
            bottlenecks,
            service_issues,
            startup_inventory: Vec::new(),
            processes: Vec::new(),
            note: String::new(),
        });
    }

    // 6. Привязываем Microsoft-Windows-Diagnostics-Performance/Operational (EventID 100..115), если доступны
    attach_diag_perf_events(&mut records, &logs.diag_perf_events);

    // Сортируем виновников внутри каждой загрузки (критичные и самые долгие сверху)
    for rec in &mut records {
        sort_bottlenecks(&mut rec.bottlenecks);
    }

    // Отдаём от самых новых к старым
    records.sort_by(|a, b| b.boot_start_utc.cmp(&a.boot_start_utc));
    records
}

fn attach_diag_perf_events(records: &mut Vec<BootRecord>, diag_events: &[ParsedEvent]) {
    if diag_events.is_empty() {
        return;
    }

    // Сначала EventID 100 (сводка загрузки)
    for ev in diag_events.iter().filter(|e| e.event_id == 100) {
        let Some(boot_time) = ev.data_u64("BootTime") else {
            continue;
        };
        let main_path = ev.data_u64("MainPathBootTime").unwrap_or(0);
        let post_boot = ev
            .data_u64("BootPostBootTime")
            .unwrap_or_else(|| boot_time.saturating_sub(main_path));
        let summary = DiagPerfSummary {
            boot_time_ms: boot_time,
            main_path_ms: main_path,
            post_boot_ms: post_boot,
            kernel_init_ms: ev.data_u64("BootKernelInitTime"),
            driver_init_ms: ev.data_u64("BootDriverInitTime"),
            devices_init_ms: ev.data_u64("BootDevicesInitTime"),
            prefetch_init_ms: ev.data_u64("BootPrefetchInitTime"),
            smss_init_ms: ev.data_u64("BootSmssInitTime"),
            critical_services_ms: ev.data_u64("BootCriticalServicesInitTime"),
            user_profile_ms: ev.data_u64("BootUserProfileProcessingTime"),
            machine_profile_ms: ev.data_u64("BootMachineProfileProcessingTime"),
            explorer_init_ms: ev.data_u64("BootExplorerInitTime"),
            num_startup_apps: ev.data_u32("BootNumStartupApps"),
            is_degraded: ev.data_bool("BootIsDegraded").unwrap_or(false),
        };

        let event_boot_start = ev.data_datetime("BootStartTime").unwrap_or(ev.time_created);

        if let Some(rec) = find_matching_record_mut(records, event_boot_start, ev.time_created) {
            rec.phases.diag_perf = Some(summary);
            rec.telemetry_depth = TelemetryDepth::Full;
        } else {
            // Загрузка уже вымылась из System, но сохранилась в Diagnostics-Performance!
            let now = Utc::now();
            records.push(BootRecord {
                key: format!("ts-{}", event_boot_start.timestamp()),
                boot_id: None,
                boot_start_utc: event_boot_start,
                last_updated_utc: now,
                boot_type: BootType::Unknown(0),
                os_version: None,
                last_shutdown_clean: None,
                unexpected_shutdown_before: false,
                telemetry_depth: TelemetryDepth::Full,
                phases: PhaseBreakdown {
                    diag_perf: Some(summary),
                    ..Default::default()
                },
                bottlenecks: Vec::new(),
                service_issues: Vec::new(),
                startup_inventory: Vec::new(),
                processes: Vec::new(),
                note: String::new(),
            });
        }
    }

    // Затем EventID 101..115 (официальные виновники деградации загрузки!)
    for ev in diag_events
        .iter()
        .filter(|e| (101..=115).contains(&e.event_id))
    {
        let event_boot_start = ev
            .data_datetime("BootStartTime")
            .or_else(|| ev.data_datetime("IncidentTime"))
            .unwrap_or(ev.time_created);

        let Some(rec) = find_matching_record_mut(records, event_boot_start, ev.time_created) else {
            continue;
        };

        let raw_name = ev
            .data("FriendlyName")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| ev.data("Name").filter(|s| !s.trim().is_empty()))
            .or_else(|| ev.data("FileName").filter(|s| !s.trim().is_empty()))
            .unwrap_or("Системный компонент")
            .trim()
            .to_owned();
        let file_path = ev
            .data("FilePath")
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_owned());
        let total_ms = ev.data_u64("TotalTime").unwrap_or(0);
        let degradation_ms = ev.data_u64("DegradationTime");
        let dur_ms = total_ms.max(degradation_ms.unwrap_or(0));
        if dur_ms == 0 {
            continue;
        }

        let category = match ev.event_id {
            101 => BottleneckCategory::StartupApp,
            102 | 109 => BottleneckCategory::Driver,
            103 => BottleneckCategory::Service,
            106 => BottleneckCategory::BackgroundOptimization,
            _ => BottleneckCategory::OsSubsystem,
        };

        let deg = degradation_ms.unwrap_or(dur_ms);
        let severity = if deg >= 2_000 || dur_ms >= 5_000 {
            Severity::Critical
        } else if deg >= 500 || dur_ms >= 1_500 {
            Severity::Warning
        } else {
            Severity::Info
        };

        let reason = match degradation_ms {
            Some(d) if d > 0 => format!(
                "Windows Diagnostics-Performance (Event {}): деградация +{:.2} с (всего {:.2} с)",
                ev.event_id,
                d as f64 / 1000.0,
                dur_ms as f64 / 1000.0
            ),
            _ => format!(
                "Windows Diagnostics-Performance (Event {}): задержка {:.2} с",
                ev.event_id,
                dur_ms as f64 / 1000.0
            ),
        };

        // Если этот же exe уже зафиксирован через Shell-Core, обогатим его данными DiagPerf вместо дублирования!
        let short_cmp = raw_name
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&raw_name)
            .to_ascii_lowercase();
        if let Some(existing) = rec.bottlenecks.iter_mut().find(|b| {
            b.name.to_ascii_lowercase() == short_cmp
                || file_path
                    .as_ref()
                    .map(|fp| {
                        fp.rsplit(['\\', '/'])
                            .next()
                            .unwrap_or(fp)
                            .eq_ignore_ascii_case(&b.name)
                    })
                    .unwrap_or(false)
        }) {
            if let Some(d) = degradation_ms {
                existing.degradation_ms = Some(existing.degradation_ms.map_or(d, |old| old.max(d)));
            }
            if existing.detail_path.is_none() {
                existing.detail_path = file_path;
            }
            if severity > existing.severity {
                existing.severity = severity;
            }
            if dur_ms > existing.duration_ms {
                existing.duration_ms = dur_ms;
            }
            if !existing.source.contains("DiagPerf") {
                existing.source = format!("{} + DiagPerf {}", existing.source, ev.event_id);
            }
            existing.reason = reason;
        } else {
            rec.bottlenecks.push(BottleneckItem {
                name: raw_name,
                detail_path: file_path,
                category,
                duration_ms: dur_ms,
                degradation_ms,
                offset_from_boot_ms: diff_ms(rec.boot_start_utc, ev.time_created),
                pid: None,
                source: format!("DiagPerf {}", ev.event_id),
                severity,
                reason,
            });
        }
        if rec.telemetry_depth < TelemetryDepth::Full {
            rec.telemetry_depth = TelemetryDepth::Full;
        }
    }
}

fn find_matching_record_mut<'a>(
    records: &'a mut [BootRecord],
    boot_start_hint: DateTime<Utc>,
    event_time: DateTime<Utc>,
) -> Option<&'a mut BootRecord> {
    // 1. Точное совпадение по BootStartTime (±30 секунд)
    let mut best_idx: Option<(usize, i64)> = None;
    for (i, rec) in records.iter().enumerate() {
        let diff = (rec.boot_start_utc - boot_start_hint).num_seconds().abs();
        if diff <= 30 && best_idx.map_or(true, |(_, d)| diff < d) {
            best_idx = Some((i, diff));
        }
    }
    if let Some((i, _)) = best_idx {
        return records.get_mut(i);
    }

    // 2. Fallback: событие произошло в пределах 10 минут после старта загрузки
    for (i, rec) in records.iter().enumerate() {
        let dt = (event_time - rec.boot_start_utc).num_seconds();
        if (0..=600).contains(&dt) && best_idx.map_or(true, |(_, d)| dt < d) {
            best_idx = Some((i, dt));
        }
    }
    best_idx.and_then(|(i, _)| records.get_mut(i))
}

pub fn sort_bottlenecks(items: &mut [BottleneckItem]) {
    items.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                b.degradation_ms
                    .unwrap_or(b.duration_ms)
                    .cmp(&a.degradation_ms.unwrap_or(a.duration_ms))
            })
            .then_with(|| b.duration_ms.cmp(&a.duration_ms))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_shell_core_command_names() {
        let (n1, d1) = parse_shell_command(r#"MyApp.exe""#);
        assert_eq!(n1, "MyApp.exe");
        assert_eq!(d1, None);

        let (n2, d2) = parse_shell_command(
            r#""setup.exe" --delete-old-versions --msedgewebview --on-logon --system-level""#,
        );
        assert_eq!(n2, "setup.exe");
        assert!(d2.unwrap().contains("--msedgewebview"));

        let (n3, d3) = parse_shell_command("PhoneExperienceHost.exe");
        assert_eq!(n3, "PhoneExperienceHost.exe");
        assert_eq!(d3, None);
    }
}
