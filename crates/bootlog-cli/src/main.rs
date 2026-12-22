use bootlog_core::{
    BootRecord, CulpritChangeKind, Severity, TelemetryAccess, aggregate_culprits,
    collect_startup_inventory, compare_boots, compute_history_stats, export_history_csv,
    export_history_json, format_delta_ms, format_ms, generate_recommendations,
    install_autocollect_task, is_autocollect_task_installed, is_process_elevated, load_history,
    locate_cli_executable, sync_and_save, uninstall_autocollect_task, update_record_note,
};
use std::path::PathBuf;

fn print_help() {
    println!("BootLog Analyzer CLI v0.2 — анализатор скорости загрузки Windows");
    println!();
    println!("Команды:");
    println!("  capture [--quiet]       Синхронизировать журналы Windows и сохранить историю (по умолчанию)");
    println!("  history [N]             Показать таблицу истории загрузок (по умолчанию 25)");
    println!("  show [idx|boot-id]      Подробный разбор загрузки (по умолчанию 0 — последняя)");
    println!("  diff [idx_cur] [idx_base] Сравнить две загрузки (по умолчанию 0 против 1)");
    println!("  culprits                Рейтинг процессов/служб, чаще всего тормозивших ПК");
    println!("  advise [путь.txt]       Сформировать рекомендации по оптимизации (и опционально сохранить в .txt)");
    println!("  startup                 Показать текущую автозагрузку Windows (Вкл/Откл)");
    println!("  note <idx|id> <текст>   Добавить заметку к загрузке");
    println!("  install-task            Включить автосбор через Планировщик задач Windows (+90с после входа)");
    println!("  uninstall-task          Удалить задачу автосбора");
    println!("  task-status             Проверить статус задачи автосбора");
    println!("  export <csv|json> <файл> Экспортировать историю в CSV или JSON");
}

fn find_record<'a>(records: &'a [BootRecord], selector: &str) -> Option<(usize, &'a BootRecord)> {
    if let Ok(idx) = selector.parse::<usize>() {
        if let Some(rec) = records.get(idx) {
            return Some((idx, rec));
        }
        // Может быть это BootID (например 803)?
        if let Ok(bid) = selector.parse::<u32>() {
            return records
                .iter()
                .enumerate()
                .find(|(_, r)| r.boot_id == Some(bid));
        }
    }
    records
        .iter()
        .enumerate()
        .find(|(_, r)| r.key.eq_ignore_ascii_case(selector))
}

fn severity_tag(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "[ТОРМОЗИТ ]",
        Severity::Warning => "[ЗАМЕДЛЯЕТ]",
        Severity::Info => "[  норма  ]",
    }
}

fn opt_ms(v: Option<u64>) -> String {
    v.map(format_ms).unwrap_or_else(|| "—".to_owned())
}

fn cmd_capture(quiet: bool) {
    match sync_and_save(100) {
        Ok((store, rep)) => {
            if quiet {
                return;
            }
            println!("История синхронизирована: {}", rep.storage_path.display());
            println!(
                "Всего загрузок в базе: {} (новых: {}, обновлено: {})",
                rep.total_in_history, rep.newly_added, rep.updated_existing
            );
            println!(
                "Каналы: System={} | Winlogon={} | Shell-Core={} | Diagnostics-Perf={}",
                if rep.access.system_log_ok { "OK" } else { "НЕТ" },
                if rep.access.winlogon_log_ok { "OK" } else { "НЕТ" },
                if rep.access.shell_core_log_ok { "OK" } else { "НЕТ" },
                if rep.access.diag_perf_ok {
                    format!("OK ({} событий)", rep.access.diag_perf_events_found)
                } else if rep.access.diag_perf_access_denied {
                    "НУЖНЫ ПРАВА АДМИНА (остальные журналы работают)".to_owned()
                } else {
                    "недоступен".to_owned()
                }
            );

            if let Some(latest) = store.records.first() {
                println!();
                print_record_details(latest, store.records.get(1));
            }
        }
        Err(e) => {
            eprintln!("Ошибка синхронизации: {e}");
            std::process::exit(1);
        }
    }
}

fn cmd_history(limit: usize) {
    let records = load_history().unwrap_or_default();
    if records.is_empty() {
        println!("История пуста. Выполните `bootlog-cli capture`.");
        return;
    }
    let stats = compute_history_stats(&records);
    println!(
        "Загрузок в базе: {} (подробных: {}) | Медиана ОС: {} | Медиана с BIOS: {} | Мин/Макс ОС: {} / {}",
        stats.total_records,
        stats.detailed_records,
        opt_ms(stats.median_os_ms),
        opt_ms(stats.median_total_ms),
        opt_ms(stats.min_os_ms),
        opt_ms(stats.max_os_ms),
    );
    if let Some(tr) = stats.recent_trend_ms {
        let dir = if tr < -500 {
            "ускорилась"
        } else if tr > 500 {
            "замедлилась"
        } else {
            "стабильна"
        };
        println!("Тренд последних загрузок: {} ({dir})", format_delta_ms(tr));
    }
    println!();
    println!(
        "{:<4} {:<6} {:<19} {:<9} {:<9} {:<9} {:<7} {:<28} {}",
        "#", "BootID", "Дата и время", "BIOS", "ОС", "Итого", "Откл.", "Главный виновник", "Ошибки"
    );
    println!("{}", "-".repeat(108));

    for (i, r) in records.iter().take(limit).enumerate() {
        let ratio = stats
            .anomaly_ratios
            .get(&r.key)
            .map(|x| {
                if *x >= 1.35 {
                    format!("{x:.2}x!")
                } else {
                    format!("{x:.2}x")
                }
            })
            .unwrap_or_else(|| "—".to_owned());
        let top = r
            .top_culprit()
            .map(|c| format!("{} ({})", c.name, format_ms(c.duration_ms)))
            .unwrap_or_else(|| "—".to_owned());
        let bid = r
            .boot_id
            .map(|id| format!("#{id}"))
            .unwrap_or_else(|| "—".to_owned());
        println!(
            "{:<4} {:<6} {:<19} {:<9} {:<9} {:<9} {:<7} {:<28} {}",
            i,
            bid,
            r.local_time_str(),
            opt_ms(r.phases.firmware_total_ms()),
            opt_ms(r.primary_os_ms()),
            opt_ms(r.total_with_bios_ms()),
            ratio,
            top,
            r.service_issues.len()
        );
    }
}

fn print_record_details(rec: &BootRecord, prev: Option<&BootRecord>) {
    let bid = rec
        .boot_id
        .map(|v| format!("#{v}"))
        .unwrap_or_else(|| rec.key.clone());
    println!(
        "=== Загрузка {bid} | {} | {} ===",
        rec.local_time_str(),
        rec.boot_type.label_ru()
    );
    println!(
        "Глубина: {} | Версия ОС: {} | Предыдущее выключение: {}",
        rec.telemetry_depth.label_ru(),
        rec.os_version.as_deref().unwrap_or("—"),
        if rec.unexpected_shutdown_before {
            "АВАРИЙНОЕ!"
        } else {
            "штатное"
        }
    );
    if !rec.note.is_empty() {
        println!("Заметка: {}", rec.note);
    }
    println!();
    println!("Фазы загрузки:");
    println!(
        "  BIOS / UEFI POST:         {}",
        opt_ms(rec.phases.bios_firmware_ms)
    );
    println!(
        "  Загрузчик Windows:        {}",
        opt_ms(rec.phases.bootloader_ms)
    );
    println!(
        "  Ядро и службы -> Вход:    {}",
        opt_ms(rec.phases.kernel_to_winlogon_ms)
    );
    println!(
        "  Ожидание пароля (отд.):   {}",
        opt_ms(rec.phases.user_auth_wait_ms)
    );
    println!(
        "  Профиль и Winlogon:       {}",
        opt_ms(rec.phases.winlogon_profile_ms)
    );
    println!(
        "  Рабочий стол (Explorer):  {}",
        opt_ms(rec.phases.explorer_shell_ms)
    );
    if rec.phases.post_shell_delay_ms.is_some() {
        println!(
            "  Пауза до очереди Run:     {}",
            opt_ms(rec.phases.post_shell_delay_ms)
        );
    }
    println!(
        "  Автозагрузка приложений:  {}",
        opt_ms(rec.phases.startup_apps_ms)
    );
    if let Some(dr) = rec.phases.desktop_ready_ms() {
        println!(
            "  -> До рабочего стола:     {}",
            format_ms(dr)
        );
    }
    println!("  ----------------------------------------");
    println!(
        "  ЧИСТОЕ ВРЕМЯ ОС:          {}",
        opt_ms(rec.primary_os_ms())
    );
    println!(
        "  ПОЛНОЕ (с BIOS/UEFI):     {}",
        opt_ms(rec.total_with_bios_ms())
    );

    if let Some(ref dp) = rec.phases.diag_perf {
        println!();
        println!(
            "  [Diagnostics-Performance 100] BootTime={} | MainPath={} | PostBoot={} | Degraded={}",
            format_ms(dp.boot_time_ms),
            format_ms(dp.main_path_ms),
            format_ms(dp.post_boot_ms),
            dp.is_degraded
        );
    }

    if !rec.bottlenecks.is_empty() {
        println!();
        println!("Процессы и компоненты загрузки ({}):", rec.bottlenecks.len());
        for b in &rec.bottlenecks {
            let deg = b
                .degradation_ms
                .map(|d| format!(" (деградация +{})", format_ms(d)))
                .unwrap_or_default();
            let off = b
                .offset_from_boot_ms
                .map(|o| format!(" @+{}", format_ms(o)))
                .unwrap_or_default();
            println!(
                "  {} {:<28} {:>9}{deg}  [{}]{off}",
                severity_tag(b.severity),
                b.name,
                format_ms(b.duration_ms),
                b.category.label_ru()
            );
            if let Some(ref path) = b.detail_path {
                println!("      команда/путь: {path}");
            }
        }
    }

    if !rec.service_issues.is_empty() {
        println!();
        println!("Ошибки служб и драйверов ({}):", rec.service_issues.len());
        for s in &rec.service_issues {
            println!("  {} [SCM {}] {}", severity_tag(s.severity), s.event_id, s.summary);
        }
    }

    if let Some(prev_rec) = prev {
        let diff = compare_boots(rec, prev_rec);
        println!();
        println!(
            "Сравнение с предыдущей загрузкой ({}):",
            prev_rec.local_time_str()
        );
        if let Some(d) = diff.os_delta_ms {
            println!("  Чистое время ОС:    {}", format_delta_ms(d));
        }
        if let Some(d) = diff.bios_delta_ms {
            println!("  BIOS + BootMgr:     {}", format_delta_ms(d));
        }
        if let Some(d) = diff.startup_apps_delta_ms {
            println!("  Автозагрузка:       {}", format_delta_ms(d));
        }
        for ch in diff.culprit_changes.iter().take(8) {
            let mark = match ch.kind {
                CulpritChangeKind::Added => "+ ПОЯВИЛСЯ ",
                CulpritChangeKind::Removed => "- ИСЧЕЗ    ",
                CulpritChangeKind::Slower => "▲ МЕДЛЕННЕЕ",
                CulpritChangeKind::Faster => "▼ БЫСТРЕЕ  ",
            };
            println!(
                "  {mark} {:<26} {}",
                ch.name,
                format_delta_ms(ch.delta_ms)
            );
        }
    }
}

fn cmd_show(selector: Option<&str>) {
    let records = load_history().unwrap_or_default();
    if records.is_empty() {
        println!("История пуста. Выполните `bootlog-cli capture`.");
        return;
    }
    let sel = selector.unwrap_or("0");
    match find_record(&records, sel) {
        Some((idx, rec)) => print_record_details(rec, records.get(idx + 1)),
        None => eprintln!("Загрузка «{sel}» не найдена."),
    }
}

fn cmd_diff(sel_a: Option<&str>, sel_b: Option<&str>) {
    let records = load_history().unwrap_or_default();
    if records.len() < 2 {
        println!("Для сравнения нужно минимум 2 загрузки в истории.");
        return;
    }
    let Some((_, cur)) = find_record(&records, sel_a.unwrap_or("0")) else {
        eprintln!("Не найдена первая загрузка.");
        return;
    };
    let Some((_, base)) = find_record(&records, sel_b.unwrap_or("1")) else {
        eprintln!("Не найдена базовая загрузка.");
        return;
    };
    let diff = compare_boots(cur, base);
    println!("Сравнение: {}  vs  {}", diff.current_label, diff.baseline_label);
    println!("  Чистое время ОС:  {}", diff.os_delta_ms.map(format_delta_ms).unwrap_or_else(|| "—".into()));
    println!("  Полное (с BIOS):  {}", diff.total_delta_ms.map(format_delta_ms).unwrap_or_else(|| "—".into()));
    println!("  BIOS + BootMgr:   {}", diff.bios_delta_ms.map(format_delta_ms).unwrap_or_else(|| "—".into()));
    println!("  Ядро -> Winlogon: {}", diff.kernel_delta_ms.map(format_delta_ms).unwrap_or_else(|| "—".into()));
    println!("  Профиль/Winlogon: {}", diff.winlogon_delta_ms.map(format_delta_ms).unwrap_or_else(|| "—".into()));
    println!("  Explorer / Shell: {}", diff.explorer_delta_ms.map(format_delta_ms).unwrap_or_else(|| "—".into()));
    println!("  Автозагрузка:     {}", diff.startup_apps_delta_ms.map(format_delta_ms).unwrap_or_else(|| "—".into()));
    if let Some((old, new)) = diff.os_version_changed {
        println!("  Смена версии ОС:  {old} -> {new}");
    }
    println!();
    println!("Изменения по процессам/виновникам:");
    if diff.culprit_changes.is_empty() {
        println!("  Существенных отличий (>=250 мс) не обнаружено.");
    }
    for ch in &diff.culprit_changes {
        let mark = match ch.kind {
            CulpritChangeKind::Added => "+ ПОЯВИЛСЯ ",
            CulpritChangeKind::Removed => "- ИСЧЕЗ    ",
            CulpritChangeKind::Slower => "▲ МЕДЛЕННЕЕ",
            CulpritChangeKind::Faster => "▼ БЫСТРЕЕ  ",
        };
        println!(
            "  {mark} {:<28} {:>10}  ({} -> {})",
            ch.name,
            format_delta_ms(ch.delta_ms),
            opt_ms(ch.baseline_ms),
            opt_ms(ch.current_ms),
        );
    }
}

fn cmd_culprits() {
    let records = load_history().unwrap_or_default();
    if records.is_empty() {
        println!("История пуста. Выполните `bootlog-cli capture`.");
        return;
    }
    let agg = aggregate_culprits(&records);
    println!("Рейтинг процессов и компонентов по всей истории ({} записей):", agg.len());
    println!(
        "{:<11} {:<28} {:<20} {:>5} {:>9} {:>9} {:>10}",
        "Уровень", "Компонент", "Категория", "Раз", "Среднее", "Макс", "Суммарно"
    );
    println!("{}", "-".repeat(100));
    for c in agg.iter().take(25) {
        println!(
            "{:<11} {:<28} {:<20} {:>5} {:>9} {:>9} {:>10}",
            severity_tag(c.max_severity),
            c.name,
            c.category.label_ru(),
            c.occurrences,
            format_ms(c.avg_ms),
            format_ms(c.max_ms),
            format_ms(c.total_ms),
        );
    }
}

fn cmd_startup() {
    let items = collect_startup_inventory();
    println!("Элементы автозагрузки Windows ({}):", items.len());
    for it in items {
        let st = if it.enabled { "[ВКЛ ]" } else { "[ОТКЛ]" };
        println!("  {st} {:<28} {:<30} {}", it.location, it.name, it.command);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("capture");

    match mode {
        "-h" | "--help" | "help" => print_help(),
        "capture" | "sync" => {
            let quiet = args.iter().any(|a| a == "--quiet" || a == "-q");
            cmd_capture(quiet);
        }
        "history" => {
            let limit = args
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(25);
            cmd_history(limit);
        }
        "show" => cmd_show(args.get(2).map(String::as_str)),
        "diff" => cmd_diff(
            args.get(2).map(String::as_str),
            args.get(3).map(String::as_str),
        ),
        "culprits" => cmd_culprits(),
        "advise" | "recommend" => {
            let records = load_history().unwrap_or_default();
            if records.is_empty() {
                println!("История пуста. Сначала выполните `bootlog-cli capture`.");
                return;
            }
            let startup = collect_startup_inventory();
            let elevated = is_process_elevated();
            let access = TelemetryAccess {
                is_elevated: elevated,
                diag_perf_ok: records.iter().any(|r| r.phases.diag_perf.is_some()),
                diag_perf_access_denied: !elevated,
                ..Default::default()
            };
            let report = generate_recommendations(&records, &startup, &access);
            print!("{}", report.render_plain_text());
            if let Some(out_path) = args.get(2) {
                let p = PathBuf::from(out_path);
                match report.save_to_txt(&p) {
                    Ok(()) => println!("Отчёт сохранён в файл: {}", p.display()),
                    Err(e) => {
                        eprintln!("Ошибка сохранения: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
        "startup" => cmd_startup(),
        "note" => {
            let Some(sel) = args.get(2) else {
                eprintln!("Укажите индекс или boot-id и текст заметки.");
                std::process::exit(1);
            };
            let text = args[3..].join(" ");
            let records = load_history().unwrap_or_default();
            if let Some((_, rec)) = find_record(&records, sel) {
                match update_record_note(&rec.key, text) {
                    Ok(true) => println!("Заметка сохранена для загрузки {}.", rec.local_time_str()),
                    Ok(false) => eprintln!("Загрузка не найдена в файле."),
                    Err(e) => eprintln!("Ошибка сохранения: {e}"),
                }
            } else {
                eprintln!("Загрузка «{sel}» не найдена.");
            }
        }
        "install-task" => match locate_cli_executable() {
            Some(exe) => match install_autocollect_task(&exe) {
                Ok(msg) => println!("{msg}"),
                Err(e) => {
                    eprintln!("Ошибка: {e}");
                    std::process::exit(1);
                }
            },
            None => eprintln!("Не удалось определить путь к bootlog-cli.exe"),
        },
        "uninstall-task" => match uninstall_autocollect_task() {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("Ошибка: {e}");
                std::process::exit(1);
            }
        },
        "task-status" => {
            if is_autocollect_task_installed() {
                println!("Автосбор включён (задача в Планировщике задач активна).");
            } else {
                println!("Автосбор не установлен.");
            }
        }
        "export" => {
            let fmt = args.get(2).map(String::as_str).unwrap_or("csv");
            let Some(path_str) = args.get(3) else {
                eprintln!("Использование: bootlog-cli export <csv|json> <путь>");
                std::process::exit(1);
            };
            let records = load_history().unwrap_or_default();
            let path = PathBuf::from(path_str);
            let res = match fmt {
                "json" => export_history_json(&records, &path),
                _ => export_history_csv(&records, &path),
            };
            match res {
                Ok(()) => println!("Экспортировано {} загрузок в {}", records.len(), path.display()),
                Err(e) => {
                    eprintln!("Ошибка экспорта: {e}");
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!("Неизвестная команда: {other}");
            print_help();
            std::process::exit(1);
        }
    }
}
