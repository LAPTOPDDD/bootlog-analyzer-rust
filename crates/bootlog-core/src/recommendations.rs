use crate::analysis::{aggregate_culprits, compute_history_stats};
use crate::models::{
    BootRecord, BootType, BottleneckCategory, Severity, StartupEntry, TelemetryAccess, format_ms,
};
use chrono::Local;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecommendationPriority {
    Info,
    Medium,
    High,
}

impl RecommendationPriority {
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::High => "Высокий приоритет",
            Self::Medium => "Средний приоритет",
            Self::Info => "Совет / заметка",
        }
    }

    pub fn tag_ascii(self) -> &'static str {
        match self {
            Self::High => "[ВЫСОКИЙ]",
            Self::Medium => "[СРЕДНИЙ]",
            Self::Info => "[ СОВЕТ ]",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RecommendationItem {
    pub priority: RecommendationPriority,
    pub category: String,
    pub target: String,
    pub title: String,
    pub evidence: String,
    pub action: String,
    pub path_or_location: Option<String>,
    pub estimated_saving_ms: Option<u64>,
    /// Имя процесса/службы для быстрого поиска в истории по клику.
    pub search_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OptimizationReport {
    pub generated_at: String,
    pub analyzed_boots: usize,
    pub recent_window_boots: usize,
    pub detailed_boots: usize,
    pub median_os_ms: Option<u64>,
    pub median_bios_ms: Option<u64>,
    pub estimated_savings_ms: u64,
    pub items: Vec<RecommendationItem>,
}

impl OptimizationReport {
    pub fn high_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.priority == RecommendationPriority::High)
            .count()
    }

    pub fn medium_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.priority == RecommendationPriority::Medium)
            .count()
    }

    /// Формирует структурированный текстовый отчёт для предпросмотра, копирования или записи в `.txt`.
    pub fn render_plain_text(&self) -> String {
        let mut out = String::new();
        out.push_str("========================================================================\r\n");
        out.push_str("  BOOTLOG ANALYZER — РЕКОМЕНДАЦИИ ПО ОПТИМИЗАЦИИ ЗАГРУЗКИ WINDOWS\r\n");
        out.push_str("========================================================================\r\n");
        out.push_str(&format!("Дата отчёта:             {}\r\n", self.generated_at));
        out.push_str(&format!(
            "История в базе:          {} загрузок (актуальный анализ по последним {})\r\n",
            self.analyzed_boots, self.recent_window_boots
        ));
        if let Some(m) = self.median_os_ms {
            out.push_str(&format!("Медиана скорости ОС:     {}\r\n", format_ms(m)));
        }
        if let Some(b) = self.median_bios_ms {
            out.push_str(&format!("Медиана BIOS/UEFI:       {}\r\n", format_ms(b)));
        }
        if self.estimated_savings_ms >= 500 {
            out.push_str(&format!(
                "Потенциальное ускорение: ~{}\r\n",
                format_ms(self.estimated_savings_ms)
            ));
            if let Some(m) = self.median_os_ms {
                let target = m.saturating_sub(self.estimated_savings_ms);
                out.push_str(&format!(
                    "Ориентир ОС после чистки: ~{}\r\n",
                    format_ms(target)
                ));
            }
        }
        out.push_str(&format!(
            "Найдено рекомендаций:    {} (высокий: {}, средний: {})\r\n",
            self.items.len(),
            self.high_count(),
            self.medium_count()
        ));
        out.push_str("------------------------------------------------------------------------\r\n\r\n");

        if self.items.is_empty() {
            out.push_str("Явных узких мест в недавних загрузках не обнаружено — система стартует штатно.\r\n");
            return out;
        }

        for (idx, item) in self.items.iter().enumerate() {
            let save_txt = item
                .estimated_saving_ms
                .filter(|&v| v >= 300)
                .map(|v| format!(" (экономия ~{})", format_ms(v)))
                .unwrap_or_default();
            out.push_str(&format!(
                "{}. {} [{}] {}{save_txt}\r\n",
                idx + 1,
                item.priority.tag_ascii(),
                item.category,
                item.title
            ));
            out.push_str(&format!("   Факты:    {}\r\n", item.evidence));
            if let Some(ref loc) = item.path_or_location {
                out.push_str(&format!("   Где:      {loc}\r\n"));
            }
            out.push_str(&format!("   Действие: {}\r\n\r\n", item.action));
        }

        out.push_str("========================================================================\r\n");
        out.push_str("Сформировано локально на основе журналов Windows Event Log и реестра автозагрузки.\r\n");
        out
    }

    pub fn save_to_txt(&self, path: &Path) -> io::Result<()> {
        fs::write(path, self.render_plain_text())
    }
}

/// Нормализованная группа процесса, чтобы не дублировать `WorkBuddyAI.exe` + `WorkBuddy AI`,
/// `PhoneExperienceHost.exe` + `Microsoft Phone Link`, `MsMpEng` + `Antimalware Service`, и т.д.
fn canonical_app_group(name: &str) -> String {
    let l = name.trim().to_ascii_lowercase();
    if l.contains("phoneexperiencehost")
        || l.contains("phone link")
        || l.contains("yourphone")
        || l.contains("cross device")
        || l.contains("crossdeviceresume")
    {
        return "ms_phone_link".to_owned();
    }
    if l.contains("antimalware") || l.contains("defender") || l.contains("msmpeng") {
        return "ms_defender".to_owned();
    }
    if l.contains("workbuddy") {
        return "workbuddy".to_owned();
    }
    if l.contains("logioptionsplus") || l.contains("logi options+") {
        return "logi_options_plus".to_owned();
    }
    if l.contains("msedgewebview") || l.contains("edge webview") {
        return "ms_edge_webview".to_owned();
    }
    if l.contains("yandex") {
        return "yandex_browser".to_owned();
    }
    if l.contains("genspark") {
        return "genspark".to_owned();
    }
    if l.contains("google updater") || l.contains("googleupdate") {
        return "google_updater".to_owned();
    }
    if l.contains("yuanbao") {
        return "yuanbao".to_owned();
    }
    l.strip_suffix(".exe")
        .unwrap_or(&l)
        .replace([' ', '_', '-'], "")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemProcessRole {
    UserApp,
    DefenderAntivirus,
    WindowsUpdateOrDotNet,
    CoreWindowsShellOrSystem,
    EdgeWebViewRuntime,
}

fn classify_process_role(name: &str, detail_path: Option<&str>) -> SystemProcessRole {
    let l = name.to_ascii_lowercase();
    let p = detail_path.unwrap_or("").to_ascii_lowercase();

    if l.contains("antimalware")
        || l.contains("defender")
        || l.contains("msmpeng")
        || l == "securityhealthsystray.exe"
    {
        return SystemProcessRole::DefenderAntivirus;
    }

    if l.contains("mouso")
        || l.contains(".net runtime optimization")
        || l.contains("mscorsvw")
        || l.contains("trustedinstaller")
        || l.contains("tiworker")
        || (l == "setup.exe" && p.contains("msedgewebview"))
    {
        return SystemProcessRole::WindowsUpdateOrDotNet;
    }

    if l.contains("edge webview") || l.contains("msedgewebview") {
        return SystemProcessRole::EdgeWebViewRuntime;
    }

    let is_core = matches!(
        l.as_str(),
        "проводник"
            | "explorer.exe"
            | "хост-процесс для служб windows"
            | "svchost.exe"
            | "диспетчер окон рабочего стола"
            | "dwm.exe"
            | "программа входа в систему windows"
            | "winlogon.exe"
            | "windows logon user interface host"
            | "logonui.exe"
            | "процесс исполнения клиент-сервер"
            | "csrss.exe"
            | "хост окна консоли"
            | "conhost.exe"
            | "служебная программа журнала событий windows"
            | "textinputhost.exe"
            | "searchhost.exe"
            | "windows start experience host"
            | "startmenuexperiencehost.exe"
            | "sihost.exe"
            | "ctfmon.exe"
            | "runtimebroker.exe"
            | "winstore.app.exe"
            | "windows powershell 5.1"
            | "powershell.exe"
            | "служба windows audio"
            | "audiosrv"
    ) || l.contains("хост-процесс для служб")
        || l.contains("диспетчер окон рабочего стола")
        || l.contains("программа входа в систему")
        || l.contains("windows logon")
        || l.contains("клиент-сервер")
        || l.contains("журнала событий windows")
        || l.contains("windows audio");

    if is_core {
        return SystemProcessRole::CoreWindowsShellOrSystem;
    }

    SystemProcessRole::UserApp
}

fn match_startup_entry<'a>(name: &str, startup: &'a [StartupEntry]) -> Option<&'a StartupEntry> {
    let group = canonical_app_group(name);
    let needle = name.to_ascii_lowercase();
    let stem = needle.strip_suffix(".exe").unwrap_or(&needle);
    startup.iter().find(|e| {
        let cmd_l = e.command.to_ascii_lowercase();
        let name_l = e.name.to_ascii_lowercase();
        let e_group = canonical_app_group(&e.name);
        cmd_l.contains(&needle)
            || name_l.contains(&needle)
            || (!stem.is_empty() && stem.len() >= 3 && (name_l.contains(stem) || cmd_l.contains(stem)))
            || (!group.is_empty() && group.len() >= 4 && (e_group == group || cmd_l.replace([' ', '_', '-'], "").contains(&group)))
    })
}

/// Анализирует актуальную историю загрузок (последние 30 загрузок + сводку всей базы),
/// ошибки служб и текущую автозагрузку, возвращая конкретный, очищенный от шума список рекомендаций.
pub fn generate_recommendations(
    records: &[BootRecord],
    live_startup: &[StartupEntry],
    access: &TelemetryAccess,
) -> OptimizationReport {
    let full_stats = compute_history_stats(records);
    // Анализируем в первую очередь последние 25 загрузок — это актуальная картина текущей системы!
    let recent_cap = records.len().min(25);
    let recent_records = &records[..recent_cap];
    let recent_stats = compute_history_stats(recent_records);
    let recent_culprits = aggregate_culprits(recent_records);

    let mut items: Vec<RecommendationItem> = Vec::new();
    let mut estimated_savings_ms: u64 = 0;
    let mut emitted_groups: HashSet<String> = HashSet::new();

    // 1. Анализ процессов и приложений автозагрузки за актуальный период
    for c in &recent_culprits {
        if !matches!(
            c.category,
            BottleneckCategory::StartupApp | BottleneckCategory::UwpStartupApp
        ) {
            continue;
        }

        let role = classify_process_role(&c.name, c.detail_path.as_deref());
        let group = canonical_app_group(&c.name);
        let matched = match_startup_entry(&c.name, live_startup);

        // Пропускаем системные процессы ядра/оболочки, которые нельзя "отключать в автозагрузке"
        match role {
            SystemProcessRole::CoreWindowsShellOrSystem => {
                // Только если Проводник системно тормозит >= 8с в нескольких загрузках — даём спец. совет
                if (c.name.eq_ignore_ascii_case("проводник") || c.name.eq_ignore_ascii_case("explorer.exe"))
                    && c.occurrences >= 3
                    && c.avg_ms >= 8_000
                    && emitted_groups.insert("core_explorer".to_owned())
                {
                    items.push(RecommendationItem {
                        priority: RecommendationPriority::Medium,
                        category: "Системный компонент".to_owned(),
                        target: c.name.clone(),
                        title: "Замедленная инициализация Проводника Windows (explorer.exe)".to_owned(),
                        evidence: format!(
                            "В последних {} загрузках Проводник отмечался {} раз: среднее {}, пик {}.",
                            recent_cap,
                            c.occurrences,
                            format_ms(c.avg_ms),
                            format_ms(c.max_ms)
                        ),
                        action: "Отключать Проводник нельзя. Чтобы ускорить его старт: проверьте сторонние расширения контекстного меню (ShellExView / Autoruns → Explorer), уберите тяжёлые ярлыки/файлы с Рабочего стола и проверьте диски на сетевые недоступные подключения.".to_owned(),
                        path_or_location: c.detail_path.clone(),
                        estimated_saving_ms: None,
                        search_hint: Some(c.name.clone()),
                    });
                }
                continue;
            }
            SystemProcessRole::DefenderAntivirus => {
                if c.occurrences >= 3
                    && c.avg_ms >= 8_000
                    && emitted_groups.insert("ms_defender".to_owned())
                {
                    items.push(RecommendationItem {
                        priority: RecommendationPriority::Medium,
                        category: "Антивирус Windows".to_owned(),
                        target: "Microsoft Defender".to_owned(),
                        title: "Высокая нагрузка Microsoft Defender (MsMpEng) во время старта".to_owned(),
                        evidence: format!(
                            "Антивирус замедлял пост-загрузку в {} из последних {} загрузок: среднее {}, пик {}.",
                            c.occurrences,
                            recent_cap,
                            format_ms(c.avg_ms),
                            format_ms(c.max_ms)
                        ),
                        action: "Отключать Защитник Windows не рекомендуется. Снизить нагрузку при старте помогает добавление рабочих папок с тысячами мелких файлов (например, кэши сборки Rust/Node/Python `target`, `node_modules`) в исключения: Безопасность Windows → Защита от вирусов → Управление настройками → Исключения.".to_owned(),
                        path_or_location: Some("Безопасность Windows → Исключения".to_owned()),
                        estimated_saving_ms: Some((c.avg_ms / 3).min(8_000)),
                        search_hint: Some("Antimalware".to_owned()),
                    });
                }
                continue;
            }
            SystemProcessRole::WindowsUpdateOrDotNet => {
                if c.name.eq_ignore_ascii_case("setup.exe")
                    && c.detail_path
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains("msedgewebview"))
                {
                    let pending_runonce = live_startup.iter().any(|s| {
                        s.location.contains("RunOnce")
                            && s.command.to_ascii_lowercase().contains("msedgewebview")
                    });
                    if (pending_runonce || c.max_ms >= 5_000)
                        && emitted_groups.insert("ms_edge_runonce".to_owned())
                    {
                        items.push(RecommendationItem {
                            priority: RecommendationPriority::Info,
                            category: "Обновление компонента".to_owned(),
                            target: "Edge WebView2 setup.exe".to_owned(),
                            title: "Одноразовая очистка Microsoft Edge WebView2 (HKLM\\RunOnce)".to_owned(),
                            evidence: format!(
                                "Задержка до {} после обновления WebView2. {}",
                                format_ms(c.max_ms),
                                if pending_runonce {
                                    "Сейчас снова стоит в RunOnce на следующую перезагрузку."
                                } else {
                                    "Выполняется разово при обновлении Edge WebView2."
                                }
                            ),
                            action: "Ничего удалять не нужно — штатная задача обновления. Просто учитывайте, что одна загрузка после обновления WebView2 будет дольше на ~15–25 с.".to_owned(),
                            path_or_location: c.detail_path.clone(),
                            estimated_saving_ms: None,
                            search_hint: Some("setup.exe".to_owned()),
                        });
                    }
                }
                continue;
            }
            SystemProcessRole::EdgeWebViewRuntime => {
                if c.occurrences >= 3
                    && c.avg_ms >= 5_000
                    && emitted_groups.insert("ms_edge_webview".to_owned())
                {
                    items.push(RecommendationItem {
                        priority: RecommendationPriority::Medium,
                        category: "Фоновые Web-приложения".to_owned(),
                        target: "Microsoft Edge WebView2".to_owned(),
                        title: "Тяжёлый старт Microsoft Edge WebView2 (виджеты / Electron-утилиты)".to_owned(),
                        evidence: format!(
                            "Замечен в {} из последних {} загрузок: среднее {}, медиана {}, пик {}.",
                            c.occurrences,
                            recent_cap,
                            format_ms(c.avg_ms),
                            format_ms(c.median_ms),
                            format_ms(c.max_ms)
                        ),
                        action: "WebView2 запускается виджетами Windows, Outlook/Teams/Phone Link и современными мини-приложениями. Отключение неиспользуемых виджетов панели задач и «Связи с телефоном» заметно снижает его задержку при входе.".to_owned(),
                        path_or_location: Some("Параметры → Персонализация → Панель задач → Мини-приложения".to_owned()),
                        estimated_saving_ms: Some((c.median_ms / 2).min(6_000)),
                        search_hint: Some("WebView2".to_owned()),
                    });
                }
                continue;
            }
            SystemProcessRole::UserApp => {}
        }

        // Игнорируем единичные случайные программы, которых нет в текущей активной автозагрузке
        // (например, браузер или IDE, которые вы сами открыли 1 раз сразу после входа)
        let in_active_startup = matched.is_some_and(|m| m.enabled);
        if c.occurrences < 2 && !in_active_startup {
            continue;
        }
        if c.avg_ms < 1_500 && c.max_ms < 4_000 {
            continue;
        }

        // Не дублируем одну и ту же программу (например WorkBuddyAI.exe + WorkBuddy AI)
        if !emitted_groups.insert(group.clone()) {
            continue;
        }

        // Если уже отключено в автозагрузке сейчас — выносим короткую заметку «Уже отключено» и не плюсуем в экономию
        if let Some(st) = matched
            && !st.enabled
        {
            items.push(RecommendationItem {
                priority: RecommendationPriority::Info,
                category: "Уже отключено".to_owned(),
                target: c.name.clone(),
                title: format!("{} — уже отключено в автозагрузке", c.name),
                evidence: format!(
                    "Раньше давало задержку ~{} ({} из последних {} загрузок).",
                    format_ms(c.avg_ms),
                    c.occurrences,
                    recent_cap
                ),
                action: "Хорошая работа — запись уже помечена как ОТКЛ в Диспетчере задач, ничего делать не нужно.".to_owned(),
                path_or_location: Some(format!("{} → {}", st.location, st.name)),
                estimated_saving_ms: None,
                search_hint: Some(c.name.clone()),
            });
            continue;
        }

        let priority = if (c.avg_ms >= 3_500 && c.occurrences >= 3) || c.max_ms >= 10_000 {
            RecommendationPriority::High
        } else {
            RecommendationPriority::Medium
        };
        let saving = c.median_ms.min(c.avg_ms).min(15_000);
        estimated_savings_ms = estimated_savings_ms.saturating_add(saving);

        let (title, action, loc) = if group == "ms_phone_link" {
            (
                "Отключить автозапуск «Связь с телефоном» / Cross Device (PhoneExperienceHost)".to_owned(),
                "Если вы не пользуетесь постоянной синхронизацией смартфона с ПК: откройте Параметры Windows → Приложения → Установленные приложения → «Связь с телефоном» → Дополнительные параметры → отключите «Запуск при входе» и фоновую работу. Также проверьте Параметры → Bluetooth и устройства → Мобильные устройства.".to_owned(),
                Some("UWP-автозагрузка (PhoneExperienceHost / Microsoft Cross Device)".to_owned()),
            )
        } else if group == "logi_options_plus" {
            (
                "Проверить автозагрузку Logi Options+ (Agent / Updater)".to_owned(),
                "Logi Options+ стабильно добавляет несколько секунд на старте (иногда пики до 30–45 с). Если не используете сложные макросы мыши/клавиатуры, отключите Logi Options+ Updater в Планировщике задач/службах или замените на лёгкую утилиту Logitech Onboard Memory Manager.".to_owned(),
                matched
                    .map(|m| format!("{} → {}", m.location, m.command))
                    .or_else(|| c.detail_path.clone())
                    .or_else(|| Some("Службы / Планировщик задач (Logi Options+)".to_owned())),
            )
        } else {
            let loc_str = matched
                .map(|m| format!("{} → {} ({})", m.location, m.name, m.command))
                .or_else(|| c.detail_path.clone())
                .or_else(|| Some(c.category.label_ru().to_owned()));
            (
                format!("Проверить автозапуск приложения {}", c.name),
                format!(
                    "Откройте Диспетчер задач (Ctrl+Shift+Esc) → «Автозагрузка приложений» (или настройки внутри самого приложения {}) и отключите автозапуск при входе, если программа не нужна сразу после включения ПК.",
                    c.name
                ),
                loc_str,
            )
        };

        items.push(RecommendationItem {
            priority,
            category: "Автозагрузка".to_owned(),
            target: c.name.clone(),
            title,
            evidence: format!(
                "Замечено в {} из последних {} загрузок: среднее {}, медиана {}, пик {} (суммарно {}).",
                c.occurrences,
                recent_cap,
                format_ms(c.avg_ms),
                format_ms(c.median_ms),
                format_ms(c.max_ms),
                format_ms(c.total_ms)
            ),
            action,
            path_or_location: loc,
            estimated_saving_ms: Some(saving),
            search_hint: Some(c.name.clone()),
        });
    }

    // 2. Драйверы и сторонние службы из Diagnostics-Performance (за актуальные 25 загрузок)
    for c in &recent_culprits {
        if !matches!(
            c.category,
            BottleneckCategory::Driver
                | BottleneckCategory::Service
                | BottleneckCategory::ServiceTimeoutOrError
                | BottleneckCategory::BackgroundOptimization
        ) {
            continue;
        }
        if classify_process_role(&c.name, c.detail_path.as_deref())
            != SystemProcessRole::UserApp
        {
            continue;
        }
        if c.avg_ms < 1_500 && c.max_severity < Severity::Critical {
            continue;
        }
        if c.occurrences < 2 && c.max_severity < Severity::Critical {
            continue;
        }
        let priority = if c.max_severity == Severity::Critical || c.avg_ms >= 3_500 {
            RecommendationPriority::High
        } else {
            RecommendationPriority::Medium
        };
        let saving = (c.median_ms / 2).min(10_000);
        if saving >= 500 {
            estimated_savings_ms = estimated_savings_ms.saturating_add(saving);
        }
        let (title, action) = match c.category {
            BottleneckCategory::Driver => (
                format!("Проверить драйвер: {}", c.name),
                format!(
                    "Обновите или переустановите драйвер «{}» (сайт производителя устройства / Диспетчер устройств).",
                    c.name
                ),
            ),
            BottleneckCategory::Service | BottleneckCategory::ServiceTimeoutOrError => (
                format!("Проверить службу: {}", c.name),
                format!(
                    "Откройте services.msc и проверьте службу «{}»: если она сторонняя, переведите в «Вручную» или «Автоматически (отложенный запуск)».",
                    c.name
                ),
            ),
            _ => (
                format!("Проверить фоновую оптимизацию: {}", c.name),
                format!(
                    "Проверьте задачу «{}» и состояние системного SSD (свободное место ≥ 15%, включённый TRIM).",
                    c.name
                ),
            ),
        };
        items.push(RecommendationItem {
            priority,
            category: c.category.label_ru().to_owned(),
            target: c.name.clone(),
            title,
            evidence: format!(
                "Замечено в {} из последних {} загрузок: среднее {}, максимум {}.",
                c.occurrences,
                recent_cap,
                format_ms(c.avg_ms),
                format_ms(c.max_ms)
            ),
            action,
            path_or_location: c.detail_path.clone(),
            estimated_saving_ms: if saving >= 500 { Some(saving) } else { None },
            search_hint: Some(c.name.clone()),
        });
    }

    // 3. Повторяющиеся сбои служб и драйверов (SCM) за последние 15 загрузок
    let scm_slice = &records[..records.len().min(15)];
    let scm_n = scm_slice.len().max(1);
    let mut scm_counts: HashMap<(u32, String), (usize, String, Severity, Option<u64>)> =
        HashMap::new();
    for rec in scm_slice {
        for iss in &rec.service_issues {
            let key = (iss.event_id, iss.service_or_driver.clone());
            let entry = scm_counts
                .entry(key)
                .or_insert_with(|| (0, iss.summary.clone(), iss.severity, iss.timeout_ms));
            entry.0 += 1;
        }
    }

    let mut scm_vec: Vec<_> = scm_counts.into_iter().collect();
    scm_vec.sort_by(|a, b| {
        b.1.2
            .cmp(&a.1.2)
            .then_with(|| b.1.0.cmp(&a.1.0))
            .then_with(|| a.0.1.cmp(&b.0.1))
    });

    for ((ev_id, svc_name), (count, summary, sev, timeout_ms)) in scm_vec {
        if count < 2 && sev < Severity::Critical {
            continue;
        }
        let svc_l = svc_name.to_ascii_lowercase();
        let (priority, title, action) = match ev_id {
            7009 | 7011 | 7022 => (
                RecommendationPriority::High,
                format!("Устранить таймаут службы «{svc_name}» (SCM {ev_id})"),
                format!(
                    "Служба зависает или не отвечает при старте (задержка до {} с). Откройте services.msc, проверьте зависимости, переведите в «Вручную» или переустановите связанное ПО.",
                    timeout_ms.unwrap_or(30_000) / 1000
                ),
            ),
            7000 if summary.contains("не найден") => (
                RecommendationPriority::Medium,
                format!("Очистить «осиротевшую» службу «{svc_name}» (SCM 7000)"),
                format!(
                    "Windows при каждой загрузке пытается запустить «{svc_name}», но файл отсутствует (хвост после удаления программы/VPN). Если программа уже удалена, отключите службу в services.msc или удалите от администратора: sc delete \"{svc_name}\"."
                ),
            ),
            7026 => (
                RecommendationPriority::Medium,
                format!("Проверить незагруженные драйверы запуска: {svc_name} (SCM 7026)"),
                "Эти драйверы прописаны на старт с ядром, но не загружаются (часто остатки утилит материнской платы, разгона или старого ПО). Проверьте их через Autoruns (вкладка Drivers) и отключите неиспользуемые.".to_owned(),
            ),
            7023 if svc_l.contains("скачанных карт") || svc_l.contains("mapsbroker") => (
                RecommendationPriority::Info,
                "Отключить неиспользуемую службу «Диспетчер скачанных карт» (MapsBroker)".to_owned(),
                "Служба стабильно завершается ошибкой при старте. Если офлайн-карты Windows не нужны, в services.msc переведите «Диспетчер скачанных карт» в «Отключена».".to_owned(),
            ),
            _ => (
                if sev == Severity::Critical {
                    RecommendationPriority::High
                } else {
                    RecommendationPriority::Medium
                },
                format!("Проверить сбойную службу «{svc_name}» (SCM {ev_id})"),
                format!(
                    "Служба стабильно падает при загрузке ({summary}). Проверьте её в services.msc и переведите в «Вручную» или обновите связанное ПО."
                ),
            ),
        };

        if let Some(t) = timeout_ms {
            estimated_savings_ms = estimated_savings_ms.saturating_add(t / 2);
        }

        items.push(RecommendationItem {
            priority,
            category: "Службы / Драйверы".to_owned(),
            target: svc_name.clone(),
            title,
            evidence: format!("Повторяется в {count} из {scm_n} последних загрузок. {summary}."),
            action,
            path_or_location: Some(format!("services.msc (EventID SCM {ev_id})")),
            estimated_saving_ms: timeout_ms.map(|t| t / 2),
            search_hint: Some(svc_name),
        });
    }

    // 4. Winlogon (TrustedInstaller / Profiles)
    for c in &recent_culprits {
        if c.category == BottleneckCategory::WinlogonSubscriber {
            let nl = c.name.to_ascii_lowercase();
            if nl.contains("trustedinstaller") && c.max_ms >= 15_000 {
                items.push(RecommendationItem {
                    priority: RecommendationPriority::Info,
                    category: "Обновления Windows".to_owned(),
                    target: c.name.clone(),
                    title: "Редкие долгие загрузки вызывал TrustedInstaller (установка обновлений)".to_owned(),
                    evidence: format!(
                        "Замечено {} раз: среднее {}, пик {}.",
                        c.occurrences,
                        format_ms(c.avg_ms),
                        format_ms(c.max_ms)
                    ),
                    action: "Это нормальное поведение при установке обновлений Windows, а не постоянный тормоз ПК.".to_owned(),
                    path_or_location: None,
                    estimated_saving_ms: None,
                    search_hint: Some("TrustedInstaller".to_owned()),
                });
            } else if nl.contains("profiles") && c.avg_ms >= 2_000 {
                items.push(RecommendationItem {
                    priority: RecommendationPriority::Medium,
                    category: "Профиль Windows".to_owned(),
                    target: c.name.clone(),
                    title: "Замедленная загрузка профиля пользователя (Winlogon: Profiles)".to_owned(),
                    evidence: format!(
                        "Среднее время {}, пик {} ({} загрузок).",
                        format_ms(c.avg_ms),
                        format_ms(c.max_ms),
                        c.occurrences
                    ),
                    action: "Почистите %TEMP%, уберите лишние тяжёлые файлы с Рабочего стола и проверьте облачную синхронизацию при входе.".to_owned(),
                    path_or_location: None,
                    estimated_saving_ms: Some(c.avg_ms / 2),
                    search_hint: Some("Profiles".to_owned()),
                });
            }
        }
    }

    // 5. Время BIOS/UEFI и тип загрузки
    if let Some(bios_med) = recent_stats.median_bios_ms.or(full_stats.median_bios_ms)
        && bios_med >= 8_500
    {
        items.push(RecommendationItem {
            priority: RecommendationPriority::Info,
            category: "BIOS / UEFI".to_owned(),
            target: "BIOS / UEFI POST".to_owned(),
            title: format!("Инициализация BIOS/UEFI занимает ~{}", format_ms(bios_med)),
            evidence: format!(
                "Медианное время от включения питания до старта ядра Windows составляет {}.",
                format_ms(bios_med)
            ),
            action: "Если хотите ускорить старт до логотипа Windows: проверьте в UEFI BIOS опции Fast Boot, таймер задержки логотипа (1 сек) и Memory Context Restore (для DDR5).".to_owned(),
            path_or_location: Some("UEFI BIOS / Kernel-Boot 30".to_owned()),
            estimated_saving_ms: None,
            search_hint: None,
        });
    }

    let cold_recent = scm_slice
        .iter()
        .filter(|r| r.boot_type == BootType::ColdBoot)
        .count();
    let active_med_os = recent_stats.median_os_ms.or(full_stats.median_os_ms);
    if cold_recent >= 5 && active_med_os.is_some_and(|m| m >= 40_000) {
        items.push(RecommendationItem {
            priority: RecommendationPriority::Info,
            category: "Режим запуска Windows".to_owned(),
            target: "Fast Startup".to_owned(),
            title: "Все недавние загрузки — «Холодная загрузка» (без Fast Startup)".to_owned(),
            evidence: format!("Из последних {} загрузок {} были холодными (BootType=0).", scm_slice.len(), cold_recent),
            action: "Если нет двойной загрузки с Linux, включение «Быстрого запуска» в Панели управления → Электропитание → Действия кнопок питания обычно ускоряет старт ядра на 3–8 с.".to_owned(),
            path_or_location: Some("Панель управления → Электропитание".to_owned()),
            estimated_saving_ms: None,
            search_hint: None,
        });
    }

    // 6. Аварийные выключения
    let crash_boots = scm_slice
        .iter()
        .filter(|r| r.unexpected_shutdown_before)
        .count();
    if crash_boots > 0 {
        items.push(RecommendationItem {
            priority: RecommendationPriority::Medium,
            category: "Стабильность питания".to_owned(),
            target: "Kernel-Power 41".to_owned(),
            title: format!("Зафиксированы аварийные выключения ({crash_boots} из последних {scm_n})"),
            evidence: "После аварийного отключения питания или BSOD следующая загрузка проходит дольше из-за проверок диска и восстановления.".to_owned(),
            action: "Проверьте стабильность питания, температуры и драйверы видеокарты/чипсета (журнал System: Kernel-Power 41 / BugCheck).".to_owned(),
            path_or_location: Some("Журнал System (EventID 41 / 6008)".to_owned()),
            estimated_saving_ms: None,
            search_hint: None,
        });
    }

    // 7. Подсказка про режим Администратора (если в базе ещё ни разу не собирался Diagnostics-Performance)
    let has_any_diag = records.iter().any(|r| r.phases.diag_perf.is_some());
    if access.diag_perf_access_denied && !access.diag_perf_ok && !has_any_diag {
        items.push(RecommendationItem {
            priority: RecommendationPriority::Info,
            category: "Глубина диагностики".to_owned(),
            target: "Diagnostics-Performance".to_owned(),
            title: "Доступна дополнительная проверка драйверов и служб ядра (EventID 100..110)".to_owned(),
            evidence: "Канал Diagnostics-Performance/Operational требует прав Администратора.".to_owned(),
            action: "Нажмите кнопку «Режим админа (+DiagPerf)» в верхней панели — программа дополнительно проверит, не тормозят ли загрузку конкретные драйверы и системные службы.".to_owned(),
            path_or_location: Some("Microsoft-Windows-Diagnostics-Performance/Operational".to_owned()),
            estimated_saving_ms: None,
            search_hint: None,
        });
    }

    // Сортируем по приоритету и реальной экономии времени
    items.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| {
                b.estimated_saving_ms
                    .unwrap_or(0)
                    .cmp(&a.estimated_saving_ms.unwrap_or(0))
            })
            .then_with(|| a.title.cmp(&b.title))
    });

    if let Some(med) = active_med_os {
        estimated_savings_ms = estimated_savings_ms.min((med * 55) / 100);
    }

    OptimizationReport {
        generated_at: Local::now().format("%d.%m.%Y %H:%M:%S").to_string(),
        analyzed_boots: full_stats.total_records,
        recent_window_boots: recent_cap,
        detailed_boots: full_stats.detailed_records,
        median_os_ms: active_med_os,
        median_bios_ms: recent_stats.median_bios_ms.or(full_stats.median_bios_ms),
        estimated_savings_ms,
        items,
    }
}
