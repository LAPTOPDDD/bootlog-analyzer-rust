use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};

/// Глубина телеметрии, собранной для конкретной загрузки ПК.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TelemetryDepth {
    /// Только системный журнал (BIOS/UEFI + Kernel + ошибки служб).
    BasicSystemOnly,
    /// Системный журнал + Winlogon (Ядро и профиль, но логи Shell-Core уже ротированы Windows).
    WinlogonOnly,
    /// Подробная телеметрия (BIOS + Ядро + Winlogon/Профиль + Explorer + Автозагрузка Shell-Core + Службы).
    /// Доступна всегда, даже без прав администратора.
    Detailed,
    /// Полная телеметрия: Detailed + Microsoft-Windows-Diagnostics-Performance/Operational (EventID 100..110).
    Full,
}

impl TelemetryDepth {
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::BasicSystemOnly => "Базовая (BIOS + System)",
            Self::WinlogonOnly => "Частичная (Ядро + Winlogon)",
            Self::Detailed => "Подробная (Shell + Winlogon)",
            Self::Full => "Полная (+Diagnostics-Perf)",
        }
    }

    pub fn has_os_breakdown(self) -> bool {
        matches!(self, Self::Detailed | Self::Full)
    }
}

/// Тип загрузки Windows из Microsoft-Windows-Kernel-Boot EventID 27.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BootType {
    ColdBoot,
    FastStartup,
    HibernateResume,
    Unknown(u32),
}

impl BootType {
    pub fn from_raw(val: u32) -> Self {
        match val {
            0 => Self::ColdBoot,
            1 => Self::FastStartup,
            2 => Self::HibernateResume,
            other => Self::Unknown(other),
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            Self::ColdBoot => "Холодная загрузка",
            Self::FastStartup => "Быстрый запуск (Fast Startup)",
            Self::HibernateResume => "Выход из гибернации",
            Self::Unknown(_) => "Неизвестный тип",
        }
    }

    pub fn short_ru(self) -> &'static str {
        match self {
            Self::ColdBoot => "Холодная",
            Self::FastStartup => "FastStart",
            Self::HibernateResume => "Гибернация",
            Self::Unknown(_) => "Другой",
        }
    }
}

/// Уровень влияния виновника / события на скорость загрузки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Info => "Норма",
            Self::Warning => "Замедляет",
            Self::Critical => "Тормозит",
        }
    }
}

/// Категория компонента, повлиявшего на загрузку.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BottleneckCategory {
    StartupApp,
    UwpStartupApp,
    Driver,
    Service,
    WinlogonSubscriber,
    ServiceTimeoutOrError,
    OsSubsystem,
    BackgroundOptimization,
}

impl BottleneckCategory {
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::StartupApp => "Автозагрузка (Run)",
            Self::UwpStartupApp => "Автозагрузка (UWP)",
            Self::Driver => "Драйвер",
            Self::Service => "Служба",
            Self::WinlogonSubscriber => "Вход / Профиль",
            Self::ServiceTimeoutOrError => "Сбой / Таймаут службы",
            Self::OsSubsystem => "Подсистема ОС",
            Self::BackgroundOptimization => "Фоновая оптимизация",
        }
    }
}

/// Официальная сводка из Microsoft-Windows-Diagnostics-Performance/Operational EventID 100.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiagPerfSummary {
    pub boot_time_ms: u64,
    pub main_path_ms: u64,
    pub post_boot_ms: u64,
    pub kernel_init_ms: Option<u64>,
    pub driver_init_ms: Option<u64>,
    pub devices_init_ms: Option<u64>,
    pub prefetch_init_ms: Option<u64>,
    pub smss_init_ms: Option<u64>,
    pub critical_services_ms: Option<u64>,
    pub user_profile_ms: Option<u64>,
    pub machine_profile_ms: Option<u64>,
    pub explorer_init_ms: Option<u64>,
    pub num_startup_apps: Option<u32>,
    pub is_degraded: bool,
}

/// Разбивка времени загрузки по фазам (в миллисекундах).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhaseBreakdown {
    /// Время инициализации BIOS / UEFI POST (`LoadOSImageStart`).
    pub bios_firmware_ms: Option<u64>,
    /// Время загрузчика Windows Boot Manager (`ExitBootServicesExit - LoadOSImageStart`).
    pub bootloader_ms: Option<u64>,
    /// Ожидание ввода BitLocker / меню загрузки (`Kernel-Boot` 32).
    pub boot_menu_wait_ms: Option<u64>,
    /// Инициализация ядра, драйверов и служб до готовности Winlogon.
    pub kernel_to_winlogon_ms: Option<u64>,
    /// Ожидание ввода пароля / PIN пользователем (НЕ включается в чистое время ОС!).
    pub user_auth_wait_ms: Option<u64>,
    /// Загрузка профиля пользователя и подписчиков Winlogon (Profiles, GPClient, TermSrv, Sens).
    pub winlogon_profile_ms: Option<u64>,
    /// Инициализация рабочего стола Explorer / AppResolver до готовности PostShell.
    pub explorer_shell_ms: Option<u64>,
    /// Отложенная пауза Windows после рабочего стола до запуска очереди автозагрузки (`StartupDelay` / UWP).
    #[serde(default)]
    pub post_shell_delay_ms: Option<u64>,
    /// Время выполнения приложений автозагрузки (`Shell-Core` 9707/9708 + 62408/62409).
    pub startup_apps_ms: Option<u64>,
    /// Официальные данные Diagnostics-Performance (если были доступны права).
    pub diag_perf: Option<DiagPerfSummary>,
}

impl PhaseBreakdown {
    /// Суммарное время до старта ядра Windows (BIOS/UEFI + BootMgr).
    pub fn firmware_total_ms(&self) -> Option<u64> {
        match (self.bios_firmware_ms, self.bootloader_ms) {
            (Some(b), Some(l)) => Some(b.saturating_add(l)),
            (Some(b), None) => Some(b),
            (None, Some(l)) => Some(l),
            (None, None) => None,
        }
    }

    /// Время ядра + профиля (доступно даже для `WinlogonOnly` записей).
    pub fn kernel_and_logon_ms(&self) -> Option<u64> {
        match (self.kernel_to_winlogon_ms, self.winlogon_profile_ms) {
            (Some(k), Some(w)) => Some(k.saturating_add(w)),
            (Some(k), None) => Some(k),
            _ => None,
        }
    }

    /// Чистое время загрузки Windows (от старта ядра до завершения автозагрузки, БЕЗ паузы на ввод пароля!).
    /// Возвращает `Some` только если есть полные данные (Diagnostics-Performance или Shell-Core),
    /// чтобы не смешивать неполные старые записи (`WinlogonOnly`) с полными в медиане и тренде.
    pub fn os_clean_boot_ms(&self) -> Option<u64> {
        if let Some(ref dp) = self.diag_perf {
            if dp.boot_time_ms > 0 {
                return Some(dp.boot_time_ms);
            }
        }
        // Требуем наличие данных рабочего стола / автозагрузки (Shell-Core)
        if self.startup_apps_ms.is_none() && self.explorer_shell_ms.is_none() {
            return None;
        }
        let sum: u64 = [
            self.kernel_to_winlogon_ms,
            self.winlogon_profile_ms,
            self.explorer_shell_ms,
            self.post_shell_delay_ms,
            self.startup_apps_ms,
        ]
        .into_iter()
        .flatten()
        .sum();
        if sum > 0 { Some(sum) } else { None }
    }

    /// Время до готовности рабочего стола (без отложенной очереди `StartupDelay` и автозагрузки).
    pub fn desktop_ready_ms(&self) -> Option<u64> {
        if let Some(ref dp) = self.diag_perf {
            if dp.main_path_ms > 0 {
                return Some(dp.main_path_ms);
            }
        }
        if self.explorer_shell_ms.is_none() {
            return None;
        }
        let sum: u64 = [
            self.kernel_to_winlogon_ms,
            self.winlogon_profile_ms,
            self.explorer_shell_ms,
        ]
        .into_iter()
        .flatten()
        .sum();
        if sum > 0 { Some(sum) } else { None }
    }

    /// Полное время загрузки от нажатия кнопки питания (BIOS/UEFI + BootMgr + ОС, без паузы ввода пароля).
    pub fn total_with_firmware_ms(&self) -> Option<u64> {
        match (self.firmware_total_ms(), self.os_clean_boot_ms()) {
            (Some(fw), Some(os)) => Some(fw.saturating_add(os)),
            (None, Some(os)) => Some(os),
            _ => None,
        }
    }
}

/// Конкретный процесс, программа, служба или драйвер, участвовавший или тормозивший загрузку.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BottleneckItem {
    /// Короткое нормализованное имя (например `PhoneExperienceHost.exe`, `Type.exe`, `setup.exe`, `Profiles`).
    pub name: String,
    /// Полная командная строка или путь к файлу, если известен.
    pub detail_path: Option<String>,
    pub category: BottleneckCategory,
    /// Длительность выполнения/задержки в миллисекундах.
    pub duration_ms: u64,
    /// Деградация сверх нормы Windows (из Diagnostics-Performance 101..110), если доступна.
    pub degradation_ms: Option<u64>,
    /// Смещение старта этого элемента от старта ядра ОС (`Kernel-General 12`), в мс.
    pub offset_from_boot_ms: Option<u64>,
    /// PID процесса, если известен.
    pub pid: Option<u32>,
    /// Источник события (например `Shell-Core 9707/9708`, `DiagPerf 101`, `Winlogon 811/812`, `SCM 7009`).
    pub source: String,
    pub severity: Severity,
    /// Человекочитаемая причина, почему элемент выделен.
    pub reason: String,
}

impl BottleneckItem {
    /// Ключ для сопоставления одного и того же процесса между разными загрузками.
    pub fn normalized_key(&self) -> String {
        format!("{:?}::{}", self.category, self.name.to_ascii_lowercase())
    }
}

/// Сбой или предупреждение службы / драйвера во время загрузки (Service Control Manager / Kernel-Power).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceIssue {
    pub event_id: u32,
    pub time_utc: DateTime<Utc>,
    pub offset_from_boot_ms: Option<u64>,
    pub service_or_driver: String,
    pub summary: String,
    pub timeout_ms: Option<u64>,
    pub severity: Severity,
}

/// Запись автозагрузки Windows (реестр Run/RunOnce, папки Startup) с состоянием Вкл/Откл.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub name: String,
    pub command: String,
    /// Источник (`HKCU\Run`, `HKLM\Run`, `HKLM\WOW6432\Run`, `Startup (User)`, `Startup (All Users)`).
    pub location: String,
    /// Включено ли (с учётом `StartupApproved`).
    pub enabled: bool,
}

impl StartupEntry {
    pub fn identity_key(&self) -> String {
        format!(
            "{}::{}",
            self.location.to_ascii_lowercase(),
            self.name.to_ascii_lowercase()
        )
    }
}

/// Снимок запущенного процесса (для текущей загрузки).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub working_set_bytes: u64,
    pub cpu_total_ms: u64,
    /// Время старта процесса (UTC), если удалось получить `GetProcessTimes`.
    pub started_at_utc: Option<DateTime<Utc>>,
    /// Через сколько мс после старта ядра ОС запустился процесс (может быть <0 для ранних системных).
    pub started_after_boot_ms: Option<i64>,
    pub suspicious_reasons: Vec<String>,
}

/// Полная карточка одной загрузки компьютера в истории.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootRecord {
    /// Уникальный стабильный ключ загрузки (`boot-<LastBootId>` или timestamp UTC).
    pub key: String,
    /// Системный порядковый номер загрузки Windows из `Kernel-Boot` 20 (`LastBootId`).
    pub boot_id: Option<u32>,
    /// Точное время старта ядра ОС (UTC) из `Kernel-General` 12 `StartTime`.
    pub boot_start_utc: DateTime<Utc>,
    /// Когда этот снимок был последний раз обновлён/дополнен.
    pub last_updated_utc: DateTime<Utc>,
    pub boot_type: BootType,
    /// Версия Windows (например `10.0.26100.10248`).
    pub os_version: Option<String>,
    pub last_shutdown_clean: Option<bool>,
    pub unexpected_shutdown_before: bool,
    pub telemetry_depth: TelemetryDepth,
    pub phases: PhaseBreakdown,
    /// Все зафиксированные элементы и виновники, отсортированные по критичности и длительности.
    pub bottlenecks: Vec<BottleneckItem>,
    /// Ошибки и таймауты служб / драйверов в первые минуты после загрузки.
    pub service_issues: Vec<ServiceIssue>,
    /// Снимок настроенной автозагрузки (заполняется при захвате текущей загрузки).
    pub startup_inventory: Vec<StartupEntry>,
    /// Снимок ранних / тяжёлых процессов (заполняется при захвате текущей загрузки).
    pub processes: Vec<ProcessSnapshot>,
    /// Пользовательская заметка (можно подписать загрузку, например «Удалил Type.exe» или «Обновил драйвер»).
    #[serde(default)]
    pub note: String,
}

impl BootRecord {
    pub fn local_time_str(&self) -> String {
        let local: DateTime<Local> = self.boot_start_utc.with_timezone(&Local);
        local.format("%d.%m.%Y %H:%M:%S").to_string()
    }

    pub fn local_short_str(&self) -> String {
        let local: DateTime<Local> = self.boot_start_utc.with_timezone(&Local);
        local.format("%d.%m %H:%M").to_string()
    }

    pub fn primary_os_ms(&self) -> Option<u64> {
        self.phases.os_clean_boot_ms()
    }

    pub fn total_with_bios_ms(&self) -> Option<u64> {
        self.phases.total_with_firmware_ms()
    }

    pub fn critical_count(&self) -> usize {
        self.bottlenecks
            .iter()
            .filter(|b| b.severity == Severity::Critical)
            .count()
            + self
                .service_issues
                .iter()
                .filter(|s| s.severity == Severity::Critical)
                .count()
    }

    pub fn warning_count(&self) -> usize {
        self.bottlenecks
            .iter()
            .filter(|b| b.severity == Severity::Warning)
            .count()
            + self
                .service_issues
                .iter()
                .filter(|s| s.severity == Severity::Warning)
                .count()
    }

    /// Главный виновник этой загрузки (если есть).
    pub fn top_culprit(&self) -> Option<&BottleneckItem> {
        self.bottlenecks
            .iter()
            .filter(|b| b.severity >= Severity::Warning)
            .max_by_key(|b| (b.severity, b.degradation_ms.unwrap_or(b.duration_ms), b.duration_ms))
            .or_else(|| self.bottlenecks.iter().max_by_key(|b| b.duration_ms))
    }
}

/// Статус доступа к системным каналам Windows Event Log.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelemetryAccess {
    pub is_elevated: bool,
    pub system_log_ok: bool,
    pub winlogon_log_ok: bool,
    pub shell_core_log_ok: bool,
    pub diag_perf_access_denied: bool,
    pub diag_perf_ok: bool,
    pub diag_perf_events_found: usize,
}

/// Сводная статистика по всей истории загрузок.
#[derive(Debug, Clone, Default)]
pub struct HistoryStats {
    pub total_records: usize,
    pub detailed_records: usize,
    pub median_os_ms: Option<u64>,
    pub avg_os_ms: Option<u64>,
    pub min_os_ms: Option<u64>,
    pub max_os_ms: Option<u64>,
    pub median_total_ms: Option<u64>,
    pub median_bios_ms: Option<u64>,
    /// Тренд (разница среднего последних 3 подробных загрузок против предыдущих 3, мс; <0 = ускорилось).
    pub recent_trend_ms: Option<i64>,
    /// Карта: ключ загрузки -> коэффициент к медиане (`1.00` = медиана, `1.45` = на 45% медленнее медианы).
    pub anomaly_ratios: std::collections::HashMap<String, f64>,
    /// Медианная длительность по каждому нормализованному виновнику across all boots.
    pub culprit_medians: std::collections::HashMap<String, u64>,
}

/// Сравнение двух загрузок: `current` против `baseline` (например предыдущей).
#[derive(Debug, Clone, Default)]
pub struct BootDiff {
    pub baseline_key: String,
    pub baseline_label: String,
    pub current_key: String,
    pub current_label: String,
    pub os_delta_ms: Option<i64>,
    pub total_delta_ms: Option<i64>,
    pub bios_delta_ms: Option<i64>,
    pub kernel_delta_ms: Option<i64>,
    pub winlogon_delta_ms: Option<i64>,
    pub explorer_delta_ms: Option<i64>,
    pub startup_apps_delta_ms: Option<i64>,
    pub os_version_changed: Option<(String, String)>,
    pub boot_type_changed: Option<(BootType, BootType)>,
    pub culprit_changes: Vec<CulpritDelta>,
    pub startup_added: Vec<StartupEntry>,
    pub startup_removed: Vec<StartupEntry>,
    pub startup_toggled: Vec<(StartupEntry, bool)>,
    pub new_service_issues: Vec<String>,
    pub resolved_service_issues: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum CulpritChangeKind {
    Added,
    Removed,
    Slower,
    Faster,
}

#[derive(Debug, Clone)]
pub struct CulpritDelta {
    pub name: String,
    pub category: BottleneckCategory,
    pub kind: CulpritChangeKind,
    pub baseline_ms: Option<u64>,
    pub current_ms: Option<u64>,
    pub delta_ms: i64,
}

/// Агрегированный рейтинг виновника по всей истории.
#[derive(Debug, Clone)]
pub struct CulpritAggregate {
    pub name: String,
    pub category: BottleneckCategory,
    pub detail_path: Option<String>,
    pub occurrences: usize,
    pub critical_hits: usize,
    pub warning_hits: usize,
    pub avg_ms: u64,
    pub median_ms: u64,
    pub max_ms: u64,
    pub total_ms: u64,
    pub last_seen_utc: DateTime<Utc>,
    /// Тренд между ранней и поздней половиной наблюдений (>0 = стал медленнее).
    pub trend_ms: Option<i64>,
    pub max_severity: Severity,
}

/// Результат синхронизации журналов Windows и локальной базы истории.
#[derive(Debug, Clone)]
pub struct SyncReport {
    pub total_in_history: usize,
    pub newly_added: usize,
    pub updated_existing: usize,
    pub access: TelemetryAccess,
    pub storage_path: std::path::PathBuf,
}

/// Хранилище на диске.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryStore {
    pub schema_version: u32,
    pub machine_name: String,
    pub records: Vec<BootRecord>,
}

impl Default for HistoryStore {
    fn default() -> Self {
        Self {
            schema_version: 2,
            machine_name: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".into()),
            records: Vec::new(),
        }
    }
}

/// Форматирование миллисекунд в читаемую строку (`0.45 с`, `6.84 с`, `1м 12.4с`).
pub fn format_ms(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms} мс")
    } else if ms < 60_000 {
        format!("{:.2} с", ms as f64 / 1000.0)
    } else {
        let mins = ms / 60_000;
        let secs = (ms % 60_000) as f64 / 1000.0;
        format!("{mins}м {secs:.1}с")
    }
}

/// Форматирование дельты со знаком (`+4.20 с`, `-1.85 с`, `0 мс`).
pub fn format_delta_ms(delta: i64) -> String {
    if delta == 0 {
        return "0 мс".to_owned();
    }
    let sign = if delta > 0 { "+" } else { "−" };
    let abs = delta.unsigned_abs();
    if abs < 1_000 {
        format!("{sign}{abs} мс")
    } else if abs < 60_000 {
        format!("{sign}{:.2} с", abs as f64 / 1000.0)
    } else {
        let mins = abs / 60_000;
        let secs = (abs % 60_000) as f64 / 1000.0;
        format!("{sign}{mins}м {secs:.1}с")
    }
}
