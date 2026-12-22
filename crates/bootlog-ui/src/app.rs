use crate::charts::ChartMetric;
use crate::theme;
use crate::views;
use bootlog_core::{
    BootRecord, HistoryStats, OptimizationReport, ProcessSnapshot, StartupEntry, SyncReport,
    TelemetryAccess, collect_processes, collect_startup_inventory, compute_history_stats,
    export_history_csv, generate_recommendations, install_autocollect_task,
    is_autocollect_task_installed, is_process_elevated, load_history, locate_cli_executable,
    open_in_shell, relaunch_as_admin, storage_dir, sync_and_save, uninstall_autocollect_task,
    update_record_note,
};
use chrono::Local;
use eframe::egui::{self, Frame, Margin};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Overview,
    Compare,
    Culprits,
    StartupAndProcesses,
}

impl ActiveTab {
    pub fn label(self) -> &'static str {
        match self {
            Self::Overview => "История и анализ",
            Self::Compare => "Сравнение загрузок (Diff)",
            Self::Culprits => "Рейтинг тормозов",
            Self::StartupAndProcesses => "Автозагрузка и процессы",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryFilter {
    DetailedOnly,
    All,
    SlowOnly,
    WithIssues,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CulpritFilter {
    All,
    StartupApps,
    SystemAndWinlogon,
    DriversAndServices,
}

impl CulpritFilter {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::StartupApps => "Автозагрузка",
            Self::SystemAndWinlogon => "Вход / Explorer / ОС",
            Self::DriversAndServices => "Драйверы и службы",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSort {
    EarlyBoot,
    Memory,
    Cpu,
}

impl ProcessSort {
    pub fn label(self) -> &'static str {
        match self {
            Self::EarlyBoot => "Ранний старт",
            Self::Memory => "Память",
            Self::Cpu => "CPU",
        }
    }
}

struct SyncOutcome {
    records: Vec<BootRecord>,
    report: SyncReport,
    startup: Vec<StartupEntry>,
    processes: Vec<ProcessSnapshot>,
}

pub struct BootLogApp {
    pub active_tab: ActiveTab,
    pub chart_metric: ChartMetric,
    pub history_filter: HistoryFilter,
    pub culprit_filter: CulpritFilter,
    pub process_sort: ProcessSort,
    pub search_query: String,
    pub process_search: String,
    pub startup_only_enabled: bool,

    pub records: Vec<BootRecord>,
    pub stats: HistoryStats,
    pub access: TelemetryAccess,
    pub selected_key: Option<String>,
    pub note_draft: String,

    pub compare_a_key: Option<String>,
    pub compare_b_key: Option<String>,

    pub live_startup: Vec<StartupEntry>,
    pub live_processes: Vec<ProcessSnapshot>,

    pub autocollect_installed: bool,
    pub status: String,

    pub recommendations_open: bool,
    pub recommendations_as_text: bool,
    pub recommendations_report: Option<OptimizationReport>,
    pub recommendations_saved_path: Option<PathBuf>,
    pub recommendations_notice: String,

    pub sync_in_progress: bool,
    sync_rx: Option<Receiver<Result<SyncOutcome, String>>>,
    initial_sync_kicked: bool,
}

impl BootLogApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::configure_theme_and_fonts(&cc.egui_ctx);

        let records = load_history().unwrap_or_default();
        let stats = compute_history_stats(&records);
        let selected_key = records.first().map(|r| r.key.clone());
        let note_draft = records.first().map(|r| r.note.clone()).unwrap_or_default();
        let compare_a_key = records.first().map(|r| r.key.clone());
        let compare_b_key = records.get(1).map(|r| r.key.clone());

        let elevated = is_process_elevated();
        let autocollect_installed = is_autocollect_task_installed();

        let live_startup = collect_startup_inventory();
        let latest_boot_t = records.first().map(|r| r.boot_start_utc);
        let live_processes = collect_processes(latest_boot_t, 120);

        Self {
            active_tab: ActiveTab::Overview,
            chart_metric: ChartMetric::OsByPhases,
            history_filter: HistoryFilter::DetailedOnly,
            culprit_filter: CulpritFilter::All,
            process_sort: ProcessSort::EarlyBoot,
            search_query: String::new(),
            process_search: String::new(),
            startup_only_enabled: false,
            records,
            stats,
            access: TelemetryAccess {
                is_elevated: elevated,
                ..Default::default()
            },
            selected_key,
            note_draft,
            compare_a_key,
            compare_b_key,
            live_startup,
            live_processes,
            autocollect_installed,
            status: "Загрузка и синхронизация журналов Windows...".to_owned(),
            recommendations_open: false,
            recommendations_as_text: false,
            recommendations_report: None,
            recommendations_saved_path: None,
            recommendations_notice: String::new(),
            sync_in_progress: false,
            sync_rx: None,
            initial_sync_kicked: false,
        }
    }

    pub fn open_recommendations_modal(&mut self) {
        self.live_startup = collect_startup_inventory();
        let report = generate_recommendations(&self.records, &self.live_startup, &self.access);
        self.recommendations_report = Some(report);
        self.recommendations_open = true;
        self.recommendations_notice.clear();
    }

    pub fn save_recommendations_txt(&mut self) {
        let Some(ref report) = self.recommendations_report else {
            return;
        };
        let dir = match storage_dir() {
            Ok(d) => d,
            Err(e) => {
                self.recommendations_notice = format!("Ошибка каталога: {e}");
                return;
            }
        };
        let fname = format!(
            "bootlog_recommendations_{}.txt",
            Local::now().format("%Y%m%d_%H%M%S")
        );
        let path = dir.join(fname);
        match report.save_to_txt(&path) {
            Ok(()) => {
                self.recommendations_notice = format!("Сохранено в файл: {}", path.display());
                self.status = format!("Рекомендации сохранены: {}", path.display());
                self.recommendations_saved_path = Some(path);
            }
            Err(e) => {
                self.recommendations_notice = format!("Ошибка записи: {e}");
            }
        }
    }

    pub fn open_saved_recommendations_file(&mut self) {
        if let Some(ref p) = self.recommendations_saved_path
            && let Err(e) = open_in_shell(p)
        {
            self.recommendations_notice = format!("Не удалось открыть файл: {e}");
        }
    }

    pub fn open_storage_folder(&mut self) {
        if let Ok(dir) = storage_dir()
            && let Err(e) = open_in_shell(&dir)
        {
            self.recommendations_notice = format!("Не удалось открыть папку: {e}");
        }
    }

    pub fn start_background_sync(&mut self, ctx: &egui::Context) {
        if self.sync_in_progress {
            return;
        }
        self.sync_in_progress = true;
        self.status = "Чтение журналов Windows (System, Winlogon, Shell-Core, Diagnostics-Perf)...".to_owned();

        let (tx, rx) = mpsc::channel();
        self.sync_rx = Some(rx);
        let repaint_ctx = ctx.clone();

        thread::spawn(move || {
            let res = sync_and_save(100)
                .map(|(store, report)| {
                    let latest_t = store.records.first().map(|r| r.boot_start_utc);
                    let startup = collect_startup_inventory();
                    let processes = collect_processes(latest_t, 120);
                    SyncOutcome {
                        records: store.records,
                        report,
                        startup,
                        processes,
                    }
                })
                .map_err(|e| e.to_string());
            let _ = tx.send(res);
            repaint_ctx.request_repaint();
        });
    }

    fn poll_background_sync(&mut self) {
        let Some(ref rx) = self.sync_rx else {
            return;
        };
        if let Ok(result) = rx.try_recv() {
            self.sync_in_progress = false;
            self.sync_rx = None;
            match result {
                Ok(out) => {
                    let prev_sel = self.selected_key.clone();
                    self.records = out.records;
                    self.stats = compute_history_stats(&self.records);
                    self.access = out.report.access.clone();
                    self.live_startup = out.startup;
                    self.live_processes = out.processes;

                    // Сохраняем текущий выбор или выбираем самую свежую загрузку
                    if let Some(k) = prev_sel
                        && self.records.iter().any(|r| r.key == k)
                    {
                        self.select_by_key(&k);
                    } else if let Some(first) = self.records.first() {
                        let k = first.key.clone();
                        self.select_by_key(&k);
                    }

                    if self.compare_a_key.is_none() {
                        self.compare_a_key = self.records.first().map(|r| r.key.clone());
                    }
                    if self.compare_b_key.is_none() {
                        self.compare_b_key = self.records.get(1).map(|r| r.key.clone());
                    }

                    // Если подробных записей 0 (например, логи пустые), переключим фильтр на «Все»
                    if self.stats.detailed_records == 0 && !self.records.is_empty() {
                        self.history_filter = HistoryFilter::All;
                    }

                    self.status = format!(
                        "Синхронизировано ({}): {} в базе (новых: {}, обновлено: {}) · {}",
                        Local::now().format("%H:%M:%S"),
                        out.report.total_in_history,
                        out.report.newly_added,
                        out.report.updated_existing,
                        out.report.storage_path.display()
                    );
                }
                Err(e) => {
                    self.status = format!("Ошибка синхронизации: {e}");
                }
            }
        }
    }

    pub fn selected_record(&self) -> Option<&BootRecord> {
        let key = self.selected_key.as_deref()?;
        self.records.iter().find(|r| r.key == key)
    }

    pub fn previous_record_for(&self, key: &str) -> Option<&BootRecord> {
        let idx = self.records.iter().position(|r| r.key == key)?;
        self.records.get(idx + 1)
    }

    pub fn select_by_key(&mut self, key: &str) {
        self.selected_key = Some(key.to_owned());
        self.note_draft = self
            .records
            .iter()
            .find(|r| r.key == key)
            .map(|r| r.note.clone())
            .unwrap_or_default();
    }

    pub fn filtered_records(&self) -> Vec<&BootRecord> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.records
            .iter()
            .filter(|r| match self.history_filter {
                HistoryFilter::DetailedOnly => r.telemetry_depth.has_os_breakdown(),
                HistoryFilter::All => true,
                HistoryFilter::SlowOnly => self
                    .stats
                    .anomaly_ratios
                    .get(&r.key)
                    .is_some_and(|&ratio| ratio >= 1.15),
                HistoryFilter::WithIssues => {
                    !r.service_issues.is_empty() || r.unexpected_shutdown_before
                }
            })
            .filter(|r| {
                if q.is_empty() {
                    return true;
                }
                if r.local_time_str().to_ascii_lowercase().contains(&q)
                    || r.note.to_ascii_lowercase().contains(&q)
                    || r.key.to_ascii_lowercase().contains(&q)
                    || r.boot_id.is_some_and(|id| format!("#{id}").contains(&q))
                {
                    return true;
                }
                if r.bottlenecks.iter().any(|b| {
                    b.name.to_ascii_lowercase().contains(&q)
                        || b.detail_path
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                }) {
                    return true;
                }
                r.service_issues.iter().any(|s| {
                    s.service_or_driver.to_ascii_lowercase().contains(&q)
                        || s.summary.to_ascii_lowercase().contains(&q)
                })
            })
            .collect()
    }

    pub fn step_selection(&mut self, delta: isize) {
        let keys: Vec<String> = self
            .filtered_records()
            .into_iter()
            .map(|r| r.key.clone())
            .collect();
        if keys.is_empty() {
            return;
        }
        let cur = self
            .selected_key
            .as_deref()
            .and_then(|k| keys.iter().position(|x| x == k))
            .unwrap_or(0);
        let next = (cur as isize + delta).clamp(0, (keys.len() - 1) as isize) as usize;
        self.select_by_key(&keys[next]);
    }

    pub fn save_current_note(&mut self, key: &str) {
        let text = self.note_draft.trim().to_owned();
        match update_record_note(key, text.clone()) {
            Ok(true) => {
                if let Some(rec) = self.records.iter_mut().find(|r| r.key == key) {
                    rec.note = text;
                }
                self.status = "Заметка сохранена в истории.".to_owned();
            }
            Ok(false) => self.status = "Запись не найдена в файле истории.".to_owned(),
            Err(e) => self.status = format!("Ошибка сохранения заметки: {e}"),
        }
    }

    pub fn refresh_live_inventory(&mut self) {
        self.live_startup = collect_startup_inventory();
        let latest_t = self.records.first().map(|r| r.boot_start_utc);
        self.live_processes = collect_processes(latest_t, 120);
        self.status = "Снимок автозагрузки и процессов обновлён.".to_owned();
    }

    pub fn toggle_autocollect_task(&mut self) {
        if self.autocollect_installed {
            match uninstall_autocollect_task() {
                Ok(msg) => {
                    self.autocollect_installed = false;
                    self.status = msg;
                }
                Err(e) => self.status = format!("Ошибка удаления задачи: {e}"),
            }
        } else {
            match locate_cli_executable() {
                Some(cli) => match install_autocollect_task(&cli) {
                    Ok(msg) => {
                        self.autocollect_installed = true;
                        self.status = msg;
                    }
                    Err(e) => self.status = format!("Ошибка создания задачи: {e}"),
                },
                None => {
                    self.status =
                        "Не найден bootlog-cli.exe рядом с bootlog-ui.exe (соберите весь workspace)."
                            .to_owned();
                }
            }
        }
    }

    pub fn relaunch_admin_action(&mut self, ctx: &egui::Context) {
        match relaunch_as_admin() {
            Ok(()) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(e) => {
                self.status = format!("Не удалось перезапустить с правами администратора: {e}");
            }
        }
    }

    pub fn export_csv_action(&mut self) {
        let dir = match storage_dir() {
            Ok(d) => d,
            Err(e) => {
                self.status = format!("Ошибка каталога: {e}");
                return;
            }
        };
        let fname = format!("bootlog_export_{}.csv", Local::now().format("%Y%m%d_%H%M%S"));
        let path = dir.join(fname);
        match export_history_csv(&self.records, &path) {
            Ok(()) => {
                self.status = format!("CSV сохранён: {}", path.display());
            }
            Err(e) => {
                self.status = format!("Ошибка экспорта CSV: {e}");
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if self.recommendations_open {
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.recommendations_open = false;
            }
            return;
        }
        if ctx.wants_keyboard_input() {
            return;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::F5)) {
            self.start_background_sync(ctx);
        }
        if self.active_tab == ActiveTab::Overview {
            if ctx.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                self.step_selection(1);
            }
            if ctx.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                self.step_selection(-1);
            }
            // На графике старые слева, новые справа -> ArrowLeft = старее (+1), ArrowRight = новее (-1)
            if ctx.input(|i| i.key_pressed(egui::Key::ArrowLeft)) {
                self.step_selection(1);
            }
            if ctx.input(|i| i.key_pressed(egui::Key::ArrowRight)) {
                self.step_selection(-1);
            }
        }
    }
}

impl eframe::App for BootLogApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.initial_sync_kicked {
            self.initial_sync_kicked = true;
            self.start_background_sync(ctx);
        }
        self.poll_background_sync();
        self.handle_shortcuts(ctx);

        views::draw_top_bar(self, ctx);

        egui::CentralPanel::default()
            .frame(Frame::new().fill(theme::BG_APP).inner_margin(Margin::same(12)))
            .show(ctx, |ui| match self.active_tab {
                ActiveTab::Overview => views::draw_overview_tab(self, ui),
                ActiveTab::Compare => views::draw_compare_tab(self, ui),
                ActiveTab::Culprits => views::draw_culprits_tab(self, ui),
                ActiveTab::StartupAndProcesses => views::draw_startup_and_processes_tab(self, ui),
            });

        if self.recommendations_open {
            views::draw_recommendations_modal(self, ctx);
        }
    }
}
