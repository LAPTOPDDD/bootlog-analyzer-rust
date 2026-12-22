use crate::theme;
use bootlog_core::{BootRecord, HistoryStats, format_ms};
use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChartMetric {
    OsByPhases,
    TotalWithBios,
    DesktopReady,
    BiosFirmware,
}

impl ChartMetric {
    pub fn label(self) -> &'static str {
        match self {
            Self::OsByPhases => "ОС по фазам",
            Self::TotalWithBios => "Полная (+BIOS)",
            Self::DesktopReady => "До рабочего стола",
            Self::BiosFirmware => "Только BIOS/UEFI",
        }
    }
}

struct BarSegment {
    label: &'static str,
    ms: u64,
    color: Color32,
}

fn bar_segments(rec: &BootRecord, metric: ChartMetric) -> Vec<BarSegment> {
    let p = &rec.phases;
    match metric {
        ChartMetric::OsByPhases => {
            if !rec.telemetry_depth.has_os_breakdown() {
                return Vec::new();
            }
            let mut segs = Vec::new();
            if let Some(v) = p.kernel_to_winlogon_ms && v > 0 {
                segs.push(BarSegment { label: "Ядро", ms: v, color: theme::PHASE_KERNEL });
            }
            if let Some(v) = p.winlogon_profile_ms && v > 0 {
                segs.push(BarSegment { label: "Профиль", ms: v, color: theme::PHASE_WINLOGON });
            }
            if let Some(v) = p.explorer_shell_ms && v > 0 {
                segs.push(BarSegment { label: "Explorer", ms: v, color: theme::PHASE_EXPLORER });
            }
            if let Some(v) = p.post_shell_delay_ms && v > 0 {
                segs.push(BarSegment { label: "Пауза Run", ms: v, color: theme::PHASE_DELAY });
            }
            if let Some(v) = p.startup_apps_ms && v > 0 {
                segs.push(BarSegment { label: "Автозагрузка", ms: v, color: theme::PHASE_STARTUP });
            }
            if segs.is_empty()
                && let Some(dp) = &p.diag_perf
            {
                if dp.main_path_ms > 0 {
                    segs.push(BarSegment { label: "MainPath", ms: dp.main_path_ms, color: theme::PHASE_EXPLORER });
                }
                if dp.post_boot_ms > 0 {
                    segs.push(BarSegment { label: "PostBoot", ms: dp.post_boot_ms, color: theme::PHASE_STARTUP });
                }
            }
            segs
        }
        ChartMetric::TotalWithBios => {
            if !rec.telemetry_depth.has_os_breakdown() {
                return Vec::new();
            }
            let mut segs = Vec::new();
            if let Some(v) = p.firmware_total_ms() && v > 0 {
                segs.push(BarSegment { label: "BIOS+BootMgr", ms: v, color: theme::PHASE_BIOS });
            }
            segs.extend(bar_segments(rec, ChartMetric::OsByPhases));
            segs
        }
        ChartMetric::DesktopReady => {
            if !rec.telemetry_depth.has_os_breakdown() {
                return Vec::new();
            }
            let mut segs = Vec::new();
            if let Some(v) = p.kernel_to_winlogon_ms && v > 0 {
                segs.push(BarSegment { label: "Ядро", ms: v, color: theme::PHASE_KERNEL });
            }
            if let Some(v) = p.winlogon_profile_ms && v > 0 {
                segs.push(BarSegment { label: "Профиль", ms: v, color: theme::PHASE_WINLOGON });
            }
            if let Some(v) = p.explorer_shell_ms && v > 0 {
                segs.push(BarSegment { label: "Explorer", ms: v, color: theme::PHASE_EXPLORER });
            }
            segs
        }
        ChartMetric::BiosFirmware => {
            let mut segs = Vec::new();
            if let Some(v) = p.bios_firmware_ms && v > 0 {
                segs.push(BarSegment { label: "BIOS/UEFI POST", ms: v, color: theme::PHASE_BIOS });
            }
            if let Some(v) = p.bootloader_ms && v > 0 {
                segs.push(BarSegment { label: "Загрузчик Windows", ms: v, color: theme::PHASE_KERNEL });
            }
            segs
        }
    }
}

fn bar_total(rec: &BootRecord, metric: ChartMetric) -> Option<u64> {
    let segs = bar_segments(rec, metric);
    let sum: u64 = segs.iter().map(|s| s.ms).sum();
    if sum > 0 { Some(sum) } else { None }
}

/// Интерактивный stacked-столбчатый график истории загрузок (слева старые, справа новые).
/// Возвращает `Some(record_key)` если пользователь кликнул по столбцу.
pub fn draw_history_chart(
    ui: &mut egui::Ui,
    records: &[BootRecord],
    stats: &HistoryStats,
    selected_key: Option<&str>,
    metric: ChartMetric,
) -> Option<String> {
    // Отбираем записи, у которых есть данные для выбранной метрики (последние до 45 загрузок, в хронологическом порядке!)
    let mut plot_items: Vec<&BootRecord> = records
        .iter()
        .filter(|r| bar_total(r, metric).is_some())
        .take(45)
        .collect();
    plot_items.reverse(); // слева — старые, справа — свежие

    let desired = Vec2::new(ui.available_width().max(320.0), 148.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(15, 20, 30));
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, theme::BORDER_SUBTLE),
        StrokeKind::Inside,
    );

    if plot_items.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "Нет данных для выбранной метрики. Нажмите «Синхронизировать».",
            FontId::proportional(13.0),
            theme::TEXT_SECONDARY,
        );
        return None;
    }

    let pad_left = 54.0;
    let pad_right = 16.0;
    let pad_top = 18.0;
    let pad_bottom = 26.0;

    let plot_rect = Rect::from_min_max(
        Pos2::new(rect.left() + pad_left, rect.top() + pad_top),
        Pos2::new(rect.right() - pad_right, rect.bottom() - pad_bottom),
    );

    let totals: Vec<u64> = plot_items
        .iter()
        .map(|r| bar_total(r, metric).unwrap_or(0))
        .collect();
    let max_val = totals.iter().copied().max().unwrap_or(1_000).max(1_000);
    let y_max = ((max_val as f64) * 1.15).max(2_000.0);

    // Считаем медиану именно для отображаемой метрики
    let mut med_sorted = totals.clone();
    med_sorted.sort_unstable();
    let metric_median = med_sorted[med_sorted.len() / 2];

    // Горизонтальные линии сетки (4 шага)
    let grid_steps = 4usize;
    for i in 0..=grid_steps {
        let frac = i as f32 / grid_steps as f32;
        let y = plot_rect.bottom() - frac * plot_rect.height();
        let val_ms = (y_max * frac as f64) as u64;
        painter.line_segment(
            [Pos2::new(plot_rect.left(), y), Pos2::new(plot_rect.right(), y)],
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(60, 78, 108, 70)),
        );
        painter.text(
            Pos2::new(plot_rect.left() - 6.0, y),
            Align2::RIGHT_CENTER,
            format_ms(val_ms),
            FontId::proportional(10.5),
            theme::TEXT_MUTED,
        );
    }

    let n = plot_items.len();
    let slot_w = plot_rect.width() / (n as f32);
    let bar_w = (slot_w * 0.68).clamp(8.0, 44.0);

    let pointer_pos = ui.input(|i| i.pointer.hover_pos());
    let mut hovered_idx: Option<usize> = None;
    let mut clicked_key: Option<String> = None;

    for (idx, rec) in plot_items.iter().enumerate() {
        let cx = plot_rect.left() + (idx as f32 + 0.5) * slot_w;
        let x0 = cx - bar_w * 0.5;
        let x1 = cx + bar_w * 0.5;
        let slot_rect = Rect::from_min_max(
            Pos2::new(plot_rect.left() + idx as f32 * slot_w, plot_rect.top()),
            Pos2::new(plot_rect.left() + (idx as f32 + 1.0) * slot_w, plot_rect.bottom()),
        );

        let is_selected = selected_key.is_some_and(|k| k == rec.key);
        let is_hovered = pointer_pos.is_some_and(|p| slot_rect.contains(p));
        if is_hovered {
            hovered_idx = Some(idx);
            painter.rect_filled(
                slot_rect,
                CornerRadius::same(4),
                Color32::from_rgba_unmultiplied(91, 141, 239, 24),
            );
        }
        if is_selected {
            painter.rect_filled(
                slot_rect,
                CornerRadius::same(4),
                Color32::from_rgba_unmultiplied(91, 141, 239, 44),
            );
        }

        // Рисуем stacked-сегменты снизу вверх
        let segs = bar_segments(rec, metric);
        let mut cur_y = plot_rect.bottom();
        for (s_i, seg) in segs.iter().enumerate() {
            let h = ((seg.ms as f64 / y_max) as f32) * plot_rect.height();
            let next_y = (cur_y - h).max(plot_rect.top());
            let seg_rect = Rect::from_min_max(Pos2::new(x0, next_y), Pos2::new(x1, cur_y));
            let rounding = if s_i + 1 == segs.len() {
                CornerRadius { nw: 3, ne: 3, sw: 0, se: 0 }
            } else {
                CornerRadius::ZERO
            };
            painter.rect_filled(seg_rect, rounding, seg.color);
            cur_y = next_y;
        }

        // Рамка вокруг выбранного столбца и маркер аномалии сверху
        let total_ms = totals[idx];
        let top_y = plot_rect.bottom() - ((total_ms as f64 / y_max) as f32) * plot_rect.height();
        if is_selected {
            let full_bar = Rect::from_min_max(
                Pos2::new(x0 - 1.5, top_y - 1.5),
                Pos2::new(x1 + 1.5, plot_rect.bottom()),
            );
            painter.rect_stroke(
                full_bar,
                CornerRadius::same(4),
                Stroke::new(2.0_f32, Color32::WHITE),
                StrokeKind::Outside,
            );
            // Треугольник-указатель сверху
            painter.circle_filled(Pos2::new(cx, (top_y - 7.0).max(rect.top() + 7.0)), 3.5, Color32::WHITE);
        } else if let Some(&ratio) = stats.anomaly_ratios.get(&rec.key)
            && ratio >= 1.25
            && metric != ChartMetric::BiosFirmware
        {
            painter.circle_filled(Pos2::new(cx, (top_y - 6.0).max(rect.top() + 6.0)), 3.0, theme::COLOR_CRIT);
        }

        // Подпись даты по оси X (прореживаем, чтобы не наезжали друг на друга)
        let label_every = (n / 8).max(1);
        if idx % label_every == 0 || idx + 1 == n || is_selected {
            painter.text(
                Pos2::new(cx, plot_rect.bottom() + 12.0),
                Align2::CENTER_CENTER,
                rec.local_short_str(),
                FontId::proportional(10.0),
                if is_selected {
                    theme::TEXT_PRIMARY
                } else {
                    theme::TEXT_MUTED
                },
            );
        }

        if is_hovered && response.clicked() {
            clicked_key = Some(rec.key.clone());
        }
    }

    // Линия медианы (пунктирная)
    let med_y = plot_rect.bottom() - ((metric_median as f64 / y_max) as f32) * plot_rect.height();
    let dash = 6.0;
    let gap = 4.0;
    let mut x = plot_rect.left();
    while x < plot_rect.right() {
        let x_end = (x + dash).min(plot_rect.right());
        painter.line_segment(
            [Pos2::new(x, med_y), Pos2::new(x_end, med_y)],
            Stroke::new(1.5_f32, theme::ACCENT_CYAN),
        );
        x += dash + gap;
    }
    let med_tag = format!("Медиана {}", format_ms(metric_median));
    let badge_pos = Pos2::new(plot_rect.right() - 4.0, (med_y - 9.0).max(rect.top() + 10.0));
    painter.text(
        badge_pos,
        Align2::RIGHT_CENTER,
        med_tag,
        FontId::proportional(10.5),
        theme::ACCENT_CYAN,
    );

    // Богатый hover-тултип при наведении на любой столбец
    if let Some(h_idx) = hovered_idx {
        let rec = plot_items[h_idx];
        let segs = bar_segments(rec, metric);
        let tot = totals[h_idx];
        egui::show_tooltip_at_pointer(ui.ctx(), ui.layer_id(), egui::Id::new("boot_chart_tip"), |ui| {
            ui.set_max_width(290.0);
            let bid = rec
                .boot_id
                .map(|id| format!(" #{id}"))
                .unwrap_or_default();
            ui.label(
                egui::RichText::new(format!("Загрузка{bid} — {}", rec.local_time_str()))
                    .strong()
                    .color(theme::TEXT_PRIMARY),
            );
            ui.label(
                egui::RichText::new(format!("Итого ({}): {}", metric.label(), format_ms(tot)))
                    .strong()
                    .color(theme::ACCENT_CYAN),
            );
            if let Some(&ratio) = stats.anomaly_ratios.get(&rec.key)
                && metric != ChartMetric::BiosFirmware
            {
                ui.label(
                    egui::RichText::new(format!("К медиане ОС: {ratio:.2}x"))
                        .size(11.5)
                        .color(theme::ratio_color(ratio)),
                );
            }
            ui.separator();
            for s in &segs {
                ui.horizontal(|ui| {
                    let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                    ui.painter().circle_filled(dot_r.center(), 4.0, s.color);
                    ui.label(egui::RichText::new(format!("{}: {}", s.label, format_ms(s.ms))).size(11.5));
                });
            }
            if let Some(top) = rec.top_culprit() {
                ui.separator();
                ui.label(
                    egui::RichText::new(format!(
                        "Главный виновник: {} ({})",
                        top.name,
                        format_ms(top.duration_ms)
                    ))
                    .size(11.5)
                    .color(theme::severity_color(top.severity)),
                );
            }
            ui.label(
                egui::RichText::new("Кликните, чтобы открыть детали")
                    .size(10.5)
                    .color(theme::TEXT_MUTED),
            );
        });
    }

    clicked_key
}

/// Горизонтальная лента разбивки фаз для выбранной загрузки (Waterfall / Proportion Bar).
pub fn draw_phase_ribbon(ui: &mut egui::Ui, rec: &BootRecord) {
    let p = &rec.phases;
    let items: Vec<(&str, u64, Color32)> = [
        ("BIOS/UEFI", p.firmware_total_ms(), theme::PHASE_BIOS),
        ("Ядро", p.kernel_to_winlogon_ms, theme::PHASE_KERNEL),
        ("Профиль", p.winlogon_profile_ms, theme::PHASE_WINLOGON),
        ("Explorer", p.explorer_shell_ms, theme::PHASE_EXPLORER),
        ("Пауза Run", p.post_shell_delay_ms, theme::PHASE_DELAY),
        ("Автозагрузка", p.startup_apps_ms, theme::PHASE_STARTUP),
    ]
    .into_iter()
    .filter_map(|(name, v, col)| v.filter(|&x| x > 0).map(|x| (name, x, col)))
    .collect();

    let total: u64 = items.iter().map(|(_, v, _)| *v).sum();
    if total == 0 {
        return;
    }

    let desired = Vec2::new(ui.available_width().max(200.0), 26.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(6), Color32::from_rgb(14, 19, 29));

    let mut cur_x = rect.left();
    let pointer = ui.input(|i| i.pointer.hover_pos());
    let mut hovered: Option<(&str, u64, Color32)> = None;

    for (idx, &(name, ms, color)) in items.iter().enumerate() {
        let frac = (ms as f32) / (total as f32);
        let w = (frac * rect.width()).max(3.0);
        let next_x = if idx + 1 == items.len() {
            rect.right()
        } else {
            (cur_x + w).min(rect.right())
        };
        let seg = Rect::from_min_max(Pos2::new(cur_x, rect.top()), Pos2::new(next_x, rect.bottom()));
        let rounding = if items.len() == 1 {
            CornerRadius::same(6)
        } else if idx == 0 {
            CornerRadius { nw: 6, sw: 6, ne: 0, se: 0 }
        } else if idx + 1 == items.len() {
            CornerRadius { ne: 6, se: 6, nw: 0, sw: 0 }
        } else {
            CornerRadius::ZERO
        };
        painter.rect_filled(seg, rounding, color);

        if seg.width() >= 68.0 {
            painter.text(
                seg.center(),
                Align2::CENTER_CENTER,
                format!("{} {}", name, format_ms(ms)),
                FontId::proportional(11.0),
                Color32::from_rgb(12, 16, 24),
            );
        } else if seg.width() >= 34.0 {
            painter.text(
                seg.center(),
                Align2::CENTER_CENTER,
                format_ms(ms),
                FontId::proportional(10.5),
                Color32::from_rgb(12, 16, 24),
            );
        }

        if pointer.is_some_and(|pt| seg.contains(pt)) {
            hovered = Some((name, ms, color));
        }

        cur_x = next_x + 1.0;
    }

    if let Some((name, ms, color)) = hovered {
        let pct = (ms as f64 / total as f64) * 100.0;
        egui::show_tooltip_at_pointer(ui.ctx(), ui.layer_id(), egui::Id::new("phase_ribbon_tip"), |ui| {
            ui.label(
                egui::RichText::new(format!("{name}: {} ({pct:.1}%)", format_ms(ms)))
                    .strong()
                    .color(color),
            );
        });
    }
}
