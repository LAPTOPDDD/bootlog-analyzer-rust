use crate::app::{ActiveTab, BootLogApp, CulpritFilter, HistoryFilter, ProcessSort};
use crate::charts::{ChartMetric, draw_history_chart, draw_phase_ribbon};
use crate::theme;
use bootlog_core::{
    BootRecord, BottleneckCategory, CulpritChangeKind, RecommendationPriority, Severity,
    aggregate_culprits, compare_boots, format_delta_ms, format_ms,
};
use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, RichText, Stroke, Vec2};

pub fn card_frame() -> Frame {
    Frame::new()
        .fill(theme::BG_PANEL)
        .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
}

pub fn badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg.linear_multiply(0.55)))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).strong().color(fg));
        });
}

fn opt_ms(v: Option<u64>) -> String {
    v.map(format_ms).unwrap_or_else(|| "—".to_owned())
}

fn phase_legend_dot(ui: &mut egui::Ui, color: Color32, label: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(9.0), egui::Sense::hover());
        ui.painter().circle_filled(r.center(), 4.0, color);
        ui.label(RichText::new(label).size(11.0).color(theme::TEXT_SECONDARY));
    });
}

pub fn draw_top_bar(app: &mut BootLogApp, ctx: &egui::Context) {
    egui::TopBottomPanel::top("top_bar")
        .frame(
            Frame::new()
                .fill(theme::BG_PANEL)
                .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
                .inner_margin(Margin::symmetric(16, 10)),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("BootLog Analyzer")
                                .size(20.0)
                                .strong()
                                .color(theme::TEXT_PRIMARY),
                        );
                        ui.add_space(6.0);
                        if app.access.diag_perf_ok {
                            badge(
                                ui,
                                "Полная телеметрия (Admin)",
                                theme::COLOR_GOOD,
                                Color32::from_rgba_unmultiplied(34, 197, 94, 30),
                            );
                        } else if app.access.diag_perf_access_denied {
                            badge(
                                ui,
                                "Базовый режим (Shell + Winlogon + BIOS)",
                                theme::ACCENT_CYAN,
                                Color32::from_rgba_unmultiplied(46, 196, 182, 26),
                            );
                        }
                    });
                    ui.label(
                        RichText::new(&app.status)
                            .size(11.5)
                            .color(theme::TEXT_SECONDARY),
                    );
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let sync_label = if app.sync_in_progress {
                        "Синхронизация..."
                    } else {
                        "Обновить (F5)"
                    };
                    if ui
                        .add_enabled(!app.sync_in_progress, egui::Button::new(sync_label))
                        .clicked()
                    {
                        app.start_background_sync(ctx);
                    }

                    if ui
                        .button("Экспорт CSV")
                        .on_hover_text("Сохранить историю загрузок в CSV (открывается в Excel)")
                        .clicked()
                    {
                        app.export_csv_action();
                    }

                    let task_btn_text = if app.autocollect_installed {
                        RichText::new("Автосбор: ВКЛ").color(theme::COLOR_GOOD)
                    } else {
                        RichText::new("Автосбор: ВЫКЛ").color(theme::TEXT_SECONDARY)
                    };
                    if ui
                        .button(task_btn_text)
                        .on_hover_text(
                            "Создаёт/удаляет задачу в Планировщике задач Windows: автоматическая запись каждой загрузки через 90с после входа",
                        )
                        .clicked()
                    {
                        app.toggle_autocollect_task();
                    }

                    if !app.access.is_elevated {
                        let btn = egui::Button::new(
                            RichText::new("Режим админа (+DiagPerf)")
                                .color(theme::COLOR_WARN)
                                .strong(),
                        )
                        .stroke(Stroke::new(1.0_f32, theme::COLOR_WARN.linear_multiply(0.6)));
                        if ui
                            .add(btn)
                            .on_hover_text(
                                "Перезапустить с правами Администратора для чтения журнала Diagnostics-Performance (драйверы и службы EventID 100..110)",
                            )
                            .clicked()
                        {
                            app.relaunch_admin_action(ctx);
                        }
                    }
                });
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                for tab in [
                    ActiveTab::Overview,
                    ActiveTab::Compare,
                    ActiveTab::Culprits,
                    ActiveTab::StartupAndProcesses,
                ] {
                    let selected = app.active_tab == tab;
                    let text = RichText::new(tab.label()).size(13.0).color(if selected {
                        Color32::WHITE
                    } else {
                        theme::TEXT_SECONDARY
                    });
                    let btn = egui::Button::new(if selected { text.strong() } else { text })
                        .fill(if selected {
                            theme::BG_SELECTED
                        } else {
                            Color32::TRANSPARENT
                        })
                        .stroke(if selected {
                            Stroke::new(1.0_f32, theme::BORDER_ACCENT)
                        } else {
                            Stroke::NONE
                        });
                    if ui.add(btn).clicked() {
                        app.active_tab = tab;
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let rec_btn = egui::Button::new(
                        RichText::new("✦ Получить рекомендации по оптимизации")
                            .size(12.5)
                            .strong()
                            .color(Color32::from_rgb(14, 24, 34)),
                    )
                    .fill(theme::ACCENT_CYAN)
                    .stroke(Stroke::new(1.0_f32, theme::ACCENT_CYAN));
                    if ui
                        .add(rec_btn)
                        .on_hover_text(
                            "Проанализировать историю логов и автозагрузку, выделить что проверить/отключить и сохранить отчёт в .txt",
                        )
                        .clicked()
                    {
                        app.open_recommendations_modal();
                    }
                });
            });
        });
}

/// Вкладка 1: Главный экран — KPI + интерактивный график + лента истории + детальный разбор.
pub fn draw_overview_tab(app: &mut BootLogApp, ui: &mut egui::Ui) {
    // 1. KPI-карточки сверху (единая компактная высота)
    let selected_rec = app.selected_record().cloned();
    ui.columns(4, |cols| {
        // Карточка 1: Выбранная загрузка
        card_frame().show(&mut cols[0], |ui| {
            ui.set_min_height(56.0);
            ui.label(
                RichText::new("Выбранная загрузка (ОС)")
                    .size(11.0)
                    .color(theme::TEXT_SECONDARY),
            );
            if let Some(ref rec) = selected_rec {
                let main_val = rec
                    .primary_os_ms()
                    .map(format_ms)
                    .or_else(|| rec.phases.firmware_total_ms().map(|v| format!("BIOS {}", format_ms(v))))
                    .unwrap_or_else(|| "—".to_owned());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(main_val)
                            .size(19.0)
                            .strong()
                            .color(theme::TEXT_PRIMARY),
                    );
                    if let Some(&ratio) = app.stats.anomaly_ratios.get(&rec.key) {
                        badge(
                            ui,
                            &format!("{ratio:.2}x"),
                            theme::ratio_color(ratio),
                            theme::ratio_color(ratio).linear_multiply(0.18),
                        );
                    }
                });
                let sub = format!(
                    "С BIOS: {} · До стола: {}",
                    opt_ms(rec.total_with_bios_ms()),
                    opt_ms(rec.phases.desktop_ready_ms())
                );
                ui.add(egui::Label::new(RichText::new(sub).size(11.0).color(theme::TEXT_MUTED)).truncate());
            } else {
                ui.label(RichText::new("—").size(19.0).strong());
            }
        });

        // Карточка 2: Медиана и тренд
        card_frame().show(&mut cols[1], |ui| {
            ui.set_min_height(56.0);
            ui.label(
                RichText::new("Медиана скорости ОС")
                    .size(11.0)
                    .color(theme::TEXT_SECONDARY),
            );
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(opt_ms(app.stats.median_os_ms))
                        .size(19.0)
                        .strong()
                        .color(theme::ACCENT_CYAN),
                );
                if let Some(tr) = app.stats.recent_trend_ms {
                    let col = theme::delta_color(tr);
                    let arrow = if tr > 350 {
                        "▲ "
                    } else if tr < -350 {
                        "▼ "
                    } else {
                        "• "
                    };
                    badge(
                        ui,
                        &format!("{arrow}{}", format_delta_ms(tr)),
                        col,
                        col.linear_multiply(0.18),
                    );
                }
            });
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "Мин: {} · Макс: {} · BIOS: {}",
                        opt_ms(app.stats.min_os_ms),
                        opt_ms(app.stats.max_os_ms),
                        opt_ms(app.stats.median_bios_ms)
                    ))
                    .size(11.0)
                    .color(theme::TEXT_MUTED),
                )
                .truncate(),
            );
        });

        // Карточка 3: Главный виновник выбранной загрузки
        card_frame().show(&mut cols[2], |ui| {
            ui.set_min_height(56.0);
            ui.label(
                RichText::new("Главный виновник выбранной")
                    .size(11.0)
                    .color(theme::TEXT_SECONDARY),
            );
            if let Some(ref rec) = selected_rec
                && let Some(top) = rec.top_culprit()
            {
                let col = theme::severity_color(top.severity);
                ui.add(
                    egui::Label::new(RichText::new(&top.name).size(15.5).strong().color(col))
                        .truncate(),
                )
                .on_hover_text(&top.name);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "{} · {} · крит.: {}",
                            format_ms(top.duration_ms),
                            top.category.label_ru(),
                            rec.critical_count()
                        ))
                        .size(11.0)
                        .color(theme::TEXT_MUTED),
                    )
                    .truncate(),
                );
            } else {
                ui.label(
                    RichText::new("Нет данных / норма")
                        .size(15.5)
                        .color(theme::TEXT_MUTED),
                );
                ui.label(
                    RichText::new("Выберите подробную загрузку")
                        .size(11.0)
                        .color(theme::TEXT_MUTED),
                );
            }
        });

        // Карточка 4: База истории
        card_frame().show(&mut cols[3], |ui| {
            ui.set_min_height(56.0);
            ui.label(
                RichText::new("Охват сохранённой истории")
                    .size(11.0)
                    .color(theme::TEXT_SECONDARY),
            );
            ui.label(
                RichText::new(format!(
                    "{} загрузок ({} подр.)",
                    app.stats.total_records, app.stats.detailed_records
                ))
                .size(17.5)
                .strong()
                .color(theme::TEXT_PRIMARY),
            );
            let hint = if app.autocollect_installed {
                "Автозапись включена (логи сохраняются)"
            } else {
                "Включите «Автосбор» в шапке для автозаписи"
            };
            ui.add(
                egui::Label::new(
                    RichText::new(hint)
                        .size(11.0)
                        .color(if app.autocollect_installed {
                            theme::COLOR_GOOD
                        } else {
                            theme::TEXT_MUTED
                        }),
                )
                .truncate(),
            );
        });
    });

    ui.add_space(8.0);

    // 2. Интерактивный график скорости загрузки
    card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Динамика скорости загрузки (кликните по столбцу для перехода)")
                    .strong()
                    .color(theme::TEXT_PRIMARY),
            );
            ui.add_space(12.0);
            for m in [
                ChartMetric::OsByPhases,
                ChartMetric::TotalWithBios,
                ChartMetric::DesktopReady,
                ChartMetric::BiosFirmware,
            ] {
                if ui
                    .selectable_label(app.chart_metric == m, m.label())
                    .clicked()
                {
                    app.chart_metric = m;
                }
            }
        });

        ui.horizontal_wrapped(|ui| {
            if matches!(app.chart_metric, ChartMetric::TotalWithBios | ChartMetric::BiosFirmware) {
                phase_legend_dot(ui, theme::PHASE_BIOS, "BIOS/UEFI");
            }
            if app.chart_metric == ChartMetric::BiosFirmware {
                phase_legend_dot(ui, theme::PHASE_KERNEL, "Загрузчик Windows");
            } else {
                phase_legend_dot(ui, theme::PHASE_KERNEL, "Ядро");
                phase_legend_dot(ui, theme::PHASE_WINLOGON, "Профиль");
                phase_legend_dot(ui, theme::PHASE_EXPLORER, "Explorer");
                if matches!(app.chart_metric, ChartMetric::OsByPhases | ChartMetric::TotalWithBios) {
                    phase_legend_dot(ui, theme::PHASE_DELAY, "Пауза Run");
                    phase_legend_dot(ui, theme::PHASE_STARTUP, "Автозагрузка");
                }
            }
            ui.add_space(10.0);
            phase_legend_dot(ui, theme::COLOR_CRIT, "Точка сверху = аномалия ≥1.25x");
        });

        ui.add_space(4.0);
        let clicked = draw_history_chart(
            ui,
            &app.records,
            &app.stats,
            app.selected_key.as_deref(),
            app.chart_metric,
        );
        if let Some(key) = clicked {
            app.select_by_key(&key);
        }
    });

    ui.add_space(8.0);

    // 3. Мастер-деталь: слева лента истории, справа полная диагностика выбранной загрузки
    let avail_h = ui.available_height().max(260.0);
    let total_w = ui.available_width();
    let left_w = (total_w * 0.30).clamp(290.0, 380.0);

    ui.horizontal_top(|ui| {
        // ЛЕВАЯ КОЛОНКА: список загрузок + поиск + фильтры + навигация
        ui.allocate_ui_with_layout(
            Vec2::new(left_w, avail_h),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_height(avail_h - 24.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("История загрузок").strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button("Старее →")
                                .on_hover_text("Следующая более ранняя загрузка (клавиша ↓)")
                                .clicked()
                            {
                                app.step_selection(1);
                            }
                            if ui
                                .small_button("← Новее")
                                .on_hover_text("Более свежая загрузка (клавиша ↑)")
                                .clicked()
                            {
                                app.step_selection(-1);
                            }
                        });
                    });

                    ui.add(
                        egui::TextEdit::singleline(&mut app.search_query)
                            .hint_text("Поиск: процесс, дата, #id, служба, заметка...")
                            .desired_width(f32::INFINITY),
                    );

                    ui.horizontal_wrapped(|ui| {
                        for f in [
                            HistoryFilter::DetailedOnly,
                            HistoryFilter::All,
                            HistoryFilter::SlowOnly,
                            HistoryFilter::WithIssues,
                        ] {
                            let label = match f {
                                HistoryFilter::DetailedOnly => {
                                    format!("Подробные ({})", app.stats.detailed_records)
                                }
                                HistoryFilter::All => format!("Все ({})", app.records.len()),
                                HistoryFilter::SlowOnly => "Медленные".to_owned(),
                                HistoryFilter::WithIssues => "С ошибками".to_owned(),
                            };
                            if ui.selectable_label(app.history_filter == f, label).clicked() {
                                app.history_filter = f;
                            }
                        }
                    });

                    ui.separator();

                    let filtered_keys: Vec<String> = app
                        .filtered_records()
                        .into_iter()
                        .map(|r| r.key.clone())
                        .collect();

                    egui::ScrollArea::vertical()
                        .id_salt("history_list_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if filtered_keys.is_empty() {
                                ui.label(
                                    RichText::new("Ничего не найдено по текущему фильтру.")
                                        .color(theme::TEXT_MUTED),
                                );
                                return;
                            }
                            let mut to_select: Option<String> = None;
                            for key in &filtered_keys {
                                let Some(rec) = app.records.iter().find(|r| &r.key == key) else {
                                    continue;
                                };
                                let is_sel = app.selected_key.as_deref() == Some(rec.key.as_str());
                                let fill = if is_sel {
                                    theme::BG_SELECTED
                                } else {
                                    theme::BG_CARD
                                };
                                let stroke = if is_sel {
                                    Stroke::new(1.5_f32, theme::BORDER_ACCENT)
                                } else {
                                    Stroke::new(1.0_f32, theme::BORDER_SUBTLE)
                                };

                                let resp = Frame::new()
                                    .fill(fill)
                                    .stroke(stroke)
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::symmetric(9, 7))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            let bid = rec
                                                .boot_id
                                                .map(|id| format!("#{id} "))
                                                .unwrap_or_default();
                                            ui.label(
                                                RichText::new(format!(
                                                    "{bid}{}",
                                                    rec.local_time_str()
                                                ))
                                                .size(12.5)
                                                .strong()
                                                .color(theme::TEXT_PRIMARY),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if let Some(os_ms) = rec.primary_os_ms() {
                                                        ui.label(
                                                            RichText::new(format_ms(os_ms))
                                                                .size(12.5)
                                                                .strong()
                                                                .color(theme::ACCENT_CYAN),
                                                        );
                                                    } else if let Some(fw) =
                                                        rec.phases.firmware_total_ms()
                                                    {
                                                        ui.label(
                                                            RichText::new(format!(
                                                                "BIOS {}",
                                                                format_ms(fw)
                                                            ))
                                                            .size(11.5)
                                                            .color(theme::TEXT_MUTED),
                                                        );
                                                    }
                                                },
                                            );
                                        });

                                        ui.horizontal(|ui| {
                                            if let Some(&ratio) = app.stats.anomaly_ratios.get(&rec.key)
                                            {
                                                let col = theme::ratio_color(ratio);
                                                ui.label(
                                                    RichText::new(format!("{ratio:.2}x"))
                                                        .size(11.0)
                                                        .strong()
                                                        .color(col),
                                                );
                                            } else {
                                                ui.label(
                                                    RichText::new(rec.telemetry_depth.label_ru())
                                                        .size(10.5)
                                                        .color(theme::TEXT_MUTED),
                                                );
                                            }

                                            if let Some(top) = rec.top_culprit() {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(format!(
                                                            "· {} ({})",
                                                            top.name,
                                                            format_ms(top.duration_ms)
                                                        ))
                                                        .size(11.0)
                                                        .color(theme::severity_color(top.severity)),
                                                    )
                                                    .truncate(),
                                                );
                                            }
                                        });

                                        if !rec.note.is_empty() || rec.unexpected_shutdown_before {
                                            ui.horizontal(|ui| {
                                                if rec.unexpected_shutdown_before {
                                                    ui.label(
                                                        RichText::new("Аварийное выключение")
                                                            .size(10.5)
                                                            .color(theme::COLOR_CRIT),
                                                    );
                                                }
                                                if !rec.note.is_empty() {
                                                    ui.label(
                                                        RichText::new(format!("✎ {}", rec.note))
                                                            .size(10.5)
                                                            .color(theme::ACCENT_BLUE),
                                                    );
                                                }
                                            });
                                        }
                                    })
                                    .response
                                    .interact(egui::Sense::click());

                                if resp.clicked() {
                                    to_select = Some(rec.key.clone());
                                }
                                ui.add_space(4.0);
                            }
                            if let Some(k) = to_select {
                                app.select_by_key(&k);
                            }
                        });
                });
            },
        );

        // ПРАВАЯ КОЛОНКА: подробный разбор выбранной загрузки
        let right_w = ui.available_width().max(320.0);
        ui.allocate_ui_with_layout(
            Vec2::new(right_w, avail_h),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_height(avail_h - 24.0);
                    let Some(rec) = app.selected_record().cloned() else {
                        ui.label(
                            RichText::new("Выберите загрузку слева или на графике.")
                                .color(theme::TEXT_SECONDARY),
                        );
                        return;
                    };
                    let prev_rec = app.previous_record_for(&rec.key).cloned();

                    egui::ScrollArea::vertical()
                        .id_salt("boot_details_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            draw_record_detail_panel(app, ui, &rec, prev_rec.as_ref());
                        });
                });
            },
        );
    });
}

fn draw_record_detail_panel(
    app: &mut BootLogApp,
    ui: &mut egui::Ui,
    rec: &BootRecord,
    prev_rec: Option<&BootRecord>,
) {
    // Шапка карточки (две чистые строки: заголовок + кнопка справа, затем бейджи)
    ui.horizontal(|ui| {
        let bid = rec
            .boot_id
            .map(|id| format!(" #{id}"))
            .unwrap_or_default();
        ui.label(
            RichText::new(format!("Загрузка{bid} · {}", rec.local_time_str()))
                .size(16.5)
                .strong()
                .color(theme::TEXT_PRIMARY),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Сравнить с другой →").clicked() {
                app.compare_a_key = Some(rec.key.clone());
                if let Some(p) = prev_rec {
                    app.compare_b_key = Some(p.key.clone());
                }
                app.active_tab = ActiveTab::Compare;
            }
        });
    });
    ui.horizontal_wrapped(|ui| {
        badge(
            ui,
            rec.boot_type.short_ru(),
            theme::ACCENT_BLUE,
            Color32::from_rgba_unmultiplied(91, 141, 239, 30),
        );
        badge(
            ui,
            rec.telemetry_depth.label_ru(),
            theme::ACCENT_CYAN,
            Color32::from_rgba_unmultiplied(46, 196, 182, 24),
        );
        if rec.unexpected_shutdown_before {
            badge(
                ui,
                "После сбоя/BSOD",
                theme::COLOR_CRIT,
                theme::severity_bg(Severity::Critical),
            );
        }
        if let Some(ref ver) = rec.os_version {
            ui.label(
                RichText::new(format!("Windows {ver}"))
                    .size(11.5)
                    .color(theme::TEXT_MUTED),
            );
        }
    });

    ui.add_space(4.0);

    // Поле заметки к загрузке
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Заметка:")
                .size(12.0)
                .color(theme::TEXT_SECONDARY),
        );
        let te = ui.add(
            egui::TextEdit::singleline(&mut app.note_draft)
                .hint_text("Например: отключил автозапуск программы, обновил драйвер видеокарты...")
                .desired_width((ui.available_width() - 95.0).max(160.0)),
        );
        let save_clicked = ui.button("Сохранить").clicked()
            || (te.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        if save_clicked {
            app.save_current_note(&rec.key);
        }
    });

    ui.add_space(10.0);

    // Фазы загрузки (лента + таблица)
    ui.label(RichText::new("Разбивка по фазам загрузки").strong());
    ui.add_space(4.0);
    draw_phase_ribbon(ui, rec);
    ui.add_space(6.0);

    Frame::new()
        .fill(theme::BG_CARD)
        .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.columns(2, |cols| {
                phase_row(&mut cols[0], "BIOS / UEFI POST", rec.phases.bios_firmware_ms, theme::PHASE_BIOS);
                phase_row(&mut cols[0], "Загрузчик Windows", rec.phases.bootloader_ms, theme::PHASE_BIOS);
                phase_row(&mut cols[0], "Ядро и службы → экран входа", rec.phases.kernel_to_winlogon_ms, theme::PHASE_KERNEL);
                phase_row(&mut cols[0], "Ожидание пароля/PIN (не входит в ОС)", rec.phases.user_auth_wait_ms, theme::TEXT_MUTED);

                phase_row(&mut cols[1], "Профиль и Winlogon", rec.phases.winlogon_profile_ms, theme::PHASE_WINLOGON);
                phase_row(&mut cols[1], "Рабочий стол (Explorer)", rec.phases.explorer_shell_ms, theme::PHASE_EXPLORER);
                phase_row(&mut cols[1], "Пауза Windows до очереди Run", rec.phases.post_shell_delay_ms, theme::PHASE_DELAY);
                phase_row(&mut cols[1], "Автозагрузка приложений", rec.phases.startup_apps_ms, theme::PHASE_STARTUP);
            });

            if let Some(ref dp) = rec.phases.diag_perf {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    badge(
                        ui,
                        "Diagnostics-Performance 100",
                        theme::COLOR_GOOD,
                        Color32::from_rgba_unmultiplied(34, 197, 94, 24),
                    );
                    ui.label(
                        RichText::new(format!(
                            "BootTime: {} · MainPath: {} · PostBoot: {} · Драйверы: {} · Службы: {} · Деградация: {}",
                            format_ms(dp.boot_time_ms),
                            format_ms(dp.main_path_ms),
                            format_ms(dp.post_boot_ms),
                            opt_ms(dp.driver_init_ms),
                            opt_ms(dp.critical_services_ms),
                            if dp.is_degraded { "ДА" } else { "нет" },
                        ))
                        .size(11.5)
                        .color(theme::TEXT_SECONDARY),
                    );
                });
            }
        });

    ui.add_space(10.0);

    // Сравнение с предыдущей загрузкой ("Что изменилось?")
    if let Some(prev) = prev_rec {
        let diff = compare_boots(rec, prev);
        let has_interesting_diff = diff.os_delta_ms.is_some()
            || !diff.culprit_changes.is_empty()
            || !diff.startup_added.is_empty()
            || !diff.startup_removed.is_empty()
            || !diff.startup_toggled.is_empty()
            || !diff.new_service_issues.is_empty()
            || diff.os_version_changed.is_some();

        if has_interesting_diff {
            ui.label(
                RichText::new(format!(
                    "Что изменилось относительно предыдущей загрузки ({})",
                    prev.local_time_str()
                ))
                .strong(),
            );
            ui.add_space(4.0);
            Frame::new()
                .fill(theme::BG_CARD)
                .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if let Some(d) = diff.os_delta_ms {
                            let c = theme::delta_color(d);
                            badge(
                                ui,
                                &format!("ОС: {}", format_delta_ms(d)),
                                c,
                                c.linear_multiply(0.18),
                            );
                        }
                        if let Some(d) = diff.bios_delta_ms {
                            let c = theme::delta_color(d);
                            badge(
                                ui,
                                &format!("BIOS: {}", format_delta_ms(d)),
                                c,
                                c.linear_multiply(0.16),
                            );
                        }
                        if let Some(d) = diff.explorer_delta_ms {
                            let c = theme::delta_color(d);
                            badge(
                                ui,
                                &format!("Explorer: {}", format_delta_ms(d)),
                                c,
                                c.linear_multiply(0.16),
                            );
                        }
                        if let Some(d) = diff.startup_apps_delta_ms {
                            let c = theme::delta_color(d);
                            badge(
                                ui,
                                &format!("Автозагрузка: {}", format_delta_ms(d)),
                                c,
                                c.linear_multiply(0.16),
                            );
                        }
                        if let Some((ref old_v, ref new_v)) = diff.os_version_changed {
                            badge(
                                ui,
                                &format!("Обновление ОС: {old_v} → {new_v}"),
                                theme::ACCENT_BLUE,
                                Color32::from_rgba_unmultiplied(91, 141, 239, 30),
                            );
                        }
                    });

                    if !diff.culprit_changes.is_empty() {
                        ui.add_space(6.0);
                        for ch in diff.culprit_changes.iter().take(6) {
                            let (tag, col) = match ch.kind {
                                CulpritChangeKind::Added => ("+ ПОЯВИЛСЯ", theme::COLOR_CRIT),
                                CulpritChangeKind::Removed => ("− ИСЧЕЗ", theme::COLOR_GOOD),
                                CulpritChangeKind::Slower => ("▲ МЕДЛЕННЕЕ", theme::COLOR_WARN),
                                CulpritChangeKind::Faster => ("▼ БЫСТРЕЕ", theme::COLOR_GOOD),
                            };
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(tag).size(11.0).strong().color(col));
                                ui.label(
                                    RichText::new(&ch.name)
                                        .size(12.0)
                                        .color(theme::TEXT_PRIMARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(format_delta_ms(ch.delta_ms))
                                                .size(12.0)
                                                .strong()
                                                .color(col),
                                        );
                                        if let (Some(b), Some(c)) = (ch.baseline_ms, ch.current_ms)
                                        {
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} → {}",
                                                    format_ms(b),
                                                    format_ms(c)
                                                ))
                                                .size(11.0)
                                                .color(theme::TEXT_MUTED),
                                            );
                                        }
                                    },
                                );
                            });
                        }
                    }

                    if !diff.new_service_issues.is_empty() {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "Новые ошибки служб: {}",
                                diff.new_service_issues.join(", ")
                            ))
                            .size(11.5)
                            .color(theme::COLOR_WARN),
                        );
                    }
                    if !diff.startup_added.is_empty()
                        || !diff.startup_removed.is_empty()
                        || !diff.startup_toggled.is_empty()
                    {
                        ui.add_space(4.0);
                        for s in &diff.startup_added {
                            ui.label(
                                RichText::new(format!("+ Добавлено в автозагрузку: {} ({})", s.name, s.location))
                                    .size(11.5)
                                    .color(theme::COLOR_WARN),
                            );
                        }
                        for s in &diff.startup_removed {
                            ui.label(
                                RichText::new(format!("− Убрано из автозагрузки: {} ({})", s.name, s.location))
                                    .size(11.5)
                                    .color(theme::COLOR_GOOD),
                            );
                        }
                        for (s, was_en) in &diff.startup_toggled {
                            ui.label(
                                RichText::new(format!(
                                    "~ Автозагрузка изменена: {} ({} → {})",
                                    s.name,
                                    if *was_en { "ВКЛ" } else { "ОТКЛ" },
                                    if s.enabled { "ВКЛ" } else { "ОТКЛ" }
                                ))
                                .size(11.5)
                                .color(theme::ACCENT_BLUE),
                            );
                        }
                    }
                });
            ui.add_space(10.0);
        }
    }

    // Главный список процессов / виновников загрузки
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!(
                "Процессы и компоненты, влиявшие на загрузку ({})",
                rec.bottlenecks.len()
            ))
            .strong(),
        );
        if rec.critical_count() > 0 {
            badge(
                ui,
                &format!("Критичных: {}", rec.critical_count()),
                theme::COLOR_CRIT,
                theme::severity_bg(Severity::Critical),
            );
        }
    });
    ui.add_space(4.0);

    if rec.bottlenecks.is_empty() {
        Frame::new()
            .fill(theme::BG_CARD)
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "Для этой старой загрузки логи Shell-Core/Winlogon уже были ротированы Windows до установки программы. Все новые загрузки сохраняются с полным списком процессов.",
                    )
                    .size(12.0)
                    .color(theme::TEXT_MUTED),
                );
            });
    } else {
        let max_dur = rec
            .bottlenecks
            .iter()
            .map(|b| b.duration_ms)
            .max()
            .unwrap_or(1)
            .max(1);

        for item in &rec.bottlenecks {
            let col = theme::severity_color(item.severity);
            let border = match item.severity {
                Severity::Critical => theme::COLOR_CRIT.linear_multiply(0.55),
                Severity::Warning => theme::COLOR_WARN.linear_multiply(0.45),
                Severity::Info => theme::BORDER_SUBTLE,
            };

            Frame::new()
                .fill(theme::BG_CARD)
                .stroke(Stroke::new(1.0_f32, border))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        badge(
                            ui,
                            item.severity.label_ru(),
                            col,
                            theme::severity_bg(item.severity),
                        );
                        ui.label(
                            RichText::new(&item.name)
                                .size(13.5)
                                .strong()
                                .color(theme::TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(item.category.label_ru())
                                .size(11.0)
                                .color(theme::category_color(item.category)),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format_ms(item.duration_ms))
                                    .size(14.0)
                                    .strong()
                                    .color(col),
                            );
                            if let Some(&hist_med) =
                                app.stats.culprit_medians.get(&item.normalized_key())
                                && hist_med > 0
                            {
                                let d = item.duration_ms as i64 - hist_med as i64;
                                if d.abs() >= 400 {
                                    ui.label(
                                        RichText::new(format!(
                                            "({} к мед. {})",
                                            format_delta_ms(d),
                                            format_ms(hist_med)
                                        ))
                                        .size(11.0)
                                        .color(theme::delta_color(d)),
                                    );
                                }
                            }
                        });
                    });

                    // Полоска пропорционального времени
                    let bar_w = ui.available_width();
                    let (bar_rect, _) =
                        ui.allocate_exact_size(Vec2::new(bar_w, 5.0), egui::Sense::hover());
                    ui.painter().rect_filled(
                        bar_rect,
                        CornerRadius::same(3),
                        Color32::from_rgb(15, 20, 31),
                    );
                    let frac = (item.duration_ms as f32 / max_dur as f32).clamp(0.03, 1.0);
                    let fill_rect = egui::Rect::from_min_size(
                        bar_rect.min,
                        Vec2::new(bar_rect.width() * frac, bar_rect.height()),
                    );
                    ui.painter()
                        .rect_filled(fill_rect, CornerRadius::same(3), col);

                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(&item.reason)
                                .size(11.5)
                                .color(theme::TEXT_SECONDARY),
                        );
                        if let Some(off) = item.offset_from_boot_ms {
                            ui.label(
                                RichText::new(format!("· старт @+{}", format_ms(off)))
                                    .size(11.0)
                                    .color(theme::TEXT_MUTED),
                            );
                        }
                        if let Some(pid) = item.pid {
                            ui.label(
                                RichText::new(format!("· PID {pid}"))
                                    .size(11.0)
                                    .color(theme::TEXT_MUTED),
                            );
                        }
                        ui.label(
                            RichText::new(format!("· {}", item.source))
                                .size(10.5)
                                .color(theme::TEXT_MUTED),
                        );
                    });

                    if let Some(ref path) = item.detail_path {
                        ui.label(
                            RichText::new(path)
                                .monospace()
                                .size(10.5)
                                .color(theme::TEXT_MUTED),
                        );
                    }
                });
            ui.add_space(4.0);
        }
    }

    // Ошибки служб и драйверов (SCM)
    if !rec.service_issues.is_empty() {
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!(
                "Сбои и предупреждения служб / драйверов ({})",
                rec.service_issues.len()
            ))
            .strong(),
        );
        ui.add_space(4.0);
        for iss in &rec.service_issues {
            let col = theme::severity_color(iss.severity);
            Frame::new()
                .fill(theme::BG_CARD)
                .stroke(Stroke::new(1.0_f32, col.linear_multiply(0.45)))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        badge(
                            ui,
                            &format!("SCM {}", iss.event_id),
                            col,
                            theme::severity_bg(iss.severity),
                        );
                        ui.label(
                            RichText::new(&iss.summary)
                                .size(12.0)
                                .color(theme::TEXT_PRIMARY),
                        );
                        if let Some(off) = iss.offset_from_boot_ms {
                            ui.label(
                                RichText::new(format!("@+{}", format_ms(off)))
                                    .size(11.0)
                                    .color(theme::TEXT_MUTED),
                            );
                        }
                    });
                });
            ui.add_space(3.0);
        }
    }
}

fn phase_row(ui: &mut egui::Ui, name: &str, val: Option<u64>, dot_color: Color32) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
        ui.painter().circle_filled(r.center(), 3.5, dot_color);
        ui.label(RichText::new(name).size(12.0).color(theme::TEXT_SECONDARY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(opt_ms(val))
                    .size(12.0)
                    .strong()
                    .color(if val.is_some() {
                        theme::TEXT_PRIMARY
                    } else {
                        theme::TEXT_MUTED
                    }),
            );
        });
    });
}

/// Вкладка 2: Сравнение любых двух загрузок (Diff).
pub fn draw_compare_tab(app: &mut BootLogApp, ui: &mut egui::Ui) {
    if app.records.len() < 2 {
        card_frame().show(ui, |ui| {
            ui.label("Для сравнения нужно минимум 2 загрузки в истории.");
        });
        return;
    }

    card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Быстрые пресеты:").strong());
            if ui.button("Последняя vs Предыдущая").clicked() {
                app.compare_a_key = app.records.first().map(|r| r.key.clone());
                app.compare_b_key = app.records.get(1).map(|r| r.key.clone());
            }
            if ui.button("Последняя vs Самая быстрая").clicked() {
                app.compare_a_key = app.records.first().map(|r| r.key.clone());
                app.compare_b_key = app
                    .records
                    .iter()
                    .filter_map(|r| r.primary_os_ms().map(|ms| (ms, &r.key)))
                    .min_by_key(|(ms, _)| *ms)
                    .map(|(_, k)| k.clone());
            }
            if ui.button("Самая медленная vs Самая быстрая").clicked() {
                app.compare_a_key = app
                    .records
                    .iter()
                    .filter_map(|r| r.primary_os_ms().map(|ms| (ms, &r.key)))
                    .max_by_key(|(ms, _)| *ms)
                    .map(|(_, k)| k.clone());
                app.compare_b_key = app
                    .records
                    .iter()
                    .filter_map(|r| r.primary_os_ms().map(|ms| (ms, &r.key)))
                    .min_by_key(|(ms, _)| *ms)
                    .map(|(_, k)| k.clone());
            }
        });

        ui.add_space(6.0);
        ui.columns(2, |cols| {
            draw_boot_selector(
                &mut cols[0],
                "Загрузка A (анализируемая)",
                "cmp_sel_a",
                &app.records,
                &mut app.compare_a_key,
            );
            draw_boot_selector(
                &mut cols[1],
                "Загрузка B (базовая для сравнения)",
                "cmp_sel_b",
                &app.records,
                &mut app.compare_b_key,
            );
        });
    });

    ui.add_space(8.0);

    let rec_a = app
        .compare_a_key
        .as_deref()
        .and_then(|k| app.records.iter().find(|r| r.key == k))
        .or_else(|| app.records.first());
    let rec_b = app
        .compare_b_key
        .as_deref()
        .and_then(|k| app.records.iter().find(|r| r.key == k))
        .or_else(|| app.records.get(1));

    let (Some(a), Some(b)) = (rec_a, rec_b) else {
        return;
    };

    let diff = compare_boots(a, b);

    egui::ScrollArea::vertical()
        .id_salt("compare_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            card_frame().show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "Сравнение фаз: {}  против  {}",
                        a.local_time_str(),
                        b.local_time_str()
                    ))
                    .strong(),
                );
                ui.add_space(6.0);

                diff_phase_line(ui, "Чистое время ОС", b.primary_os_ms(), a.primary_os_ms(), diff.os_delta_ms);
                diff_phase_line(ui, "Полное время (с BIOS)", b.total_with_bios_ms(), a.total_with_bios_ms(), diff.total_delta_ms);
                diff_phase_line(ui, "BIOS / UEFI + BootMgr", b.phases.firmware_total_ms(), a.phases.firmware_total_ms(), diff.bios_delta_ms);
                diff_phase_line(ui, "Ядро и службы → Вход", b.phases.kernel_to_winlogon_ms, a.phases.kernel_to_winlogon_ms, diff.kernel_delta_ms);
                diff_phase_line(ui, "Профиль и Winlogon", b.phases.winlogon_profile_ms, a.phases.winlogon_profile_ms, diff.winlogon_delta_ms);
                diff_phase_line(ui, "Рабочий стол (Explorer)", b.phases.explorer_shell_ms, a.phases.explorer_shell_ms, diff.explorer_delta_ms);
                diff_phase_line(ui, "Автозагрузка приложений", b.phases.startup_apps_ms, a.phases.startup_apps_ms, diff.startup_apps_delta_ms);

                if let Some((ref old_v, ref new_v)) = diff.os_version_changed {
                    ui.separator();
                    ui.label(
                        RichText::new(format!("Изменилась сборка Windows: {old_v} → {new_v}"))
                            .strong()
                            .color(theme::ACCENT_BLUE),
                    );
                }
            });

            ui.add_space(8.0);

            card_frame().show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "Изменения по процессам и компонентам ({})",
                        diff.culprit_changes.len()
                    ))
                    .strong(),
                );
                ui.add_space(6.0);

                if diff.culprit_changes.is_empty() {
                    ui.label(
                        RichText::new("Значимых отличий (≥ 250 мс) между этими загрузками нет.")
                            .color(theme::TEXT_MUTED),
                    );
                } else {
                    for ch in &diff.culprit_changes {
                        let (tag, col) = match ch.kind {
                            CulpritChangeKind::Added => ("+ ПОЯВИЛСЯ", theme::COLOR_CRIT),
                            CulpritChangeKind::Removed => ("− ИСЧЕЗ", theme::COLOR_GOOD),
                            CulpritChangeKind::Slower => ("▲ МЕДЛЕННЕЕ", theme::COLOR_WARN),
                            CulpritChangeKind::Faster => ("▼ БЫСТРЕЕ", theme::COLOR_GOOD),
                        };
                        Frame::new()
                            .fill(theme::BG_CARD)
                            .corner_radius(CornerRadius::same(5))
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    badge(ui, tag, col, col.linear_multiply(0.18));
                                    ui.label(
                                        RichText::new(&ch.name)
                                            .strong()
                                            .color(theme::TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(ch.category.label_ru())
                                            .size(11.0)
                                            .color(theme::TEXT_MUTED),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.label(
                                                RichText::new(format_delta_ms(ch.delta_ms))
                                                    .strong()
                                                    .color(col),
                                            );
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} → {}",
                                                    opt_ms(ch.baseline_ms),
                                                    opt_ms(ch.current_ms)
                                                ))
                                                .size(11.5)
                                                .color(theme::TEXT_SECONDARY),
                                            );
                                        },
                                    );
                                });
                            });
                        ui.add_space(3.0);
                    }
                }
            });

            if !diff.new_service_issues.is_empty()
                || !diff.resolved_service_issues.is_empty()
                || !diff.startup_added.is_empty()
                || !diff.startup_removed.is_empty()
                || !diff.startup_toggled.is_empty()
            {
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    ui.label(RichText::new("Изменения в службах и автозагрузке").strong());
                    ui.add_space(4.0);
                    for s in &diff.new_service_issues {
                        ui.label(RichText::new(format!("+ Новая ошибка службы: {s}")).color(theme::COLOR_CRIT));
                    }
                    for s in &diff.resolved_service_issues {
                        ui.label(RichText::new(format!("− Исчезла ошибка службы: {s}")).color(theme::COLOR_GOOD));
                    }
                    for s in &diff.startup_added {
                        ui.label(RichText::new(format!("+ Добавлено в автозагрузку: {} [{}]", s.name, s.location)).color(theme::COLOR_WARN));
                    }
                    for s in &diff.startup_removed {
                        ui.label(RichText::new(format!("− Удалено из автозагрузки: {} [{}]", s.name, s.location)).color(theme::COLOR_GOOD));
                    }
                    for (s, was) in &diff.startup_toggled {
                        ui.label(
                            RichText::new(format!(
                                "~ Переключено в автозагрузке: {} ({} → {})",
                                s.name,
                                if *was { "ВКЛ" } else { "ОТКЛ" },
                                if s.enabled { "ВКЛ" } else { "ОТКЛ" }
                            ))
                            .color(theme::ACCENT_BLUE),
                        );
                    }
                });
            }
        });
}

fn draw_boot_selector(
    ui: &mut egui::Ui,
    title: &str,
    id: &str,
    records: &[BootRecord],
    selected: &mut Option<String>,
) {
    ui.label(RichText::new(title).size(11.5).color(theme::TEXT_SECONDARY));
    let current_label = selected
        .as_deref()
        .and_then(|k| records.iter().find(|r| r.key == k))
        .map(format_selector_item)
        .unwrap_or_else(|| "Выберите загрузку...".to_owned());

    egui::ComboBox::from_id_salt(id)
        .width(ui.available_width() - 8.0)
        .selected_text(current_label)
        .show_ui(ui, |ui| {
            for r in records {
                let lbl = format_selector_item(r);
                let is_sel = selected.as_deref() == Some(r.key.as_str());
                if ui.selectable_label(is_sel, lbl).clicked() {
                    *selected = Some(r.key.clone());
                }
            }
        });
}

fn format_selector_item(r: &BootRecord) -> String {
    let bid = r.boot_id.map(|v| format!("#{v} ")).unwrap_or_default();
    let time_s = r
        .primary_os_ms()
        .map(|v| format!("ОС {}", format_ms(v)))
        .or_else(|| r.phases.firmware_total_ms().map(|v| format!("BIOS {}", format_ms(v))))
        .unwrap_or_else(|| "—".to_owned());
    let note = if r.note.is_empty() {
        String::new()
    } else {
        format!(" [{}]", r.note)
    };
    format!("{bid}{} — {time_s}{note}", r.local_time_str())
}

fn diff_phase_line(
    ui: &mut egui::Ui,
    label: &str,
    base: Option<u64>,
    cur: Option<u64>,
    delta: Option<i64>,
) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(theme::TEXT_SECONDARY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let Some(d) = delta {
                let col = theme::delta_color(d);
                ui.label(
                    RichText::new(format_delta_ms(d))
                        .strong()
                        .color(col),
                );
            } else {
                ui.label(RichText::new("—").color(theme::TEXT_MUTED));
            }
            ui.label(
                RichText::new(format!("{}  →  {}", opt_ms(base), opt_ms(cur)))
                    .color(theme::TEXT_PRIMARY),
            );
        });
    });
    ui.separator();
}

/// Вкладка 3: Агрегированный рейтинг хронических тормозов по всей истории.
pub fn draw_culprits_tab(app: &mut BootLogApp, ui: &mut egui::Ui) {
    let all = aggregate_culprits(&app.records);

    card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "Рейтинг процессов и компонентов за всю историю ({})",
                    all.len()
                ))
                .strong(),
            );
            ui.add_space(12.0);
            for f in [
                CulpritFilter::All,
                CulpritFilter::StartupApps,
                CulpritFilter::SystemAndWinlogon,
                CulpritFilter::DriversAndServices,
            ] {
                if ui.selectable_label(app.culprit_filter == f, f.label()).clicked() {
                    app.culprit_filter = f;
                }
            }
        });
    });

    ui.add_space(8.0);

    let filtered: Vec<_> = all
        .into_iter()
        .filter(|c| match app.culprit_filter {
            CulpritFilter::All => true,
            CulpritFilter::StartupApps => matches!(
                c.category,
                BottleneckCategory::StartupApp | BottleneckCategory::UwpStartupApp
            ),
            CulpritFilter::SystemAndWinlogon => matches!(
                c.category,
                BottleneckCategory::WinlogonSubscriber
                    | BottleneckCategory::OsSubsystem
                    | BottleneckCategory::BackgroundOptimization
            ),
            CulpritFilter::DriversAndServices => matches!(
                c.category,
                BottleneckCategory::Driver
                    | BottleneckCategory::Service
                    | BottleneckCategory::ServiceTimeoutOrError
            ),
        })
        .collect();

    let max_total = filtered
        .iter()
        .map(|c| c.total_ms)
        .max()
        .unwrap_or(1)
        .max(1);

    let mut jump_to_search: Option<String> = None;

    egui::ScrollArea::vertical()
        .id_salt("culprits_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if filtered.is_empty() {
                card_frame().show(ui, |ui| {
                    ui.label("Нет записей в этой категории.");
                });
                return;
            }

            for item in &filtered {
                let col = theme::severity_color(item.max_severity);
                Frame::new()
                    .fill(theme::BG_PANEL)
                    .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::same(11))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            badge(
                                ui,
                                item.max_severity.label_ru(),
                                col,
                                theme::severity_bg(item.max_severity),
                            );
                            ui.label(
                                RichText::new(&item.name)
                                    .size(14.5)
                                    .strong()
                                    .color(theme::TEXT_PRIMARY),
                            );
                            ui.label(
                                RichText::new(item.category.label_ru())
                                    .size(11.5)
                                    .color(theme::category_color(item.category)),
                            );

                            if let Some(tr) = item.trend_ms {
                                let t_col = theme::delta_color(tr);
                                let arrow = if tr > 350 {
                                    "▲ замедляется "
                                } else if tr < -350 {
                                    "▼ ускоряется "
                                } else {
                                    "• стабильно "
                                };
                                badge(
                                    ui,
                                    &format!("{arrow}{}", format_delta_ms(tr)),
                                    t_col,
                                    t_col.linear_multiply(0.18),
                                );
                            }

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("Найти в истории →").clicked() {
                                    jump_to_search = Some(item.name.clone());
                                }
                                ui.label(
                                    RichText::new(format!("Σ {}", format_ms(item.total_ms)))
                                        .size(14.0)
                                        .strong()
                                        .color(col),
                                );
                            });
                        });

                        ui.add_space(4.0);
                        let w = ui.available_width();
                        let (r, _) = ui.allocate_exact_size(Vec2::new(w, 6.0), egui::Sense::hover());
                        ui.painter().rect_filled(r, CornerRadius::same(3), theme::BG_APP);
                        let frac = (item.total_ms as f32 / max_total as f32).clamp(0.02, 1.0);
                        ui.painter().rect_filled(
                            egui::Rect::from_min_size(r.min, Vec2::new(r.width() * frac, r.height())),
                            CornerRadius::same(3),
                            col,
                        );
                        ui.add_space(4.0);

                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Замечен: {} раз (крит.: {}, предупр.: {})  ·  Среднее: {}  ·  Медиана: {}  ·  Максимум: {}",
                                    item.occurrences,
                                    item.critical_hits,
                                    item.warning_hits,
                                    format_ms(item.avg_ms),
                                    format_ms(item.median_ms),
                                    format_ms(item.max_ms),
                                ))
                                .size(11.5)
                                .color(theme::TEXT_SECONDARY),
                            );
                        });
                        if let Some(ref p) = item.detail_path {
                            ui.label(
                                RichText::new(p)
                                    .monospace()
                                    .size(10.5)
                                    .color(theme::TEXT_MUTED),
                            );
                        }
                    });
                ui.add_space(5.0);
            }
        });

    if let Some(name) = jump_to_search {
        app.search_query = name;
        app.history_filter = HistoryFilter::All;
        app.active_tab = ActiveTab::Overview;
    }
}

/// Вкладка 4: Живой снимок автозагрузки Windows (реестр + папки Startup) и процессов текущей сессии.
pub fn draw_startup_and_processes_tab(app: &mut BootLogApp, ui: &mut egui::Ui) {
    let avail_h = ui.available_height().max(300.0);

    ui.columns(2, |cols| {
        // Левая колонка: Автозагрузка Windows
        card_frame().show(&mut cols[0], |ui| {
            ui.set_min_height(avail_h - 24.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Автозагрузка Windows ({})",
                        app.live_startup.len()
                    ))
                    .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Обновить").clicked() {
                        app.refresh_live_inventory();
                    }
                    ui.checkbox(&mut app.startup_only_enabled, "Только ВКЛ");
                });
            });
            ui.label(
                RichText::new("Реестр HKCU/HKLM Run/RunOnce + папки Startup (статус из StartupApproved)")
                    .size(11.0)
                    .color(theme::TEXT_MUTED),
            );
            ui.separator();

            egui::ScrollArea::vertical()
                .id_salt("startup_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for it in &app.live_startup {
                        if app.startup_only_enabled && !it.enabled {
                            continue;
                        }
                        Frame::new()
                            .fill(theme::BG_CARD)
                            .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(9, 7))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    if it.enabled {
                                        badge(
                                            ui,
                                            "ВКЛ",
                                            theme::COLOR_GOOD,
                                            Color32::from_rgba_unmultiplied(34, 197, 94, 28),
                                        );
                                    } else {
                                        badge(
                                            ui,
                                            "ОТКЛ",
                                            theme::TEXT_MUTED,
                                            Color32::from_rgba_unmultiplied(100, 116, 139, 24),
                                        );
                                    }
                                    ui.label(
                                        RichText::new(&it.name)
                                            .strong()
                                            .color(if it.enabled {
                                                theme::TEXT_PRIMARY
                                            } else {
                                                theme::TEXT_MUTED
                                            }),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.label(
                                                RichText::new(&it.location)
                                                    .size(10.5)
                                                    .color(theme::ACCENT_BLUE),
                                            );
                                        },
                                    );
                                });
                                ui.label(
                                    RichText::new(&it.command)
                                        .monospace()
                                        .size(10.5)
                                        .color(theme::TEXT_MUTED),
                                );
                            });
                        ui.add_space(4.0);
                    }
                });
        });

        // Правая колонка: Процессы текущей загрузки
        card_frame().show(&mut cols[1], |ui| {
            ui.set_min_height(avail_h - 24.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Процессы сессии ({})", app.live_processes.len()))
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    for s in [
                        ProcessSort::EarlyBoot,
                        ProcessSort::Memory,
                        ProcessSort::Cpu,
                    ] {
                        if ui.selectable_label(app.process_sort == s, s.label()).clicked() {
                            app.process_sort = s;
                        }
                    }
                });
            });

            ui.add(
                egui::TextEdit::singleline(&mut app.process_search)
                    .hint_text("Фильтр по имени или пути процесса...")
                    .desired_width(f32::INFINITY),
            );
            ui.separator();

            let q = app.process_search.trim().to_ascii_lowercase();
            let mut procs: Vec<_> = app
                .live_processes
                .iter()
                .filter(|p| {
                    q.is_empty()
                        || p.name.to_ascii_lowercase().contains(&q)
                        || p.exe_path
                            .as_deref()
                            .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                })
                .collect();

            match app.process_sort {
                ProcessSort::EarlyBoot => {
                    procs.sort_by(|a, b| {
                        let a_early = a
                            .started_after_boot_ms
                            .is_some_and(|ms| (0..=180_000).contains(&ms));
                        let b_early = b
                            .started_after_boot_ms
                            .is_some_and(|ms| (0..=180_000).contains(&ms));
                        b.suspicious_reasons
                            .len()
                            .cmp(&a.suspicious_reasons.len())
                            .then_with(|| b_early.cmp(&a_early))
                            .then_with(|| {
                                a.started_after_boot_ms
                                    .unwrap_or(i64::MAX)
                                    .cmp(&b.started_after_boot_ms.unwrap_or(i64::MAX))
                            })
                    });
                }
                ProcessSort::Memory => {
                    procs.sort_by(|a, b| b.working_set_bytes.cmp(&a.working_set_bytes));
                }
                ProcessSort::Cpu => {
                    procs.sort_by(|a, b| b.cpu_total_ms.cmp(&a.cpu_total_ms));
                }
            }

            egui::ScrollArea::vertical()
                .id_salt("procs_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for p in procs {
                        let is_sus = !p.suspicious_reasons.is_empty();
                        let col = if is_sus {
                            theme::COLOR_WARN
                        } else {
                            theme::TEXT_PRIMARY
                        };
                        Frame::new()
                            .fill(theme::BG_CARD)
                            .stroke(Stroke::new(
                                1.0_f32,
                                if is_sus {
                                    theme::COLOR_WARN.linear_multiply(0.5)
                                } else {
                                    theme::BORDER_SUBTLE
                                },
                            ))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(9, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("{} (PID {})", p.name, p.pid))
                                            .strong()
                                            .color(col),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} MB · CPU {}",
                                                    p.working_set_bytes / (1024 * 1024),
                                                    format_ms(p.cpu_total_ms)
                                                ))
                                                .size(11.5)
                                                .color(theme::TEXT_SECONDARY),
                                            );
                                            if let Some(after) = p.started_after_boot_ms
                                                && after >= 0
                                            {
                                                let early_col = if after <= 120_000 {
                                                    theme::PHASE_STARTUP
                                                } else {
                                                    theme::TEXT_MUTED
                                                };
                                                ui.label(
                                                    RichText::new(format!(
                                                        "@+{}",
                                                        format_ms(after as u64)
                                                    ))
                                                    .size(11.0)
                                                    .color(early_col),
                                                );
                                            }
                                        },
                                    );
                                });
                                if is_sus {
                                    ui.label(
                                        RichText::new(p.suspicious_reasons.join(" · "))
                                            .size(11.0)
                                            .color(theme::COLOR_WARN),
                                    );
                                }
                                if let Some(ref path) = p.exe_path {
                                    ui.label(
                                        RichText::new(path)
                                            .monospace()
                                            .size(10.0)
                                            .color(theme::TEXT_MUTED),
                                    );
                                }
                            });
                        ui.add_space(3.0);
                    }
                });
        });
    });
}

fn priority_colors(p: RecommendationPriority) -> (Color32, Color32) {
    match p {
        RecommendationPriority::High => (
            theme::COLOR_CRIT,
            Color32::from_rgba_unmultiplied(239, 68, 68, 36),
        ),
        RecommendationPriority::Medium => (
            theme::COLOR_WARN,
            Color32::from_rgba_unmultiplied(245, 158, 11, 34),
        ),
        RecommendationPriority::Info => (
            theme::ACCENT_BLUE,
            Color32::from_rgba_unmultiplied(91, 141, 239, 30),
        ),
    }
}

/// Модальное окно с рекомендациями по оптимизации загрузки, предпросмотром текста и сохранением в `.txt`.
pub fn draw_recommendations_modal(app: &mut BootLogApp, ctx: &egui::Context) {
    // Затемняющая подложка поверх всего окна (перехватывает клики по фону)
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new("recommendations_backdrop"))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
            ui.painter().rect_filled(
                rect,
                CornerRadius::ZERO,
                Color32::from_rgba_unmultiplied(5, 8, 14, 185),
            );
            if resp.clicked() {
                app.recommendations_open = false;
            }
        });

    let win_w = (screen.width() - 80.0).clamp(640.0, 920.0);
    let win_h = (screen.height() - 80.0).clamp(480.0, 680.0);

    let mut close_requested = false;
    let mut jump_search: Option<String> = None;
    let mut copy_clicked = false;
    let mut save_clicked = false;
    let mut open_file_clicked = false;
    let mut open_dir_clicked = false;
    let mut refresh_clicked = false;

    egui::Window::new("Рекомендации по оптимизации загрузки Windows")
        .id(egui::Id::new("recommendations_modal_window"))
        .order(egui::Order::Foreground)
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .default_size(Vec2::new(win_w, win_h))
        .min_size(Vec2::new(620.0, 440.0))
        .frame(
            Frame::new()
                .fill(theme::BG_PANEL)
                .stroke(Stroke::new(1.5_f32, theme::BORDER_ACCENT))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(16)),
        )
        .show(ctx, |ui| {
            let Some(ref report) = app.recommendations_report else {
                ui.label("Нет данных для анализа.");
                return;
            };

            // Сводная полоса сверху
            Frame::new()
                .fill(theme::BG_CARD)
                .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "База: {} загрузок · Актуальный анализ по последним {} · Медиана ОС: {}",
                                    report.analyzed_boots,
                                    report.recent_window_boots,
                                    opt_ms(report.median_os_ms)
                                ))
                                .size(12.0)
                                .color(theme::TEXT_SECONDARY),
                            );
                            ui.horizontal_wrapped(|ui| {
                                if report.estimated_savings_ms >= 500 {
                                    let save_txt = format!(
                                        "Потенциальное ускорение: ~{}",
                                        format_ms(report.estimated_savings_ms)
                                    );
                                    badge(
                                        ui,
                                        &save_txt,
                                        theme::COLOR_GOOD,
                                        Color32::from_rgba_unmultiplied(34, 197, 94, 32),
                                    );
                                    if let Some(m) = report.median_os_ms {
                                        let target = m.saturating_sub(report.estimated_savings_ms);
                                        ui.label(
                                            RichText::new(format!(
                                                "Ориентир ОС после чистки: ~{}",
                                                format_ms(target)
                                            ))
                                            .size(12.0)
                                            .strong()
                                            .color(theme::ACCENT_CYAN),
                                        );
                                    }
                                }
                                if report.high_count() > 0 {
                                    badge(
                                        ui,
                                        &format!("Высокий: {}", report.high_count()),
                                        theme::COLOR_CRIT,
                                        theme::severity_bg(Severity::Critical),
                                    );
                                }
                                if report.medium_count() > 0 {
                                    badge(
                                        ui,
                                        &format!("Средний: {}", report.medium_count()),
                                        theme::COLOR_WARN,
                                        theme::severity_bg(Severity::Warning),
                                    );
                                }
                            });
                        });

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .selectable_label(app.recommendations_as_text, "Текст (.txt)")
                                .clicked()
                            {
                                app.recommendations_as_text = true;
                            }
                            if ui
                                .selectable_label(!app.recommendations_as_text, "Карточки")
                                .clicked()
                            {
                                app.recommendations_as_text = false;
                            }
                            if ui
                                .small_button("Пересчитать")
                                .on_hover_text("Заново проанализировать текущую историю и автозагрузку")
                                .clicked()
                            {
                                refresh_clicked = true;
                            }
                        });
                    });
                });

            ui.add_space(8.0);

            // Основная прокручиваемая область (оставляем место под нижнюю панель кнопок)
            let scroll_h = (ui.available_height() - 62.0).max(180.0);
            egui::ScrollArea::vertical()
                .id_salt("recommendations_modal_scroll")
                .max_height(scroll_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if app.recommendations_as_text {
                        let mut text = report.render_plain_text();
                        ui.add(
                            egui::TextEdit::multiline(&mut text)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(24)
                                .interactive(true),
                        );
                    } else if report.items.is_empty() {
                        ui.label(
                            RichText::new("Явных проблем загрузки не обнаружено — система стартует штатно.")
                                .size(13.5)
                                .color(theme::COLOR_GOOD),
                        );
                    } else {
                        for (idx, item) in report.items.iter().enumerate() {
                            let (fg, bg) = priority_colors(item.priority);
                            Frame::new()
                                .fill(theme::BG_CARD)
                                .stroke(Stroke::new(1.0_f32, fg.linear_multiply(0.45)))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::same(11))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_wrapped(|ui| {
                                        badge(ui, item.priority.label_ru(), fg, bg);
                                        badge(
                                            ui,
                                            &item.category,
                                            theme::TEXT_SECONDARY,
                                            Color32::from_rgba_unmultiplied(100, 116, 139, 28),
                                        );
                                        if let Some(sv) = item.estimated_saving_ms
                                            && sv >= 300
                                        {
                                            badge(
                                                ui,
                                                &format!("экономия ~{}", format_ms(sv)),
                                                theme::COLOR_GOOD,
                                                Color32::from_rgba_unmultiplied(34, 197, 94, 28),
                                            );
                                        }
                                        if let Some(ref hint) = item.search_hint {
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if ui.small_button("Показать в истории →").clicked()
                                                    {
                                                        jump_search = Some(hint.clone());
                                                    }
                                                },
                                            );
                                        }
                                    });

                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!("{}. {}", idx + 1, item.title))
                                            .size(14.0)
                                            .strong()
                                            .color(theme::TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(format!("Факты: {}", item.evidence))
                                            .size(12.0)
                                            .color(theme::TEXT_SECONDARY),
                                    );
                                    if let Some(ref loc) = item.path_or_location {
                                        ui.label(
                                            RichText::new(format!("Где: {loc}"))
                                                .monospace()
                                                .size(10.5)
                                                .color(theme::TEXT_MUTED),
                                        );
                                    }
                                    ui.add_space(3.0);
                                    ui.label(
                                        RichText::new(format!("Что сделать: {}", item.action))
                                            .size(12.0)
                                            .color(theme::ACCENT_CYAN),
                                    );
                                });
                            ui.add_space(6.0);
                        }
                    }
                });

            ui.add_space(8.0);
            ui.separator();

            // Уведомление о сохранении + кнопки действий внизу модального окна
            if !app.recommendations_notice.is_empty() {
                ui.label(
                    RichText::new(&app.recommendations_notice)
                        .size(11.5)
                        .color(theme::COLOR_GOOD),
                );
            }

            ui.horizontal_wrapped(|ui| {
                let save_btn = egui::Button::new(
                    RichText::new("Сохранить в .txt")
                        .strong()
                        .color(Color32::from_rgb(14, 24, 34)),
                )
                .fill(theme::ACCENT_CYAN);
                if ui.add(save_btn).clicked() {
                    save_clicked = true;
                }

                if ui.button("Копировать текст").clicked() {
                    copy_clicked = true;
                }

                if app.recommendations_saved_path.is_some() {
                    if ui.button("Открыть в Блокноте").clicked() {
                        open_file_clicked = true;
                    }
                    if ui.button("Открыть папку").clicked() {
                        open_dir_clicked = true;
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Закрыть (Esc)").clicked() {
                        close_requested = true;
                    }
                });
            });
        });

    if refresh_clicked {
        app.open_recommendations_modal();
    }
    if save_clicked {
        app.save_recommendations_txt();
    }
    if copy_clicked
        && let Some(ref report) = app.recommendations_report
    {
        ctx.copy_text(report.render_plain_text());
        app.recommendations_notice = "Полный текст рекомендаций скопирован в буфер обмена.".to_owned();
    }
    if open_file_clicked {
        app.open_saved_recommendations_file();
    }
    if open_dir_clicked {
        app.open_storage_folder();
    }
    if let Some(hint) = jump_search {
        app.search_query = hint;
        app.history_filter = HistoryFilter::All;
        app.active_tab = ActiveTab::Overview;
        app.recommendations_open = false;
    }
    if close_requested {
        app.recommendations_open = false;
    }
}
