use bootlog_core::{BottleneckCategory, Severity};
use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke, Visuals};
use std::fs;
use std::sync::Arc;

pub const BG_APP: Color32 = Color32::from_rgb(12, 16, 24);
pub const BG_PANEL: Color32 = Color32::from_rgb(19, 25, 37);
pub const BG_CARD: Color32 = Color32::from_rgb(24, 32, 47);
pub const BG_CARD_HOVER: Color32 = Color32::from_rgb(31, 42, 62);
pub const BG_SELECTED: Color32 = Color32::from_rgb(28, 49, 77);

pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(38, 49, 70);
pub const BORDER_ACCENT: Color32 = Color32::from_rgb(66, 133, 244);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(234, 240, 250);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(142, 158, 184);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(98, 113, 138);

pub const ACCENT_CYAN: Color32 = Color32::from_rgb(46, 196, 182);
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(91, 141, 239);
pub const COLOR_GOOD: Color32 = Color32::from_rgb(34, 197, 94);
pub const COLOR_WARN: Color32 = Color32::from_rgb(245, 158, 11);
pub const COLOR_CRIT: Color32 = Color32::from_rgb(239, 68, 68);

// Цвета фаз загрузки (консистентны на графике, в таймлайне и легенде)
pub const PHASE_BIOS: Color32 = Color32::from_rgb(91, 141, 239);
pub const PHASE_KERNEL: Color32 = Color32::from_rgb(46, 196, 182);
pub const PHASE_WINLOGON: Color32 = Color32::from_rgb(168, 120, 248);
pub const PHASE_EXPLORER: Color32 = Color32::from_rgb(56, 189, 248);
pub const PHASE_DELAY: Color32 = Color32::from_rgb(100, 116, 139);
pub const PHASE_STARTUP: Color32 = Color32::from_rgb(249, 115, 22);

pub fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => COLOR_CRIT,
        Severity::Warning => COLOR_WARN,
        Severity::Info => ACCENT_CYAN,
    }
}

pub fn severity_bg(s: Severity) -> Color32 {
    match s {
        Severity::Critical => Color32::from_rgba_unmultiplied(239, 68, 68, 38),
        Severity::Warning => Color32::from_rgba_unmultiplied(245, 158, 11, 36),
        Severity::Info => Color32::from_rgba_unmultiplied(46, 196, 182, 28),
    }
}

pub fn category_color(c: BottleneckCategory) -> Color32 {
    match c {
        BottleneckCategory::StartupApp | BottleneckCategory::UwpStartupApp => PHASE_STARTUP,
        BottleneckCategory::Driver => PHASE_KERNEL,
        BottleneckCategory::Service | BottleneckCategory::ServiceTimeoutOrError => COLOR_CRIT,
        BottleneckCategory::WinlogonSubscriber => PHASE_WINLOGON,
        BottleneckCategory::OsSubsystem => PHASE_EXPLORER,
        BottleneckCategory::BackgroundOptimization => COLOR_WARN,
    }
}

pub fn ratio_color(ratio: f64) -> Color32 {
    if ratio >= 1.30 {
        COLOR_CRIT
    } else if ratio >= 1.12 {
        COLOR_WARN
    } else if ratio <= 0.90 {
        COLOR_GOOD
    } else {
        ACCENT_CYAN
    }
}

pub fn delta_color(delta_ms: i64) -> Color32 {
    if delta_ms >= 1_500 {
        COLOR_CRIT
    } else if delta_ms >= 350 {
        COLOR_WARN
    } else if delta_ms <= -350 {
        COLOR_GOOD
    } else {
        TEXT_SECONDARY
    }
}

/// Подключает системные шрифты Windows (`Segoe UI`, `Consolas`) для идеального отображения кириллицы
/// и настраивает современную тёмную тему.
pub fn configure_theme_and_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let win_fonts = std::env::var("WINDIR")
        .map(|w| format!("{w}\\Fonts"))
        .unwrap_or_else(|_| r"C:\Windows\Fonts".to_owned());

    if let Ok(bytes) = fs::read(format!(r"{win_fonts}\segoeui.ttf")) {
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), Arc::new(FontData::from_owned(bytes)));
        if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
            fam.insert(0, "segoe_ui".to_owned());
        }
    }

    if let Ok(bytes) = fs::read(format!(r"{win_fonts}\seguisym.ttf")) {
        fonts
            .font_data
            .insert("segoe_sym".to_owned(), Arc::new(FontData::from_owned(bytes)));
        if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
            // Как второй fallback для стрелок/иконок
            let pos = fam.len().min(1);
            fam.insert(pos, "segoe_sym".to_owned());
        }
    }

    if let Ok(bytes) = fs::read(format!(r"{win_fonts}\consola.ttf")) {
        fonts
            .font_data
            .insert("consolas".to_owned(), Arc::new(FontData::from_owned(bytes)));
        if let Some(fam) = fonts.families.get_mut(&FontFamily::Monospace) {
            fam.insert(0, "consolas".to_owned());
        }
    }

    ctx.set_fonts(fonts);

    let mut visuals = Visuals::dark();
    visuals.window_fill = BG_PANEL;
    visuals.panel_fill = BG_APP;
    visuals.faint_bg_color = BG_CARD;
    visuals.extreme_bg_color = Color32::from_rgb(10, 14, 21);
    visuals.widgets.noninteractive.bg_fill = BG_PANEL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    visuals.widgets.inactive.bg_fill = BG_CARD;
    visuals.widgets.inactive.weak_bg_fill = BG_CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = BG_CARD_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_CARD_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_ACCENT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = BG_SELECTED;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, BORDER_ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    visuals.selection.bg_fill = BG_SELECTED;
    visuals.selection.stroke = Stroke::new(1.0_f32, BORDER_ACCENT);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    ctx.set_style(style);
}
