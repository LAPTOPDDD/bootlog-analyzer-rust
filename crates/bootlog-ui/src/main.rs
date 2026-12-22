#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod charts;
mod theme;
mod views;

use app::BootLogApp;
use eframe::egui::{self, vec2};

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("BootLog Analyzer — Анализатор скорости загрузки Windows")
            .with_inner_size(vec2(1280.0, 820.0))
            .with_min_inner_size(vec2(960.0, 620.0)),
        ..Default::default()
    };

    eframe::run_native(
        "BootLog Analyzer",
        options,
        Box::new(|cc| Ok(Box::new(BootLogApp::new(cc)))),
    )
}
