use crate::models::StartupEntry;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    REG_BINARY, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegEnumValueW, RegOpenKeyExW,
};

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Читает состояние Вкл/Откл из `StartupApproved\*`.
/// В Windows первый байт чётный (`0x02`, `0x06`) = включено, нечётный (`0x03`, `0x07`) = отключено.
fn read_approved_map(root: HKEY, subkey: &str, extra_flags: u32) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    let subkey_w = to_wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();

    unsafe {
        if RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ | extra_flags, &mut hkey)
            != ERROR_SUCCESS
        {
            return map;
        }
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut val_type = 0u32;
            let mut data_buf = [0u8; 64];
            let mut data_len = data_buf.len() as u32;

            let rc = RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            );
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            idx += 1;
            if rc != ERROR_SUCCESS || val_type != REG_BINARY || data_len == 0 {
                continue;
            }
            let name = OsString::from_wide(&name_buf[..name_len as usize])
                .to_string_lossy()
                .to_ascii_lowercase();
            let enabled = (data_buf[0] & 0x01) == 0;
            map.insert(name, enabled);
        }
        RegCloseKey(hkey);
    }
    map
}

fn read_run_key(
    root: HKEY,
    subkey: &str,
    location: &str,
    extra_flags: u32,
    approved: &HashMap<String, bool>,
    out: &mut Vec<StartupEntry>,
) {
    let subkey_w = to_wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();

    unsafe {
        if RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ | extra_flags, &mut hkey)
            != ERROR_SUCCESS
        {
            return;
        }
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut val_type = 0u32;
            let mut data_buf = vec![0u8; 4096];
            let mut data_len = data_buf.len() as u32;

            let rc = RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            );
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            idx += 1;
            if rc != ERROR_SUCCESS || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
                continue;
            }

            let name = OsString::from_wide(&name_buf[..name_len as usize])
                .to_string_lossy()
                .into_owned();
            let u16_count = (data_len as usize) / 2;
            let mut wide = Vec::with_capacity(u16_count);
            for chunk in data_buf[..u16_count * 2].chunks_exact(2) {
                let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
                if ch == 0 {
                    break;
                }
                wide.push(ch);
            }
            let command = OsString::from_wide(&wide).to_string_lossy().into_owned();
            if name.trim().is_empty() && command.trim().is_empty() {
                continue;
            }

            let enabled = approved
                .get(&name.to_ascii_lowercase())
                .copied()
                .unwrap_or(true);

            out.push(StartupEntry {
                name,
                command,
                location: location.to_owned(),
                enabled,
            });
        }
        RegCloseKey(hkey);
    }
}

fn read_startup_folder(
    dir: PathBuf,
    location: &str,
    approved: &HashMap<String, bool>,
    out: &mut Vec<StartupEntry>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let enabled = approved
            .get(&fname.to_ascii_lowercase())
            .copied()
            .unwrap_or(true);

        out.push(StartupEntry {
            name: fname.to_owned(),
            command: path.display().to_string(),
            location: location.to_owned(),
            enabled,
        });
    }
}

/// Собирает полный список элементов автозагрузки Windows (реестр Run/RunOnce + папки Startup)
/// с реальным статусом Вкл/Откл из Диспетчера задач (`StartupApproved`).
pub fn collect_startup_inventory() -> Vec<StartupEntry> {
    let mut out = Vec::new();

    let hkcu_run_approved = read_approved_map(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        0,
    );
    let hkcu_folder_approved = read_approved_map(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        0,
    );
    let hklm_run_approved = read_approved_map(
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        KEY_WOW64_64KEY,
    );
    let hklm_run32_approved = read_approved_map(
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        KEY_WOW64_64KEY,
    );
    let hklm_folder_approved = read_approved_map(
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        KEY_WOW64_64KEY,
    );

    read_run_key(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\Run",
        0,
        &hkcu_run_approved,
        &mut out,
    );
    read_run_key(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKCU\RunOnce",
        0,
        &HashMap::new(),
        &mut out,
    );
    read_run_key(
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\Run",
        KEY_WOW64_64KEY,
        &hklm_run_approved,
        &mut out,
    );
    read_run_key(
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\WOW6432\Run",
        KEY_WOW64_32KEY,
        &hklm_run32_approved,
        &mut out,
    );
    read_run_key(
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKLM\RunOnce",
        KEY_WOW64_64KEY,
        &HashMap::new(),
        &mut out,
    );

    if let Some(appdata) = std::env::var_os("APPDATA") {
        let user_startup = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        read_startup_folder(user_startup, "Папка Startup (Пользователь)", &hkcu_folder_approved, &mut out);
    }

    if let Some(progdata) = std::env::var_os("ProgramData") {
        let common_startup = PathBuf::from(progdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        read_startup_folder(
            common_startup,
            "Папка Startup (Все пользователи)",
            &hklm_folder_approved,
            &mut out,
        );
    }

    // Включённые сверху, далее по имени
    out.sort_by(|a, b| {
        b.enabled
            .cmp(&a.enabled)
            .then_with(|| a.location.cmp(&b.location))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    out
}
