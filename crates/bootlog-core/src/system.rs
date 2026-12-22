use std::ffi::OsStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub const AUTOCOLLECT_TASK_NAME: &str = "BootLogAnalyzerAutoCapture";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Проверяет, запущен ли текущий процесс с правами Администратора (UAC elevated).
pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Аптайм текущей сессии Windows в миллисекундах.
pub fn system_uptime_ms() -> u64 {
    unsafe { GetTickCount64() }
}

/// Перезапускает текущий исполняемый файл с запросом прав Администратора (UAC).
pub fn relaunch_as_admin() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe.to_string_lossy());
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (rc as isize) <= 32 {
        return Err(io::Error::other(format!(
            "Не удалось запросить права администратора (код ShellExecuteW: {})",
            rc as isize
        )));
    }
    Ok(())
}

/// Открывает файл (например `.txt` в Блокноте) или папку в Проводнике штатными средствами Windows.
pub fn open_in_shell(path: &Path) -> io::Result<()> {
    let verb = to_wide_null("open");
    let target = to_wide_null(&path.to_string_lossy());
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (rc as isize) <= 32 {
        return Err(io::Error::other(format!(
            "Не удалось открыть {} (код ShellExecuteW: {})",
            path.display(),
            rc as isize
        )));
    }
    Ok(())
}

/// Ищет `bootlog-cli.exe` рядом с текущим исполняемым файлом (для настройки автосбора в Планировщике задач).
pub fn locate_cli_executable() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join("bootlog-cli.exe");
    if candidate.exists() {
        return Some(candidate);
    }
    if exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("bootlog-cli.exe"))
    {
        return Some(exe);
    }
    None
}

/// Проверяет, установлена ли задача автосбора в Планировщике задач Windows.
pub fn is_autocollect_task_installed() -> bool {
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", AUTOCOLLECT_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Устанавливает задачу автосбора в Планировщике задач Windows:
/// запускает `bootlog-cli.exe capture --quiet` через 90 секунд после каждого входа в систему.
pub fn install_autocollect_task(cli_exe: &Path) -> io::Result<String> {
    if !cli_exe.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Не найден исполняемый файл: {}", cli_exe.display()),
        ));
    }

    let elevated = is_process_elevated();
    let tr = format!("\"{}\" capture --quiet", cli_exe.display());
    let mut args = vec![
        "/Create".to_owned(),
        "/F".to_owned(),
        "/SC".to_owned(),
        "ONLOGON".to_owned(),
        "/DELAY".to_owned(),
        "0001:30".to_owned(),
        "/TN".to_owned(),
        AUTOCOLLECT_TASK_NAME.to_owned(),
        "/TR".to_owned(),
        tr,
    ];
    if elevated {
        args.push("/RL".to_owned());
        args.push("HIGHEST".to_owned());
    }

    let out = Command::new("schtasks.exe")
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;

    if out.status.success() {
        let mode = if elevated {
            "с повышенными правами (включая Diagnostics-Performance!)"
        } else {
            "от текущего пользователя (BIOS, Ядро, Winlogon, Shell-Core, Службы)"
        };
        Ok(format!(
            "Задача «{AUTOCOLLECT_TASK_NAME}» установлена: автосбор через 90с после входа {mode}."
        ))
    } else {
        let err_txt = String::from_utf8_lossy(&out.stderr);
        let std_txt = String::from_utf8_lossy(&out.stdout);
        Err(io::Error::other(format!(
            "schtasks вернул ошибку: {} {}",
            err_txt.trim(),
            std_txt.trim()
        )))
    }
}

/// Удаляет задачу автосбора из Планировщика задач Windows.
pub fn uninstall_autocollect_task() -> io::Result<String> {
    let out = Command::new("schtasks.exe")
        .args(["/Delete", "/F", "/TN", AUTOCOLLECT_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if out.status.success() {
        Ok(format!("Задача «{AUTOCOLLECT_TASK_NAME}» удалена."))
    } else {
        let err_txt = String::from_utf8_lossy(&out.stderr);
        Err(io::Error::other(format!(
            "Не удалось удалить задачу: {}",
            err_txt.trim()
        )))
    }
}
