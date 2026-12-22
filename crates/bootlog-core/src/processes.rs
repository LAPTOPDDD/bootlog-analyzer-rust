use crate::models::ProcessSnapshot;
use chrono::{DateTime, Utc};
use std::ffi::OsString;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStringExt;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE, MAX_PATH};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// 100-нс интервалов между 1601-01-01 и 1970-01-01.
const WINDOWS_TO_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

fn filetime_to_u64(ft: &FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn filetime_duration_ms(ft: &FILETIME) -> u64 {
    filetime_to_u64(ft) / 10_000
}

fn filetime_to_utc(ft: &FILETIME) -> Option<DateTime<Utc>> {
    let ticks = filetime_to_u64(ft);
    if ticks < WINDOWS_TO_UNIX_EPOCH_TICKS {
        return None;
    }
    let unix_ticks = ticks - WINDOWS_TO_UNIX_EPOCH_TICKS;
    let secs = (unix_ticks / 10_000_000) as i64;
    let nanos = ((unix_ticks % 10_000_000) * 100) as u32;
    DateTime::from_timestamp(secs, nanos)
}

/// Собирает снимок активных процессов, привязывая их время старта к времени текущей загрузки ПК.
pub fn collect_processes(current_boot_start: Option<DateTime<Utc>>, limit: usize) -> Vec<ProcessSnapshot> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let name_len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = OsString::from_wide(&entry.szExeFile[..name_len])
                    .to_string_lossy()
                    .into_owned();
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;

                let mut exe_path = None;
                let mut working_set_bytes = 0u64;
                let mut cpu_total_ms = 0u64;
                let mut started_at_utc = None;

                let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !handle.is_null() {
                    let mut buf = vec![0u16; (MAX_PATH as usize) * 2];
                    let mut len = buf.len() as u32;
                    if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0 {
                        exe_path = Some(
                            OsString::from_wide(&buf[..len as usize])
                                .to_string_lossy()
                                .into_owned(),
                        );
                    }
                    let mut pmc: PROCESS_MEMORY_COUNTERS = zeroed();
                    pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                    if GetProcessMemoryInfo(handle, &mut pmc as *mut _ as *mut _, pmc.cb) != 0 {
                        working_set_bytes = pmc.WorkingSetSize as u64;
                    }
                    let (mut creation, mut exit, mut kernel, mut user) =
                        (zeroed(), zeroed(), zeroed(), zeroed());
                    if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
                        != 0
                    {
                        cpu_total_ms =
                            filetime_duration_ms(&kernel) + filetime_duration_ms(&user);
                        started_at_utc = filetime_to_utc(&creation);
                    }
                    CloseHandle(handle);
                }

                let started_after_boot_ms = match (current_boot_start, started_at_utc) {
                    (Some(boot_t), Some(proc_t)) => Some((proc_t - boot_t).num_milliseconds()),
                    _ => None,
                };

                let mut suspicious_reasons = Vec::new();
                if let Some(ref p) = exe_path {
                    let pl = p.to_ascii_lowercase();
                    if pl.contains("\\appdata\\local\\temp\\") || pl.contains("\\users\\public\\") {
                        suspicious_reasons.push("Запуск из Temp/Public".to_owned());
                    }
                }
                let nl = name.to_ascii_lowercase();
                if matches!(
                    nl.as_str(),
                    "mshta.exe" | "wscript.exe" | "cscript.exe" | "regsvr32.exe" | "rundll32.exe"
                ) {
                    suspicious_reasons.push("Скриптовый/прокси-хост".to_owned());
                }
                if let Some(after) = started_after_boot_ms
                    && (0..=120_000).contains(&after)
                    && (working_set_bytes >= 350 * 1024 * 1024 || cpu_total_ms >= 15_000)
                {
                    suspicious_reasons.push("Тяжёлый процесс ранней загрузки".to_owned());
                }

                if pid != 0 && pid != 4 {
                    out.push(ProcessSnapshot {
                        pid,
                        ppid,
                        name,
                        exe_path,
                        working_set_bytes,
                        cpu_total_ms,
                        started_at_utc,
                        started_after_boot_ms,
                        suspicious_reasons,
                    });
                }

                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    // Сначала подозрительные и тяжёлые, запущенные в первые 3 минуты, затем по памяти/CPU
    out.sort_by(|a, b| {
        b.suspicious_reasons
            .len()
            .cmp(&a.suspicious_reasons.len())
            .then_with(|| {
                let a_early = a
                    .started_after_boot_ms
                    .is_some_and(|ms| (0..=180_000).contains(&ms));
                let b_early = b
                    .started_after_boot_ms
                    .is_some_and(|ms| (0..=180_000).contains(&ms));
                b_early.cmp(&a_early)
            })
            .then_with(|| b.working_set_bytes.cmp(&a.working_set_bytes))
            .then_with(|| b.cpu_total_ms.cmp(&a.cpu_total_ms))
    });
    out.truncate(limit);
    out
}
