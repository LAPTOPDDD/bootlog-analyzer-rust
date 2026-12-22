use crate::xml::{ParsedEvent, parse_event_xml};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_NO_MORE_ITEMS, GetLastError,
};
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml,
};

#[derive(Debug)]
pub enum QueryResult {
    Ok(Vec<ParsedEvent>),
    AccessDenied,
    ChannelNotFound,
    Error(u32),
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Читает до `max_events` событий (от новых к старым) из указанного канала Windows Event Log по XPath-запросу.
pub fn query_channel(channel: &str, xpath_query: &str, max_events: usize) -> QueryResult {
    let channel_w = to_wide_null(channel);
    let query_w = to_wide_null(xpath_query);
    let mut events = Vec::new();

    unsafe {
        let h_query = EvtQuery(
            0,
            channel_w.as_ptr(),
            query_w.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        );
        if h_query == 0 {
            let err = GetLastError();
            return match err {
                ERROR_ACCESS_DENIED => QueryResult::AccessDenied,
                ERROR_EVT_CHANNEL_NOT_FOUND => QueryResult::ChannelNotFound,
                other => QueryResult::Error(other),
            };
        }

        const BATCH: usize = 64;
        let mut handles = [0isize; BATCH];

        while events.len() < max_events {
            let want = (max_events - events.len()).min(BATCH) as u32;
            let mut returned = 0u32;
            let ok = EvtNext(h_query, want, handles.as_mut_ptr(), 3_000, 0, &mut returned);
            if ok == 0 {
                let err = GetLastError();
                if err == ERROR_NO_MORE_ITEMS || returned == 0 {
                    break;
                }
                break;
            }
            if returned == 0 {
                break;
            }

            for &h_event in &handles[..returned as usize] {
                if h_event == 0 {
                    continue;
                }
                if let Some(xml) = render_event_xml(h_event)
                    && let Some(parsed) = parse_event_xml(&xml)
                {
                    events.push(parsed);
                }
                EvtClose(h_event);
            }
        }

        EvtClose(h_query);
    }

    QueryResult::Ok(events)
}

unsafe fn render_event_xml(h_event: isize) -> Option<String> {
    let mut buffer_used = 0u32;
    let mut property_count = 0u32;

    unsafe {
        let _ = EvtRender(
            0,
            h_event,
            EvtRenderEventXml,
            0,
            std::ptr::null_mut(),
            &mut buffer_used,
            &mut property_count,
        );
        if buffer_used == 0 {
            return None;
        }
        let mut buf = vec![0u16; (buffer_used as usize / 2) + 4];
        if EvtRender(
            0,
            h_event,
            EvtRenderEventXml,
            (buf.len() * 2) as u32,
            buf.as_mut_ptr().cast(),
            &mut buffer_used,
            &mut property_count,
        ) == 0
        {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(OsString::from_wide(&buf[..len]).to_string_lossy().into_owned())
    }
}

/// Все релевантные события, вычитанные из Windows Event Log за один проход.
#[derive(Debug, Default)]
pub struct CollectedEventLogs {
    pub kernel_starts: Vec<ParsedEvent>,
    pub kernel_boot_meta: Vec<ParsedEvent>,
    pub unexpected_shutdowns: Vec<ParsedEvent>,
    pub scm_issues: Vec<ParsedEvent>,
    pub winlogon_events: Vec<ParsedEvent>,
    pub shell_core_events: Vec<ParsedEvent>,
    pub shell_logon_tasks: Vec<ParsedEvent>,
    pub diag_perf_events: Vec<ParsedEvent>,
    pub system_ok: bool,
    pub winlogon_ok: bool,
    pub shell_core_ok: bool,
    pub diag_perf_ok: bool,
    pub diag_perf_access_denied: bool,
}

/// Быстро собирает нужные события из всех 4 журналов Windows (без лишнего шума, фильтруя прямо на уровне XPath!).
pub fn collect_all_boot_logs(max_boots: usize) -> CollectedEventLogs {
    let mut out = CollectedEventLogs::default();
    let boot_cap = max_boots.clamp(5, 150);

    // 1. System: Kernel-General 12 (каждый старт ОС)
    match query_channel(
        "System",
        "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]",
        boot_cap,
    ) {
        QueryResult::Ok(evs) => {
            out.system_ok = true;
            out.kernel_starts = evs;
        }
        _ => {}
    }

    // 2. System: Kernel-Boot 20, 27, 30, 32 (BIOS/UEFI, BootType, LastBootId, UserInputTime)
    if let QueryResult::Ok(evs) = query_channel(
        "System",
        "*[System[Provider[@Name='Microsoft-Windows-Kernel-Boot'] and (EventID=20 or EventID=27 or EventID=30 or EventID=32)]]",
        boot_cap * 5,
    ) {
        out.kernel_boot_meta = evs;
    }

    // 3. System: Kernel-Power 41 & EventLog 6008 (аварийные выключения / BSOD)
    if let QueryResult::Ok(evs) = query_channel(
        "System",
        "*[System[(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41) or (Provider[@Name='EventLog'] and EventID=6008)]]",
        boot_cap * 2,
    ) {
        out.unexpected_shutdowns = evs;
    }

    // 4. System: Service Control Manager ошибки, сбои и таймауты служб/драйверов
    if let QueryResult::Ok(evs) = query_channel(
        "System",
        "*[System[Provider[@Name='Service Control Manager'] and (EventID=7000 or EventID=7001 or EventID=7009 or EventID=7011 or EventID=7022 or EventID=7023 or EventID=7024 or EventID=7026 or EventID=7031 or EventID=7034)]]",
        boot_cap * 10,
    ) {
        out.scm_issues = evs;
    }

    // 5. Winlogon/Operational: аутентификация (1, 2) и подписчики входа (811, 812)
    match query_channel(
        "Microsoft-Windows-Winlogon/Operational",
        "*[System[(EventID=1 or EventID=2 or EventID=811 or EventID=812)]]",
        2500,
    ) {
        QueryResult::Ok(evs) => {
            out.winlogon_ok = true;
            out.winlogon_events = evs;
        }
        _ => {}
    }

    // 6. Shell-Core/Operational: автозагрузка Run/UWP (9705..9708, 62408, 62409) и AppResolver (28018, 28019)
    match query_channel(
        "Microsoft-Windows-Shell-Core/Operational",
        "*[System[(EventID=9705 or EventID=9706 or EventID=9707 or EventID=9708 or EventID=62408 or EventID=62409 or EventID=28018 or EventID=28019)]]",
        2000,
    ) {
        QueryResult::Ok(evs) => {
            out.shell_core_ok = true;
            out.shell_core_events = evs;
        }
        _ => {}
    }

    // 6b. Shell-Core/Operational: задачи инициализации рабочего стола (62170/62171)
    if out.shell_core_ok
        && let QueryResult::Ok(evs) = query_channel(
            "Microsoft-Windows-Shell-Core/Operational",
            "*[System[(EventID=62170 or EventID=62171)]]",
            2500,
        )
    {
        out.shell_logon_tasks = evs;
    }

    // 7. Diagnostics-Performance/Operational (EventID 100..115): официальные метрики и виновники деградации
    match query_channel(
        "Microsoft-Windows-Diagnostics-Performance/Operational",
        "*[System[(EventID>=100 and EventID<=115)]]",
        600,
    ) {
        QueryResult::Ok(evs) => {
            out.diag_perf_ok = true;
            out.diag_perf_events = evs;
        }
        QueryResult::AccessDenied => {
            out.diag_perf_access_denied = true;
        }
        _ => {}
    }

    out
}
