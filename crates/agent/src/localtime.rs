//! 端點的時區：報到時告訴伺服器，也用來判斷現在是不是在維護時段內。

use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

/// 現在當地時間與 UTC 的差（分鐘，含日光節約時間）
#[cfg(windows)]
pub fn offset_minutes() -> i32 {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};
    let to_time = |s: &SYSTEMTIME| {
        let month = time::Month::try_from(u8::try_from(s.wMonth).ok()?).ok()?;
        let date =
            time::Date::from_calendar_date(s.wYear.into(), month, u8::try_from(s.wDay).ok()?)
                .ok()?;
        let clock = time::Time::from_hms(
            u8::try_from(s.wHour).ok()?,
            u8::try_from(s.wMinute).ok()?,
            u8::try_from(s.wSecond).ok()?,
        )
        .ok()?;
        Some(PrimitiveDateTime::new(date, clock))
    };
    // SAFETY: SYSTEMTIME 全為整數，零值有效；兩個函式只寫入傳入的結構
    let (utc, local) = unsafe {
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        let mut local: SYSTEMTIME = std::mem::zeroed();
        GetSystemTime(&mut utc);
        GetLocalTime(&mut local);
        (utc, local)
    };
    match (to_time(&utc), to_time(&local)) {
        // 兩次呼叫之間可能跨過一秒：四捨五入到分鐘
        (Some(u), Some(l)) => (((l - u).whole_seconds() as f64) / 60.0).round() as i32,
        _ => 0,
    }
}

#[cfg(unix)]
pub fn offset_minutes() -> i32 {
    // SAFETY: tm 零值有效；localtime_r 只寫入傳入的結構
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return 0;
        }
        (tm.tm_gmtoff / 60) as i32
    }
}

/// 現在的當地牆上時間
pub fn now() -> PrimitiveDateTime {
    let offset = UtcOffset::from_whole_seconds(offset_minutes() * 60).unwrap_or(UtcOffset::UTC);
    let t = OffsetDateTime::now_utc().to_offset(offset);
    PrimitiveDateTime::new(t.date(), t.time())
}

#[cfg(test)]
mod tests {
    #[test]
    fn offset_is_a_real_time_zone() {
        let m = super::offset_minutes();
        assert!((-12 * 60..=14 * 60).contains(&m) && m % 15 == 0, "{m}");
    }
}
