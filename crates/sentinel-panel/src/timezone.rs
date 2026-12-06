use chrono::{DateTime, Datelike, Duration, FixedOffset, NaiveDate, TimeZone, Timelike, Utc, Weekday};
use serde_json::{json, Value};
use std::path::Path;

pub(crate) const DEFAULT_DISPLAY_TIMEZONE: &str = "Asia/Shanghai";
pub(crate) const SETTING_KEY_DISPLAY_TIMEZONE: &str = "display_timezone";

const PRESET_TIMEZONES: &[(&str, &str, &str)] = &[
    (
        "Asia/Shanghai",
        "中国标准时间 · 北京/上海 (UTC+08:00)",
        "China Standard Time · Asia/Shanghai (UTC+08:00)",
    ),
    (
        "Asia/Hong_Kong",
        "中国香港 · Asia/Hong_Kong (UTC+08:00)",
        "Hong Kong · Asia/Hong_Kong (UTC+08:00)",
    ),
    (
        "Asia/Taipei",
        "中国台北 · Asia/Taipei (UTC+08:00)",
        "Taipei · Asia/Taipei (UTC+08:00)",
    ),
    (
        "Asia/Singapore",
        "新加坡 · Asia/Singapore (UTC+08:00)",
        "Singapore · Asia/Singapore (UTC+08:00)",
    ),
    (
        "Asia/Tokyo",
        "东京 · Asia/Tokyo (UTC+09:00)",
        "Tokyo · Asia/Tokyo (UTC+09:00)",
    ),
    (
        "Asia/Seoul",
        "首尔 · Asia/Seoul (UTC+09:00)",
        "Seoul · Asia/Seoul (UTC+09:00)",
    ),
    (
        "UTC",
        "协调世界时 · UTC (UTC+00:00)",
        "Coordinated Universal Time · UTC (UTC+00:00)",
    ),
    (
        "Europe/London",
        "伦敦 · Europe/London (GMT/BST)",
        "London · Europe/London (GMT/BST)",
    ),
    (
        "Europe/Berlin",
        "柏林 · Europe/Berlin (CET/CEST)",
        "Berlin · Europe/Berlin (CET/CEST)",
    ),
    (
        "America/Los_Angeles",
        "美西 · America/Los_Angeles (PST/PDT)",
        "Los Angeles · America/Los_Angeles (PST/PDT)",
    ),
    (
        "America/New_York",
        "美东 · America/New_York (EST/EDT)",
        "New York · America/New_York (EST/EDT)",
    ),
    (
        "browser",
        "跟随浏览器本地时区",
        "Follow Browser Local Timezone",
    ),
];

pub(crate) fn timezone_options_json() -> Vec<Value> {
    PRESET_TIMEZONES
        .iter()
        .map(|(id, label_zh, label_en)| {
            json!({
                "id": id,
                "label_zh": label_zh,
                "label_en": label_en,
            })
        })
        .collect()
}

pub(crate) fn normalize_timezone(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("时区参数不能为空且长度不能超过 64 个字符");
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower == "browser" || lower == "local" {
        return Ok("browser".to_string());
    }
    if matches!(lower.as_str(), "utc" | "etc/utc" | "gmt" | "etc/gmt") {
        return Ok("UTC".to_string());
    }
    for (id, _, _) in PRESET_TIMEZONES {
        if id.eq_ignore_ascii_case(trimmed) {
            return Ok((*id).to_string());
        }
    }

    if let Some(fixed) = parse_fixed_offset(trimmed) {
        return Ok(format_utc_offset_label(fixed));
    }

    if is_valid_iana_shape(trimmed) {
        let zoneinfo_dir = Path::new("/usr/share/zoneinfo");
        if zoneinfo_dir.is_dir() && !zoneinfo_dir.join(trimmed).is_file() {
            return Err("未在系统时区库中找到该 IANA 时区名称，请选择预设或填写如 Asia/Shanghai");
        }
        return Ok(trimmed.to_string());
    }

    Err("无效的时区格式，请选择如 Asia/Shanghai、UTC 或填写 UTC+08:00")
}

fn is_valid_iana_shape(value: &str) -> bool {
    let parts: Vec<&str> = value.split('/').collect();
    if !(2..=3).contains(&parts.len()) {
        return false;
    }
    parts.iter().all(|seg| {
        !seg.is_empty()
            && *seg != "."
            && *seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
    })
}

pub(crate) fn parse_fixed_offset(raw: &str) -> Option<FixedOffset> {
    let mut s = raw.trim();
    let upper = s.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("UTC") {
        s = rest.trim();
        if s.is_empty() {
            return FixedOffset::east_opt(0);
        }
    } else if let Some(rest) = upper.strip_prefix("GMT") {
        s = rest.trim();
        if s.is_empty() {
            return FixedOffset::east_opt(0);
        }
    }

    let (sign, digits) = if let Some(rest) = s.strip_prefix('+') {
        (1i32, rest)
    } else {
        let rest = s.strip_prefix('-')?;
        (-1i32, rest)
    };

    let (hours, minutes) = if let Some((h, m)) = digits.split_once(':') {
        (h.parse::<i32>().ok()?, m.parse::<i32>().ok()?)
    } else if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()) {
        (
            digits[..2].parse::<i32>().ok()?,
            digits[2..].parse::<i32>().ok()?,
        )
    } else {
        (digits.parse::<i32>().ok()?, 0)
    };

    if hours > 14 || minutes >= 60 {
        return None;
    }
    let total_seconds = sign * (hours * 3600 + minutes * 60);
    if !(-12 * 3600..=14 * 3600).contains(&total_seconds) {
        return None;
    }
    FixedOffset::east_opt(total_seconds)
}

fn format_utc_offset_label(offset: FixedOffset) -> String {
    let total_minutes = offset.local_minus_utc() / 60;
    if total_minutes == 0 {
        return "UTC".to_string();
    }
    let sign = if total_minutes >= 0 { '+' } else { '-' };
    let abs = total_minutes.abs();
    format!("UTC{}{:02}:{:02}", sign, abs / 60, abs % 60)
}

pub(crate) fn effective_offset_at(
    tz: &str,
    utc_dt: DateTime<Utc>,
    default_tz: &str,
) -> FixedOffset {
    let target = if tz.trim().eq_ignore_ascii_case("browser") || tz.trim().is_empty() {
        default_tz.trim()
    } else {
        tz.trim()
    };

    if let Some(fixed) = parse_fixed_offset(target) {
        return fixed;
    }

    match target.to_ascii_lowercase().as_str() {
        "utc" | "etc/utc" | "gmt" | "etc/gmt" => FixedOffset::east_opt(0).unwrap(),
        "asia/shanghai" | "asia/chongqing" | "asia/harbin" | "asia/urumqi" | "asia/hong_kong"
        | "asia/macau" | "asia/taipei" | "asia/singapore" | "prc" => {
            FixedOffset::east_opt(8 * 3600).unwrap()
        }
        "asia/tokyo" | "asia/seoul" | "asia/pyongyang" => FixedOffset::east_opt(9 * 3600).unwrap(),
        "australia/sydney" | "australia/melbourne" => {
            FixedOffset::east_opt(10 * 3600).unwrap()
        }
        "pacific/auckland" => FixedOffset::east_opt(12 * 3600).unwrap(),
        "asia/kuala_lumpur" | "asia/manila" | "asia/brunei" => {
            FixedOffset::east_opt(8 * 3600).unwrap()
        }
        "asia/bangkok" | "asia/ho_chi_minh" | "asia/jakarta" => {
            FixedOffset::east_opt(7 * 3600).unwrap()
        }
        "asia/kolkata" | "asia/calcutta" => FixedOffset::east_opt(5 * 3600 + 1800).unwrap(),
        "asia/dubai" => FixedOffset::east_opt(4 * 3600).unwrap(),
        "europe/london" => {
            let hours = if is_eu_dst(utc_dt) { 3600 } else { 0 };
            FixedOffset::east_opt(hours).unwrap()
        }
        "europe/berlin" | "europe/paris" | "europe/amsterdam" | "europe/zurich" => {
            let hours = if is_eu_dst(utc_dt) { 7200 } else { 3600 };
            FixedOffset::east_opt(hours).unwrap()
        }
        "america/los_angeles" | "america/vancouver" => {
            let secs = if is_us_dst(utc_dt, -8 * 3600) {
                -7 * 3600
            } else {
                -8 * 3600
            };
            FixedOffset::east_opt(secs).unwrap()
        }
        "america/denver" | "america/edmonton" => {
            let secs = if is_us_dst(utc_dt, -7 * 3600) {
                -6 * 3600
            } else {
                -7 * 3600
            };
            FixedOffset::east_opt(secs).unwrap()
        }
        "america/phoenix" => FixedOffset::east_opt(-7 * 3600).unwrap(),
        "america/chicago" => {
            let secs = if is_us_dst(utc_dt, -6 * 3600) {
                -5 * 3600
            } else {
                -6 * 3600
            };
            FixedOffset::east_opt(secs).unwrap()
        }
        "america/new_york" | "america/toronto" => {
            let secs = if is_us_dst(utc_dt, -5 * 3600) {
                -4 * 3600
            } else {
                -5 * 3600
            };
            FixedOffset::east_opt(secs).unwrap()
        }
        _ => {
            if !default_tz.trim().is_empty() && !target.eq_ignore_ascii_case(default_tz.trim()) {
                return effective_offset_at(default_tz, utc_dt, DEFAULT_DISPLAY_TIMEZONE);
            }
            FixedOffset::east_opt(8 * 3600).unwrap()
        }
    }
}

fn nth_sunday_of_month(year: i32, month: u32, nth: u32) -> NaiveDate {
    let mut d = NaiveDate::from_ymd_opt(year, month, 1).expect("valid first of month");
    let offset = (7 + Weekday::Sun.num_days_from_monday() as i64
        - d.weekday().num_days_from_monday() as i64)
        % 7;
    d += Duration::days(offset + (nth as i64 - 1) * 7);
    d
}

fn last_sunday_of_month(year: i32, month: u32) -> NaiveDate {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let mut d = NaiveDate::from_ymd_opt(next_year, next_month, 1).expect("valid month")
        - Duration::days(1);
    while d.weekday() != Weekday::Sun {
        d -= Duration::days(1);
    }
    d
}

fn is_us_dst(utc_dt: DateTime<Utc>, std_offset_secs: i32) -> bool {
    let year = utc_dt.year();
    let start_day = nth_sunday_of_month(year, 3, 2);
    let end_day = nth_sunday_of_month(year, 11, 1);
    let start_utc = Utc.from_utc_datetime(&start_day.and_hms_opt(2, 0, 0).unwrap())
        - Duration::seconds(std_offset_secs as i64);
    let end_utc = Utc.from_utc_datetime(&end_day.and_hms_opt(2, 0, 0).unwrap())
        - Duration::seconds((std_offset_secs + 3600) as i64);
    utc_dt >= start_utc && utc_dt < end_utc
}

fn is_eu_dst(utc_dt: DateTime<Utc>) -> bool {
    let year = utc_dt.year();
    let start_day = last_sunday_of_month(year, 3);
    let end_day = last_sunday_of_month(year, 10);
    let start_utc = Utc.from_utc_datetime(&start_day.and_hms_opt(1, 0, 0).unwrap());
    let end_utc = Utc.from_utc_datetime(&end_day.and_hms_opt(1, 0, 0).unwrap());
    utc_dt >= start_utc && utc_dt < end_utc
}

pub(crate) fn bucket_for_timestamp(
    raw_timestamp: &str,
    tz: &str,
    by_hour: bool,
    default_tz: &str,
) -> Option<(i64, String)> {
    let parsed = DateTime::parse_from_rfc3339(raw_timestamp.trim())
        .ok()?
        .with_timezone(&Utc);
    let offset = effective_offset_at(tz, parsed, default_tz);
    let shifted = parsed.with_timezone(&offset);
    if by_hour {
        let hour_dt = shifted
            .date_naive()
            .and_hms_opt(shifted.hour(), 0, 0)
            .and_then(|naive| offset.from_local_datetime(&naive).earliest())
            .unwrap_or(shifted);
        Some((
            hour_dt.timestamp(),
            hour_dt.format("%Y-%m-%dT%H:00:00%:z").to_string(),
        ))
    } else {
        let day_dt = shifted
            .date_naive()
            .and_hms_opt(0, 0, 0)
            .and_then(|naive| offset.from_local_datetime(&naive).earliest())
            .unwrap_or(shifted);
        Some((day_dt.timestamp(), shifted.format("%Y-%m-%d").to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_timezone_is_asia_shanghai_and_buckets_utc_into_cst() {
        assert_eq!(DEFAULT_DISPLAY_TIMEZONE, "Asia/Shanghai");
        let (epoch, label) = bucket_for_timestamp(
            "2026-12-02T11:31:41.655Z",
            DEFAULT_DISPLAY_TIMEZONE,
            true,
            DEFAULT_DISPLAY_TIMEZONE,
        )
        .expect("bucket");
        assert_eq!(label, "2026-12-02T19:00:00+08:00");
        assert_eq!(
            Utc.timestamp_opt(epoch, 0).unwrap().to_rfc3339(),
            "2026-12-02T11:00:00+00:00"
        );

        let (_day_epoch, day_label) = bucket_for_timestamp(
            "2026-12-02T18:30:00Z",
            DEFAULT_DISPLAY_TIMEZONE,
            false,
            DEFAULT_DISPLAY_TIMEZONE,
        )
        .expect("day bucket");
        // 18:30 UTC == 02:30 next day in China Standard Time
        assert_eq!(day_label, "2026-12-03");
    }

    #[test]
    fn fixed_offset_and_browser_normalizations_work() {
        assert_eq!(normalize_timezone("asia/shanghai").unwrap(), "Asia/Shanghai");
        assert_eq!(normalize_timezone("UTC+8").unwrap(), "UTC+08:00");
        assert_eq!(normalize_timezone("-05:00").unwrap(), "UTC-05:00");
        assert_eq!(normalize_timezone("browser").unwrap(), "browser");
        assert!(normalize_timezone("not/a/valid/../../../../etc/passwd").is_err());
    }
}
