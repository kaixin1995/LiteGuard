use crate::collectors::{CollectContext, Collector};
use crate::utils::fs::{path_string, read_tail};
use crate::utils::ip::ip_matches_patterns;
use async_trait::async_trait;
use chrono::{DateTime, Duration, Local, NaiveDateTime, TimeZone, Utc};
use glob::glob;
use sentinel_core::{config::WebConfig, RawEvent, SentinelResult};
use serde_json::Value;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub struct WebLogCollector;

#[async_trait]
impl Collector for WebLogCollector {
    fn name(&self) -> &'static str {
        "web_logs"
    }

    async fn collect(&self, ctx: &CollectContext) -> SentinelResult<Vec<RawEvent>> {
        if !ctx.config.web.enabled {
            return Ok(Vec::new());
        }

        let mut events = Vec::new();
        for (path, source) in web_log_paths(ctx) {
            if !path.exists() {
                continue;
            }
            let content = read_tail(&path, ctx.config.web.max_log_tail_bytes)?;
            for line in content.lines() {
                if !log_line_within_lookback(line, ctx.config.web.log_lookback_seconds) {
                    continue;
                }
                let Some(mut event) =
                    parse_web_log_line_with_config(line, &source, &ctx.config.web)
                else {
                    continue;
                };
                strip_raw_log_line_if_disabled(
                    &mut event,
                    ctx.config.performance.store_raw_log_lines,
                );
                events.push(event);
                if events.len() >= ctx.config.web.max_events_per_scan {
                    return Ok(events);
                }
            }
        }
        Ok(events)
    }
}

fn strip_raw_log_line_if_disabled(event: &mut RawEvent, keep_raw: bool) {
    if !keep_raw {
        event.fields.remove("raw");
    }
}

fn web_log_paths(ctx: &CollectContext) -> Vec<(PathBuf, String)> {
    let mut paths = Vec::new();
    for configured_path in ctx
        .config
        .web
        .log_paths
        .iter()
        .chain(ctx.config.web.waf_log_paths.iter())
    {
        let source = path_string(configured_path);
        let resolved = ctx.resolve(configured_path);
        if path_string(&resolved).contains('*') {
            if let Ok(matches) = glob(&path_string(&resolved)) {
                for path in matches.filter_map(Result::ok) {
                    paths.push((path, source.clone()));
                }
            }
        } else {
            paths.push((resolved.clone(), source.clone()));
            if ctx.config.web.include_rotated {
                let rotated = rotated_log_path(&resolved);
                paths.push((rotated, format!("{source}.1")));
            }
        }
    }
    paths
}

fn rotated_log_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.1", path_string(path)))
}

pub fn parse_web_log_line(line: &str, source: &str) -> Option<RawEvent> {
    parse_waf_log_line(line, source)
        .or_else(|| parse_json_access_log_line(line, source))
        .or_else(|| parse_access_log_line(line, source))
        .or_else(|| parse_error_log_line(line, source))
}

pub(crate) fn parse_web_log_line_with_config(
    line: &str,
    source: &str,
    config: &WebConfig,
) -> Option<RawEvent> {
    let mut event = parse_waf_log_line(line, source)
        .or_else(|| {
            parse_json_access_log_line_with_fields(line, source, &config.real_client_ip_fields)
        })
        .or_else(|| parse_access_log_line(line, source))
        .or_else(|| parse_error_log_line(line, source))?;
    normalize_web_client_ip(&mut event, config);
    Some(event)
}

/// Parse external WAF alert/block events from Coraza JSON, ModSecurity JSON/text, or Cloudflare WAF JSON.
pub fn parse_waf_log_line(line: &str, source: &str) -> Option<RawEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        return parse_waf_json_line(trimmed, source);
    }
    if trimmed.contains("ModSecurity:") || trimmed.contains("Coraza:") {
        return parse_modsec_text_line(trimmed, source);
    }
    None
}

fn parse_waf_json_line(line: &str, source: &str) -> Option<RawEvent> {
    let value: Value = serde_json::from_str(line).ok()?;

    // 1) Coraza / ModSecurity v3 JSON audit log (`{"transaction": {...}}`)
    if let Some(tx) = value.get("transaction") {
        let ip = tx
            .get("client_ip")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let uri = tx
            .pointer("/request/uri")
            .and_then(Value::as_str)
            .unwrap_or("/");
        let mut rule_id = String::new();
        let mut msg = String::new();
        if let Some(messages) = tx.get("messages").and_then(Value::as_array) {
            if let Some(first) = messages.first() {
                rule_id = first
                    .pointer("/details/ruleId")
                    .or_else(|| first.get("ruleId"))
                    .and_then(|v| {
                        v.as_str()
                            .map(str::to_string)
                            .or_else(|| v.as_u64().map(|n| n.to_string()))
                    })
                    .unwrap_or_default();
                msg = first
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
            }
        }
        let status = tx
            .pointer("/response/http_code")
            .and_then(Value::as_u64)
            .unwrap_or(403);
        let engine = if tx
            .pointer("/producer/modsecurity")
            .and_then(Value::as_str)
            .is_some_and(|s| s.to_ascii_lowercase().contains("coraza"))
        {
            "coraza"
        } else {
            "modsecurity"
        };
        let action = if status == 403 || status == 406 || !rule_id.is_empty() {
            "block"
        } else {
            "detect"
        };
        let mut ev = RawEvent::new("web", "waf_event")
            .with_field("ip", ip)
            .with_field("path", uri)
            .with_field("status", status.to_string())
            .with_field("waf_engine", engine)
            .with_field("waf_action", action)
            .with_field("log_source", source)
            .with_field("raw", line);
        if !rule_id.is_empty() {
            ev = ev.with_field("waf_rule_id", rule_id);
        }
        if !msg.is_empty() {
            ev = ev.with_field("waf_message", msg);
        }
        return Some(ev);
    }

    // 2) Cloudflare WAF / Firewall Events JSON
    let cf_ip = value
        .get("ClientIP")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cf_action = value
        .get("Action")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    if let (Some(ip), Some(action)) = (cf_ip, cf_action) {
        if matches!(
            action.as_str(),
            "block" | "drop" | "managed_challenge" | "jschallenge" | "challenge" | "deny"
        ) {
            let uri = value
                .get("ClientRequestURI")
                .and_then(Value::as_str)
                .unwrap_or("/");
            let rule_id = value
                .get("RuleID")
                .and_then(Value::as_str)
                .unwrap_or("cloudflare-waf");
            let mut ev = RawEvent::new("web", "waf_event")
                .with_field("ip", ip)
                .with_field("path", uri)
                .with_field("waf_engine", "cloudflare_waf")
                .with_field("waf_action", action)
                .with_field("waf_rule_id", rule_id)
                .with_field("log_source", source)
                .with_field("raw", line);
            if let Some(src) = value.get("Source").and_then(Value::as_str) {
                ev = ev.with_field("waf_message", src);
            }
            return Some(ev);
        }
    }

    None
}

fn parse_modsec_text_line(line: &str, source: &str) -> Option<RawEvent> {
    let ip = value_after_marker(line, "[client ", ']')
        .or_else(|| value_after_marker(line, "client: ", ','))
        .and_then(|s| extract_ip_without_port(&s))?;
    let uri = extract_bracketed_quoted(line, "[uri \"")
        .or_else(|| value_after_marker(line, "request: \"", '"').and_then(|r| r.split_whitespace().nth(1).map(str::to_string)))
        .unwrap_or_else(|| "/".to_string());
    let rule_id = extract_bracketed_quoted(line, "[id \"").unwrap_or_default();
    let msg = extract_bracketed_quoted(line, "[msg \"").unwrap_or_default();
    let engine = if line.contains("Coraza:") {
        "coraza"
    } else {
        "modsecurity"
    };
    let action = if line.contains("Access denied") || line.contains("403") {
        "block"
    } else {
        "detect"
    };
    let mut ev = RawEvent::new("web", "waf_event")
        .with_field("ip", ip)
        .with_field("path", uri)
        .with_field("waf_engine", engine)
        .with_field("waf_action", action)
        .with_field("log_source", source)
        .with_field("raw", line);
    if !rule_id.is_empty() {
        ev = ev.with_field("waf_rule_id", rule_id);
    }
    if !msg.is_empty() {
        ev = ev.with_field("waf_message", msg);
    }
    Some(ev)
}

fn extract_bracketed_quoted(line: &str, marker: &str) -> Option<String> {
    let (_, rest) = line.split_once(marker)?;
    let value = rest.split('"').next()?.trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn extract_ip_without_port(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(sock.ip().to_string());
    }
    let unbracketed = trimmed.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            let candidate = host.trim();
            if !candidate.is_empty() {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

/// Parse a common/combined Nginx/Apache access log line (extracting status, bytes_sent, and user_agent).
pub fn parse_access_log_line(line: &str, source: &str) -> Option<RawEvent> {
    let ip = line.split_whitespace().next()?;
    let request_start = line.find('"')?;
    let request_rest = &line[request_start + 1..];
    let request_end = request_rest.find('"')?;
    let request = &request_rest[..request_end];
    let mut request_parts = request.split_whitespace();
    let method = request_parts.next().unwrap_or("");
    let path = request_parts.next().unwrap_or("");
    let after_request = request_rest[request_end + 1..].trim_start();
    let mut after_parts = after_request.split_whitespace();
    let status = after_parts.next().unwrap_or("");
    let bytes_sent = after_parts.next().unwrap_or("");

    if method.is_empty() || path.is_empty() || status.is_empty() {
        return None;
    }

    let mut event = RawEvent::new("web", "web_access")
        .with_field("ip", ip)
        .with_field("method", method)
        .with_field("path", path)
        .with_field("status", status)
        .with_field("log_source", source)
        .with_field("raw", line);
    if bytes_sent.chars().all(|c| c.is_ascii_digit()) && !bytes_sent.is_empty() {
        event = event.with_field("bytes_sent", bytes_sent);
    }
    if let Some(ua) = extract_combined_log_user_agent(after_request) {
        event = event.with_field("user_agent", ua);
    }
    Some(event)
}

/// Extract the User-Agent string from Combined Log Format tail: `200 1234 "referer" "User-Agent"`
fn extract_combined_log_user_agent(after_request: &str) -> Option<String> {
    // Find referer quoted string first, then the following quoted User-Agent string
    let q1 = after_request.find('"')?;
    let rest1 = &after_request[q1 + 1..];
    let q2 = rest1.find('"')?;
    let rest2 = &rest1[q2 + 1..];
    let q3 = rest2.find('"')?;
    let rest3 = &rest2[q3 + 1..];
    let q4 = rest3.find('"')?;
    let ua = rest3[..q4].trim();
    (!ua.is_empty() && ua != "-").then(|| ua.chars().take(240).collect())
}

pub fn parse_json_access_log_line(line: &str, source: &str) -> Option<RawEvent> {
    parse_json_access_log_line_with_fields(line, source, &[])
}

fn parse_json_access_log_line_with_fields(
    line: &str,
    source: &str,
    real_client_fields: &[String],
) -> Option<RawEvent> {
    let value: Value = serde_json::from_str(line).ok()?;
    let ip = json_string(&value, &["remote_addr"])
        .or_else(|| json_string(&value, &["remote_ip"]))
        .or_else(|| json_string(&value, &["client_ip"]))
        .or_else(|| json_string(&value, &["request", "remote_ip"]))
        .or_else(|| json_string(&value, &["request", "client_ip"]))?;
    let method = json_string(&value, &["method"])
        .or_else(|| json_string(&value, &["request_method"]))
        .or_else(|| json_string(&value, &["request", "method"]));
    let path = json_string(&value, &["path"])
        .or_else(|| json_string(&value, &["uri"]))
        .or_else(|| json_string(&value, &["request_uri"]))
        .or_else(|| json_string(&value, &["request", "uri"]));
    let request = json_string(&value, &["request"]);
    let (method, path) = method
        .zip(path)
        .or_else(|| request.as_deref().and_then(parse_request_target))?;
    let status = json_string(&value, &["status"])
        .or_else(|| json_string(&value, &["status_code"]))
        .unwrap_or_else(|| "000".to_string());

    let mut event = RawEvent::new("web", "web_access")
        .with_field("ip", ip)
        .with_field("method", method)
        .with_field("path", path)
        .with_field("status", status)
        .with_field("log_source", source)
        .with_field("raw", line);
    if let Some(bytes) = json_string(&value, &["bytes_sent"])
        .or_else(|| json_string(&value, &["body_bytes_sent"]))
        .or_else(|| json_string(&value, &["size"]))
        .or_else(|| json_string(&value, &["response_size"]))
    {
        if bytes.chars().all(|c| c.is_ascii_digit()) {
            event = event.with_field("bytes_sent", bytes);
        }
    }
    if let Some(ua) = json_string(&value, &["user_agent"])
        .or_else(|| json_string(&value, &["http_user_agent"]))
        .or_else(|| json_string(&value, &["request", "headers", "User-Agent"]))
        .or_else(|| json_string(&value, &["request", "headers", "user-agent"]))
    {
        let clean = ua.trim();
        if !clean.is_empty() && clean != "-" {
            event = event.with_field("user_agent", clean.chars().take(240).collect::<String>());
        }
    }
    if let Some(real_client_ip) = real_client_ip_from_json(&value, real_client_fields) {
        event = event.with_field("real_client_ip", real_client_ip);
    }
    Some(event)
}

pub fn parse_error_log_line(line: &str, source: &str) -> Option<RawEvent> {
    let ip = value_after_marker(line, "client: ", ',')?;
    let request = value_after_marker(line, "request: \"", '"')?;
    let (method, path) = parse_request_target(&request)?;
    Some(
        RawEvent::new("web", "web_access")
            .with_field("ip", ip)
            .with_field("method", method)
            .with_field("path", path)
            .with_field("status", "000")
            .with_field("log_source", source)
            .with_field("raw", line),
    )
}

fn json_string(value: &Value, path: &[&str]) -> Option<String> {
    let mut cursor = value;
    for key in path {
        cursor = cursor.get(*key)?;
    }
    match cursor {
        Value::String(value) if !value.trim().is_empty() => Some(value.to_string()),
        Value::Number(value) => Some(value.to_string()),
        Value::Array(arr) => arr.first().and_then(|v| match v {
            Value::String(s) if !s.trim().is_empty() => Some(s.to_string()),
            _ => None,
        }),
        _ => None,
    }
}

fn real_client_ip_from_json(value: &Value, fields: &[String]) -> Option<String> {
    fields
        .iter()
        .filter_map(|field| json_string_by_dotted_path(value, field))
        .filter_map(|value| first_ip_from_header(&value))
        .find(|ip| ip.parse::<IpAddr>().is_ok())
}

fn json_string_by_dotted_path(value: &Value, path: &str) -> Option<String> {
    let parts = path
        .split('.')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.is_empty() {
        return None;
    }
    json_string(value, &parts)
}

fn first_ip_from_header(value: &str) -> Option<String> {
    value
        .split(',')
        .map(str::trim)
        .find(|candidate| candidate.parse::<IpAddr>().is_ok())
        .map(str::to_string)
}

fn normalize_web_client_ip(event: &mut RawEvent, config: &WebConfig) {
    let Some(original_ip) = event.field("ip").map(str::to_string) else {
        return;
    };
    if !ip_matches_patterns(&original_ip, &config.trusted_proxy_cidrs) {
        return;
    }

    event
        .fields
        .insert("source_is_trusted_proxy".to_string(), "true".to_string());
    event
        .fields
        .insert("proxy_ip".to_string(), original_ip.clone());

    let real_ip = event
        .field("real_client_ip")
        .and_then(first_ip_from_header)
        .filter(|ip| ip != &original_ip);
    if let Some(real_ip) = real_ip {
        event.fields.insert("ip".to_string(), real_ip);
        return;
    }

    if config.suppress_unresolved_trusted_proxy {
        event
            .fields
            .insert("proxy_source_unresolved".to_string(), "true".to_string());
    }
}

fn log_line_within_lookback(line: &str, lookback_seconds: u64) -> bool {
    log_line_within_lookback_at(line, lookback_seconds, Utc::now())
}

fn log_line_within_lookback_at(line: &str, lookback_seconds: u64, now: DateTime<Utc>) -> bool {
    let Some(timestamp) = parse_log_timestamp(line) else {
        return true;
    };
    let max_future_skew = Duration::minutes(5);
    timestamp >= now - Duration::seconds(lookback_seconds as i64)
        && timestamp <= now + max_future_skew
}

fn parse_log_timestamp(line: &str) -> Option<DateTime<Utc>> {
    parse_common_log_timestamp(line)
        .or_else(|| parse_nginx_error_timestamp(line))
        .or_else(|| parse_apache_error_timestamp(line))
        .or_else(|| parse_json_timestamp(line))
}

fn parse_apache_error_timestamp(line: &str) -> Option<DateTime<Utc>> {
    let rest = line.trim_start().strip_prefix('[')?;
    let end = rest.find(']')?;
    parse_asctime_timestamp(&rest[..end])
}

fn parse_asctime_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    // Strip optional 3-letter weekday prefix (e.g. "Tue ") so weekday mismatches or locale quirks never fail parsing.
    let without_weekday = trimmed
        .split_once(' ')
        .and_then(|(wday, rest)| {
            matches!(
                wday,
                "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"
            )
            .then_some(rest.trim())
        })
        .unwrap_or(trimmed);
    for fmt in [
        "%b %d %H:%M:%S%.f %Y",
        "%b %e %H:%M:%S%.f %Y",
        "%b %d %H:%M:%S %Y",
        "%b %e %H:%M:%S %Y",
        "%Y/%m/%d %H:%M:%S",
    ] {
        if let Ok(ts) = NaiveDateTime::parse_from_str(without_weekday, fmt) {
            return Local
                .from_local_datetime(&ts)
                .single()
                .map(|dt| dt.with_timezone(&Utc))
                .or_else(|| Some(DateTime::from_naive_utc_and_offset(ts, Utc)));
        }
    }
    None
}

fn parse_common_log_timestamp(line: &str) -> Option<DateTime<Utc>> {
    let start = line.find('[')?;
    let rest = &line[start + 1..];
    let end = rest.find(']')?;
    DateTime::parse_from_str(&rest[..end], "%d/%b/%Y:%H:%M:%S %z")
        .ok()
        .map(|timestamp| timestamp.with_timezone(&Utc))
}

fn parse_nginx_error_timestamp(line: &str) -> Option<DateTime<Utc>> {
    let value = line.get(..19)?;
    let timestamp = NaiveDateTime::parse_from_str(value, "%Y/%m/%d %H:%M:%S").ok()?;
    Local
        .from_local_datetime(&timestamp)
        .single()
        .map(|timestamp| timestamp.with_timezone(&Utc))
}

fn parse_json_timestamp(line: &str) -> Option<DateTime<Utc>> {
    let value: Value = serde_json::from_str(line).ok()?;
    for path in [
        &["time"][..],
        &["timestamp"][..],
        &["@timestamp"][..],
        &["datetime"][..],
        &["ts"][..],
        &["request", "time"][..],
        &["EdgeStartTimestamp"][..],
        &["transaction", "time_stamp"][..],
    ] {
        if let Some(raw_str) = json_string(&value, path) {
            if let Ok(timestamp) = DateTime::parse_from_rfc3339(&raw_str) {
                return Some(timestamp.with_timezone(&Utc));
            }
            if let Some(dt) = parse_asctime_timestamp(&raw_str) {
                return Some(dt);
            }
        }
    }
    if let Some(epoch) = value.get("EdgeStartTimestamp").and_then(Value::as_i64) {
        let secs = if epoch > 1_000_000_000_000_000 {
            epoch / 1_000_000_000
        } else if epoch > 1_000_000_000_000 {
            epoch / 1_000
        } else {
            epoch
        };
        if let Some(dt) = DateTime::from_timestamp(secs, 0) {
            return Some(dt);
        }
    }
    None
}

fn parse_request_target(request: &str) -> Option<(String, String)> {
    let mut parts = request.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    (!method.is_empty() && !path.is_empty()).then_some((method, path))
}

fn value_after_marker(line: &str, marker: &str, terminator: char) -> Option<String> {
    let (_, rest) = line.split_once(marker)?;
    let value = rest.split(terminator).next()?.trim();
    (!value.is_empty()).then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        log_line_within_lookback_at, parse_access_log_line, parse_error_log_line,
        parse_json_access_log_line, parse_web_log_line_with_config, strip_raw_log_line_if_disabled,
    };
    use chrono::{TimeZone, Utc};
    use sentinel_core::config::WebConfig;

    #[test]
    fn parses_common_access_log_line() -> Result<(), Box<dyn std::error::Error>> {
        let line = r#"203.0.113.9 - - [16/Jun/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 123 "-" "curl/8""#;
        let event = parse_access_log_line(line, "/var/log/nginx/access.log").ok_or("event")?;
        assert_eq!(event.field("ip"), Some("203.0.113.9"));
        assert_eq!(event.field("path"), Some("/.env"));
        assert_eq!(event.field("status"), Some("404"));
        Ok(())
    }

    #[test]
    fn parses_json_access_log_line() -> Result<(), Box<dyn std::error::Error>> {
        let line = r#"{"remote_ip":"198.51.100.8","request":{"method":"POST","uri":"/cgi-bin/luci/;stok=/locale"},"status":403}"#;
        let event = parse_json_access_log_line(line, "/var/log/caddy/access.log").ok_or("event")?;

        assert_eq!(event.field("ip"), Some("198.51.100.8"));
        assert_eq!(event.field("method"), Some("POST"));
        assert_eq!(event.field("path"), Some("/cgi-bin/luci/;stok=/locale"));
        assert_eq!(event.field("status"), Some("403"));
        Ok(())
    }

    #[test]
    fn resolves_real_client_ip_from_trusted_proxy_json_logs(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let config = WebConfig::default();
        let line = r#"{"remote_ip":"172.70.12.9","request":{"method":"GET","uri":"/.env"},"status":404,"cf_connecting_ip":"198.51.100.8"}"#;
        let event = parse_web_log_line_with_config(line, "/var/log/caddy/access.log", &config)
            .ok_or("event")?;

        assert_eq!(event.field("ip"), Some("198.51.100.8"));
        assert_eq!(event.field("proxy_ip"), Some("172.70.12.9"));
        assert_eq!(event.field("source_is_trusted_proxy"), Some("true"));
        assert_eq!(event.field("proxy_source_unresolved"), None);
        Ok(())
    }

    #[test]
    fn marks_unresolved_trusted_proxy_common_log_source() -> Result<(), Box<dyn std::error::Error>>
    {
        let config = WebConfig::default();
        let line = r#"172.70.12.9 - - [16/Jun/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 123 "-" "curl/8""#;
        let event = parse_web_log_line_with_config(line, "/var/log/nginx/access.log", &config)
            .ok_or("event")?;

        assert_eq!(event.field("ip"), Some("172.70.12.9"));
        assert_eq!(event.field("proxy_ip"), Some("172.70.12.9"));
        assert_eq!(event.field("proxy_source_unresolved"), Some("true"));
        Ok(())
    }

    #[test]
    fn parses_nginx_error_log_request_context() -> Result<(), Box<dyn std::error::Error>> {
        let line = r#"2026/06/18 10:00:00 [error] 1#1: *1 open() "/var/www/.env" failed (2: No such file or directory), client: 203.0.113.7, server: _, request: "GET /.env HTTP/1.1", host: "example.com""#;
        let event = parse_error_log_line(line, "/var/log/nginx/error.log").ok_or("event")?;

        assert_eq!(event.field("ip"), Some("203.0.113.7"));
        assert_eq!(event.field("method"), Some("GET"));
        assert_eq!(event.field("path"), Some("/.env"));
        assert_eq!(event.field("status"), Some("000"));
        Ok(())
    }

    #[test]
    fn strips_raw_log_line_when_disabled() -> Result<(), Box<dyn std::error::Error>> {
        let line = r#"203.0.113.9 - - [16/Jun/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 123 "-" "curl/8""#;
        let mut event = parse_access_log_line(line, "/var/log/nginx/access.log").ok_or("event")?;
        assert!(event.field("raw").is_some());

        strip_raw_log_line_if_disabled(&mut event, false);

        assert!(event.field("raw").is_none());
        assert_eq!(event.field("path"), Some("/.env"));
        Ok(())
    }

    #[test]
    fn filters_rotated_log_lines_outside_lookback() {
        let now = Utc.with_ymd_and_hms(2026, 6, 19, 0, 10, 0).unwrap();
        let old = r#"203.0.113.9 - - [18/Jun/2026:23:00:00 +0000] "GET /.env HTTP/1.1" 404 123 "-" "curl/8""#;
        let recent = r#"203.0.113.9 - - [19/Jun/2026:00:05:00 +0000] "GET /.env HTTP/1.1" 404 123 "-" "curl/8""#;

        assert!(!log_line_within_lookback_at(old, 900, now));
        assert!(log_line_within_lookback_at(recent, 900, now));
    }

    #[test]
    fn filters_stale_waf_lines_outside_lookback() {
        let now = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
        let old_cf = r#"{"ClientIP":"45.33.12.88","Action":"block","RuleID":"cf-1","EdgeStartTimestamp":"2026-12-01T10:00:00Z"}"#;
        let fresh_cf = r#"{"ClientIP":"45.33.12.88","Action":"block","RuleID":"cf-1","EdgeStartTimestamp":"2026-12-05T11:55:00Z"}"#;
        let old_modsec = r#"[Tue Dec 01 10:12:33.123456 2026] [security2:error] [client 45.33.12.88:51234] ModSecurity: Access denied with code 403. [id "932100"] [uri "/exec"]"#;
        let old_coraza = r#"{"transaction":{"time_stamp":"Tue Dec  1 10:12:33 2026","client_ip":"45.33.12.88","request":{"uri":"/exec"}}}"#;

        assert!(!log_line_within_lookback_at(old_cf, 900, now));
        assert!(log_line_within_lookback_at(fresh_cf, 900, now));
        assert!(!log_line_within_lookback_at(old_modsec, 900, now));
        assert!(!log_line_within_lookback_at(old_coraza, 900, now));
    }
}
