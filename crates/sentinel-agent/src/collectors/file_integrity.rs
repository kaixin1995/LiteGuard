use crate::baseline::semantic;
use crate::collectors::{CollectContext, Collector};
use crate::utils::fs::{hash_file_limited, is_executable, is_hidden, path_string, read_small_text};
use crate::utils::ssh_config::discover_authorized_key_patterns;
use async_trait::async_trait;
use base64::Engine as _;
use glob::glob;
use sentinel_core::{RawEvent, SentinelResult};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::{DirEntry, WalkDir};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const SKIPPED_DIRS: &[&str] = &["node_modules", "vendor", ".git", "cache", ".cache"];
const MAX_CONTENT_SCAN_BYTES: u64 = 256 * 1024;
const PRIVATE_KEY_HEADER_READ_BYTES: usize = 256;

pub struct FileIntegrityCollector;

#[async_trait]
impl Collector for FileIntegrityCollector {
    fn name(&self) -> &'static str {
        "file_integrity"
    }

    async fn collect(&self, ctx: &CollectContext) -> SentinelResult<Vec<RawEvent>> {
        let mut events = BTreeMap::new();
        if ctx.config.file_integrity.enabled {
            for configured_path in &ctx.config.file_integrity.paths {
                collect_configured_path(ctx, configured_path, &mut events);
            }
            if ctx.config.file_integrity.monitor_web_roots && ctx.config.web.enabled {
                collect_web_root_scripts(ctx, &mut events);
            }
        }

        if ctx.config.ssh.enabled && ctx.config.ssh.monitor_authorized_keys {
            for configured_path in discover_authorized_key_patterns(&ctx.scan_root) {
                collect_configured_path(ctx, &configured_path, &mut events);
            }
        }

        let mut all_events: Vec<RawEvent> = events.into_values().collect();
        all_events.extend(scan_credential_exposure_metadata(ctx));
        Ok(all_events)
    }
}

fn collect_configured_path(
    ctx: &CollectContext,
    configured_path: &Path,
    events: &mut BTreeMap<String, RawEvent>,
) {
    let resolved = ctx.resolve(configured_path);
    for path in expand_path(&resolved) {
        collect_path(ctx, &path, events);
    }
}

fn expand_path(path: &Path) -> Vec<PathBuf> {
    let pattern = path_string(path);
    if pattern.contains('*') {
        return glob(&pattern)
            .map(|paths| paths.filter_map(Result::ok).collect())
            .unwrap_or_default();
    }
    vec![path.to_path_buf()]
}

fn collect_path(ctx: &CollectContext, path: &Path, events: &mut BTreeMap<String, RawEvent>) {
    let Some(metadata) = fs::symlink_metadata(path).ok() else {
        return;
    };
    if metadata.file_type().is_symlink() || metadata.is_file() {
        if let Some(event) = file_event(ctx, path) {
            insert_file_event(events, event);
        }
        return;
    }
    if !metadata.is_dir() {
        return;
    }

    let walker = WalkDir::new(path)
        .max_depth(ctx.config.file_integrity.max_depth)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !should_skip_dir(entry));

    for entry_result in walker {
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        if entry.file_type().is_file() {
            if let Some(event) = file_event(ctx, entry.path()) {
                insert_file_event(events, event);
            }
        }
    }
}

fn collect_web_root_scripts(ctx: &CollectContext, events: &mut BTreeMap<String, RawEvent>) {
    let mut visited = 0usize;
    let max_files = ctx.config.agent.web_root_scan_file_limit();
    let max_depth = ctx.config.file_integrity.max_depth.clamp(1, 6);
    let mut effective_roots: Vec<PathBuf> = ctx.config.web.web_roots.clone();
    if ctx.config.file_integrity.auto_discover_web_roots {
        for discovered in discover_web_roots_from_configs(&ctx.scan_root) {
            if !effective_roots.contains(&discovered) {
                effective_roots.push(discovered);
            }
        }
    }
    for root in &effective_roots {
        let resolved = ctx.resolve(root);
        if !resolved.is_dir() {
            continue;
        }
        let is_srv_root = root == Path::new("/srv");
        let walker = WalkDir::new(&resolved)
            .max_depth(max_depth)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| !should_skip_dir(entry));
        for entry in walker.filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            visited += 1;
            if visited > max_files {
                return;
            }
            let path = entry.path();
            let path_text = path_string(path);
            let ext = path
                .extension()
                .and_then(|v| v.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_script = is_web_script_extension(&ext);
            if is_srv_root && !is_explicit_web_subpath(&path_text) && !is_script {
                continue;
            }
            let is_exec = fs::symlink_metadata(path)
                .map(|m| is_executable(&m))
                .unwrap_or(false);
            if !is_script && !is_exec {
                continue;
            }
            if let Some(event) = file_event_with_web_roots(ctx, path, &effective_roots) {
                insert_file_event(events, event);
            }
        }
    }
}

/// Automatically discover configured web root directories from Nginx, OpenResty,
/// Apache, AMH, Baota, and 1Panel vhost configurations in a bounded read-only pass.
pub(crate) fn discover_web_roots_from_configs(scan_root: &Path) -> Vec<PathBuf> {
    let config_dirs = [
        "/etc/nginx",
        "/etc/openresty",
        "/usr/local/nginx/conf",
        "/www/server/panel/vhost/nginx",
        "/home/wwwroot",
        "/opt/1panel/apps/openresty",
        "/etc/apache2/sites-enabled",
        "/etc/httpd/conf.d",
    ];
    let mut roots = std::collections::BTreeSet::<PathBuf>::new();
    let mut scanned_files = 0usize;
    for dir in config_dirs {
        let resolved = crate::utils::fs::resolve_under_root(scan_root, Path::new(dir));
        if !resolved.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&resolved)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if !entry.file_type().is_file() {
                continue;
            }
            scanned_files += 1;
            if scanned_files > 1024 {
                return roots.into_iter().collect();
            }
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !(name.ends_with(".conf")
                || name == "nginx.conf"
                || name.ends_with(".vhost")
                || path.to_string_lossy().contains("sites-enabled"))
            {
                continue;
            }
            let Ok(meta) = fs::metadata(path) else {
                continue;
            };
            if meta.len() > 256 * 1024 {
                continue;
            }
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };
            for extracted in extract_web_roots_from_vhost_text(&content) {
                roots.insert(PathBuf::from(extracted));
            }
        }
    }
    roots.into_iter().collect()
}

pub(crate) fn extract_web_roots_from_vhost_text(content: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in content.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        let mut parts = code.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };
        if !(directive.eq_ignore_ascii_case("root")
            || directive.eq_ignore_ascii_case("documentroot"))
        {
            continue;
        }
        let Some(raw_val) = parts.next() else {
            continue;
        };
        let cleaned = raw_val
            .trim_end_matches(';')
            .trim_matches('"')
            .trim_matches('\'')
            .trim_end_matches('/');
        if !cleaned.starts_with('/')
            || cleaned == "/"
            || cleaned.contains('$')
            || cleaned.contains('{')
            || cleaned.contains("..")
        {
            continue;
        }
        found.push(cleaned.to_string());
    }
    found
}

fn is_web_script_extension(ext: &str) -> bool {
    matches!(
        ext,
        "php" | "phtml" | "php5" | "php7" | "phar" | "jsp" | "jspx" | "asp" | "aspx" | "cgi"
    )
}

fn insert_file_event(events: &mut BTreeMap<String, RawEvent>, event: RawEvent) {
    let Some(path) = event.field("path") else {
        return;
    };
    events.entry(path.to_string()).or_insert(event);
}

fn should_skip_dir(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    entry
        .file_name()
        .to_str()
        .map(|name| SKIPPED_DIRS.iter().any(|skipped| skipped == &name))
        .unwrap_or(false)
}

fn file_event(ctx: &CollectContext, path: &Path) -> Option<RawEvent> {
    file_event_with_web_roots(ctx, path, &ctx.config.web.web_roots)
}

fn file_event_with_web_roots(
    ctx: &CollectContext,
    path: &Path,
    web_roots: &[PathBuf],
) -> Option<RawEvent> {
    let symlink_metadata = fs::symlink_metadata(path).ok()?;
    let metadata = fs::metadata(path).unwrap_or_else(|_| symlink_metadata.clone());
    let max_hash_bytes = ctx.config.file_integrity.max_file_size_mb * 1024 * 1024;
    let hash = hash_file_limited(path, max_hash_bytes)
        .ok()
        .flatten()
        .unwrap_or_else(|| "too_large".to_string());
    let path_text = path_string(path);
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_web_path = is_under_any(path, web_roots, ctx);
    let markers = if should_scan_content(&extension, is_web_path) {
        content_markers(path)
    } else {
        Vec::new()
    };

    let mut event = RawEvent::new("file_integrity", "file_snapshot")
        .with_field("path", path_text)
        .with_field("size", metadata.len().to_string())
        .with_field("hash", hash)
        .with_field("extension", extension)
        .with_field("executable", is_executable(&metadata).to_string())
        .with_field("hidden", is_hidden(path).to_string())
        .with_field("is_web_path", is_web_path.to_string())
        .with_field("file_type", file_type_label(&symlink_metadata, &metadata));

    if let Ok(modified) = metadata.modified() {
        if let Ok(duration) = modified.duration_since(std::time::UNIX_EPOCH) {
            event = event.with_field("modified_unix", duration.as_secs().to_string());
        }
    }
    if let Some(mode) = unix_mode_octal(&metadata) {
        event = event.with_field("mode_octal", mode);
    }
    if symlink_metadata.file_type().is_symlink() {
        if let Ok(target) = fs::read_link(path) {
            event = event.with_field("symlink_target", path_string(&target));
        }
    }
    if !markers.is_empty() {
        event = event.with_field("content_markers", markers.join(","));
    }
    if let Some(profile) = semantic_profile(path, event.field("path").unwrap_or_default()) {
        event = event
            .with_field("semantic_kind", profile.kind)
            .with_field("semantic_hash", profile.hash)
            .with_field("semantic_summary", profile.summary);
        if !profile.features.is_empty() {
            event = event.with_field("semantic_features", profile.features.join(", "));
        }
    }
    Some(event)
}

fn semantic_profile(path: &Path, path_text: &str) -> Option<semantic::SemanticProfile> {
    let text = read_small_text(path, MAX_CONTENT_SCAN_BYTES)
        .ok()
        .flatten()?;
    semantic::profile_for_path(path_text, &text)
}

fn file_type_label(symlink_metadata: &fs::Metadata, metadata: &fs::Metadata) -> &'static str {
    if symlink_metadata.file_type().is_symlink() {
        "symlink"
    } else if metadata.is_file() {
        "file"
    } else if metadata.is_dir() {
        "directory"
    } else {
        "other"
    }
}

#[cfg(unix)]
fn unix_mode_octal(metadata: &fs::Metadata) -> Option<String> {
    Some(format!("{:04o}", metadata.permissions().mode() & 0o7777))
}

#[cfg(not(unix))]
fn unix_mode_octal(_metadata: &fs::Metadata) -> Option<String> {
    None
}

fn scan_credential_exposure_metadata(ctx: &CollectContext) -> Vec<RawEvent> {
    let mut events = Vec::new();
    let mut key_dirs = vec![ctx.resolve(Path::new("/root/.ssh"))];
    let mut home_bases = vec![ctx.resolve(Path::new("/root"))];
    let home_dir = ctx.resolve(Path::new("/home"));
    if let Ok(entries) = fs::read_dir(&home_dir) {
        for entry in entries.flatten() {
            let base = entry.path();
            if base.is_dir() {
                home_bases.push(base.clone());
                let ssh_sub = base.join(".ssh");
                if ssh_sub.is_dir() {
                    key_dirs.push(ssh_sub);
                }
            }
        }
    }

    // Also include bounded common user SSH key staging directories (e.g. /root/keys/, /home/user/keys/)
    // without walking TLS certificate directories or performing an unbounded full-disk walk.
    const COMMON_KEY_SUBDIRS: &[&str] = &["keys", "key", "ssh", ".keys"];
    for base in &home_bases {
        if base.is_dir() {
            for sub in COMMON_KEY_SUBDIRS {
                let candidate = base.join(sub);
                if candidate.is_dir() {
                    key_dirs.push(candidate);
                }
            }
            key_dirs.push(base.clone());
        }
    }

    let mut seen_key_paths = std::collections::BTreeSet::<String>::new();
    for dir in key_dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let is_dot_ssh = dir.file_name().and_then(|n| n.to_str()) == Some(".ssh");
        let mut dir_visited = 0usize;
        for entry in entries.flatten() {
            dir_visited += 1;
            if dir_visited > 256 {
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_ssh_private_key_filename(name) {
                continue;
            }
            // Outside `.ssh`, verify the file actually contains a private key header so public certs or unrelated `.key` files never false-positive.
            if !is_dot_ssh && !has_private_key_header(&path) {
                continue;
            }
            let path_key = path_string(&path);
            if !seen_key_paths.insert(path_key.clone()) {
                continue;
            }
            if let Some(mode_octal) = unix_mode_octal(&meta) {
                if u32::from_str_radix(mode_octal.trim(), 8)
                    .map(|mode| (mode & 0o077) != 0)
                    .unwrap_or(false)
                {
                    events.push(
                        RawEvent::new("file_integrity", "credential_file_exposure")
                            .with_field("path", path_key.clone())
                            .with_field("exposure_kind", "ssh_private_key_over_permissive")
                            .with_field("mode_octal", mode_octal)
                            .with_field("is_web_path", "false"),
                    );
                }
            }
            if is_unencrypted_ssh_private_key(&path) {
                events.push(
                    RawEvent::new("file_integrity", "credential_file_exposure")
                        .with_field("path", path_key)
                        .with_field("exposure_kind", "ssh_private_key_unencrypted")
                        .with_field("is_web_path", "false"),
                );
            }
        }
    }

    let mut effective_web_roots: Vec<PathBuf> = ctx.config.web.web_roots.clone();
    if ctx.config.file_integrity.auto_discover_web_roots {
        for discovered in discover_web_roots_from_configs(&ctx.scan_root) {
            if !effective_web_roots.contains(&discovered) {
                effective_web_roots.push(discovered);
            }
        }
    }

    let mut visited_web = 0usize;
    for root in &effective_web_roots {
        let resolved = ctx.resolve(root);
        if !resolved.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&resolved)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if !entry.file_type().is_file() {
                continue;
            }
            visited_web += 1;
            if visited_web > 4096 {
                break;
            }
            let p_str = path_string(entry.path());
            if !is_exposed_web_credential_path(&p_str) {
                continue;
            }
            let meta = fs::symlink_metadata(entry.path()).ok();
            let mode_octal = meta
                .as_ref()
                .and_then(unix_mode_octal)
                .unwrap_or_else(|| "0644".to_string());
            let parsed_mode = u32::from_str_radix(mode_octal.trim(), 8).unwrap_or(0o644);
            let is_non_http_srv_data =
                root == Path::new("/srv") && !is_explicit_web_subpath(&p_str);
            // Owner-only private TLS keys inside non-web /srv app volumes (e.g. bitwarden 0600 privkey.pem) are normal.
            if is_non_http_srv_data && (parsed_mode & 0o077) == 0 {
                continue;
            }
            events.push(
                RawEvent::new("file_integrity", "credential_file_exposure")
                    .with_field("path", p_str)
                    .with_field("exposure_kind", "webroot_sensitive_credential")
                    .with_field("mode_octal", mode_octal)
                    .with_field("is_web_path", "true"),
            );
        }
    }

    events
}

fn is_explicit_web_subpath(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    [
        "/srv/www/",
        "/srv/http/",
        "/www/",
        "/html/",
        "/public/",
        "/htdocs/",
        "/webroot/",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

/// Inspect only the leading header bytes of a private key file to check whether
/// it lacks passphrase encryption, without ever storing or logging key material.
pub(crate) fn is_unencrypted_ssh_private_key(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; PRIVATE_KEY_HEADER_READ_BYTES];
    let Ok(read) = file.read(&mut buf) else {
        return false;
    };
    if read < 24 {
        return false;
    }
    let header = String::from_utf8_lossy(&buf[..read]);
    is_unencrypted_ssh_private_key_header(&header)
}

pub(crate) fn is_unencrypted_ssh_private_key_header(header: &str) -> bool {
    if header.contains("BEGIN ENCRYPTED PRIVATE KEY") {
        return false;
    }
    if header.contains("PuTTY-User-Key-File-") {
        return header
            .lines()
            .any(|line| line.trim().eq_ignore_ascii_case("Encryption: none"));
    }
    if header.contains("BEGIN PRIVATE KEY") {
        return true;
    }
    if header.contains("BEGIN RSA PRIVATE KEY")
        || header.contains("BEGIN EC PRIVATE KEY")
        || header.contains("BEGIN DSA PRIVATE KEY")
    {
        return !header.contains("ENCRYPTED") && !header.contains("DEK-Info:");
    }
    if let Some((_, rest)) = header.split_once("BEGIN OPENSSH PRIVATE KEY-----") {
        let b64: String = rest
            .lines()
            .map(str::trim)
            .take_while(|line| !line.starts_with("-----END"))
            .collect();
        let prefix_len = (b64.len() / 4) * 4;
        if prefix_len < 32 {
            return false;
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&b64[..prefix_len]) {
            const MAGIC: &[u8] = b"openssh-key-v1\0";
            if decoded.starts_with(MAGIC) && decoded.len() >= MAGIC.len() + 8 {
                let offset = MAGIC.len();
                let cipher_len = u32::from_be_bytes([
                    decoded[offset],
                    decoded[offset + 1],
                    decoded[offset + 2],
                    decoded[offset + 3],
                ]) as usize;
                let cipher_start = offset + 4;
                if let Some(cipher_bytes) = decoded.get(cipher_start..cipher_start + cipher_len) {
                    return cipher_bytes == b"none";
                }
            }
        }
    }
    false
}

pub(crate) fn has_private_key_header(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; PRIVATE_KEY_HEADER_READ_BYTES];
    let Ok(read) = file.read(&mut buf) else {
        return false;
    };
    if read < 24 {
        return false;
    }
    let header = String::from_utf8_lossy(&buf[..read]);
    header.contains("PRIVATE KEY") || header.contains("PuTTY-User-Key-File-")
}

pub(crate) fn is_ssh_private_key_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".pub")
        || lower.ends_with(".pub.pem")
        || lower.ends_with("-cert.pem")
        || matches!(
            lower.as_str(),
            "authorized_keys"
                | "authorized_keys2"
                | "fullchain.pem"
                | "cert.pem"
                | "chain.pem"
                | "ca.pem"
                | "cacert.pem"
                | "rootca.pem"
        )
    {
        return false;
    }
    matches!(
        lower.as_str(),
        "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "id_ed25519_sk" | "id_ecdsa_sk"
    ) || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".ppk")
}

pub(crate) fn is_exposed_web_credential_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    if lower.ends_with("/.git/config")
        || lower.ends_with("/.svn/wc.db")
        || lower.ends_with("/.svn/entries")
    {
        return true;
    }
    let filename = lower.rsplit('/').next().unwrap_or("");
    if filename.ends_with(".pub")
        || filename.ends_with(".pub.pem")
        || matches!(
            filename,
            "fullchain.pem" | "cert.pem" | "chain.pem" | "ca.pem" | "cacert.pem" | "rootca.pem"
        )
    {
        return false;
    }
    if (filename == ".env" || filename.starts_with(".env."))
        && !matches!(
            filename,
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
        )
    {
        return true;
    }
    filename == "id_rsa"
        || filename == "id_ed25519"
        || filename.ends_with(".pem")
        || filename.ends_with(".key")
        || filename.ends_with(".ppk")
        || filename.ends_with(".p12")
}

fn is_under_any(path: &Path, roots: &[PathBuf], ctx: &CollectContext) -> bool {
    roots.iter().any(|root| {
        let resolved = ctx.resolve(root);
        path.starts_with(resolved)
    })
}

fn content_markers(path: &Path) -> Vec<&'static str> {
    let text = match read_small_text(path, MAX_CONTENT_SCAN_BYTES) {
        Ok(Some(text)) => text,
        Ok(None) | Err(_) => return Vec::new(),
    };
    let lowered = text.to_ascii_lowercase();
    let mut markers = Vec::new();
    for (name, marker) in marker_patterns() {
        if lowered.contains(&marker) {
            markers.push(name);
        }
    }
    if has_long_base64_like_token(&text) {
        markers.push("long_base64");
    }
    markers
}

fn should_scan_content(extension: &str, is_web_path: bool) -> bool {
    is_web_path
        || matches!(
            extension,
            "php" | "phtml" | "jsp" | "asp" | "aspx" | "cgi" | "pl" | "py" | "sh"
        )
}

fn marker_patterns() -> Vec<(&'static str, String)> {
    vec![
        ("eval_call", ["ev", "al("].concat()),
        ("system_call", ["sys", "tem("].concat()),
        ("shell_exec", ["shell", "_exec"].concat()),
        ("passthru", ["pass", "thru"].concat()),
        ("proc_open", ["proc", "_open("].concat()),
        ("popen_call", ["po", "pen("].concat()),
        ("pcntl_exec", ["pcntl", "_exec("].concat()),
        ("call_user_func", ["call_user", "_func"].concat()),
        ("create_function", ["create", "_function("].concat()),
        ("file_put_contents", ["file_put", "_contents("].concat()),
        ("base64_decode", ["base64", "_decode"].concat()),
        ("assert_call", ["as", "sert("].concat()),
        ("dev_tcp", ["/dev", "/tcp/"].concat()),
        ("cmd_exe", ["cmd", ".exe"].concat()),
        ("php_post_input", ["$_", "post["].concat()),
        ("php_get_input", ["$_", "get["].concat()),
        ("php_request_input", ["$_", "request["].concat()),
        ("php_cookie_input", ["$_", "cookie["].concat()),
        ("php_raw_input", ["php://", "input"].concat()),
    ]
}

fn has_long_base64_like_token(text: &str) -> bool {
    text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '+' && ch != '/' && ch != '=')
        .any(|token| token.len() >= 120)
}

#[cfg(test)]
mod tests {
    use super::{content_markers, should_scan_content, FileIntegrityCollector};
    use crate::collectors::{CollectContext, Collector};
    use sentinel_core::SentinelConfig;
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn detects_webshell_content_markers() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("shell.php");
        let payload = [
            "<?php ",
            &["ev", "al("].concat(),
            &["base64", "_decode("].concat(),
            "$_POST['x']));",
        ]
        .concat();
        fs::write(&path, payload)?;
        let markers = content_markers(&path);
        assert!(markers.contains(&"eval_call"));
        assert!(markers.contains(&"base64_decode"));
        Ok(())
    }

    #[test]
    fn skips_non_web_ssh_key_like_content() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("authorized_keys");
        fs::write(&path, format!("ssh-ed25519 {}", "A".repeat(140)))?;
        assert!(!should_scan_content("", false));
        assert!(content_markers(&path).contains(&"long_base64"));
        Ok(())
    }

    #[tokio::test]
    async fn collects_ssh_authorized_keys_when_file_integrity_is_disabled(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let key_path = temp.path().join("root/.ssh/authorized_keys");
        let parent = key_path
            .parent()
            .ok_or_else(|| std::io::Error::other("test key path has no parent"))?;
        fs::create_dir_all(parent)?;
        fs::write(&key_path, "ssh-ed25519 AAAATEST\n")?;

        let mut config = SentinelConfig::default();
        config.file_integrity.enabled = false;
        config.ssh.enabled = true;
        config.ssh.monitor_authorized_keys = true;
        let ctx = CollectContext::new(Arc::new(config)).with_scan_root(temp.path().to_path_buf());

        let events = FileIntegrityCollector.collect(&ctx).await?;

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "file_snapshot");
        assert!(events[0]
            .field("path")
            .is_some_and(|path| path.ends_with("/root/.ssh/authorized_keys")));
        Ok(())
    }

    #[tokio::test]
    async fn skips_ssh_authorized_keys_when_ssh_monitoring_is_disabled(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let key_path = temp.path().join("root/.ssh/authorized_keys");
        let parent = key_path
            .parent()
            .ok_or_else(|| std::io::Error::other("test key path has no parent"))?;
        fs::create_dir_all(parent)?;
        fs::write(&key_path, "ssh-ed25519 AAAATEST\n")?;

        let mut config = SentinelConfig::default();
        config.file_integrity.enabled = false;
        config.ssh.enabled = true;
        config.ssh.monitor_authorized_keys = false;
        let ctx = CollectContext::new(Arc::new(config)).with_scan_root(temp.path().to_path_buf());

        let events = FileIntegrityCollector.collect(&ctx).await?;

        assert!(events.is_empty());
        Ok(())
    }
}
