use chrono::{DateTime, Utc};
use sentinel_core::{SentinelConfig, SentinelError, SentinelResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const QUARANTINE_DIR_NAME: &str = "quarantine";
const MANIFEST_FILENAME: &str = "manifest.json";
const MAX_QUARANTINE_ENTRIES: usize = 128;
const MAX_QUARANTINE_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub quarantined_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub original_mode_octal: Option<String>,
    pub reason: String,
    pub rule_id: String,
    pub status: String,
    pub quarantined_at: DateTime<Utc>,
    #[serde(default)]
    pub restored_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct QuarantineManifest {
    entries: Vec<QuarantineEntry>,
}

pub fn quarantine_dir(config: &SentinelConfig) -> PathBuf {
    config.agent.data_dir.join(QUARANTINE_DIR_NAME)
}

/// Safely move a suspected Webshell or temporary payload into a non-executable,
/// reversible quarantine directory. Never deletes or touches critical OS directories.
pub fn quarantine_file(
    config: &SentinelConfig,
    source_path: &Path,
    reason: &str,
    rule_id: &str,
) -> SentinelResult<QuarantineEntry> {
    quarantine_file_with_scan_root(config, Path::new("/"), source_path, reason, rule_id)
}

pub fn quarantine_file_with_scan_root(
    config: &SentinelConfig,
    scan_root: &Path,
    source_path: &Path,
    reason: &str,
    rule_id: &str,
) -> SentinelResult<QuarantineEntry> {
    let meta = fs::symlink_metadata(source_path).map_err(|err| SentinelError::io(source_path, err))?;
    if meta.file_type().is_symlink() {
        return Err(SentinelError::Config(format!(
            "refusing to quarantine symlink '{}'",
            source_path.display()
        )));
    }
    if !meta.is_file() {
        return Err(SentinelError::Config(format!(
            "quarantine target '{}' is not a regular file",
            source_path.display()
        )));
    }
    if meta.len() > MAX_QUARANTINE_FILE_BYTES {
        return Err(SentinelError::Config(format!(
            "quarantine target '{}' exceeds {} MiB safety limit",
            source_path.display(),
            MAX_QUARANTINE_FILE_BYTES / (1024 * 1024)
        )));
    }

    let canonical = fs::canonicalize(source_path).unwrap_or_else(|_| source_path.to_path_buf());
    validate_quarantine_target_path(config, scan_root, &canonical)?;

    let bytes = fs::read(&canonical).map_err(|err| SentinelError::io(&canonical, err))?;
    let sha256 = sha256_hex(&bytes);
    let original_mode_octal = unix_mode_octal(&meta);

    let dir = quarantine_dir(config);
    fs::create_dir_all(&dir).map_err(|err| SentinelError::io(&dir, err))?;

    let now = Utc::now();
    let short_id = uuid::Uuid::new_v4().simple().to_string();
    let id = format!("q-{}-{}", now.format("%Y%m%dT%H%M%SZ"), &short_id[..8]);
    let quarantined_path = dir.join(format!("{id}.quarantined"));

    fs::write(&quarantined_path, &bytes).map_err(|err| SentinelError::io(&quarantined_path, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&quarantined_path, fs::Permissions::from_mode(0o600));
    }

    // Verify written copy integrity before removing original file.
    let verify_bytes =
        fs::read(&quarantined_path).map_err(|err| SentinelError::io(&quarantined_path, err))?;
    if sha256_hex(&verify_bytes) != sha256 {
        let _ = fs::remove_file(&quarantined_path);
        return Err(SentinelError::Config(
            "quarantine integrity verification failed; original file untouched".to_string(),
        ));
    }

    fs::remove_file(&canonical).map_err(|err| SentinelError::io(&canonical, err))?;

    let entry = QuarantineEntry {
        id,
        original_path: canonical.display().to_string(),
        quarantined_path: quarantined_path.display().to_string(),
        sha256,
        size_bytes: bytes.len() as u64,
        original_mode_octal,
        reason: if reason.trim().is_empty() {
            "manual quarantine".to_string()
        } else {
            reason.trim().to_string()
        },
        rule_id: if rule_id.trim().is_empty() {
            "FILE-002".to_string()
        } else {
            rule_id.trim().to_string()
        },
        status: "quarantined".to_string(),
        quarantined_at: now,
        restored_at: None,
    };

    let mut manifest = load_manifest(config)?;
    manifest.entries.push(entry.clone());
    if manifest.entries.len() > MAX_QUARANTINE_ENTRIES {
        // Prefer pruning already restored/purged history entries before active quarantined items.
        while manifest.entries.len() > MAX_QUARANTINE_ENTRIES {
            if let Some(pos) = manifest
                .entries
                .iter()
                .position(|e| e.status != "quarantined")
            {
                manifest.entries.remove(pos);
            } else {
                let oldest = manifest.entries.remove(0);
                let _ = fs::remove_file(&oldest.quarantined_path);
            }
        }
    }
    save_manifest(config, &manifest)?;
    Ok(entry)
}

/// Restore a previously quarantined file back to its original path after verifying SHA-256 integrity.
pub fn restore_quarantined_file(
    config: &SentinelConfig,
    entry_id: &str,
    overwrite: bool,
) -> SentinelResult<QuarantineEntry> {
    let mut manifest = load_manifest(config)?;
    let Some(entry) = manifest.entries.iter_mut().find(|e| e.id == entry_id) else {
        return Err(SentinelError::Config(format!(
            "quarantine entry '{entry_id}' not found"
        )));
    };
    if entry.status != "quarantined" {
        return Err(SentinelError::Config(format!(
            "quarantine entry '{entry_id}' is already '{}'",
            entry.status
        )));
    }
    let src = PathBuf::from(&entry.quarantined_path);
    let dst = PathBuf::from(&entry.original_path);
    if dst.exists() && !overwrite {
        return Err(SentinelError::Config(format!(
            "destination '{}' already exists; pass --overwrite to replace",
            dst.display()
        )));
    }
    let bytes = fs::read(&src).map_err(|err| SentinelError::io(&src, err))?;
    if sha256_hex(&bytes) != entry.sha256 {
        return Err(SentinelError::Config(format!(
            "quarantined payload SHA-256 mismatch for '{entry_id}'; refusing restore"
        )));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|err| SentinelError::io(parent, err))?;
    }
    fs::write(&dst, &bytes).map_err(|err| SentinelError::io(&dst, err))?;
    #[cfg(unix)]
    if let Some(mode_str) = &entry.original_mode_octal {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(mode) = u32::from_str_radix(mode_str.trim(), 8) {
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode));
        }
    }
    let _ = fs::remove_file(&src);
    entry.status = "restored".to_string();
    entry.restored_at = Some(Utc::now());
    let updated = entry.clone();
    save_manifest(config, &manifest)?;
    Ok(updated)
}

/// Permanently delete a quarantined payload file (explicit operator confirmation action).
pub fn purge_quarantined_file(config: &SentinelConfig, entry_id: &str) -> SentinelResult<bool> {
    let mut manifest = load_manifest(config)?;
    let Some(entry) = manifest.entries.iter_mut().find(|e| e.id == entry_id) else {
        return Ok(false);
    };
    let src = PathBuf::from(&entry.quarantined_path);
    if src.exists() {
        fs::remove_file(&src).map_err(|err| SentinelError::io(&src, err))?;
    }
    entry.status = "purged".to_string();
    save_manifest(config, &manifest)?;
    Ok(true)
}

pub fn list_quarantined_files(config: &SentinelConfig) -> SentinelResult<Vec<QuarantineEntry>> {
    let mut entries = load_manifest(config)?.entries;
    entries.sort_by_key(|a| std::cmp::Reverse(a.quarantined_at));
    Ok(entries)
}

fn validate_quarantine_target_path(
    config: &SentinelConfig,
    scan_root: &Path,
    canonical: &Path,
) -> SentinelResult<()> {
    let norm = canonical.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let canon_scan_root = fs::canonicalize(scan_root).unwrap_or_else(|_| scan_root.to_path_buf());
    let rel_norm = canonical
        .strip_prefix(&canon_scan_root)
        .ok()
        .map(|p| format!("/{}", p.to_string_lossy().replace('\\', "/").to_ascii_lowercase()));
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/etc/", "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/boot/", "/proc/", "/sys/",
        "/dev/",
    ];
    if FORBIDDEN_PREFIXES.iter().any(|p| {
        norm.starts_with(p) || rel_norm.as_deref().is_some_and(|r| r.starts_with(p))
    }) {
        return Err(SentinelError::Config(format!(
            "refusing to quarantine protected system path '{}'",
            canonical.display()
        )));
    }

    let mut allowed_roots: Vec<PathBuf> = config.web.web_roots.clone();
    allowed_roots.extend(config.process.suspicious_dirs.iter().cloned());
    if config.file_integrity.auto_discover_web_roots {
        allowed_roots.extend(
            crate::collectors::file_integrity::discover_web_roots_from_configs(scan_root),
        );
    }

    let allowed = allowed_roots.iter().any(|root| {
        let resolved = crate::utils::fs::resolve_under_root(scan_root, root);
        let canon_root = fs::canonicalize(&resolved).unwrap_or(resolved);
        canonical.starts_with(&canon_root) || canonical.starts_with(root)
    });

    if !allowed {
        return Err(SentinelError::Config(format!(
            "quarantine target '{}' must reside inside a configured/discovered web_root or temporary staging directory",
            canonical.display()
        )));
    }
    Ok(())
}

fn manifest_path(config: &SentinelConfig) -> PathBuf {
    quarantine_dir(config).join(MANIFEST_FILENAME)
}

fn load_manifest(config: &SentinelConfig) -> SentinelResult<QuarantineManifest> {
    let path = manifest_path(config);
    if !path.exists() {
        return Ok(QuarantineManifest::default());
    }
    let raw = fs::read_to_string(&path).map_err(|err| SentinelError::io(&path, err))?;
    serde_json::from_str(&raw)
        .map_err(|err| SentinelError::Config(format!("failed parsing quarantine manifest: {err}")))
}

fn save_manifest(config: &SentinelConfig, manifest: &QuarantineManifest) -> SentinelResult<()> {
    let dir = quarantine_dir(config);
    fs::create_dir_all(&dir).map_err(|err| SentinelError::io(&dir, err))?;
    let path = manifest_path(config);
    let text = serde_json::to_string_pretty(manifest).map_err(|err| {
        SentinelError::Config(format!("failed serializing quarantine manifest: {err}"))
    })?;
    fs::write(&path, text).map_err(|err| SentinelError::io(&path, err))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(unix)]
fn unix_mode_octal(meta: &fs::Metadata) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    Some(format!("{:04o}", meta.permissions().mode() & 0o7777))
}

#[cfg(not(unix))]
fn unix_mode_octal(_meta: &fs::Metadata) -> Option<String> {
    None
}
