use chrono::{DateTime, Utc};
use sentinel_core::knowledge_pack::is_forbidden_quarantine_path;
use sentinel_core::{SentinelConfig, SentinelError, SentinelResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const QUARANTINE_DIR_NAME: &str = "quarantine";
const MANIFEST_FILENAME: &str = "manifest.json";
const MAX_QUARANTINE_ENTRIES: usize = 128;
pub const MAX_QUARANTINE_FILE_BYTES: u64 = 16 * 1024 * 1024;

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
    quarantine_file_verified_with_scan_root(config, Path::new("/"), source_path, reason, rule_id, None)
}

pub fn quarantine_file_with_scan_root(
    config: &SentinelConfig,
    scan_root: &Path,
    source_path: &Path,
    reason: &str,
    rule_id: &str,
) -> SentinelResult<QuarantineEntry> {
    quarantine_file_verified_with_scan_root(config, scan_root, source_path, reason, rule_id, None)
}

pub fn quarantine_file_verified_with_scan_root(
    config: &SentinelConfig,
    scan_root: &Path,
    source_path: &Path,
    reason: &str,
    rule_id: &str,
    expected_sha256: Option<&str>,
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

    // Check active quarantine vault capacity BEFORE moving original file (strictly lossless: never delete active quarantined files!).
    let mut manifest = load_manifest(config)?;
    let active_count = manifest
        .entries
        .iter()
        .filter(|e| e.status == "quarantined")
        .count();
    if active_count >= MAX_QUARANTINE_ENTRIES {
        return Err(SentinelError::Config(format!(
            "quarantine vault reached lossless capacity ({MAX_QUARANTINE_ENTRIES} active files); refusing to overwrite existing quarantined payloads"
        )));
    }

    // Open with O_NOFOLLOW on Unix to defend against symlink TOCTOU swaps.
    let mut file = open_regular_nofollow(&canonical)?;
    let fd_meta = file.metadata().map_err(|err| SentinelError::io(&canonical, err))?;
    if !fd_meta.is_file() || fd_meta.len() > MAX_QUARANTINE_FILE_BYTES {
        return Err(SentinelError::Config(format!(
            "quarantine target '{}' changed type or exceeded size cap",
            canonical.display()
        )));
    }
    let mut bytes = Vec::with_capacity(fd_meta.len().min(MAX_QUARANTINE_FILE_BYTES) as usize);
    std::io::Read::by_ref(&mut file)
        .take(MAX_QUARANTINE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| SentinelError::io(&canonical, err))?;
    if bytes.len() as u64 > MAX_QUARANTINE_FILE_BYTES {
        return Err(SentinelError::Config(format!(
            "quarantine target '{}' exceeded {} MiB safety limit during read",
            canonical.display(),
            MAX_QUARANTINE_FILE_BYTES / (1024 * 1024)
        )));
    }
    let sha256 = sha256_hex(&bytes);
    if let Some(expected) = expected_sha256.filter(|s| !s.trim().is_empty()) {
        if !sha256.eq_ignore_ascii_case(expected.trim()) {
            return Err(SentinelError::Config(format!(
                "quarantine target '{}' changed on disk before quarantine (SHA-256 mismatch)",
                canonical.display()
            )));
        }
    }
    let original_mode_octal = unix_mode_octal(&fd_meta);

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

    // Re-verify target is still not a symlink right before removing.
    let pre_rm_meta =
        fs::symlink_metadata(&canonical).map_err(|err| SentinelError::io(&canonical, err))?;
    if pre_rm_meta.file_type().is_symlink() {
        let _ = fs::remove_file(&quarantined_path);
        return Err(SentinelError::Config(format!(
            "quarantine target '{}' became a symlink; aborting removal",
            canonical.display()
        )));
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

    manifest.entries.push(entry.clone());
    // Prune ONLY already restored/purged history entries when manifest exceeds cap; never delete active quarantined files.
    while manifest.entries.len() > MAX_QUARANTINE_ENTRIES {
        if let Some(pos) = manifest
            .entries
            .iter()
            .position(|e| e.status != "quarantined")
        {
            manifest.entries.remove(pos);
        } else {
            break;
        }
    }
    save_manifest(config, &manifest)?;
    Ok(entry)
}

/// Restore a previously quarantined file back to its original path after verifying SHA-256 integrity
/// and strictly refusing symlinks (including dangling symlinks) at the destination or parent path.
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
    let dst_norm = dst.to_string_lossy().replace('\\', "/");
    let posix_dst = dst_norm.strip_prefix("//?/").unwrap_or(&dst_norm);
    if posix_dst.starts_with('/') && is_forbidden_quarantine_path(posix_dst) {
        return Err(SentinelError::Config(format!(
            "refusing to restore quarantined file into protected system path '{}'",
            dst.display()
        )));
    }

    // Use symlink_metadata (NOT Path::exists!) so dangling symlinks are detected and rejected!
    match fs::symlink_metadata(&dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SentinelError::Config(format!(
                    "refusing restore: destination '{}' is a symlink (possible symlink attack)",
                    dst.display()
                )));
            }
            if !overwrite {
                return Err(SentinelError::Config(format!(
                    "destination '{}' already exists; pass --overwrite to replace",
                    dst.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(SentinelError::io(&dst, err)),
    }

    let bytes = fs::read(&src).map_err(|err| SentinelError::io(&src, err))?;
    if sha256_hex(&bytes) != entry.sha256 {
        return Err(SentinelError::Config(format!(
            "quarantined payload SHA-256 mismatch for '{entry_id}'; refusing restore"
        )));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|err| SentinelError::io(parent, err))?;
        let parent_meta =
            fs::symlink_metadata(parent).map_err(|err| SentinelError::io(parent, err))?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(SentinelError::Config(format!(
                "refusing restore: parent '{}' is not a real directory",
                parent.display()
            )));
        }
    }

    write_regular_nofollow(&dst, &bytes, overwrite, entry.original_mode_octal.as_deref())?;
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

    let q_dir = fs::canonicalize(quarantine_dir(config)).unwrap_or_else(|_| quarantine_dir(config));
    if canonical.starts_with(&q_dir) {
        return Err(SentinelError::Config(format!(
            "refusing to quarantine file already inside quarantine vault '{}'",
            canonical.display()
        )));
    }

    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/etc/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/boot/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/opt/liteguard-",
        "/var/lib/vps-sentinel",
    ];
    if FORBIDDEN_PREFIXES.iter().any(|p| {
        norm.starts_with(p) || rel_norm.as_deref().is_some_and(|r| r.starts_with(p))
    }) {
        return Err(SentinelError::Config(format!(
            "refusing to quarantine protected system or LiteGuard path '{}'",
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

    let custom_scan_root = scan_root != Path::new("/");
    let allowed = allowed_roots.iter().any(|root| {
        let resolved = crate::utils::fs::resolve_under_root(scan_root, root);
        let canon_root = fs::canonicalize(&resolved).unwrap_or(resolved);
        if custom_scan_root {
            canonical.starts_with(&canon_root)
        } else {
            canonical.starts_with(&canon_root) || canonical.starts_with(root)
        }
    });

    if !allowed {
        return Err(SentinelError::Config(format!(
            "quarantine target '{}' must reside inside a configured/discovered web_root or temporary staging directory",
            canonical.display()
        )));
    }
    Ok(())
}

fn open_regular_nofollow(path: &Path) -> SentinelResult<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path).map_err(|err| SentinelError::io(path, err))
}

fn write_regular_nofollow(
    dst: &Path,
    bytes: &[u8],
    overwrite: bool,
    mode_octal: Option<&str>,
) -> SentinelResult<()> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if overwrite {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(dst).map_err(|err| SentinelError::io(dst, err))?;
    file.write_all(bytes)
        .map_err(|err| SentinelError::io(dst, err))?;
    file.sync_all().ok();
    #[cfg(unix)]
    if let Some(mode_str) = mode_octal {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(mode) = u32::from_str_radix(mode_str.trim(), 8) {
            let _ = file.set_permissions(fs::Permissions::from_mode(mode));
        }
    }
    #[cfg(not(unix))]
    let _ = mode_octal;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config_in(dir: &Path) -> SentinelConfig {
        let mut cfg = SentinelConfig::default();
        cfg.agent.data_dir = dir.join("data");
        cfg.web.web_roots = vec![dir.join("www")];
        cfg.file_integrity.auto_discover_web_roots = false;
        cfg
    }

    #[test]
    fn quarantine_and_restore_roundtrip_and_hash_verify() {
        let dir = std::env::temp_dir().join(format!("lg-quarantine-rt-{}", uuid::Uuid::new_v4()));
        let web_dir = dir.join("www");
        fs::create_dir_all(&web_dir).unwrap();
        let cfg = test_config_in(&dir);

        let payload = b"<?php @eval($_POST['x']); ?>";
        let evil = web_dir.join("shell.php");
        fs::write(&evil, payload).unwrap();
        let expected_hash = sha256_hex(payload);

        // Wrong expected_sha256 must abort without touching file
        assert!(quarantine_file_verified_with_scan_root(
            &cfg,
            Path::new("/"),
            &evil,
            "mismatch test",
            "FILE-002",
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        )
        .is_err());
        assert!(evil.exists());

        // Valid quarantine moves file losslessly into vault
        let entry = quarantine_file_verified_with_scan_root(
            &cfg,
            Path::new("/"),
            &evil,
            "webshell",
            "FILE-002",
            Some(&expected_hash),
        )
        .expect("quarantine succeeds");
        assert!(!evil.exists());
        assert!(Path::new(&entry.quarantined_path).exists());
        assert_eq!(entry.sha256, expected_hash);

        // Lossless restore puts exact bytes back
        let restored = restore_quarantined_file(&cfg, &entry.id, false).expect("restore succeeds");
        assert_eq!(restored.status, "restored");
        assert_eq!(fs::read(&evil).unwrap(), payload);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_strictly_lossless_at_capacity_refuses_eviction() {
        let dir = std::env::temp_dir().join(format!("lg-quarantine-cap-{}", uuid::Uuid::new_v4()));
        let web_dir = dir.join("www");
        fs::create_dir_all(&web_dir).unwrap();
        let cfg = test_config_in(&dir);

        // Pre-fill manifest with MAX_QUARANTINE_ENTRIES active entries
        let mut manifest = QuarantineManifest::default();
        for i in 0..MAX_QUARANTINE_ENTRIES {
            manifest.entries.push(QuarantineEntry {
                id: format!("q-existing-{i}"),
                original_path: format!("/var/www/file-{i}.php"),
                quarantined_path: dir.join("data/quarantine").join(format!("q-existing-{i}.quarantine")).to_string_lossy().to_string(),
                sha256: format!("{i:064x}"),
                size_bytes: 16,
                original_mode_octal: Some("0644".to_string()),
                reason: "test".to_string(),
                rule_id: "FILE-002".to_string(),
                status: "quarantined".to_string(),
                quarantined_at: Utc::now(),
                restored_at: None,
            });
        }
        save_manifest(&cfg, &manifest).unwrap();

        let extra = web_dir.join("extra.php");
        fs::write(&extra, b"<?php echo 1; ?>").unwrap();
        let err = quarantine_file_verified_with_scan_root(
            &cfg,
            Path::new("/"),
            &extra,
            "cap test",
            "FILE-002",
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("lossless capacity"));
        assert!(extra.exists(), "file must not be removed when vault is at capacity");
        assert_eq!(
            load_manifest(&cfg).unwrap().entries.len(),
            MAX_QUARANTINE_ENTRIES,
            "existing quarantined entries must never be evicted"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn restore_rejects_dangling_symlink_overwrite() {
        let dir = std::env::temp_dir().join(format!("lg-quarantine-sym-{}", uuid::Uuid::new_v4()));
        let web_dir = dir.join("www");
        fs::create_dir_all(&web_dir).unwrap();
        let cfg = test_config_in(&dir);

        let evil = web_dir.join("evil.php");
        fs::write(&evil, b"<?php @eval($_POST['z']); ?>").unwrap();
        let entry = quarantine_file_verified_with_scan_root(
            &cfg,
            Path::new("/"),
            &evil,
            "symlink attack test",
            "FILE-002",
            None,
        )
        .unwrap();

        // Attacker plants a dangling symlink at original_path pointing outside web_dir
        let victim = dir.join("victim-target.txt");
        std::os::unix::fs::symlink(&victim, &evil).unwrap();

        // Even with overwrite=true, restore MUST reject symlink and never create victim
        assert!(restore_quarantined_file(&cfg, &entry.id, true).is_err());
        assert!(!victim.exists(), "dangling symlink target must never be written");

        let _ = fs::remove_dir_all(&dir);
    }
}
