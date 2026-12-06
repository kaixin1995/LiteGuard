/*
 * LiteGuard V4.1 Optional Linux Incident & Webshell YARA Rules
 *
 * Opt-in usage in config.toml:
 *   [external_rules]
 *   enabled = true
 *   yara_enabled = true
 *   yara_paths = ["/etc/vps-sentinel/yara/liteguard_linux_incident.yar"]
 *   yara_scan_roots = ["/var/www", "/www/wwwroot", "/tmp", "/var/tmp", "/dev/shm"]
 */

rule LiteGuard_Linux_PHP_Webshell_DirectExec
{
    meta:
        description = "Detects PHP webshells invoking system/eval/passthru directly on HTTP input"
        severity = "high"
    strings:
        $php = "<?php" nocase
        $exec1 = /@?(system|passthru|shell_exec|exec|eval|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[/ nocase
        $exec2 = /eval\s*\(\s*base64_decode\s*\(/ nocase
        $exec3 = /file_put_contents\s*\([^;]{0,120}\$_(POST|GET|REQUEST)/ nocase
    condition:
        $php and any of ($exec*)
}

rule LiteGuard_Linux_Fileless_ReverseShell_Loader
{
    meta:
        description = "Detects Linux fileless memfd/dev-tcp reverse shell and masqueraded systemd persistence scripts"
        severity = "critical"
    strings:
        $memfd = /memfd_create\s*\(/ ascii
        $devtcp = /\/dev\/tcp\/[0-9]{1,3}(\.[0-9]{1,3}){3}\/[0-9]{1,5}/ ascii
        $py_pty = /pty\.spawn\s*\(\s*["']\/bin\/(ba)?sh["']\s*\)/ ascii
        $py_sock = /socket\.socket\s*\([^\n]{0,80}\)\s*;[^\n]{0,120}dup2\s*\(/ ascii
        $fake_kworker = "KWorker Update Check Service" ascii
    condition:
        any of them
}

rule LiteGuard_Linux_Cron_RawIP_ForgedHost_Loader
{
    meta:
        description = "Detects shell/cron backdoors fetching payloads from raw IP with forged Host header piped to sh"
        severity = "high"
    strings:
        $curl = /curl\s+[^\n]{0,120}-H\s+["']Host:/ nocase
        $ip_url = /https?:\/\/[0-9]{1,3}(\.[0-9]{1,3}){3}/
        $pipe = /\|\s*(ba|da|z|a)?sh\b/
    condition:
        $curl and $ip_url and $pipe
}
