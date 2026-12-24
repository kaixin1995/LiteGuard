use anyhow::{anyhow, Result};
use clap::Args;
#[cfg(target_os = "linux")]
use std::io::{self, Write};
#[cfg(target_os = "linux")]
use std::process::Command;

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long = "yes")]
    pub yes: bool,
    /// Preserve /etc/vps-sentinel configuration files
    #[arg(long)]
    pub keep_config: bool,
}

pub fn run_uninstall(args: UninstallArgs) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        Err(anyhow!(
            "vps-sentinel uninstall is only supported on Linux hosts"
        ))
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: libc::geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return Err(anyhow!(
                "请使用 root 权限执行卸载：sudo vps-sentinel uninstall --yes"
            ));
        }
        if !args.yes {
            print!(
                "确定要彻底卸载 LiteGuard 客户端（vps-sentinel）吗？不会影响 SSH 登录或中心面板服务。[y/N]: "
            );
            io::stdout().flush()?;
            let mut input = String::new();
            io::stdin().read_line(&mut input)?;
            let ans = input.trim().to_ascii_lowercase();
            if ans != "y" && ans != "yes" {
                println!("已取消卸载。");
                return Ok(());
            }
        }

        let script = build_uninstall_shell_script(args.keep_config);
        let status = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .status()
            .map_err(|e| anyhow!("启动卸载脚本失败: {e}"))?;
        if !status.success() {
            return Err(anyhow!("卸载脚本退出异常: status={status}"));
        }
        println!("LiteGuard 客户端已安全卸载完成。");
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn build_uninstall_shell_script(keep_config: bool) -> String {
    let rm_cfg = if keep_config {
        "echo '已按要求保留配置目录 /etc/vps-sentinel 与 /etc/liteguard-agent'"
    } else {
        "rm -rf /etc/vps-sentinel /etc/liteguard-agent"
    };
    format!(
        r#"set -eu
for svc in vps-sentinel liteguard-agent; do
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$svc" >/dev/null 2>&1 || true
    systemctl disable "$svc" >/dev/null 2>&1 || true
  fi
  rm -f "/etc/systemd/system/${{svc}}.service" "/lib/systemd/system/${{svc}}.service"
done
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed >/dev/null 2>&1 || true
fi
if command -v nft >/dev/null 2>&1; then
  for tbl in "inet vps_sentinel" "inet liteguard_ports" "inet liteguard_mesh"; do
    nft delete table $tbl >/dev/null 2>&1 || true
  done
fi
for ipt in iptables ip6tables; do
  if command -v "$ipt" >/dev/null 2>&1; then
    for chain in VPS_SENTINEL_BLOCK VPS_SENTINEL_OUT LITEGUARD_PORTS LITEGUARD_MESH; do
      "$ipt" -D INPUT -j "$chain" >/dev/null 2>&1 || true
      "$ipt" -D OUTPUT -j "$chain" >/dev/null 2>&1 || true
      "$ipt" -D DOCKER-USER -j "$chain" >/dev/null 2>&1 || true
      "$ipt" -F "$chain" >/dev/null 2>&1 || true
      "$ipt" -X "$chain" >/dev/null 2>&1 || true
    done
  fi
done
rm -f /etc/profile.d/99-liteguard-cmd-guard.sh /etc/profile.d/liteguard-cmd-guard.sh
if [ -f /etc/bash.bashrc ] && grep -q "LiteGuard Dangerous Command Guard" /etc/bash.bashrc 2>/dev/null; then
  TMP_RC="$(mktemp /tmp/bashrc.lg.XXXXXX)"
  grep -v -E "LiteGuard Dangerous Command Guard|99-liteguard-cmd-guard\.sh|liteguard-cmd-guard\.sh" /etc/bash.bashrc > "$TMP_RC" || true
  cat "$TMP_RC" > /etc/bash.bashrc
  rm -f "$TMP_RC"
fi
rm -f /usr/local/bin/vps-sentinel /usr/local/bin/vps-sentinel.bak /usr/local/bin/vs
rm -rf /opt/liteguard-agent /var/lib/vps-sentinel /var/log/vps-sentinel /var/lib/liteguard-agent /var/log/liteguard-agent
{rm_cfg}
"#
    )
}
