"use client";

import {
  FolderLock,
  KeyRound,
  Lock,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Unlock,
  Wrench,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { SeverityBadge, StatePanel, text } from "@/components/ConsoleCommon";
import {
  PanelApiError,
  createCommandV2,
  fetchNetworkInventoryV2,
  fetchNodesV2,
  reauthSession,
} from "@/lib/api";
import { lookupKnownPort } from "@/lib/knownPorts";
import type {
  AuthUser,
  Language,
  V2LiveNetworkItem,
  V2NodeRow,
} from "@/types";

interface PendingCmd {
  label: string;
  nodeId: string;
  args: Record<string, unknown>;
}

export function SshFirewallControlPanel({
  language,
  selectedNodeId,
  refreshTick,
  currentUser,
  onRefreshUser,
}: {
  language: Language;
  selectedNodeId: string;
  refreshTick: number;
  currentUser?: AuthUser | null;
  onRefreshUser?: () => Promise<void> | void;
}) {
  const [nodes, setNodes] = useState<V2NodeRow[]>([]);
  const [activeNodeId, setActiveNodeId] = useState(selectedNodeId || "");
  const [listeners, setListeners] = useState<V2LiveNetworkItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyKey, setBusyKey] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [manualPort, setManualPort] = useState("");
  const [manualProto, setManualProto] = useState<"tcp" | "udp">("tcp");

  const [pendingCmd, setPendingCmd] = useState<PendingCmd | null>(null);
  const [reauthPassword, setReauthPassword] = useState("");
  const [reauthMfa, setReauthMfa] = useState("");
  const [reauthBusy, setReauthBusy] = useState(false);

  const canOperate = currentUser?.role === "admin" || currentUser?.can_block;

  useEffect(() => {
    if (selectedNodeId) setActiveNodeId(selectedNodeId);
  }, [selectedNodeId]);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const nodeRes = await fetchNodesV2({ limit: 100 });
      const list = nodeRes.items || [];
      setNodes(list);
      const targetId =
        (activeNodeId && list.some((n) => n.node_id === activeNodeId) && activeNodeId) ||
        (selectedNodeId && list.some((n) => n.node_id === selectedNodeId) && selectedNodeId) ||
        list[0]?.node_id ||
        "";
      if (targetId && targetId !== activeNodeId) {
        setActiveNodeId(targetId);
      }
      if (targetId) {
        const netRes = await fetchNetworkInventoryV2({
          node_id: targetId,
          direction: "listening",
          limit: 200,
        }).catch(() => ({ items: [] as V2LiveNetworkItem[] }));
        setListeners(netRes.items || []);
      } else {
        setListeners([]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [activeNodeId, selectedNodeId]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  const activeNode = useMemo(
    () => nodes.find((n) => n.node_id === activeNodeId) || null,
    [nodes, activeNodeId],
  );
  const hostControl = activeNode?.host_control || null;
  const ssh = hostControl?.ssh;
  const fw = hostControl?.firewall;
  const cmdGuard = hostControl?.cmd_guard;
  const permAudit = hostControl?.permissions;

  const protectedPorts = useMemo(() => {
    const s = new Set<number>([22, 8858, 10144, 41641]);
    for (const p of fw?.protected_ports || []) s.add(p);
    for (const p of ssh?.ports || []) s.add(p);
    return Array.from(s).sort((a, b) => a - b);
  }, [fw?.protected_ports, ssh?.ports]);

  const blockedSet = useMemo(() => {
    const s = new Set<string>();
    for (const b of fw?.blocked_ports || []) {
      s.add(`${b.port}/${(b.protocol || "tcp").toLowerCase()}`);
    }
    return s;
  }, [fw?.blocked_ports]);

  const uniqueListeners = useMemo(() => {
    const map = new Map<string, V2LiveNetworkItem>();
    for (const item of listeners) {
      const proto = (item.protocol || "tcp").toLowerCase().replace("6", "");
      if (proto !== "tcp" && proto !== "udp") continue;
      const key = `${item.local_port}/${proto}`;
      const existing = map.get(key);
      const isPublic =
        item.local_addr === "0.0.0.0" ||
        item.local_addr === "::" ||
        item.local_addr === "*" ||
        item.scope === "public";
      if (!existing || isPublic) {
        map.set(key, { ...item, protocol: proto });
      }
    }
    return Array.from(map.values()).sort((a, b) => a.local_port - b.local_port);
  }, [listeners]);

  async function dispatchRemediation(label: string, args: Record<string, unknown>) {
    if (!activeNode) return;
    setBusyKey(label);
    setError("");
    setNotice("");
    try {
      const res = await createCommandV2({
        node_id: activeNode.node_id,
        command_type: "remediate_risk",
        args,
        expires_in_seconds: 600,
      });
      setPendingCmd(null);
      setNotice(
        text(
          language,
          `已下发「${label}」签名指令（${String(res.command?.id || "").slice(0, 8)}…），节点将在下个心跳执行并回报最新状态。`,
          `Queued signed command "${label}" (${String(res.command?.id || "").slice(0, 8)}…).`,
        ),
      );
      setTimeout(() => void load(), 3000);
    } catch (err) {
      if (err instanceof PanelApiError && err.code === "reauth_required") {
        setPendingCmd({ label, nodeId: activeNode.node_id, args });
      } else if (err instanceof PanelApiError && err.code === "totp_required") {
        setError(
          text(
            language,
            "远程一键执行需要管理员已开启 TOTP 双因素认证，请前往「系统设置 -> 账户与权限」绑定后即可直接点击生效。",
            "Enable Admin TOTP MFA under Settings -> Accounts to execute remote fixes directly.",
          ),
        );
      } else if (err instanceof PanelApiError && err.code === "remote_control_disabled") {
        setError(
          text(
            language,
            "该节点当前为仅监控模式，请在节点终端运行 vps-sentinel control enable 开启远控授权。",
            "Remote control is disabled on this node.",
          ),
        );
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusyKey("");
    }
  }

  async function submitReauth(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingCmd) return;
    setReauthBusy(true);
    setError("");
    try {
      await reauthSession({
        current_password: reauthPassword,
        mfa_code: reauthMfa.trim() || undefined,
      });
      await onRefreshUser?.();
      setReauthPassword("");
      setReauthMfa("");
      const next = pendingCmd;
      setPendingCmd(null);
      await dispatchRemediation(next.label, next.args);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setReauthBusy(false);
    }
  }

  function confirmPublicPortBlock(port: number, protocol: string): boolean {
    const known = lookupKnownPort(port);
    if (known?.portClass === "standard_public") {
      const svcLabel = language === "en" ? known.labelEn : known.labelZh;
      return window.confirm(
        text(
          language,
          `⚠️ 业务防中断提醒：端口 ${port}/${protocol} 属于标准对外业务端口（${svcLabel}）。\n\n禁止公网访问会立刻导致外部邮箱收发、网站或基础服务中断！是否确认仍要阻断？`,
          `Warning: Port ${port}/${protocol} is a standard public business service (${svcLabel}). Blocking public access will disrupt external mail/web traffic. Proceed anyway?`,
        ),
      );
    }
    return true;
  }

  async function handleManualBlock(e: React.FormEvent) {
    e.preventDefault();
    const port = Number(manualPort.trim());
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setError(text(language, "请输入有效端口号 (1-65535)。", "Enter a valid port (1-65535)."));
      return;
    }
    if (protectedPorts.includes(port)) {
      setError(
        text(
          language,
          `端口 ${port} 处于防失联保护列表中，禁止封锁。`,
          `Port ${port} is anti-lockout protected.`,
        ),
      );
      return;
    }
    if (!confirmPublicPortBlock(port, manualProto)) {
      return;
    }
    await dispatchRemediation(`禁止公网 ${port}/${manualProto}`, {
      action: "firewall_block_public_port",
      port,
      protocol: manualProto,
    });
    setManualPort("");
  }

  const pwEnabled = ssh?.password_auth_enabled;
  const rootMode = ssh?.permit_root_login || "unknown";
  const keyCount = ssh?.authorized_key_count ?? 0;
  const canDisablePw = ssh ? Boolean(ssh.can_disable_password) : false;
  const canDisableRoot = ssh ? Boolean(ssh.can_disable_root) : false;
  const cmdGuardEnabled = Boolean(cmdGuard?.enabled);
  const permIssues = permAudit?.issues || [];

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div className="lg-filter-bar" style={{ justifyContent: "space-between" }}>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <strong style={{ fontSize: 13 }}>{text(language, "目标服务器：", "Target Server:")}</strong>
          <select
            className="lg-select"
            value={activeNodeId}
            onChange={(e) => setActiveNodeId(e.target.value)}
          >
            {nodes.map((n) => (
              <option key={n.node_id} value={n.node_id}>
                {n.node_name} (v{n.agent_version} · {n.status === "fresh" ? text(language, "在线", "online") : n.status})
              </option>
            ))}
          </select>
          {activeNode && (
            <span className={`lg-badge ${activeNode.remote_control_enabled ? "pass" : "warn"}`}>
              {activeNode.remote_control_enabled
                ? text(language, "已开启远控授权", "Remote Control Ready")
                : text(language, "仅监控模式", "Monitor Only")}
            </span>
          )}
        </div>
        <button className="lg-btn sm" type="button" onClick={() => void load()} disabled={loading}>
          <RefreshCw size={13} /> {text(language, "刷新状态", "Refresh")}
        </button>
      </div>

      {canOperate && currentUser && !currentUser.totp_enabled && (
        <div className="lg-notice warn" style={{ fontSize: 12.5 }}>
          {text(
            language,
            "提示：如需在浏览器直接点击「一键修复/开关」，请先在「系统设置 -> 账户与权限」绑定 TOTP 双因素认证（防误操作安全门禁）。",
            "Note: Bind TOTP MFA under Settings -> Accounts to enable one-click remote execution from the browser.",
          )}
        </div>
      )}

      {error && <div className="lg-notice danger">{error}</div>}
      {notice && <div className="lg-notice success">{notice}</div>}

      {pendingCmd && (
        <form
          onSubmit={submitReauth}
          className="lg-card"
          style={{ borderColor: "var(--lg-accent, #2563eb)" }}
        >
          <div className="lg-card-head">
            <h3>{text(language, "安全确认：验证密码与 TOTP 后执行", "Re-authenticate to Execute")}</h3>
            <button className="lg-btn sm" type="button" onClick={() => setPendingCmd(null)}>
              {text(language, "取消", "Cancel")}
            </button>
          </div>
          <div className="lg-card-body" style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <input
              className="lg-input"
              type="password"
              required
              value={reauthPassword}
              onChange={(e) => setReauthPassword(e.target.value)}
              placeholder={text(language, "管理员密码", "Admin password")}
            />
            <input
              className="lg-input"
              value={reauthMfa}
              onChange={(e) => setReauthMfa(e.target.value)}
              placeholder={text(language, "6 位 TOTP 验证码", "6-digit TOTP code")}
            />
            <button className="lg-btn primary" type="submit" disabled={reauthBusy}>
              {reauthBusy ? text(language, "验证中…", "Verifying…") : text(language, `确认执行：${pendingCmd.label}`, `Confirm: ${pendingCmd.label}`)}
            </button>
          </div>
        </form>
      )}

      <StatePanel loading={!nodes.length && loading} error="" empty={!loading && !activeNode} language={language} />

      {activeNode && (
        <div style={{ display: "grid", gap: 14, gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))" }}>
          {/* 1. Safe SSH Control Card */}
          <div className="lg-card">
            <div className="lg-card-head">
              <h3 style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <KeyRound size={16} /> {text(language, "安全 SSH 控制", "Safe SSH Control")}
              </h3>
              {ssh ? (
                <span className={`lg-badge ${pwEnabled ? "warn" : "pass"}`}>
                  {pwEnabled ? text(language, "允许密码登录", "Password ON") : text(language, "仅密钥安全模式", "Key-Only")}
                </span>
              ) : (
                <span className="lg-badge unknown">{text(language, "等待上报", "Pending")}</span>
              )}
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 10, fontSize: 13 }}>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 8 }}>
                <div className="lg-evidence-item">
                  <small style={{ color: "var(--lg-muted)" }}>{text(language, "SSH 端口", "SSH Ports")}</small>
                  <div className="mono" style={{ fontWeight: 600, marginTop: 2 }}>
                    {(ssh?.ports || [22]).join(", ")}
                  </div>
                </div>
                <div className="lg-evidence-item">
                  <small style={{ color: "var(--lg-muted)" }}>{text(language, "有效公钥数", "Authorized Keys")}</small>
                  <div className="mono" style={{ fontWeight: 600, marginTop: 2 }}>
                    {ssh ? `${keyCount}（root:${ssh.root_keys ?? 0} / 普通:${ssh.non_root_keys ?? 0}）` : "-"}
                  </div>
                </div>
                <div className="lg-evidence-item">
                  <small style={{ color: "var(--lg-muted)" }}>{text(language, "密码认证", "Password Auth")}</small>
                  <div style={{ fontWeight: 600, marginTop: 2 }}>
                    {ssh ? (pwEnabled ? text(language, "开启", "Enabled") : text(language, "已关闭", "Disabled")) : "-"}
                  </div>
                </div>
                <div className="lg-evidence-item">
                  <small style={{ color: "var(--lg-muted)" }}>{text(language, "Root 策略", "PermitRootLogin")}</small>
                  <div className="mono" style={{ fontWeight: 600, marginTop: 2 }}>{rootMode}</div>
                </div>
              </div>

              <div className="lg-notice" style={{ fontSize: 12 }}>
                <ShieldCheck size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
                {text(
                  language,
                  "防失联校验：无公钥拒关密码、无普通用户公钥拒禁 root；改前自动执行 sshd -t 校验并热重载。",
                  "Anti-lockout: requires valid keys, validates via sshd -t with rollback, reloads without dropping active sessions.",
                )}
              </div>

              {canOperate && (
                <div style={{ display: "grid", gap: 8 }}>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    <button
                      type="button"
                      className="lg-btn primary sm"
                      disabled={Boolean(busyKey) || (Boolean(ssh) && !canDisablePw)}
                      title={!canDisablePw && ssh ? text(language, "无有效 SSH 公钥，禁止关闭密码", "No authorized keys") : undefined}
                      onClick={() =>
                        void dispatchRemediation("开启 SSH 仅密钥模式", { action: "harden_ssh_password_auth" })
                      }
                    >
                      <Lock size={13} /> {text(language, "仅密钥模式", "Key-Only")}
                    </button>
                    <button
                      type="button"
                      className="lg-btn sm"
                      disabled={Boolean(busyKey)}
                      onClick={() =>
                        void dispatchRemediation("应急开启 SSH 密码认证", { action: "ssh_enable_password_auth" })
                      }
                    >
                      <Unlock size={13} /> {text(language, "应急开密码", "Allow Password")}
                    </button>
                    <button
                      type="button"
                      className={`lg-btn sm ${rootMode === "prohibit-password" ? "primary" : ""}`}
                      disabled={Boolean(busyKey) || (Boolean(ssh) && !canDisablePw)}
                      onClick={() =>
                        void dispatchRemediation("Root 仅密钥登录", {
                          action: "ssh_set_root_login",
                          mode: "prohibit-password",
                        })
                      }
                    >
                      {text(language, "Root 仅密钥", "Root Key-Only")}
                    </button>
                    <button
                      type="button"
                      className={`lg-btn sm ${rootMode === "no" ? "primary" : ""}`}
                      disabled={Boolean(busyKey) || (Boolean(ssh) && !canDisableRoot)}
                      title={!canDisableRoot && ssh ? text(language, "缺少带公钥的普通用户，已阻止禁用 root", "Requires non-root key") : undefined}
                      onClick={() =>
                        void dispatchRemediation("禁止 Root 直连", {
                          action: "ssh_set_root_login",
                          mode: "no",
                        })
                      }
                    >
                      {text(language, "禁 Root", "Disable Root")}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* 2. Dangerous Command Interception Card */}
          <div className="lg-card">
            <div className="lg-card-head">
              <h3 style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <Terminal size={16} /> {text(language, "危险指令拦截", "Dangerous Command Guard")}
              </h3>
              <span className={`lg-badge ${cmdGuardEnabled ? "pass" : "warn"}`}>
                {cmdGuardEnabled ? text(language, "已开启防护", "Active") : text(language, "未开启", "Disabled")}
              </span>
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 10, fontSize: 13 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span style={{ color: "var(--lg-muted)" }}>
                  {text(
                    language,
                    `累计拦截高危指令：${cmdGuard?.blocked_count ?? 0} 次`,
                    `Blocked commands: ${cmdGuard?.blocked_count ?? 0}`,
                  )}
                </span>
                {canOperate && (
                  <div style={{ display: "flex", gap: 6 }}>
                    <button
                      type="button"
                      className={`lg-btn sm ${cmdGuardEnabled ? "" : "primary"}`}
                      disabled={Boolean(busyKey)}
                      onClick={() =>
                        void dispatchRemediation("开启危险指令拦截", { action: "enable_dangerous_cmd_guard" })
                      }
                    >
                      <ShieldCheck size={13} /> {text(language, cmdGuardEnabled ? "重新部署规则" : "一键开启拦截", "Enable Guard")}
                    </button>
                    {cmdGuardEnabled && (
                      <button
                        type="button"
                        className="lg-btn sm"
                        disabled={Boolean(busyKey)}
                        onClick={() =>
                          void dispatchRemediation("关闭危险指令拦截", { action: "disable_dangerous_cmd_guard" })
                        }
                      >
                        {text(language, "关闭拦截", "Disable")}
                      </button>
                    )}
                  </div>
                )}
              </div>

              <div style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                {(cmdGuard?.protected_rules || [
                  "禁止清空根目录及系统核心目录 (rm -rf / 等)",
                  "禁止格式化/覆写物理磁盘 (mkfs / dd of=/dev/*)",
                  "禁止递归修改根目录权限 (chmod/chown -R)",
                  "禁止 Fork 炸弹与清空核心认证文件",
                ]).map((rule, idx) => (
                  <div key={idx} className="lg-evidence-item" style={{ padding: "5px 9px" }}>
                    • {rule}
                  </div>
                ))}
              </div>

              {(cmdGuard?.recent_blocks?.length || 0) > 0 && (
                <div style={{ display: "grid", gap: 4 }}>
                  <strong style={{ fontSize: 12 }}>{text(language, "最近拦截记录：", "Recent Blocks:")}</strong>
                  {cmdGuard?.recent_blocks?.map((b, i) => (
                    <div key={i} className="lg-notice danger mono" style={{ fontSize: 11.5, padding: "5px 8px" }}>
                      [{b.ts || "-"}] {b.user || "?"} · {b.rule} → {b.cmd}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* 3. Firewall Port Guard Card */}
          <div className="lg-card">
            <div className="lg-card-head">
              <h3 style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <Shield size={16} /> {text(language, "防火墙端口管控", "Firewall Port Guard")}
              </h3>
              <span className={`lg-badge ${fw?.available ? "pass" : "unknown"}`}>
                {fw?.backend && fw.backend !== "none"
                  ? `后端: ${fw.backend}`
                  : text(language, "等待上报", "Pending")}
              </span>
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 10, fontSize: 13 }}>
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                <span style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                  {text(language, "防失联锁定端口：", "Protected:")}
                </span>
                {protectedPorts.map((p) => (
                  <span key={p} className="lg-badge pass mono">
                    🛡️ {p}
                  </span>
                ))}
              </div>

              {(fw?.blocked_ports?.length || 0) > 0 && (
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                  <span style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                    {text(language, "已禁公网端口：", "Blocked:")}
                  </span>
                  {fw?.blocked_ports?.map((b) => (
                    <span
                      key={`${b.port}/${b.protocol}`}
                      className="lg-badge high mono"
                      style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
                    >
                      {b.port}/{b.protocol}
                      {canOperate && (
                        <button
                          type="button"
                          style={{
                            border: "none",
                            background: "transparent",
                            color: "inherit",
                            cursor: "pointer",
                            padding: 0,
                            fontWeight: 700,
                          }}
                          title={text(language, "恢复放行", "Allow")}
                          onClick={() =>
                            void dispatchRemediation(`恢复放行 ${b.port}/${b.protocol}`, {
                              action: "firewall_allow_public_port",
                              port: b.port,
                              protocol: b.protocol,
                            })
                          }
                        >
                          ×
                        </button>
                      )}
                    </span>
                  ))}
                </div>
              )}

              {canOperate && (
                <form onSubmit={handleManualBlock} style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                  <input
                    className="lg-input"
                    style={{ width: 110 }}
                    value={manualPort}
                    onChange={(e) => setManualPort(e.target.value)}
                    placeholder={text(language, "端口号", "Port")}
                  />
                  <select
                    className="lg-select"
                    value={manualProto}
                    onChange={(e) => setManualProto(e.target.value as "tcp" | "udp")}
                  >
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                  </select>
                  <button className="lg-btn sm primary" type="submit" disabled={Boolean(busyKey)}>
                    <ShieldAlert size={13} /> {text(language, "禁止公网", "Block Public")}
                  </button>
                  <button
                    className="lg-btn sm"
                    type="button"
                    disabled={Boolean(busyKey)}
                    onClick={() =>
                      void dispatchRemediation("清空全部托管端口拦截", {
                        action: "firewall_reset_port_guards",
                      })
                    }
                  >
                    <RotateCcw size={13} /> {text(language, "全部恢复放行", "Reset Rules")}
                  </button>
                </form>
              )}

              <div className="lg-notice" style={{ fontSize: 12 }}>
                {text(
                  language,
                  "使用独立托管链生效，始终放行回环与已建立连接，不破坏 Docker 或宿主机原有规则。",
                  "Uses an isolated chain preserving loopback, established flows, and Docker rules.",
                )}
              </div>
            </div>
          </div>

          {/* 4. File & Directory Permission Audit + One-Click Fix Card */}
          <div className="lg-card">
            <div className="lg-card-head">
              <h3 style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <FolderLock size={16} /> {text(language, "文件与目录权限巡检", "Permission Audit & Fix")}
              </h3>
              <span className={`lg-badge ${permIssues.length === 0 ? "pass" : "high"}`}>
                {permIssues.length === 0
                  ? text(language, `合规（已检 ${permAudit?.checked_count ?? 0} 项）`, `OK (${permAudit?.checked_count ?? 0})`)
                  : text(language, `${permIssues.length} 项权限异常`, `${permIssues.length} issues`)}
              </span>
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 10, fontSize: 13 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                  {text(
                    language,
                    "自动巡检系统账号/sudo/SSH/计划任务、临时目录粘滞位及 Web 敏感配置文件权限。",
                    "Audits system auth, SSH, cron, /tmp sticky bit, and sensitive web config permissions.",
                  )}
                </span>
                {canOperate && permIssues.length > 0 && (
                  <button
                    type="button"
                    className="lg-btn sm primary"
                    disabled={Boolean(busyKey)}
                    onClick={() =>
                      void dispatchRemediation("一键修复全部异常权限", {
                        action: "fix_all_improper_permissions",
                      })
                    }
                  >
                    <Wrench size={13} /> {text(language, `一键修复全部 (${permIssues.length})`, `Fix All (${permIssues.length})`)}
                  </button>
                )}
              </div>

              {permIssues.length === 0 ? (
                <div className="lg-notice success" style={{ fontSize: 12.5 }}>
                  {text(language, "当前受检系统文件、SSH 目录与敏感配置权限均正常。", "All audited paths have safe permissions.")}
                </div>
              ) : (
                <div style={{ display: "grid", gap: 6, maxHeight: 260, overflowY: "auto" }}>
                  {permIssues.map((it) => (
                    <div
                      key={it.path}
                      className="lg-evidence-item"
                      style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                          <SeverityBadge severity={it.severity} language={language} />
                          <strong className="mono" style={{ fontSize: 12 }}>{it.path}</strong>
                        </div>
                        <div style={{ fontSize: 11.5, color: "var(--lg-muted)", marginTop: 2 }}>
                          当前 <span className="mono">{it.current_mode}</span> → 建议 <span className="mono">{it.recommended_mode}</span> · {it.reason}
                        </div>
                      </div>
                      {canOperate && (
                        <button
                          type="button"
                          className="lg-btn sm primary"
                          disabled={Boolean(busyKey)}
                          onClick={() =>
                            void dispatchRemediation(`修复权限 ${it.path} -> ${it.recommended_mode}`, {
                              action: "fix_path_permission",
                              path: it.path,
                              mode: it.recommended_mode,
                            })
                          }
                        >
                          {text(language, `修复为 ${it.recommended_mode}`, `Set ${it.recommended_mode}`)}
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Live listening ports quick-toggle table */}
      {activeNode && uniqueListeners.length > 0 && (
        <div className="lg-card">
          <div className="lg-card-head">
            <h3>
              {text(
                language,
                `${activeNode.node_name} 当前监听端口（${uniqueListeners.length}）`,
                `Listening Ports on ${activeNode.node_name} (${uniqueListeners.length})`,
              )}
            </h3>
          </div>
          <div className="lg-card-body">
            <div className="lg-table-wrap">
              <table className="lg-table">
                <thead>
                  <tr>
                    <th className="lg-nowrap">{text(language, "端口 / 协议", "Port")}</th>
                    <th className="lg-nowrap">{text(language, "识别服务", "Service")}</th>
                    <th className="lg-nowrap">{text(language, "绑定地址", "Bind Addr")}</th>
                    <th>{text(language, "进程", "Process")}</th>
                    <th className="lg-nowrap">{text(language, "公网状态", "Public Status")}</th>
                    {canOperate && <th className="lg-nowrap">{text(language, "操作", "Action")}</th>}
                  </tr>
                </thead>
                <tbody>
                  {uniqueListeners.map((item) => {
                    const key = `${item.local_port}/${item.protocol}`;
                    const isProtected = protectedPorts.includes(item.local_port);
                    const isLoopback =
                      item.local_addr === "127.0.0.1" ||
                      item.local_addr === "::1" ||
                      item.scope === "loopback";
                    const isBlocked = blockedSet.has(key);
                    const known = lookupKnownPort(item.local_port);
                    const svcText =
                      (language === "en" ? known?.labelEn : known?.labelZh) ||
                      item.known_service ||
                      item.service_hint ||
                      "";
                    return (
                      <tr key={key}>
                        <td className="mono lg-nowrap"><strong>{key}</strong></td>
                        <td className="lg-nowrap">
                          {known?.portClass === "standard_public" ? (
                            <span className="lg-badge info" title={text(language, "标准对外业务端口，AI 不会自动封禁", "Standard public service protected from AI auto-block")}>
                              {svcText}
                            </span>
                          ) : known?.portClass === "high_risk_internal" || item.service_hint ? (
                            <span className="lg-badge high">{svcText}</span>
                          ) : svcText ? (
                            <span className="lg-badge unknown">{svcText}</span>
                          ) : (
                            <span style={{ fontSize: 12, color: "var(--lg-muted)" }}>-</span>
                          )}
                        </td>
                        <td className="mono lg-nowrap">{item.local_addr}</td>
                        <td className="mono">{item.process_name || "-"}</td>
                        <td className="lg-nowrap">
                          {isProtected ? (
                            <span className="lg-badge pass">{text(language, "防失联锁定", "Protected")}</span>
                          ) : isLoopback ? (
                            <span className="lg-badge unknown">{text(language, "仅本机回环", "Loopback Only")}</span>
                          ) : isBlocked ? (
                            <span className="lg-badge high">{text(language, "已禁公网", "Public Blocked")}</span>
                          ) : known?.portClass === "standard_public" ? (
                            <span className="lg-badge pass">{text(language, "标准业务放行", "Standard Open")}</span>
                          ) : (
                            <span className="lg-badge warn">{text(language, "公网/网卡放行", "Open")}</span>
                          )}
                        </td>
                        {canOperate && (
                          <td className="lg-nowrap">
                            {isProtected || isLoopback ? (
                              <span style={{ fontSize: 12, color: "var(--lg-muted)" }}>-</span>
                            ) : isBlocked ? (
                              <button
                                type="button"
                                className="lg-btn sm"
                                disabled={Boolean(busyKey)}
                                onClick={() =>
                                  void dispatchRemediation(`恢复放行 ${key}`, {
                                    action: "firewall_allow_public_port",
                                    port: item.local_port,
                                    protocol: item.protocol,
                                  })
                                }
                              >
                                {text(language, "恢复放行", "Allow")}
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="lg-btn sm danger"
                                disabled={Boolean(busyKey)}
                                onClick={() => {
                                  if (!confirmPublicPortBlock(item.local_port, item.protocol)) return;
                                  void dispatchRemediation(`禁止公网 ${key}`, {
                                    action: "firewall_block_public_port",
                                    port: item.local_port,
                                    protocol: item.protocol,
                                  });
                                }}
                              >
                                {text(language, "禁止公网", "Block Public")}
                              </button>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
