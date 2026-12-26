"use client";

import {
  AlertTriangle,
  Check,
  Copy,
  FolderLock,
  KeyRound,
  LifeBuoy,
  Lock,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  Trash2,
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
  requestZeroGateApprovalV2,
  rescueAddSshKeyV2,
  rescueRevokeSshV2,
  rescueTempSshPasswordV2,
  waitZeroGateApprovalV2,
} from "@/lib/api";
import { lookupKnownPort } from "@/lib/knownPorts";
import type {
  AuthUser,
  Language,
  V2LiveNetworkItem,
  V2NodeRow,
} from "@/types";

interface PendingAction {
  label: string;
  riskLevel?: "high" | "critical";
  actionDetail?: string;
  run: () => Promise<void>;
}

interface OneTimePasswordReceipt {
  nodeId: string;
  nodeName: string;
  username: string;
  ttlMinutes: number;
  password: string;
  detail: string;
}

function formatShortTime(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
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

  const [pendingAction, setPendingAction] = useState<PendingAction | null>(null);
  const [reauthPassword, setReauthPassword] = useState("");
  const [reauthMfa, setReauthMfa] = useState("");
  const [reauthBusy, setReauthBusy] = useState(false);
  const [zgChallenge, setZgChallenge] = useState<{ code: string; url: string } | null>(null);

  // Emergency SSH Rescue state (Admin-only, ZeroGate/MFA reauth-gated)
  const [rescueKeyUser, setRescueKeyUser] = useState("root");
  const [rescuePublicKey, setRescuePublicKey] = useState("");
  const [rescueKeyTtl, setRescueKeyTtl] = useState<number>(120);
  const [rescueDisableCloudInit, setRescueDisableCloudInit] = useState(true);
  const [rescuePwdUser, setRescuePwdUser] = useState("root");
  const [rescuePwdTtl, setRescuePwdTtl] = useState<number>(15);
  const [oneTimeReceipt, setOneTimeReceipt] = useState<OneTimePasswordReceipt | null>(null);
  const [copiedPwd, setCopiedPwd] = useState(false);

  const isAdmin = currentUser?.role === "admin";
  const canOperate = isAdmin || currentUser?.can_block;

  useEffect(() => {
    if (selectedNodeId) setActiveNodeId(selectedNodeId);
  }, [selectedNodeId]);

  // Clear any pending high-risk approval modal when switching target servers
  // so an approval can never accidentally execute against the previous host.
  useEffect(() => {
    setPendingAction(null);
    setZgChallenge(null);
    setError("");
    setNotice("");
  }, [activeNodeId]);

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

  function handleActionError(
    err: unknown,
    retry: PendingAction,
  ) {
    if (err instanceof PanelApiError && err.code === "reauth_required") {
      setPendingAction(retry);
    } else if (err instanceof PanelApiError && err.code === "totp_required") {
      setError(
        text(
          language,
          "执行高危操作需要先开启管理员 TOTP 双因素认证或配置 ZeroGate 手机审批，请前往「系统设置」配置。",
          "Enable Admin TOTP MFA or ZeroGate mobile approval under Settings to execute high-risk actions.",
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
  }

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
      setPendingAction(null);
      setNotice(
        text(
          language,
          `已下发「${label}」签名指令（${String(res.command?.id || "").slice(0, 8)}…），节点将在下个心跳执行并回报最新状态。`,
          `Queued signed command "${label}" (${String(res.command?.id || "").slice(0, 8)}…).`,
        ),
      );
      setTimeout(() => void load(), 3000);
    } catch (err) {
      handleActionError(err, {
        label,
        riskLevel: "high",
        actionDetail: `目标节点：${activeNode.node_name}\n动作：${label}`,
        run: () => dispatchRemediation(label, args),
      });
    } finally {
      setBusyKey("");
    }
  }

  async function runRescueAddKey(skipValidate = false) {
    if (!activeNode) return;
    const pub = rescuePublicKey.trim();
    const uname = rescueKeyUser.trim() || "root";
    if (!skipValidate && !pub) {
      setError(text(language, "请先粘贴一行有效的 OpenSSH 公钥（例如 ssh-ed25519 AAAA...）。", "Paste a valid single-line OpenSSH public key."));
      return;
    }
    const label = `向 ${activeNode.node_name} (${uname}) 补发应急 SSH 公钥`;
    setBusyKey("rescue_add_key");
    setError("");
    setNotice("");
    try {
      const res = await rescueAddSshKeyV2(activeNode.node_id, {
        public_key: pub,
        username: uname,
        ttl_minutes: rescueKeyTtl,
        disable_cloud_init_overwrite: rescueDisableCloudInit,
      });
      setPendingAction(null);
      if (res.ok) {
        setRescuePublicKey("");
        setNotice(
          `${res.detail || text(language, "已写入应急救援公钥", "Rescue SSH key injected")}（指纹：${res.fingerprint}）`,
        );
        setTimeout(() => void load(), 2500);
      } else {
        setError(res.detail || text(language, "应急公钥写入失败", "Failed to add rescue key"));
      }
    } catch (err) {
      handleActionError(err, {
        label,
        riskLevel: "critical",
        actionDetail: `目标节点：${activeNode.node_name}\n目标账号：${uname}\n有效期：${rescueKeyTtl === 0 ? "永久保留" : `${rescueKeyTtl} 分钟`}\n同时禁用开机覆写：${rescueDisableCloudInit ? "是" : "否"}`,
        run: () => runRescueAddKey(true),
      });
    } finally {
      setBusyKey("");
    }
  }

  async function runRescueTempPassword(skipConfirm = false) {
    if (!activeNode) return;
    const uname = rescuePwdUser.trim() || "root";
    if (
      !skipConfirm &&
      typeof window !== "undefined" &&
      !window.confirm(
        text(
          language,
          `⚠️ 确定为 ${activeNode.node_name} 的 ${uname} 账号开启 ${rescuePwdTtl} 分钟限时应急 SSH 密码登录？\n\n系统将随机生成一次性强密码并仅在屏幕显示一次，到期后 Agent 自动恢复原 SSH 策略并锁定该密码。`,
          `Enable a ${rescuePwdTtl}-minute one-time emergency SSH password for ${uname} on ${activeNode.node_name}?`,
        ),
      )
    ) {
      return;
    }
    const label = `为 ${activeNode.node_name} (${uname}) 开启 ${rescuePwdTtl} 分钟应急密码`;
    setBusyKey("rescue_temp_password");
    setError("");
    setNotice("");
    try {
      const res = await rescueTempSshPasswordV2(activeNode.node_id, {
        username: uname,
        ttl_minutes: rescuePwdTtl,
      });
      setPendingAction(null);
      if (res.ok && res.one_time_password) {
        setCopiedPwd(false);
        setOneTimeReceipt({
          nodeId: activeNode.node_id,
          nodeName: activeNode.node_name,
          username: res.username || uname,
          ttlMinutes: res.ttl_minutes || rescuePwdTtl,
          password: res.one_time_password,
          detail: res.detail,
        });
        setNotice(res.detail);
        setTimeout(() => void load(), 2500);
      } else {
        setError(res.detail || text(language, "开启应急密码通道失败", "Failed to enable emergency password"));
      }
    } catch (err) {
      handleActionError(err, {
        label,
        riskLevel: "critical",
        actionDetail: `目标节点：${activeNode.node_name}\n目标账号：${uname}\n限时：${rescuePwdTtl} 分钟（到期自动恢复原 SSH 策略并锁定密码）`,
        run: () => runRescueTempPassword(true),
      });
    } finally {
      setBusyKey("");
    }
  }

  async function runRescueRevoke(
    mode: "temp_password" | "keys" | "disable_cloud_init",
    opts?: { username?: string; rescue_id?: string; label?: string },
  ) {
    if (!activeNode) return;
    const label =
      opts?.label ||
      (mode === "temp_password"
        ? `关闭 ${activeNode.node_name} 应急密码通道`
        : mode === "disable_cloud_init"
          ? `禁用 ${activeNode.node_name} 开机覆写公钥服务`
          : `撤销 ${activeNode.node_name} 救援公钥`);
    setBusyKey(`rescue_revoke_${mode}_${opts?.rescue_id || ""}`);
    setError("");
    setNotice("");
    try {
      const res = await rescueRevokeSshV2(activeNode.node_id, {
        mode,
        username: opts?.username,
        rescue_id: opts?.rescue_id,
      });
      setPendingAction(null);
      if (res.ok) {
        if (mode === "temp_password" && oneTimeReceipt?.nodeId === activeNode.node_id) {
          setOneTimeReceipt(null);
        }
        setNotice(res.detail);
        setTimeout(() => void load(), 2500);
      } else {
        setError(res.detail || text(language, "操作执行失败", "Action failed"));
      }
    } catch (err) {
      handleActionError(err, {
        label,
        riskLevel: "high",
        actionDetail: `目标节点：${activeNode.node_name}\n动作：${label}`,
        run: () => runRescueRevoke(mode, opts),
      });
    } finally {
      setBusyKey("");
    }
  }

  async function submitReauth(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingAction) return;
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
      const next = pendingAction;
      setPendingAction(null);
      await next.run();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setReauthBusy(false);
    }
  }

  async function submitZeroGateApproval() {
    if (!pendingAction) return;
    setReauthBusy(true);
    setError("");
    setZgChallenge(null);
    try {
      const ticket = await requestZeroGateApprovalV2({
        action_title: pendingAction.label,
        action_detail: pendingAction.actionDetail || pendingAction.label,
        risk_level: pendingAction.riskLevel || "critical",
        target_resource: activeNode?.node_name || activeNodeId,
        ttl_seconds: 180,
      });
      setZgChallenge({
        code: ticket.challenge_code || "",
        url: ticket.approve_page_url || "",
      });
      for (let i = 0; i < 6; i++) {
        const res = await waitZeroGateApprovalV2(ticket.ticket_id, {
          timeout: 20,
          action_title: pendingAction.label,
        });
        if (res.status === "approved") {
          setZgChallenge(null);
          await onRefreshUser?.();
          const next = pendingAction;
          setPendingAction(null);
          await next.run();
          return;
        }
        if (res.status !== "pending") {
          setZgChallenge(null);
          setError(
            text(
              language,
              `ZeroGate 手机审批未通过：${res.status}`,
              `ZeroGate approval ended: ${res.status}`,
            ),
          );
          return;
        }
      }
      setZgChallenge(null);
      setError(
        text(
          language,
          "ZeroGate 手机审批超时，请重试。",
          "ZeroGate mobile approval timed out.",
        ),
      );
    } catch (err) {
      setZgChallenge(null);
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
  const cloudInitOverwrites = ssh?.cloud_init_overwrite_services || [];
  const rescueActiveKeys = ssh?.rescue?.active_keys || [];
  const rescueTempPwd = ssh?.rescue?.temp_password || null;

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

      {error && <div className="lg-notice danger">{error}</div>}
      {notice && <div className="lg-notice success">{notice}</div>}

      {pendingAction && (
        <div
          className="lg-card"
          style={{ borderColor: "var(--lg-accent, #2563eb)", boxShadow: "0 4px 18px rgba(37, 99, 235, 0.12)" }}
        >
          <div className="lg-card-head">
            <h3 style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <ShieldAlert size={16} />
              {text(language, `高危安全确认：${pendingAction.label}`, `Security Approval: ${pendingAction.label}`)}
            </h3>
            <button
              className="lg-btn sm"
              type="button"
              disabled={reauthBusy}
              onClick={() => {
                setPendingAction(null);
                setZgChallenge(null);
              }}
            >
              {text(language, "取消", "Cancel")}
            </button>
          </div>
          <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
            <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
              <button
                className="lg-btn primary"
                type="button"
                disabled={reauthBusy}
                onClick={() => void submitZeroGateApproval()}
              >
                <Smartphone size={14} />
                {reauthBusy && zgChallenge
                  ? text(language, "等待手机 Passkey 确认…", "Waiting for Passkey…")
                  : text(language, "使用 ZeroGate 手机 Passkey 审批（推荐）", "Approve with ZeroGate Passkey")}
              </button>
              <span style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                {text(language, "或使用下方本地管理员密码 / TOTP 二次确认", "Or confirm with local password / TOTP below")}
              </span>
            </div>

            {zgChallenge && (
              <div className="lg-notice warn" style={{ fontSize: 12.5, display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
                <span>
                  {text(language, "请在手机 ZeroGate 核对验证码并批准：", "Verify challenge on ZeroGate mobile:")}{" "}
                  <strong className="mono" style={{ fontSize: 15, letterSpacing: 1 }}>{zgChallenge.code}</strong>
                </span>
                {zgChallenge.url && (
                  <a
                    href={zgChallenge.url}
                    target="_blank"
                    rel="noreferrer"
                    className="lg-btn sm primary"
                  >
                    {text(language, "打开 ZeroGate 审批页", "Open Approval Page")}
                  </a>
                )}
              </div>
            )}

            <form
              onSubmit={submitReauth}
              style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}
            >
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
                placeholder={text(language, "6 位 TOTP 验证码（如已绑定）", "6-digit TOTP code")}
              />
              <button className="lg-btn sm" type="submit" disabled={reauthBusy}>
                {reauthBusy ? text(language, "验证中…", "Verifying…") : text(language, "口令验证并执行", "Verify & Run")}
              </button>
            </form>
          </div>
        </div>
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

              {cloudInitOverwrites.length > 0 && (
                <div
                  className="lg-notice danger"
                  style={{ display: "grid", gap: 6, fontSize: 12 }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
                    <AlertTriangle size={14} />
                    {text(
                      language,
                      "检测到云厂商开机覆写 SSH 公钥服务（SCA-025）：机器重启后可能冲掉您手动添加的公钥导致失联！",
                      "Cloud-init boot-time authorized_keys overwrite unit detected (SCA-025)!",
                    )}
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center", justifyContent: "space-between" }}>
                    <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                      {cloudInitOverwrites.map((svc) => (
                        <span key={svc} className="lg-badge high mono">{svc}</span>
                      ))}
                    </div>
                    {isAdmin && (
                      <button
                        type="button"
                        className="lg-btn sm primary"
                        disabled={Boolean(busyKey)}
                        onClick={() =>
                          void runRescueRevoke("disable_cloud_init", {
                            label: `禁用 ${activeNode.node_name} 开机覆写公钥服务`,
                          })
                        }
                      >
                        {text(language, "一键禁用开机覆写服务", "Disable Overwrite Service")}
                      </button>
                    )}
                  </div>
                </div>
              )}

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

      {/* Emergency SSH Rescue Card (Admin-only, ZeroGate/MFA reauth-gated, hard-vetoed for AI) */}
      {activeNode && isAdmin && (
        <div className="lg-card">
          <div className="lg-card-head">
            <h3 style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <LifeBuoy size={16} />
              {text(language, "应急 SSH 救援（失联兜底 · ZeroGate 强审批）", "Emergency SSH Rescue (ZeroGate Gated)")}
            </h3>
            <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
              {rescueTempPwd ? (
                <span className="lg-badge high">
                  {text(language, "限时应急密码生效中", "Temp Password Active")}
                </span>
              ) : rescueActiveKeys.length > 0 ? (
                <span className="lg-badge warn">
                  {text(language, `含 ${rescueActiveKeys.length} 把救援公钥`, `${rescueActiveKeys.length} Rescue Key(s)`)}
                </span>
              ) : (
                <span className="lg-badge pass">
                  {text(language, "常态静默（无激活通道）", "Standby")}
                </span>
              )}
              <span className="lg-badge unknown" style={{ fontSize: 11 }}>
                {text(language, "仅 Admin · AI 严禁调用", "Admin Only · AI Vetoed")}
              </span>
            </div>
          </div>

          <div className="lg-card-body" style={{ display: "grid", gap: 12, fontSize: 13 }}>
            {/* One-time Password Display Banner (only shown once in memory after generation) */}
            {oneTimeReceipt && oneTimeReceipt.nodeId === activeNode.node_id && (
              <div
                className="lg-notice danger"
                style={{ display: "grid", gap: 8, padding: "12px 14px", borderWidth: 2 }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <strong style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <KeyRound size={15} />
                    {text(
                      language,
                      `一次性应急 SSH 密码（仅此一次展示，离开页面无法再查看 · ${oneTimeReceipt.ttlMinutes} 分钟有效）`,
                      `One-Time Emergency SSH Password (Shown ONCE · ${oneTimeReceipt.ttlMinutes} min TTL)`,
                    )}
                  </strong>
                  <button
                    type="button"
                    className="lg-btn sm"
                    onClick={() => setOneTimeReceipt(null)}
                  >
                    {text(language, "清除屏幕明文", "Clear from Screen")}
                  </button>
                </div>

                <div
                  style={{
                    display: "flex",
                    gap: 10,
                    alignItems: "center",
                    flexWrap: "wrap",
                    background: "rgba(0,0,0,0.06)",
                    padding: "8px 12px",
                    borderRadius: 8,
                  }}
                >
                  <span style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                    {text(language, "账号：", "User:")} <strong className="mono">{oneTimeReceipt.username}</strong>
                  </span>
                  <code
                    className="mono"
                    style={{ fontSize: 16, fontWeight: 700, letterSpacing: 1, userSelect: "all" }}
                  >
                    {oneTimeReceipt.password}
                  </code>
                  <button
                    type="button"
                    className="lg-btn sm primary"
                    onClick={() => {
                      void navigator.clipboard?.writeText(oneTimeReceipt.password);
                      setCopiedPwd(true);
                      setTimeout(() => setCopiedPwd(false), 2000);
                    }}
                  >
                    {copiedPwd ? <Check size={13} /> : <Copy size={13} />}
                    {copiedPwd ? text(language, "已复制", "Copied") : text(language, "复制密码", "Copy Password")}
                  </button>
                  <button
                    type="button"
                    className="lg-btn sm danger"
                    disabled={Boolean(busyKey)}
                    onClick={() => void runRescueRevoke("temp_password")}
                  >
                    <Lock size={13} />
                    {text(language, "我已登进去，立即关闭并锁死密码", "Close & Lock Password Now")}
                  </button>
                </div>
                <div style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                  {text(
                    language,
                    "安全保证：面板数据库、审计日志和网络传输绝不保存明文（仅签名下发 $6$ SHA-512 密文哈希）；到期后节点 Agent 自动恢复原 SSH 策略并锁定一次性密码。",
                    "Plaintext is never persisted in DB/logs/wire. Agent auto-reverts SSH config and locks the password upon expiry.",
                  )}
                </div>
              </div>
            )}

            {/* Active Rescue State Strip */}
            {(rescueTempPwd || rescueActiveKeys.length > 0) && (
              <div style={{ display: "grid", gap: 8 }}>
                {rescueTempPwd && (
                  <div
                    className="lg-notice warn"
                    style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap", fontSize: 12.5 }}
                  >
                    <span>
                      <strong>{text(language, "限时应急密码通道已开启：", "Active Temp SSH Password:")}</strong>{" "}
                      用户 <span className="mono">{rescueTempPwd.username}</span> · 到期自动恢复：
                      <span className="mono">{formatShortTime(rescueTempPwd.expires_at)}</span>
                    </span>
                    <button
                      type="button"
                      className="lg-btn sm danger"
                      disabled={Boolean(busyKey)}
                      onClick={() => void runRescueRevoke("temp_password")}
                    >
                      <Lock size={13} /> {text(language, "立即关闭并恢复原策略", "Revoke Now")}
                    </button>
                  </div>
                )}

                {rescueActiveKeys.length > 0 && (
                  <div style={{ display: "grid", gap: 6 }}>
                    <strong style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                      {text(language, "当前由 LiteGuard 托管的应急救援公钥：", "Active LiteGuard-Managed Rescue Keys:")}
                    </strong>
                    {rescueActiveKeys.map((rk) => (
                      <div
                        key={rk.id}
                        className="lg-evidence-item"
                        style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}
                      >
                        <div style={{ fontSize: 12 }}>
                          <span className="lg-badge info mono">{rk.username}</span>{" "}
                          <span className="mono" style={{ fontWeight: 600 }}>{rk.fingerprint}</span>{" "}
                          <span style={{ color: "var(--lg-muted)" }}>
                            · {rk.expires_at
                              ? text(language, `到期自动撤销：${formatShortTime(rk.expires_at)}`, `Expires: ${formatShortTime(rk.expires_at)}`)
                              : text(language, "永久保留", "Permanent")}
                          </span>
                        </div>
                        <button
                          type="button"
                          className="lg-btn sm"
                          disabled={Boolean(busyKey)}
                          onClick={() =>
                            void runRescueRevoke("keys", {
                              username: rk.username,
                              rescue_id: rk.id,
                              label: `撤销 ${activeNode.node_name} 救援公钥 (${rk.username})`,
                            })
                          }
                        >
                          <Trash2 size={12} /> {text(language, "撤销公钥", "Revoke Key")}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Two-column rescue actions */}
            <div style={{ display: "grid", gap: 14, gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))" }}>
              {/* Option 1: Add Emergency Public Key */}
              <div className="lg-evidence-item" style={{ display: "grid", gap: 8, padding: 12, alignContent: "start" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                  <strong style={{ fontSize: 13 }}>
                    {text(language, "方式 1：应急补发 SSH 公钥（推荐首选）", "Option 1: Inject Emergency SSH Public Key")}
                  </strong>
                  <span className="lg-badge pass">{text(language, "免开密码", "Key-Only")}</span>
                </div>
                <p style={{ margin: 0, fontSize: 12, color: "var(--lg-muted)", lineHeight: 1.5 }}>
                  {text(
                    language,
                    "本地证书丢了、换了新电脑或被云厂商重启冲掉 authorized_keys 时，直接通过签名心跳通道安全追加您的新公钥，不降低 SSH 安全等级。",
                    "Append a new OpenSSH public key directly over the signed Agent channel without enabling password login.",
                  )}
                </p>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input
                    className="lg-input mono"
                    style={{ width: 120 }}
                    value={rescueKeyUser}
                    onChange={(e) => setRescueKeyUser(e.target.value)}
                    placeholder="root"
                    title={text(language, "目标系统用户名", "Target POSIX username")}
                  />
                  <select
                    className="lg-select"
                    value={rescueKeyTtl}
                    onChange={(e) => setRescueKeyTtl(Number(e.target.value))}
                  >
                    <option value={120}>{text(language, "临时 2 小时（到期自动撤销）", "2 Hours (Auto-expire)")}</option>
                    <option value={1440}>{text(language, "临时 24 小时（到期自动撤销）", "24 Hours (Auto-expire)")}</option>
                    <option value={0}>{text(language, "永久保留（作为日常新公钥）", "Permanent")}</option>
                  </select>
                </div>
                <textarea
                  className="lg-input mono"
                  rows={2}
                  style={{ width: "100%", fontSize: 11.5, resize: "vertical" }}
                  value={rescuePublicKey}
                  onChange={(e) => setRescuePublicKey(e.target.value)}
                  placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... your-name@device"
                />
                <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={rescueDisableCloudInit}
                    onChange={(e) => setRescueDisableCloudInit(e.target.checked)}
                  />
                  {text(
                    language,
                    "同时禁用 cloud-init 开机覆写公钥服务（防止下次重启再次丢失）",
                    "Also disable cloud-init boot-time authorized_keys overwrite service",
                  )}
                </label>
                <div>
                  <button
                    type="button"
                    className="lg-btn sm primary"
                    disabled={Boolean(busyKey) || !activeNode.remote_control_enabled}
                    onClick={() => void runRescueAddKey(false)}
                  >
                    <KeyRound size={13} />
                    {busyKey === "rescue_add_key"
                      ? text(language, "下发执行中…", "Executing…")
                      : text(language, "写入应急救援公钥", "Inject Rescue Key")}
                  </button>
                </div>
              </div>

              {/* Option 2: 15-Minute One-Time Temporary SSH Password */}
              <div className="lg-evidence-item" style={{ display: "grid", gap: 8, padding: 12, alignContent: "start" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                  <strong style={{ fontSize: 13 }}>
                    {text(language, "方式 2：限时一次性应急 SSH 密码", "Option 2: Time-Limited Emergency Password")}
                  </strong>
                  <span className="lg-badge warn">{text(language, "到期自动回收", "Auto-Revert")}</span>
                </div>
                <p style={{ margin: 0, fontSize: 12, color: "var(--lg-muted)", lineHeight: 1.5 }}>
                  {text(
                    language,
                    "手边没有密钥或无法使用云厂商 VNC 时，临时开启极短时效密码登录。系统在内存中随机生成 20 位高强度密码，仅签名传输 $6$ 密文哈希，超时后 Agent 自动恢复原 SSH 策略并锁死该密码。",
                    "Temporarily opens password SSH with a 20-char one-time password (only $6$ hash transmitted). Auto-reverts and locks when TTL expires.",
                  )}
                </p>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input
                    className="lg-input mono"
                    style={{ width: 120 }}
                    value={rescuePwdUser}
                    onChange={(e) => setRescuePwdUser(e.target.value)}
                    placeholder="root"
                    title={text(language, "目标系统用户名", "Target POSIX username")}
                  />
                  <select
                    className="lg-select"
                    value={rescuePwdTtl}
                    onChange={(e) => setRescuePwdTtl(Number(e.target.value))}
                  >
                    <option value={15}>{text(language, "15 分钟（推荐）", "15 Minutes (Recommended)")}</option>
                    <option value={30}>{text(language, "30 分钟", "30 Minutes")}</option>
                    <option value={60}>{text(language, "60 分钟（最长）", "60 Minutes (Max)")}</option>
                  </select>
                </div>
                <div style={{ fontSize: 11.5, color: "var(--lg-muted)" }}>
                  • {text(language, "需经 ZeroGate 手机审批或管理员二次认证放行", "Requires ZeroGate Passkey or Admin MFA re-auth")}<br />
                  • {text(language, "明文仅在本次响应展示一次，数据库与日志零留存", "Plaintext shown once, never stored in DB or audit logs")}<br />
                  • {text(language, "即使中途重启，Agent 启动时也会立即检查并回收过期密码", "Agent enforces expiry even across reboots")}
                </div>
                <div>
                  <button
                    type="button"
                    className="lg-btn sm danger"
                    disabled={Boolean(busyKey) || !activeNode.remote_control_enabled}
                    onClick={() => void runRescueTempPassword(false)}
                  >
                    <Unlock size={13} />
                    {busyKey === "rescue_temp_password"
                      ? text(language, "生成并下发中…", "Activating…")
                      : text(language, "生成一次性密码并临时开启 SSH 登录", "Generate One-Time Emergency Password")}
                  </button>
                </div>
              </div>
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
