"use client";

import {
  Check,
  Copy,
  Download,
  FileText,
  Globe,
  Lock,
  Printer,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Wrench,
  X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { CheckStatusBadge, copyTextToClipboard, SeverityBadge, StatePanel, text } from "@/components/ConsoleCommon";
import {
  PanelApiError,
  enrichNetworkGeoV2,
  executeAiActionV2,
  fetchNetworkInventoryV2,
  fetchReportSummaryV2,
  lookupIntelIpV2,
  reauthSession,
  reportExportUrlV2,
  syncNetworkGeoMmdbV2,
} from "@/lib/api";
import { formatTime } from "@/lib/format";
import { lookupKnownPort } from "@/lib/knownPorts";
import type {
  AuthUser,
  Language,
  V2AiRecommendedAction,
  V2IntelLookup,
  V2LiveNetworkItem,
  V2NetworkInventoryResponse,
  V2PostureReportSummary,
} from "@/types";

export function RecommendedActionsCard({
  language,
  actions,
  currentUser,
  analysisId,
  defaultNodeId,
  title,
  onExecuted,
  onRefreshUser,
}: {
  language: Language;
  actions: V2AiRecommendedAction[];
  currentUser?: AuthUser | null;
  analysisId?: string;
  defaultNodeId?: string;
  title?: string;
  onExecuted?: () => Promise<void> | void;
  onRefreshUser?: () => Promise<void> | void;
}) {
  const [busyKey, setBusyKey] = useState("");
  const [okMsg, setOkMsg] = useState("");
  const [errMsg, setErrMsg] = useState("");
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const [pendingAction, setPendingAction] = useState<{ action: V2AiRecommendedAction; idx: number } | null>(null);
  const [reauthPassword, setReauthPassword] = useState("");
  const [reauthMfa, setReauthMfa] = useState("");
  const [reauthBusy, setReauthBusy] = useState(false);

  if (!actions || !actions.length) {
    return null;
  }

  const canExecuteRemote = !currentUser || currentUser.role === "admin" || currentUser.can_block;

  async function runAction(action: V2AiRecommendedAction, idx: number) {
    const nodeId = (action.node_id || defaultNodeId || "").trim();
    if (!action.command_type) {
      return;
    }
    if (!nodeId) {
      setErrMsg(text(language, "请先在顶部或下拉框选定具体服务器节点，再执行远控动作。", "Select a target server node first."));
      return;
    }
    setBusyKey(`${idx}`);
    setOkMsg("");
    setErrMsg("");
    try {
      const res = await executeAiActionV2({
        analysis_id: analysisId,
        node_id: nodeId,
        command_type: action.command_type,
        args: action.args || {},
      });
      setPendingAction(null);
      setOkMsg(
        text(
          language,
          `已下发签名指令 (${String(res.command?.id || "").slice(0, 8)}…)，节点将在下一个心跳周期自动执行并上报回执（受防失联底线保护）。`,
          `Signed command queued (${String(res.command?.id || "").slice(0, 8)}…). Node will execute on next sync.`,
        ),
      );
      await onExecuted?.();
    } catch (err) {
      if (err instanceof PanelApiError && err.code === "reauth_required") {
        setPendingAction({ action, idx });
        setErrMsg("");
      } else if (err instanceof PanelApiError && err.code === "totp_required") {
        setErrMsg(
          text(
            language,
            "当前账户尚未绑定 TOTP 双因素认证，浏览器直发远控已被安全拒绝。您可点击「系统设置」开启 TOTP，或直接复制右侧本机安全命令到服务器终端执行。",
            "TOTP MFA is required before remote dispatch. Enable TOTP in Settings or run the fallback CLI command locally.",
          ),
        );
      } else if (err instanceof PanelApiError && err.code === "remote_control_disabled") {
        setErrMsg(
          text(
            language,
            "目标节点处于默认「仅监控」模式。请复制右侧本机命令直接在服务器终端执行，或在节点上开启 vps-sentinel control enable。",
            "Remote control is disabled on this node. Run the local CLI command on the host instead.",
          ),
        );
      } else {
        setErrMsg(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusyKey("");
    }
  }

  async function submitReauth(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingAction) return;
    setReauthBusy(true);
    setErrMsg("");
    try {
      await reauthSession({
        current_password: reauthPassword,
        mfa_code: reauthMfa.trim() || undefined,
      });
      setReauthPassword("");
      setReauthMfa("");
      await onRefreshUser?.();
      await runAction(pendingAction.action, pendingAction.idx);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setReauthBusy(false);
    }
  }

  return (
    <div style={{ display: "grid", gap: 10 }}>
      {title && <strong style={{ fontSize: 13 }}>{title}</strong>}
      {okMsg && <div className="lg-notice success">{okMsg}</div>}
      {errMsg && <div className="lg-notice danger">{errMsg}</div>}

      {pendingAction && (
        <form className="lg-card" onSubmit={submitReauth} style={{ borderColor: "var(--lg-warning)" }}>
          <div className="lg-card-head">
            <h3>
              <Lock size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              {text(language, "高危修复/包围二次身份确认（5 分钟内免重输）", "5-Min Security Re-authentication")}
            </h3>
          </div>
          <div className="lg-card-body" style={{ display: "grid", gap: 8 }}>
            <div className="lg-filter-bar">
              <input
                className="lg-input"
                type="password"
                autoComplete="current-password"
                value={reauthPassword}
                onChange={(e) => setReauthPassword(e.target.value)}
                placeholder={text(language, "当前登录密码", "Current password")}
                required
              />
              <input
                className="lg-input mono"
                value={reauthMfa}
                onChange={(e) => setReauthMfa(e.target.value)}
                placeholder={text(language, "TOTP 6位动态码（如已开启）", "TOTP 6-digit code")}
              />
              <button className="lg-btn primary sm" type="submit" disabled={reauthBusy}>
                {text(language, "确认并立即执行", "Verify & Execute")}
              </button>
              <button className="lg-btn sm" type="button" onClick={() => setPendingAction(null)}>
                {text(language, "取消", "Cancel")}
              </button>
            </div>
          </div>
        </form>
      )}

      <div style={{ display: "grid", gap: 8 }}>
        {actions.map((act, idx) => {
          const pri = (act.priority || "P1").toUpperCase();
          const hasRemoteCmd = Boolean(act.command_type && (act.node_id || defaultNodeId));
          return (
            <div
              className="lg-evidence-item"
              key={`${act.command_type}-${idx}`}
              style={{
                display: "grid",
                gap: 6,
                fontFamily: "inherit",
                borderLeft: `3px solid ${pri === "P0" ? "#dc2626" : "#d97706"}`,
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <span className={`lg-badge ${pri === "P0" ? "critical" : "medium"}`}>{pri}</span>
                  {act.risk_tier && (
                    <span
                      className={`lg-badge ${
                        act.risk_tier === "低风险"
                          ? "low"
                          : act.risk_tier === "需复核"
                            ? "high"
                            : "info"
                      }`}
                    >
                      {act.risk_tier}
                    </span>
                  )}
                  <strong>{act.title}</strong>
                </div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {hasRemoteCmd && canExecuteRemote && (
                    <button
                      type="button"
                      className={`lg-btn sm ${act.command_type === "contain_ip" ? "danger" : "primary"}`}
                      disabled={busyKey === `${idx}`}
                      onClick={() => void runAction(act, idx)}
                    >
                      {act.command_type === "contain_ip" ? <ShieldBan size={13} /> : <Wrench size={13} />}
                      {busyKey === `${idx}`
                        ? text(language, "下发中...", "Dispatching...")
                        : text(language, "一键安全执行", "Execute Safely")}
                    </button>
                  )}
                  {act.cli_fallback && (
                    <button
                      type="button"
                      className="lg-btn sm"
                      onClick={async () => {
                        if (await copyTextToClipboard(act.cli_fallback || "")) {
                          setCopiedIdx(idx);
                          setTimeout(() => setCopiedIdx(null), 1800);
                        }
                      }}
                    >
                      {copiedIdx === idx ? <Check size={13} /> : <Copy size={13} />}
                      {copiedIdx === idx
                        ? text(language, "已复制命令", "Copied")
                        : text(language, "复制本机命令", "Copy CLI")}
                    </button>
                  )}
                </div>
              </div>
              {act.reason && <div style={{ fontSize: 12.5, color: "var(--lg-muted)" }}>{act.reason}</div>}
              {act.rollback_hint && (
                <div style={{ fontSize: 11.5, color: "var(--lg-muted)" }}>
                  <ShieldCheck size={12} style={{ verticalAlign: "middle", marginRight: 4 }} />
                  {text(language, "回滚保障：", "Rollback: ")}
                  {act.rollback_hint}
                </div>
              )}
              {act.cli_fallback && (
                <code className="mono" style={{ fontSize: 11.5, padding: "4px 6px", background: "var(--lg-surface)", borderRadius: 4, wordBreak: "break-all" }}>
                  {act.cli_fallback}
                </code>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function LiveNetworkPanel({
  language,
  selectedNodeId,
  refreshTick = 0,
  currentUser,
  onRefreshUser,
}: {
  language: Language;
  selectedNodeId?: string;
  refreshTick?: number;
  currentUser?: AuthUser | null;
  onRefreshUser?: () => Promise<void> | void;
}) {
  const [data, setData] = useState<V2NetworkInventoryResponse | null>(null);
  const [direction, setDirection] = useState("all");
  const [scope, setScope] = useState("all");
  const [q, setQ] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busyId, setBusyId] = useState("");
  const [intelLookup, setIntelLookup] = useState<V2IntelLookup | null>(null);
  const [pendingCmd, setPendingCmd] = useState<{
    nodeId: string;
    ip: string;
    commandType: "contain_ip" | "temp_ban_ip";
  } | null>(null);
  const [reauthPwd, setReauthPwd] = useState("");
  const [reauthMfa, setReauthMfa] = useState("");
  const [reauthBusy, setReauthBusy] = useState(false);
  const [geoBusy, setGeoBusy] = useState(false);
  const [mmdbBusy, setMmdbBusy] = useState(false);
  const attemptedGeoIpsRef = useRef<Set<string>>(new Set());

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetchNetworkInventoryV2({
        node_id: selectedNodeId || undefined,
        direction,
        scope,
        q,
        limit: 120,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [selectedNodeId, direction, scope, q]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  useEffect(() => {
    const items = data?.items;
    if (!items?.length) return;
    const missing = Array.from(
      new Set(
        items
          .filter(
            (it) =>
              it.remote_addr &&
              it.scope === "public" &&
              !it.remote_city &&
              !attemptedGeoIpsRef.current.has(it.remote_addr),
          )
          .map((it) => it.remote_addr),
      ),
    ).slice(0, 100);
    if (!missing.length) return;
    missing.forEach((ip) => attemptedGeoIpsRef.current.add(ip));
    let cancelled = false;
    void enrichNetworkGeoV2(missing)
      .then((res) => {
        if (!cancelled && res.updated_count > 0) {
          void load();
        }
      })
      .catch(() => {
        // Offline or air-gapped panels safely fall back to local MMDB / scope tags
      });
    return () => {
      cancelled = true;
    };
  }, [data?.items, load]);

  async function handleManualGeoEnrich() {
    const publicIps = Array.from(
      new Set(
        (data?.items || [])
          .filter((it) => it.remote_addr && it.scope === "public")
          .map((it) => it.remote_addr),
      ),
    ).slice(0, 100);
    if (!publicIps.length) {
      setNotice(text(language, "当前列表没有需要识别的公网对端 IP。", "No public remote IPs in current view."));
      return;
    }
    setGeoBusy(true);
    setError("");
    setNotice("");
    try {
      const res = await enrichNetworkGeoV2(publicIps, true);
      setNotice(
        text(
          language,
          `已查询并更新 ${res.updated_count} 个公网 IP 的国家/城市与运营商归属（结果已本地缓存 7 天）。`,
          `Enriched ${res.updated_count} public IP origins.`,
        ),
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setGeoBusy(false);
    }
  }

  async function handleSyncMmdb() {
    setMmdbBusy(true);
    setError("");
    setNotice("");
    try {
      const res = await syncNetworkGeoMmdbV2();
      const mb = (res.bytes / (1024 * 1024)).toFixed(1);
      setNotice(
        text(
          language,
          `离线 IP 库同步并热加载完成（${mb} MB，支持断网秒级识别国家归属）。`,
          `Offline Country.mmdb synced (${mb} MB).`,
        ),
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setMmdbBusy(false);
    }
  }

  async function dispatchIpAction(
    item: V2LiveNetworkItem,
    commandType: "contain_ip" | "temp_ban_ip",
  ) {
    const ip = (item.remote_addr || "").trim();
    if (!ip) return;
    setBusyId(`${item.id}:${commandType}`);
    setError("");
    setNotice("");
    try {
      await executeAiActionV2({
        analysis_id: "live-network",
        node_id: item.node_id,
        command_type: commandType,
        args: { ip, ttl_seconds: commandType === "contain_ip" ? 3600 : 1800 },
      });
      setPendingCmd(null);
      setNotice(
        commandType === "contain_ip"
          ? text(language, `已下发双向包围（INPUT+OUTPUT DROP）IP ${ip}，将在心跳周期内由节点校验防失联后生效。`, `Queued bidirectional containment for ${ip}.`)
          : text(language, `已下发入站临时封禁 IP ${ip}。`, `Queued inbound temp ban for ${ip}.`),
      );
      await load();
    } catch (err) {
      if (err instanceof PanelApiError && err.code === "reauth_required") {
        setPendingCmd({ nodeId: item.node_id, ip, commandType });
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusyId("");
    }
  }

  async function submitNetReauth(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingCmd) return;
    setReauthBusy(true);
    setError("");
    try {
      await reauthSession({
        current_password: reauthPwd,
        mfa_code: reauthMfa.trim() || undefined,
      });
      setReauthPwd("");
      setReauthMfa("");
      await onRefreshUser?.();
      await executeAiActionV2({
        analysis_id: "live-network",
        node_id: pendingCmd.nodeId,
        command_type: pendingCmd.commandType,
        args: { ip: pendingCmd.ip, ttl_seconds: pendingCmd.commandType === "contain_ip" ? 3600 : 1800 },
      });
      setPendingCmd(null);
      setNotice(text(language, `二次验证成功，已对 ${pendingCmd.ip} 下发拦截指令！`, `Verified & dispatched block on ${pendingCmd.ip}.`));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setReauthBusy(false);
    }
  }

  async function inspectIntel(ip: string) {
    if (!ip.trim()) return;
    try {
      const res = await lookupIntelIpV2(ip);
      setIntelLookup(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  const canAct = !currentUser || currentUser.role === "admin" || currentUser.can_block;

  return (
    <div style={{ display: "grid", gap: 12 }}>
      <div className="lg-notice">
        {text(
          language,
          "实时展示各服务器监听端口（公网 / Tailscale 组网 / 本机）与外连连接（ESTABLISHED / SYN_SENT），自动比对 CrowdSec 威胁情报并支持「双向包围（同时阻断入站+出站，防反连/防横向扩散）」。",
          "Live listening sockets & outbound connections enriched with CrowdSec threat intelligence and 1-click bidirectional INPUT+OUTPUT containment.",
        )}
      </div>

      {data && (
        <section className="lg-kpi-grid">
          <div className="lg-kpi-card">
            <span className="lg-kpi-label">{text(language, "监听端口（公网 / 组网）", "Listeners (Pub / Mesh)")}</span>
            <strong className="lg-kpi-value">{data.counts.public_listeners} / {data.counts.mesh_listeners}</strong>
            <span className="lg-kpi-sub">{text(language, `总监听 ${data.counts.listening} 个`, `Total ${data.counts.listening}`)}</span>
          </div>
          <div className="lg-kpi-card">
            <span className="lg-kpi-label">{text(language, "外连公网 / 组网同伴", "Outbound (Pub / Mesh)")}</span>
            <strong className="lg-kpi-value">{data.counts.outbound_public} / {data.counts.outbound_mesh}</strong>
            <span className="lg-kpi-sub">{text(language, `半开试探 SYN_SENT: ${data.counts.syn_sent}`, `SYN_SENT: ${data.counts.syn_sent}`)}</span>
          </div>
          <div className="lg-kpi-card">
            <span className="lg-kpi-label">{text(language, "威胁情报命中连接", "Intel Hits")}</span>
            <strong className="lg-kpi-value" style={{ color: data.counts.intel_hits > 0 ? "#dc2626" : undefined }}>
              {data.counts.intel_hits}
            </strong>
            <span className="lg-kpi-sub">{text(language, "匹配 CrowdSec / Spamhaus 黑名单", "Matched threat intel feeds")}</span>
          </div>
        </section>
      )}

      {notice && <div className="lg-notice success">{notice}</div>}
      {error && <div className="lg-notice danger">{error}</div>}

      {pendingCmd && (
        <form className="lg-card" onSubmit={submitNetReauth}>
          <div className="lg-card-head">
            <h3>{text(language, `二次身份确认：阻断 ${pendingCmd.ip}`, `Re-auth to block ${pendingCmd.ip}`)}</h3>
          </div>
          <div className="lg-card-body">
            <div className="lg-filter-bar">
              <input className="lg-input" type="password" value={reauthPwd} onChange={(e) => setReauthPwd(e.target.value)} placeholder={text(language, "登录密码", "Password")} required />
              <input className="lg-input mono" value={reauthMfa} onChange={(e) => setReauthMfa(e.target.value)} placeholder={text(language, "TOTP 验证码", "TOTP code")} />
              <button className="lg-btn primary sm" type="submit" disabled={reauthBusy}>{text(language, "确认阻断", "Confirm")}</button>
              <button className="lg-btn sm" type="button" onClick={() => setPendingCmd(null)}>{text(language, "取消", "Cancel")}</button>
            </div>
          </div>
        </form>
      )}

      {intelLookup && (
        <div className={`lg-notice ${intelLookup.matched ? "danger" : ""}`} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <div>
            <strong>IP {intelLookup.ip} 情报检索：</strong>
            <span>{intelLookup.plain_advice}</span>
          </div>
          <button type="button" className="lg-btn sm" onClick={() => setIntelLookup(null)}>
            <X size={13} />
          </button>
        </div>
      )}

      <div className="lg-filter-bar" style={{ justifyContent: "space-between" }}>
        <div className="lg-filter-bar">
          <select className="lg-select" value={direction} onChange={(e) => setDirection(e.target.value)}>
            <option value="all">{text(language, "全部方向（监听+出站）", "All Directions")}</option>
            <option value="outbound">{text(language, "主动外连 (Outbound)", "Outbound Only")}</option>
            <option value="listening">{text(language, "监听端口 (Listening)", "Listening Only")}</option>
          </select>
          <select className="lg-select" value={scope} onChange={(e) => setScope(e.target.value)}>
            <option value="all">{text(language, "全部网络域", "All Scopes")}</option>
            <option value="public">{text(language, "公网 / 通配", "Public")}</option>
            <option value="mesh">{text(language, "Tailscale / 组网", "Mesh / Tailscale")}</option>
            <option value="internal">{text(language, "内网", "Internal")}</option>
            <option value="loopback">{text(language, "本机回环", "Loopback")}</option>
          </select>
          <input
            className="lg-input"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={text(language, "搜索 IP、端口、进程或归属地/运营商", "Search IP, port, process, or geo/ISP")}
          />
        </div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          {data?.geoip_status && (
            <span className={`lg-badge ${data.geoip_status.city_db_loaded ? "pass" : "info"}`}>
              <Globe size={11} />{" "}
              {data.geoip_status.city_db_loaded
                ? text(
                    language,
                    data.geoip_status.asn_db_loaded ? "离线 IP+ASN 库已就绪" : "离线 IP 库已加载",
                    "MMDB Loaded",
                  )
                : text(language, "自动缓存识别来源地", "Auto Geo Cache")}
            </span>
          )}
          <button
            className="lg-btn sm"
            type="button"
            onClick={() => void handleManualGeoEnrich()}
            disabled={geoBusy || loading}
          >
            <Globe size={13} /> {geoBusy ? text(language, "识别中...", "Resolving...") : text(language, "识别来源地", "Resolve Geo")}
          </button>
          {currentUser?.role === "admin" && data?.geoip_status && !data.geoip_status.city_db_loaded && (
            <button
              className="lg-btn sm"
              type="button"
              onClick={() => void handleSyncMmdb()}
              disabled={mmdbBusy}
            >
              <Download size={13} /> {mmdbBusy ? text(language, "下载中...", "Syncing...") : text(language, "下载离线 IP 库", "Sync MMDB")}
            </button>
          )}
          <button className="lg-btn sm" type="button" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={13} /> {text(language, "刷新连接表", "Refresh")}
          </button>
        </div>
      </div>

      <StatePanel loading={!data && loading} error="" empty={Boolean(data && !data.items.length)} language={language} />

      {data && data.items.length > 0 && (
        <div className="lg-card">
          <div className="lg-card-body">
            <div className="lg-table-wrap">
              <table className="lg-table">
                <thead>
                  <tr>
                    <th className="lg-nowrap">{text(language, "节点", "Node")}</th>
                    <th className="lg-nowrap">{text(language, "方向 / 状态", "Direction")}</th>
                    <th className="lg-nowrap">{text(language, "本地端点", "Local")}</th>
                    <th>{text(language, "对端端点", "Remote")}</th>
                    <th>{text(language, "进程", "Process")}</th>
                    <th className="lg-nowrap">{text(language, "风险 / 情报", "Intel / Status")}</th>
                    <th className="lg-nowrap">{text(language, "操作", "Action")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((item) => {
                    const hasRemoteTarget = item.direction === "outbound" && Boolean(item.remote_addr) && item.scope !== "loopback";
                    const targetPort = item.direction === "listening" ? item.local_port : item.remote_port;
                    const known = lookupKnownPort(targetPort);
                    const knownLabel =
                      (language === "en" ? known?.labelEn : known?.labelZh) ||
                      item.known_service ||
                      "";
                    return (
                      <tr key={item.id}>
                        <td className="mono lg-nowrap">{item.node_name}</td>
                        <td className="lg-nowrap">
                          <span className={`lg-badge ${item.socket_state === "syn_sent" ? "high" : item.direction === "outbound" ? "medium" : "info"}`}>
                            {item.direction === "listening" ? text(language, "监听", "LISTEN") : text(language, `出站 ${item.socket_state}`, `OUT ${item.socket_state}`)}
                          </span>{" "}
                          <small className="mono">{item.protocol}/{item.scope}</small>
                        </td>
                        <td className="mono lg-nowrap">
                          {item.local_addr || "*"}:{item.local_port}
                          {item.service_hint ? (
                            <div style={{ fontSize: 11, fontFamily: "var(--font-sans, system-ui)", color: "var(--lg-warning)" }}>
                              {item.service_hint}
                            </div>
                          ) : item.direction === "listening" && knownLabel ? (
                            <div style={{ fontSize: 11, fontFamily: "var(--font-sans, system-ui)", color: "var(--lg-accent, #2563eb)" }}>
                              {knownLabel}
                            </div>
                          ) : null}
                        </td>
                        <td className="mono">
                          {item.remote_addr ? (
                            <>
                              <div>
                                {item.remote_addr}:{item.remote_port}
                                {item.direction === "outbound" && knownLabel && !item.service_hint && (
                                  <span style={{ fontSize: 11, marginLeft: 6, fontFamily: "var(--font-sans, system-ui)", color: "var(--lg-muted)" }}>
                                    · {knownLabel}
                                  </span>
                                )}
                              </div>
                              {item.remote_geo_label && (
                                <div
                                  style={{
                                    fontSize: 11.5,
                                    fontFamily: "var(--font-sans, system-ui)",
                                    color: item.remote_geo_source === "local" ? "var(--lg-muted)" : "var(--lg-accent, #2563eb)",
                                    display: "flex",
                                    alignItems: "center",
                                    gap: 4,
                                    marginTop: 2,
                                  }}
                                >
                                  <Globe size={11} />
                                  <span>{item.remote_geo_label}</span>
                                </div>
                              )}
                            </>
                          ) : "-"}
                        </td>
                        <td>
                          <div className="mono">{item.process_name || "-"} {item.pid ? `(${item.pid})` : ""}</div>
                          {item.executable && <small className="mono" style={{ color: "var(--lg-muted)" }}>{item.executable}</small>}
                        </td>
                        <td>
                          {item.intel_hit ? (
                            <span className="lg-badge critical">
                              <ShieldAlert size={12} /> {item.intel_feed}: {item.intel_scenario || "恶意IP"}
                            </span>
                          ) : item.is_contained ? (
                            <span className="lg-badge pass">{text(language, "已双向包围", "Contained")}</span>
                          ) : item.is_blocked ? (
                            <span className="lg-badge pass">{text(language, "已入站封禁", "Blocked")}</span>
                          ) : (
                            <span style={{ color: "var(--lg-muted)", fontSize: 12 }}>-</span>
                          )}
                        </td>
                        <td>
                          {hasRemoteTarget ? (
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              {canAct && !item.is_contained && (
                                <button
                                  type="button"
                                  className="lg-btn sm danger"
                                  disabled={busyId === `${item.id}:contain_ip`}
                                  onClick={() => void dispatchIpAction(item, "contain_ip")}
                                >
                                  <ShieldBan size={12} /> {text(language, "双向包围", "Contain")}
                                </button>
                              )}
                              <button
                                type="button"
                                className="lg-btn sm"
                                onClick={() => void inspectIntel(item.remote_addr)}
                              >
                                <Search size={12} /> {text(language, "查情报", "Intel")}
                              </button>
                            </div>
                          ) : (
                            <span style={{ color: "var(--lg-muted)", fontSize: 12 }}>-</span>
                          )}
                        </td>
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

export function SecurityReportModal({
  language,
  selectedNodeId,
  currentUser,
  onClose,
  onRefreshUser,
}: {
  language: Language;
  selectedNodeId?: string;
  currentUser?: AuthUser | null;
  onClose: () => void;
  onRefreshUser?: () => Promise<void> | void;
}) {
  const [report, setReport] = useState<V2PostureReportSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetchReportSummaryV2(selectedNodeId || undefined);
      setReport(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [selectedNodeId]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div
      role="dialog"
      aria-modal="true"
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(15, 23, 42, 0.58)",
        zIndex: 80,
        display: "flex",
        justifyContent: "center",
        alignItems: "center",
        padding: 16,
      }}
    >
      <div
        className="lg-card"
        style={{
          width: "min(980px, 100%)",
          maxHeight: "90vh",
          overflowY: "auto",
          display: "grid",
        }}
      >
        <div className="lg-card-head" style={{ position: "sticky", top: 0, background: "var(--lg-surface)", zIndex: 2 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <FileText size={18} />
            <h2 style={{ margin: 0 }}>{text(language, "服务器一键安全体检报告", "Comprehensive Security Posture Report")}</h2>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <a
              className="lg-btn sm primary"
              href={reportExportUrlV2("html", selectedNodeId || undefined)}
              target="_blank"
              rel="noreferrer"
            >
              <Printer size={13} /> {text(language, "完整打印 / 另存 PDF", "Open Printable / PDF")}
            </a>
            <a
              className="lg-btn sm"
              href={reportExportUrlV2("markdown", selectedNodeId || undefined)}
              download="liteguard-security-report.md"
            >
              <Download size={13} /> {text(language, "下载 Markdown", "Download MD")}
            </a>
            <button type="button" className="lg-btn sm" onClick={onClose}>
              <X size={14} />
            </button>
          </div>
        </div>

        <div className="lg-card-body" style={{ display: "grid", gap: 14 }}>
          <StatePanel loading={loading} error={error} language={language} />

          {report && (
            <>
              <div className="lg-notice" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
                <div style={{ display: "grid", gap: 4 }}>
                  <strong style={{ fontSize: 15 }}>
                    <ShieldCheck size={16} style={{ verticalAlign: "middle", marginRight: 6 }} />
                    {report.health_grade} · {formatTime(report.generated_at, language)}
                  </strong>
                  <span style={{ fontSize: 13 }}>{report.headline_plain}</span>
                </div>
                <div style={{ textAlign: "right" }}>
                  <div style={{ fontSize: 32, fontWeight: 800, color: report.health_score >= 85 ? "#16a34a" : report.health_score >= 65 ? "#d97706" : "#dc2626" }}>
                    {report.health_score}<small style={{ fontSize: 14, color: "var(--lg-muted)" }}>/100</small>
                  </div>
                  <small style={{ color: "var(--lg-muted)" }}>
                    SCA: {report.sca_score !== null ? `${report.sca_score}%` : "-"}
                  </small>
                </div>
              </div>

              <section className="lg-kpi-grid">
                <div className="lg-kpi-card">
                  <span className="lg-kpi-label">{text(language, "在线节点", "Nodes")}</span>
                  <strong className="lg-kpi-value">{report.counts.online_nodes} / {report.counts.total_nodes}</strong>
                </div>
                <div className="lg-kpi-card">
                  <span className="lg-kpi-label">{text(language, "未处理严重/高危", "Open Crit/High")}</span>
                  <strong className="lg-kpi-value">{report.counts.unreviewed_critical + report.counts.unreviewed_high}</strong>
                </div>
                <div className="lg-kpi-card">
                  <span className="lg-kpi-label">{text(language, "封禁 / 双向包围", "Bans / Contained")}</span>
                  <strong className="lg-kpi-value">{report.counts.active_blocks} / {report.counts.contained_blocks}</strong>
                </div>
                <div className="lg-kpi-card">
                  <span className="lg-kpi-label">{text(language, "Docker / 密钥风险", "Docker / Key Risks")}</span>
                  <strong className="lg-kpi-value">{report.counts.docker_risks} / {report.counts.key_exposure_risks}</strong>
                </div>
                <div className="lg-kpi-card">
                  <span className="lg-kpi-label">{text(language, "公网/组网监听", "Listeners (Pub/Mesh)")}</span>
                  <strong className="lg-kpi-value">{report.counts.public_listeners} / {report.counts.mesh_exposed_listeners}</strong>
                </div>
                <div className="lg-kpi-card">
                  <span className="lg-kpi-label">{text(language, "出站情报命中", "Intel Outbound Hits")}</span>
                  <strong className="lg-kpi-value" style={{ color: report.counts.intel_hits > 0 ? "#dc2626" : undefined }}>
                    {report.counts.intel_hits}
                  </strong>
                </div>
              </section>

              <RecommendedActionsCard
                language={language}
                actions={report.p0_actions}
                currentUser={currentUser}
                analysisId="report-modal"
                defaultNodeId={selectedNodeId}
                title={text(language, "优先待处置与一键安全修复清单（支持防失联底线）", "Priority Fix & Containment Checklist")}
                onExecuted={load}
                onRefreshUser={onRefreshUser}
              />

              {report.sca_checks?.length > 0 && (
                <div>
                  <strong style={{ fontSize: 13 }}>{text(language, "安全基线失败与核心项摘要", "Security Baseline Checks")}</strong>
                  <div className="lg-table-wrap" style={{ marginTop: 8 }}>
                    <table className="lg-table">
                      <thead>
                        <tr>
                          <th className="lg-nowrap">ID</th>
                          <th className="lg-col-title">{text(language, "基线项目", "Check")}</th>
                          <th className="lg-nowrap">{text(language, "级别", "Severity")}</th>
                          <th className="lg-nowrap">{text(language, "状态", "Status")}</th>
                          <th className="lg-col-evidence">{text(language, "依据", "Evidence")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.sca_checks.slice(0, 20).map((chk) => (
                          <tr key={`${chk.node_id}-${chk.check_id}`}>
                            <td className="mono lg-nowrap">{chk.check_id}</td>
                            <td className="lg-col-title">{chk.title}</td>
                            <td className="lg-nowrap"><SeverityBadge severity={chk.severity} language={language} /></td>
                            <td className="lg-nowrap"><CheckStatusBadge status={chk.status} language={language} /></td>
                            <td className="mono lg-col-evidence" style={{ fontSize: 12 }}>{chk.evidence_summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
