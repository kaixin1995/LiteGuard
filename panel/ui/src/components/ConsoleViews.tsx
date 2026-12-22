"use client";

import {
  ArrowUpCircle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FileText,
  FolderPlus,
  HelpCircle,
  LayoutGrid,
  List,
  Package,
  Plus,
  RefreshCw,
  Server,
  Shield,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { Fragment, memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AgentDistributionCard,
  useAgentUpgradeDispatcher,
} from "@/components/AgentDistributionCard";
import { AiButlerInboxCard } from "@/components/AiButlerBot";
import { AiModelSettingsPanel } from "@/components/AiModelSettingsPanel";
import {
  CheckStatusBadge,
  EventStatusBadge,
  NodeStatusBadge,
  SeverityBadge,
  StatePanel,
  categoryLabel,
  copyTextToClipboard,
  text,
} from "@/components/ConsoleCommon";
import { NodeDetailPanel } from "@/components/ConsoleDetails";
import {
  EventSuppressionsPanel,
  EventsGroupedTriageSection,
  EventsModeTabs,
} from "@/components/EventsTriageView";
import { LiveNetworkPanel, RecommendedActionsCard, SecurityReportModal } from "@/components/SecurityActions";
import { SshFirewallControlPanel } from "@/components/SshFirewallControlPanel";
import {
  PanelApiError,
  cancelCommandV2,
  createCommandV2,
  createEnrollmentV2,
  createGroupV2,
  createNotificationChannelV2,
  createPolicyV2,
  createWhitelistV2,
  deleteEnrollmentV2,
  deleteNotificationChannelV2,
  deleteWhitelistV2,
  eventsExportUrlV2,
  fetchAgentReleasesV2,
  fetchAuditLog,
  fetchBansV2,
  fetchChecksV2,
  fetchCommandsV2,
  fetchEnrollmentsV2,
  fetchEventsV2,
  fetchGroupsV2,
  fetchHostSummaryV2,
  fetchNodesV2,
  fetchNotificationChannelsV2,
  fetchNotificationJobsV2,
  fetchOverviewV2,
  fetchPoliciesV2,
  fetchPolicyDiffV2,
  fetchSystemHealthV2,
  fetchSystemSettingsV2,
  fetchWhitelistV2,
  publishPolicyV2,
  reauthSession,
  testNotificationChannelV2,
  updateNotificationChannelV2,
  updateSystemSettingsV2,
} from "@/lib/api";
import { bytes, formatClockNow, formatTime, formatTrendBucket, number } from "@/lib/format";
import { localizeEventSubject, localizeRuleTitle, translate } from "@/lib/i18n";
import type {
  AuditLogEntryRecord,
  AuthUser,
  ControlPolicyBody,
  Language,
  OverviewV2,
  V2AgentRelease,
  V2BanRow,
  V2ChecksResponse,
  V2CommandRow,
  V2CreatedEnrollment,
  V2EnrollmentRow,
  V2EventItem,
  V2MenuId,
  V2NodeGroup,
  V2NodeRow,
  V2NotificationChannel,
  V2NotificationJob,
  V2PolicyDiffResponse,
  V2PolicyNodeState,
  V2PolicyVersion,
  V2SystemHealth,
  V2SystemSettings,
  V2WhitelistEntry,
} from "@/types";

function formatPolicySummary(body: Record<string, unknown> | undefined, language: Language): string {
  if (!body) return "-";
  const win = body.ssh_window_seconds ?? 300;
  const maxFail = body.ssh_max_failures ?? 10;
  const ban = body.ssh_ban_seconds ?? 900;
  const webProbe = body.web_probe_block_threshold ?? 25;
  const webExploit = body.web_exploit_block_threshold ?? 5;
  const ar = body.active_response_enabled === false ? text(language, "关闭", "Off") : text(language, "开启", "On");
  return text(
    language,
    `SSH ${win}s 内失败 ${maxFail} 次封 ${ban}s · Web 扫描${webProbe}/攻击${webExploit} · 主动防御:${ar}`,
    `SSH ${maxFail}/${win}s ban ${ban}s · Web ${webProbe}/${webExploit} · Active:${ar}`,
  );
}

function formatChannelSummary(kind: string, cfg: Record<string, unknown> | undefined, language: Language): string {
  if (!cfg) return "-";
  if (kind === "webhook") {
    const url = String(cfg.url || "-");
    const hasTok = cfg.bearer_token_configured ? text(language, " · 含密钥", " (with token)") : "";
    return `${url}${hasTok}`;
  }
  if (kind === "telegram") {
    const chat = String(cfg.chat_id || "-");
    return text(language, `Telegram 会话 ${chat}（Bot 已加密）`, `Telegram chat ${chat} (bot saved)`);
  }
  if (kind === "smtp") {
    const host = String(cfg.host || "-");
    const port = cfg.port ? `:${String(cfg.port)}` : "";
    const to = String(cfg.to || "-");
    return `${host}${port} -> ${to}`;
  }
  return "-";
}

function formatCommandSummary(commandType: string, args: Record<string, unknown> | undefined, language: Language): string {
  const a = args || {};
  if (commandType === "temp_ban_ip") {
    return text(
      language,
      `临时封禁 ${String(a.ip || "-")}（${String(a.ttl_seconds || 900)} 秒）`,
      `Temp ban ${String(a.ip || "-")} (${String(a.ttl_seconds || 900)}s)`,
    );
  }
  if (commandType === "contain_ip") {
    return text(
      language,
      `双向包围 ${String(a.ip || "-")} INPUT+OUTPUT（${String(a.ttl_seconds || 3600)} 秒）`,
      `Contain ${String(a.ip || "-")} INPUT+OUTPUT (${String(a.ttl_seconds || 3600)}s)`,
    );
  }
  if (commandType === "remediate_risk") {
    if (String(a.action || "") === "terminate_process") {
      return text(
        language,
        `安全结束进程 PID ${String(a.pid || "-")}${a.expected_name ? ` (${String(a.expected_name)})` : ""} [${String(a.signal || "TERM")}]`,
        `Terminate PID ${String(a.pid || "-")}${a.expected_name ? ` (${String(a.expected_name)})` : ""} [${String(a.signal || "TERM")}]`,
      );
    }
    return text(
      language,
      `安全加固修复：${String(a.action || "-")}`,
      `Remediate: ${String(a.action || "-")}`,
    );
  }
  if (commandType === "unban_ip") {
    return text(language, `解除封禁 ${String(a.ip || "-")}`, `Unban ${String(a.ip || "-")}`);
  }
  if (commandType === "run_checks") {
    return text(language, "执行只读安全基线体检", "Run read-only security checks");
  }
  if (commandType === "apply_policy") {
    return text(language, "立即同步已发布中心策略", "Sync published center policy");
  }
  if (commandType === "upgrade_agent") {
    return text(
      language,
      `从中心端升级采集端至 v${String(a.version || "-")} (${String(a.arch || "linux")})`,
      `Upgrade agent from panel to v${String(a.version || "-")} (${String(a.arch || "linux")})`,
    );
  }
  return "-";
}

function friendlyStatusLabel(kind: "policy" | "nodePolicy" | "cmd" | "job", state: string, language: Language): string {
  const s = String(state || "").toLowerCase();
  if (kind === "policy") {
    if (s === "published") return text(language, "已发布生效", "Published");
    if (s === "draft") return text(language, "草稿（待发布）", "Draft");
    if (s === "superseded" || s === "archived") return text(language, "历史版本", "Archived");
  } else if (kind === "nodePolicy") {
    if (s === "applied") return text(language, "已应用生效", "Applied");
    if (s === "rejected") return text(language, "被本地底线拒绝", "Rejected");
    if (s === "rolled_back") return text(language, "异常已自动回滚", "Rolled back");
    if (s === "pending" || s === "queued") return text(language, "等待节点拉取", "Pending sync");
  } else if (kind === "cmd") {
    if (s === "queued") return text(language, "排队待拉取", "Queued");
    if (s === "delivered") return text(language, "已下发处理中", "Delivered");
    if (s === "succeeded") return text(language, "已执行成功", "Succeeded");
    if (s === "rejected") return text(language, "节点拒绝执行", "Rejected");
    if (s === "failed") return text(language, "执行失败", "Failed");
    if (s === "canceled") return text(language, "已取消", "Canceled");
    if (s === "expired") return text(language, "已超时失效", "Expired");
  } else if (kind === "job") {
    if (s === "sent") return text(language, "送达成功", "Sent");
    if (s === "suppressed") return text(language, "同类去重跳过", "Deduplicated");
    if (s === "dead_letter" || s === "failed") return text(language, "投递失败", "Failed");
    if (s === "queued" || s === "pending") return text(language, "待发送", "Queued");
  }
  return state || "-";
}

function healthCountLabel(key: string, language: Language): string {
  const map: Record<string, [string, string]> = {
    nodes: ["接入服务器数", "Servers"],
    findings: ["累计安全告警", "Findings"],
    incidents: ["关联攻击事件", "Incidents"],
    baseline_drifts: ["基线变更记录", "Baseline Drifts"],
    active_blocks: ["防火墙封禁记录", "Active & Past Bans"],
    check_results: ["安全检查项总计", "Security Checks"],
    notification_channels: ["已配置通知渠道", "Notification Channels"],
    notification_jobs: ["通知投递任务", "Delivery Jobs"],
    users: ["控制台账户数", "Panel Users"],
    audit_logs: ["安全审计日志", "Audit Logs"],
  };
  const hit = map[key];
  return hit ? text(language, hit[0], hit[1]) : key;
}

export function OverviewConsoleView({
  language,
  currentUser,
  selectedNodeId,
  range,
  refreshTick,
  onNavigate,
  onSelectEvent,
  onSelectNode,
  onOpenButler,
  onRefreshUser,
}: {
  language: Language;
  currentUser?: AuthUser | null;
  selectedNodeId: string;
  range: string;
  refreshTick: number;
  onNavigate: (menu: V2MenuId, presetStatus?: string) => void;
  onSelectEvent: (target: { id: string; target_type: string }) => void;
  onSelectNode: (nodeId: string) => void;
  onOpenButler?: () => void;
  onRefreshUser?: () => Promise<void> | void;
}) {
  const [data, setData] = useState<OverviewV2 | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [showGuide, setShowGuide] = useState<boolean | null>(null);
  const [showReport, setShowReport] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetchOverviewV2({
        range,
        node_id: selectedNodeId || undefined,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [range, selectedNodeId]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  const maxTrend = data?.trends?.length
    ? Math.max(1, ...data.trends.map((t) => t.total || 0))
    : 1;
  const guideExpanded = showGuide ?? (data ? data.cards.total_nodes === 0 : false);

  return (
    <div style={{ display: "grid", gap: 16 }}>
      <StatePanel loading={!data && loading} error={error} language={language} />
      {data && (
        <>
          <section className="lg-card">
            <div className="lg-card-head">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <HelpCircle size={16} />
                <h3>{text(language, "新手 3 步快速上手", "Quick Start Guide (3 Steps)")}</h3>
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <button
                  className="lg-btn sm primary"
                  type="button"
                  onClick={() => setShowReport(true)}
                >
                  <FileText size={13} /> {text(language, "一键安全体检报告", "Security Report")}
                </button>
                <button
                  className="lg-btn sm"
                  type="button"
                  onClick={() => setShowGuide((prev) => !(prev ?? data.cards.total_nodes === 0))}
                >
                  {guideExpanded ? text(language, "收起说明", "Hide Guide") : text(language, "展开说明", "Show Guide")}
                </button>
              </div>
            </div>
            {guideExpanded && (
              <div className="lg-card-body">
                <div className="lg-guide-steps">
                  <div className="lg-guide-step">
                    <strong>{text(language, "① 接入一台服务器", "1. Enroll a Server")}</strong>
                    <p>
                      {text(
                        language,
                        "进入【服务器】点击“添加节点向导”，复制生成的一行命令到目标 VPS 执行，几秒后服务器即可自动上线。",
                        "Open Servers -> Enroll Node, run the one-line command on your host, and it appears online within seconds.",
                      )}
                    </p>
                    <div>
                      <button className="lg-btn sm primary" type="button" onClick={() => onNavigate("nodes")}>
                        {text(language, "去接入服务器", "Open Servers")}
                      </button>
                    </div>
                  </div>
                  <div className="lg-guide-step">
                    <strong>{text(language, "② 看懂告警与一键体检", "2. Review Alerts & Checks")}</strong>
                    <p>
                      {text(
                        language,
                        "发现高危端口、异常进程或 SSH 爆破会自动预警和本地临时封禁。点开【安全检查】可照着步骤加固弱配置。",
                        "Investigate alerts with guided impact notes and inspect failed checks for safe hardening commands.",
                      )}
                    </p>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      <button className="lg-btn sm" type="button" onClick={() => onNavigate("events")}>
                        {text(language, "看安全事件", "View Events")}
                      </button>
                      <button className="lg-btn sm" type="button" onClick={() => onNavigate("checks")}>
                        {text(language, "看体检建议", "Security Checks")}
                      </button>
                    </div>
                  </div>
                  <div className="lg-guide-step">
                    <strong>{text(language, "③ 防止误封与配告警通知", "3. Whitelist & Alerts")}</strong>
                    <p>
                      {text(
                        language,
                        "在【攻击防御】把自己的常用公网 IP 加入免封白名单；在【通知中心】绑定 Webhook / Telegram / 邮箱。",
                        "Add your admin IP to the whitelist in Defense and connect Webhook / Telegram / SMTP alerts.",
                      )}
                    </p>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      <button className="lg-btn sm" type="button" onClick={() => onNavigate("defense")}>
                        {text(language, "配白名单", "Defense & Whitelist")}
                      </button>
                      <button className="lg-btn sm" type="button" onClick={() => onNavigate("notifications")}>
                        {text(language, "配通知渠道", "Notifications")}
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </section>
          {showReport && (
            <SecurityReportModal
              language={language}
              selectedNodeId={selectedNodeId}
              currentUser={currentUser}
              onClose={() => setShowReport(false)}
              onRefreshUser={onRefreshUser}
            />
          )}
          <section className="lg-kpi-grid">
            <button
              className="lg-kpi-card clickable"
              type="button"
              onClick={() => onNavigate("events", "needs_review")}
            >
              <span className="lg-kpi-label">{text(language, "待处理高危", "Pending High Risk")}</span>
              <strong className="lg-kpi-value">{number(data.cards.pending_high)}</strong>
              <span className="lg-kpi-sub">{text(language, "点击查看未关闭高危/严重事件", "Click to triage high-risk events")}</span>
            </button>
            <button
              className="lg-kpi-card clickable"
              type="button"
              onClick={() => onNavigate("nodes")}
            >
              <span className="lg-kpi-label">{text(language, "在线节点", "Online Nodes")}</span>
              <strong className="lg-kpi-value">
                {data.cards.online_nodes} / {data.cards.total_nodes}
              </strong>
              <span className="lg-kpi-sub">
                {text(language, `延迟 ${data.cards.stale_nodes} · 离线 ${data.cards.offline_nodes}`, `Stale ${data.cards.stale_nodes} · Offline ${data.cards.offline_nodes}`)}
                {(data.cards.suspicious_offline_nodes ?? 0) > 0 && (
                  <span className="lg-badge critical" style={{ marginLeft: 6 }}>
                    {text(
                      language,
                      `高危失联 ${data.cards.suspicious_offline_nodes}`,
                      `Suspicious Offline ${data.cards.suspicious_offline_nodes}`,
                    )}
                  </span>
                )}
              </span>
            </button>
            <button
              className="lg-kpi-card clickable"
              type="button"
              onClick={() => onNavigate("events")}
            >
              <span className="lg-kpi-label">{text(language, `窗口告警 (${range})`, `Alerts (${range})`)}</span>
              <strong className="lg-kpi-value">{number(data.cards.today_attacks)}</strong>
              <span className="lg-kpi-sub">{text(language, `独立攻击源 ${data.cards.unique_sources} 个`, `${data.cards.unique_sources} unique sources`)}</span>
            </button>
            <button
              className="lg-kpi-card clickable"
              type="button"
              onClick={() => onNavigate("defense")}
            >
              <span className="lg-kpi-label">{text(language, "当前封禁中", "Active Bans")}</span>
              <strong className="lg-kpi-value">{number(data.cards.active_bans)}</strong>
              <span className="lg-kpi-sub">{text(language, "查看防火墙封禁与白名单", "View bans and whitelist")}</span>
            </button>
          </section>

          <AiButlerInboxCard
            language={language}
            currentUser={currentUser ?? null}
            selectedNodeId={selectedNodeId}
            refreshTick={refreshTick}
            onOpenButler={() => {
              if (onOpenButler) onOpenButler();
              else onNavigate("ai");
            }}
            onDataChanged={() => void load()}
          />

          <section className="lg-card">
            <div className="lg-card-head">
              <h2>
                {text(language, "需要立即关注", "Immediate Attention")}
                {data.urgent_items.length > 0 && (
                  <span className="lg-badge high" style={{ marginLeft: 8 }}>{data.urgent_items.length}</span>
                )}
              </h2>
              <small style={{ color: "var(--lg-muted)" }}>
                {text(language, "按风险级别与离线状态置顶", "Prioritized high/critical & offline alerts")}
              </small>
            </div>
            <div className="lg-card-body">
              {data.urgent_items.length ? (
                <div className="lg-table-scroll">
                  <table className="lg-table">
                    <thead>
                      <tr>
                        <th>{translate(language, "severity")}</th>
                        <th>{text(language, "节点", "Node")}</th>
                        <th>{text(language, "摘要", "Summary")}</th>
                        <th>{translate(language, "timestamp")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.urgent_items.map((item, idx) => (
                        <tr
                          className="clickable"
                          key={`${item.target_id}-${idx}`}
                          onClick={() => {
                            if (item.target_type === "node") {
                              onSelectNode(item.node_id);
                            } else {
                              onSelectEvent({ id: item.target_id, target_type: item.target_type });
                            }
                          }}
                        >
                          <td><SeverityBadge severity={item.severity} language={language} /></td>
                          <td className="mono">{item.node_name}</td>
                          <td>
                            {item.kind === "suspicious_offline" && (
                              <span className="lg-badge critical" style={{ marginRight: 6 }}>
                                {text(language, "高危失联", "Suspicious Offline")}
                              </span>
                            )}
                            {item.rule_id === "CHAIN-001" && (
                              <span className="lg-badge critical" style={{ marginRight: 6 }}>
                                {text(language, "攻击链", "Kill-Chain")}
                              </span>
                            )}
                            {localizeRuleTitle(item.rule_id, item.title, language)}
                          </td>
                          <td className="mono">{formatTime(item.timestamp, language)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="lg-empty">{text(language, "当前无待处理紧急风险或离线节点。", "No urgent high-risk events or offline nodes.")}</div>
              )}
            </div>
          </section>

          <AiButlerInboxCard
            language={language}
            currentUser={currentUser ?? null}
            selectedNodeId={selectedNodeId}
            refreshTick={refreshTick}
            onOpenButler={() => {
              if (onOpenButler) onOpenButler();
              else onNavigate("ai");
            }}
            onDataChanged={() => void load()}
          />

          <section className="lg-card">
            <div className="lg-card-head">
              <h2>
                {text(language, "跨节点横向关联（密钥复用 / 跨机攻击源）", "Cross-Node Lateral Correlations")}
                {(data.cross_node_correlations?.length ?? 0) > 0 && (
                  <span className="lg-badge high" style={{ marginLeft: 8 }}>
                    {data.cross_node_correlations?.length}
                  </span>
                )}
              </h2>
              <small style={{ color: "var(--lg-muted)" }}>
                {text(
                  language,
                  "自动识别跨 2 台及以上节点出现的同一 SSH 公钥指纹或高危外部攻击源",
                  "Detects shared SSH key fingerprints or high-risk external sources across 2+ nodes",
                )}
              </small>
            </div>
            <div className="lg-card-body">
              {data.cross_node_correlations && data.cross_node_correlations.length > 0 ? (
                <div className="lg-table-scroll">
                  <table className="lg-table">
                    <thead>
                      <tr>
                        <th>{translate(language, "severity")}</th>
                        <th>{text(language, "关联类型", "Type")}</th>
                        <th>{text(language, "核心指标", "Indicator")}</th>
                        <th>{text(language, "波及节点", "Nodes")}</th>
                        <th>{text(language, "命中规则", "Rules")}</th>
                        <th>{translate(language, "timestamp")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.cross_node_correlations.map((corr, idx) => (
                        <tr key={`${corr.kind}-${corr.indicator}-${idx}`}>
                          <td><SeverityBadge severity={corr.severity} language={language} /></td>
                          <td>
                            {corr.kind === "ssh_key_reuse"
                              ? text(language, "跨节点公钥复用", "Shared SSH Key")
                              : text(language, "跨节点高危攻击源", "Multi-Node Source")}
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>{corr.indicator}</td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {corr.nodes.join(", ")} ({corr.node_count})
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>{corr.rules.join(", ") || "-"}</td>
                          <td className="mono">{formatTime(corr.latest_at, language)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="lg-empty">
                  {text(
                    language,
                    "当前统计窗口内未发现跨节点公钥复用或跨机协同攻击。",
                    "No cross-node SSH key reuse or multi-node attack indicators detected in this window.",
                  )}
                </div>
              )}
            </div>
          </section>

          <section className="lg-grid-2">
            <div className="lg-card">
              <div className="lg-card-head">
                <h3>{text(language, `事件趋势：按风险级别 (${range})`, `Event Trend (${range})`)}</h3>
                <div className="lg-trend-legend">
                  <span><i style={{ background: "var(--lg-danger)" }} />{text(language, "严重", "Critical")}</span>
                  <span><i style={{ background: "var(--lg-high)" }} />{text(language, "高危", "High")}</span>
                  <span><i style={{ background: "var(--lg-warn)" }} />{text(language, "中危", "Medium")}</span>
                  <span><i style={{ background: "var(--lg-accent)" }} />{text(language, "低危", "Low")}</span>
                </div>
              </div>
              <div className="lg-card-body">
                {data.trends.length ? (
                  <div className="lg-trend-bars">
                    {data.trends.map((point) => {
                      const heightPct = Math.max(8, Math.round((point.total / maxTrend) * 100));
                      const byHour = range === "24h" || point.bucket.includes("T");
                      const shortLabel = formatTrendBucket(point.bucket, language, byHour);
                      return (
                        <div className="lg-trend-col" key={point.bucket} title={`${byHour ? formatTime(point.bucket, language) : point.bucket}: ${point.total}`}>
                          <small className="mono" style={{ fontSize: 10.5, color: "var(--lg-muted)" }}>
                            {point.total}
                          </small>
                          <div className="lg-trend-bar-track">
                            <div className="lg-trend-stack" style={{ height: `${heightPct}%` }}>
                              {point.critical > 0 && <div style={{ flex: point.critical, background: "var(--lg-danger)" }} />}
                              {point.high > 0 && <div style={{ flex: point.high, background: "var(--lg-high)" }} />}
                              {point.medium > 0 && <div style={{ flex: point.medium, background: "var(--lg-warn)" }} />}
                              {point.low > 0 && <div style={{ flex: point.low, background: "var(--lg-accent)" }} />}
                            </div>
                          </div>
                          <small className="mono" style={{ fontSize: 10.5, color: "var(--lg-muted)", whiteSpace: "nowrap" }}>
                            {shortLabel}
                          </small>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="lg-empty">{translate(language, "noTrendData")}</div>
                )}
              </div>
            </div>

            <div className="lg-card">
              <div className="lg-card-head">
                <h3>{text(language, "服务器风险排行及检测覆盖", "Node Risk Ranking & Coverage")}</h3>
              </div>
              <div className="lg-card-body">
                {data.node_rankings.length ? (
                  <div className="lg-table-wrap">
                    <table className="lg-table">
                      <thead>
                        <tr>
                          <th>{text(language, "节点", "Node")}</th>
                          <th>{translate(language, "status")}</th>
                          <th>{text(language, "待处理/高危", "Pending / High")}</th>
                          <th>{text(language, "启用模块", "Modules")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.node_rankings.map((n) => (
                          <tr className="clickable" key={n.node_id} onClick={() => onSelectNode(n.node_id)}>
                            <td className="mono">{n.node_name}</td>
                            <td><NodeStatusBadge status={n.status} language={language} /></td>
                            <td className="mono">{n.pending_count} / {n.high_count}</td>
                            <td className="mono">{n.enabled_features_count}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="lg-empty">{translate(language, "noData")}</div>
                )}
              </div>
            </div>
          </section>

          <AiButlerInboxCard
            language={language}
            currentUser={currentUser ?? null}
            selectedNodeId={selectedNodeId}
            refreshTick={refreshTick}
            onOpenButler={() => {
              if (onOpenButler) onOpenButler();
              else onNavigate("ai");
            }}
            onDataChanged={() => void load()}
          />

          <section className="lg-card">
            <div className="lg-card-head">
              <h3>{translate(language, "recentFindings")}</h3>
              <button className="lg-btn sm" type="button" onClick={() => onNavigate("events")}>
                {text(language, "查看全部", "View All")}
              </button>
            </div>
            <div className="lg-card-body">
              {data.recent_events.length ? (
                <div className="lg-table-scroll">
                  <table className="lg-table">
                    <thead>
                      <tr>
                        <th>{translate(language, "timestamp")}</th>
                        <th>{text(language, "节点", "Node")}</th>
                        <th>{translate(language, "severity")}</th>
                        <th>{translate(language, "rule_id")}</th>
                        <th>{text(language, "风险说明 / 对象", "Summary / Subject")}</th>
                        <th>{translate(language, "status")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent_events.map((ev) => (
                        <tr
                          className="clickable"
                          key={ev.id}
                          onClick={() => onSelectEvent({ id: ev.id, target_type: ev.target_type })}
                        >
                          <td className="mono">{formatTime(ev.timestamp, language)}</td>
                          <td className="mono">{ev.node_name}</td>
                          <td><SeverityBadge severity={ev.severity} language={language} /></td>
                          <td className="mono">{ev.rule_id}</td>
                          <td>
                            <div>{localizeRuleTitle(ev.rule_id, ev.title, language)}</div>
                            <small className="mono" style={{ color: "var(--lg-muted)" }}>{ev.subject}</small>
                          </td>
                          <td><EventStatusBadge status={ev.status} language={language} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="lg-empty">{translate(language, "noData")}</div>
              )}
            </div>
          </section>

          <section className="lg-grid-equal">
            <div className="lg-card">
              <div className="lg-card-head"><h3>{text(language, "攻击来源与封禁统计", "Sources & Defense Stats")}</h3></div>
              <div className="lg-card-body" style={{ fontSize: 13 }}>
                <div><strong>{text(language, "窗口唯一来源 IP：", "Window Unique Sources: ")}</strong><span className="mono">{data.source_stats.unique_sources}</span></div>
                <div><strong>{text(language, "已纳入封禁源：", "Blocked Sources: ")}</strong><span className="mono">{data.source_stats.blocked_sources}</span></div>
                <div><strong>{text(language, "当前活跃封禁数：", "Active Firewall Bans: ")}</strong><span className="mono">{data.source_stats.active_bans}</span></div>
              </div>
            </div>
            <div className="lg-card">
              <div className="lg-card-head"><h3>{text(language, "中心健康与数据更新时间", "Center Health & Freshness")}</h3></div>
              <div className="lg-card-body" style={{ fontSize: 13 }}>
                <div><strong>{text(language, "最近节点心跳：", "Latest Heartbeat: ")}</strong><span className="mono">{formatTime(data.center_health.latest_heartbeat_at, language)}</span></div>
                <div><strong>{text(language, "近期采集器错误：", "Collector Errors: ")}</strong><span className="mono">{data.center_health.collector_errors}</span></div>
                <div><strong>{text(language, "SQLite 数据 / WAL 大小：", "SQLite / WAL Size: ")}</strong><span className="mono">{bytes(data.center_health.db_size_bytes)} / {bytes(data.center_health.wal_size_bytes)}</span></div>
                <div><strong>{text(language, "面板刷新时间：", "Updated At: ")}</strong><span className="mono">{formatTime(data.center_health.updated_at, language)}</span></div>
              </div>
            </div>
          </section>
        </>
      )}
    </div>
  );
}

function formatProbeBytes(bytes?: number | null): string {
  if (bytes === undefined || bytes === null || Number.isNaN(bytes) || bytes < 0) return "-";
  if (bytes >= 1024 ** 4) return `${(bytes / 1024 ** 4).toFixed(1)}T`;
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(bytes >= 100 * 1024 ** 3 ? 0 : 1)}G`;
  if (bytes >= 1024 ** 2) return `${Math.round(bytes / 1024 ** 2)}M`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)}K`;
  return `${bytes}B`;
}

function formatProbeRate(bps?: number | null): string {
  if (bps === undefined || bps === null || Number.isNaN(bps) || bps < 0) return "0 B/s";
  if (bps >= 1024 ** 2) return `${(bps / 1024 ** 2).toFixed(1)} MB/s`;
  if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${Math.round(bps)} B/s`;
}

function formatProbeUptime(seconds?: number | null, language: Language = "zh"): string {
  if (!seconds || seconds <= 0) return "-";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (language === "en") {
    return d > 0 ? `up ${d}d ${h}h` : h > 0 ? `up ${h}h ${m}m` : `up ${m}m`;
  }
  return d > 0 ? `运行 ${d}天${h}时` : h > 0 ? `运行 ${h}时${m}分` : `运行 ${m}分`;
}

function formatShortOsLabel(raw: string): string {
  const cleaned = raw
    .replace(/\s*\([^)]*\)\s*/g, " ")
    .replace(/\bGNU\/Linux\b/gi, "")
    .replace(/\bLTS\b/gi, "")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned || raw || "Linux";
}

function sortNodesByName(items: V2NodeRow[]): V2NodeRow[] {
  return [...items].sort((a, b) => {
    const na = (a.node_name || a.node_id || "").trim();
    const nb = (b.node_name || b.node_id || "").trim();
    const cmp = na.localeCompare(nb, undefined, { numeric: true, sensitivity: "base" });
    if (cmp !== 0) return cmp;
    return (a.node_id || "").localeCompare(b.node_id || "");
  });
}

function nodeContentSignature(n: V2NodeRow): string {
  return JSON.stringify([
    n.node_id,
    n.node_name,
    n.status,
    n.agent_version,
    n.pending_risks,
    n.group_name,
    n.last_seen_at,
    n.upgrade_available,
    n.latest_agent_version,
    n.metrics,
    n.host_control,
  ]);
}

function mergeNodesPreservingIdentity(prev: V2NodeRow[], nextRaw: V2NodeRow[]): V2NodeRow[] {
  const sortedNext = sortNodesByName(nextRaw);
  if (!prev.length) return sortedNext;
  const prevById = new Map<string, { row: V2NodeRow; sig: string }>();
  for (const row of prev) {
    prevById.set(row.node_id, { row, sig: nodeContentSignature(row) });
  }
  let changed = prev.length !== sortedNext.length;
  const merged = sortedNext.map((row, idx) => {
    const existing = prevById.get(row.node_id);
    if (existing && existing.sig === nodeContentSignature(row)) {
      if (prev[idx]?.node_id !== row.node_id) changed = true;
      return existing.row;
    }
    changed = true;
    return row;
  });
  return changed ? merged : prev;
}

function barFillColor(pct: number): string {
  if (pct >= 85) return "#ef4444";
  if (pct >= 70) return "#f59e0b";
  return "#2563eb";
}

function ProbeMeterRow({
  label,
  percent,
  rightText,
}: {
  label: string;
  percent: number | null;
  rightText: string;
}) {
  const pct = percent === null || Number.isNaN(percent) ? 0 : Math.max(0, Math.min(100, Math.round(percent)));
  return (
    <div className="lg-probe-meter-row">
      <span className="lg-probe-meter-label">{label}</span>
      <div className="lg-probe-meter-track">
        <div
          className="lg-probe-meter-fill"
          style={{
            width: `${pct}%`,
            background: barFillColor(pct),
          }}
        />
      </div>
      <span className="lg-probe-meter-val mono">
        <span className="lg-probe-meter-pct">{percent === null ? "-" : `${pct}%`}</span>
        <span className="lg-probe-meter-cap">{rightText}</span>
      </span>
    </div>
  );
}

const ServerProbeCard = memo(function ServerProbeCard({
  node,
  language,
  isAdmin,
  upgradeBusy,
  onSelectNode,
  onOpenSshFirewall,
  onTriggerUpgrade,
}: {
  node: V2NodeRow;
  language: Language;
  isAdmin: boolean;
  upgradeBusy: boolean;
  onSelectNode: (nodeId: string) => void;
  onOpenSshFirewall?: (nodeId: string) => void;
  onTriggerUpgrade: (node: V2NodeRow) => void;
}) {
  const m = node.metrics || {};
  const cpuPct = typeof m.cpu_percent === "number" ? m.cpu_percent : null;
  const cpuCores = typeof m.cpu_cores === "number" ? `${m.cpu_cores}${text(language, "核", "c")}` : "";
  const memPct = typeof m.memory_used_percent === "number" ? m.memory_used_percent : null;
  const memText =
    typeof m.memory_total_bytes === "number" && m.memory_total_bytes > 0
      ? `${formatProbeBytes(m.memory_used_bytes)} / ${formatProbeBytes(m.memory_total_bytes)}`
      : "-";
  const swapTotal = typeof m.swap_total_bytes === "number" ? m.swap_total_bytes : 0;
  const swapUsed = typeof m.swap_used_bytes === "number" ? m.swap_used_bytes : 0;
  const swapPct = swapTotal > 0 ? (swapUsed / swapTotal) * 100 : 0;
  const swapText =
    swapTotal > 0
      ? `${formatProbeBytes(swapUsed)} / ${formatProbeBytes(swapTotal)}`
      : text(language, "未启用", "Off");
  const diskPct = typeof m.disk_used_percent === "number" ? m.disk_used_percent : null;
  const diskText =
    typeof m.disk_total_bytes === "number" && m.disk_total_bytes > 0
      ? `${formatProbeBytes(m.disk_used_bytes)} / ${formatProbeBytes(m.disk_total_bytes)}`
      : "-";
  const rxRate = m.network_rx_rate_bps ?? m.network_rx_bytes_per_second ?? m.rx_bytes_per_second;
  const txRate = m.network_tx_rate_bps ?? m.network_tx_bytes_per_second ?? m.tx_bytes_per_second;
  const rxTotal = m.network_rx_bytes ?? m.rx_bytes;
  const txTotal = m.network_tx_bytes ?? m.tx_bytes;
  const fullOs =
    m.os_pretty_name ||
    (typeof node.os_info?.os_pretty_name === "string" && node.os_info.os_pretty_name) ||
    `${String(node.os_info?.os || "Linux")} ${node.arch || ""}`.trim();
  const shortOs = formatShortOsLabel(fullOs);
  const load1Text = typeof m.load1 === "number" ? `${text(language, "负载", "load")} ${m.load1.toFixed(2)}` : "";
  const fullLoadTooltip =
    typeof m.load1 === "number"
      ? `${fullOs} · load ${m.load1.toFixed(2)}, ${Number(m.load5 ?? 0).toFixed(2)}, ${Number(m.load15 ?? 0).toFixed(2)}`
      : fullOs;
  const sshCtrl = node.host_control?.ssh;
  const fwCtrl = node.host_control?.firewall;
  const cmdGuard = node.host_control?.cmd_guard;
  const permIssues = node.host_control?.permissions?.issue_count ?? 0;
  const isOnline = node.status === "fresh";
  const dotColor = isOnline ? "#10b981" : node.status === "stale" ? "#f59e0b" : "#ef4444";

  return (
    <div className="lg-probe-card" onClick={() => onSelectNode(node.node_id)}>
      {/* Header */}
      <div className="lg-probe-head">
        <div className="lg-probe-identity">
          <div className={`lg-probe-icon ${!isOnline && node.status !== "stale" ? "offline" : ""}`}>
            <Server size={18} />
            <span className="lg-probe-status-dot" style={{ background: dotColor }} />
          </div>
          <div className="lg-probe-title-wrap">
            <div className="lg-probe-name-row">
              <span className="lg-probe-name mono" title={node.node_name}>
                {node.node_name}
              </span>
              <span className="lg-probe-ver mono">v{node.agent_version}</span>
            </div>
            <div className="lg-probe-sub" title={fullLoadTooltip}>
              {shortOs}
              {m.uptime_seconds ? ` · ${formatProbeUptime(m.uptime_seconds, language)}` : ""}
              {load1Text ? ` · ${load1Text}` : ""}
            </div>
          </div>
        </div>
        <div className="lg-probe-head-right">
          {node.pending_risks > 0 && (
            <span className="lg-badge warn mono" style={{ fontSize: 11 }}>
              {text(language, `待处理 ${node.pending_risks}`, `${node.pending_risks}`)}
            </span>
          )}
          <NodeStatusBadge status={node.status} language={language} />
        </div>
      </div>

      {/* Uniform 1-row security & capability tags */}
      <div className="lg-probe-tags">
        {node.group_name && <span className="lg-probe-tag">{node.group_name}</span>}
        {sshCtrl && (
          <span className={`lg-probe-tag ${sshCtrl.password_auth_enabled ? "warn" : "ok"}`}>
            {sshCtrl.password_auth_enabled
              ? text(language, "SSH 密码开", "SSH PW")
              : text(language, "SSH 仅密钥", "SSH Key")}
          </span>
        )}
        {fwCtrl?.backend && fwCtrl.backend !== "none" && (
          <span className="lg-probe-tag mono">
            {fwCtrl.backend}
            {(fwCtrl.blocked_ports?.length || 0) > 0 ? `(${fwCtrl.blocked_ports?.length})` : ""}
          </span>
        )}
        {cmdGuard && (
          <span className={`lg-probe-tag ${cmdGuard.enabled ? "ok" : ""}`}>
            {cmdGuard.enabled
              ? text(language, "指令拦截", "Cmd Guard")
              : text(language, "未开拦截", "Guard Off")}
          </span>
        )}
        {permIssues > 0 && (
          <span className="lg-probe-tag warn">
            {text(language, `异常权限 ${permIssues}`, `${permIssues} perm`)}
          </span>
        )}
        {node.upgrade_available && node.latest_agent_version && isAdmin && (
          <button
            className="lg-btn sm primary"
            type="button"
            style={{ height: 22, padding: "0 8px", fontSize: 11 }}
            disabled={upgradeBusy}
            onClick={(e) => {
              e.stopPropagation();
              onTriggerUpgrade(node);
            }}
          >
            <ArrowUpCircle size={11} /> {text(language, `升 v${node.latest_agent_version}`, `v${node.latest_agent_version}`)}
          </button>
        )}
      </div>

      {/* Resource Progress Bars */}
      <div className="lg-probe-metrics">
        <ProbeMeterRow label="CPU" percent={cpuPct} rightText={cpuCores} />
        <ProbeMeterRow label={text(language, "内存", "RAM")} percent={memPct} rightText={memText} />
        <ProbeMeterRow label="Swap" percent={swapTotal > 0 ? swapPct : 0} rightText={swapText} />
        <ProbeMeterRow label={text(language, "磁盘", "Disk")} percent={diskPct} rightText={diskText} />
      </div>

      {/* Network Strip (always single crisp line) */}
      <div className="lg-probe-net mono">
        <span className="lg-probe-net-rate">
          <span style={{ color: "#2563eb" }}>↓ {formatProbeRate(rxRate)}</span>
          <span style={{ color: "#10b981" }}>↑ {formatProbeRate(txRate)}</span>
        </span>
        <span className="lg-probe-net-total" title={`${text(language, "开机累计", "Total")} ↓${formatProbeBytes(rxTotal)} ↑${formatProbeBytes(txTotal)}`}>
          {text(language, "累计", "Tot")} ↓{formatProbeBytes(rxTotal)} ↑{formatProbeBytes(txTotal)}
        </span>
      </div>

      {/* Footer (aligned across all cards) */}
      <div className="lg-probe-footer">
        <span className="lg-probe-docker mono">
          {typeof m.docker_total === "number"
            ? `Docker ${m.docker_running ?? 0}/${m.docker_total}`
            : formatTime(node.last_seen_at, language)}
        </span>
        <div className="lg-probe-actions">
          {onOpenSshFirewall && (
            <button
              type="button"
              className="lg-btn sm"
              onClick={(e) => {
                e.stopPropagation();
                onOpenSshFirewall(node.node_id);
              }}
            >
              <Shield size={12} /> {text(language, "安全防护", "Protect")}
            </button>
          )}
          <button
            type="button"
            className="lg-btn sm primary"
            onClick={(e) => {
              e.stopPropagation();
              onSelectNode(node.node_id);
            }}
          >
            {text(language, "详情", "Details")}
          </button>
        </div>
      </div>
    </div>
  );
});

export function NodesConsoleView({
  language,
  currentUser,
  activeNodeId,
  refreshTick,
  onSelectNode,
  onSelectEvent,
  onOpenSshFirewall,
}: {
  language: Language;
  currentUser: AuthUser | null;
  activeNodeId: string | null;
  refreshTick: number;
  onSelectNode: (nodeId: string | null) => void;
  onSelectEvent: (target: { id: string; target_type: string }) => void;
  onOpenSshFirewall?: (nodeId: string) => void;
}) {
  const [nodes, setNodes] = useState<V2NodeRow[]>([]);
  const [total, setTotal] = useState(0);
  const [groups, setGroups] = useState<V2NodeGroup[]>([]);
  const [q, setQ] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [groupFilter, setGroupFilter] = useState("");
  const [viewMode, setViewMode] = useState<"card" | "table">("card");
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [lastSyncedAt, setLastSyncedAt] = useState<Date | null>(null);
  const [syncingSilently, setSyncingSilently] = useState(false);
  const hasLoadedRef = useRef(false);
  const [error, setError] = useState("");
  const [showGroupForm, setShowGroupForm] = useState(false);
  const [groupName, setGroupName] = useState("");
  const [groupDesc, setGroupDesc] = useState("");
  const [showEnrollPanel, setShowEnrollPanel] = useState(false);
  const [showReleasesPanel, setShowReleasesPanel] = useState(false);
  const [releases, setReleases] = useState<V2AgentRelease[]>([]);
  const [enrollLabel, setEnrollLabel] = useState("");
  const [enrollGroupId, setEnrollGroupId] = useState("");
  const [enrollments, setEnrollments] = useState<V2EnrollmentRow[]>([]);
  const [createdEnrollment, setCreatedEnrollment] = useState<V2CreatedEnrollment | null>(null);
  const [enrollBusy, setEnrollBusy] = useState(false);
  const [copiedEnroll, setCopiedEnroll] = useState(false);
  const [copiedBootstrap, setCopiedBootstrap] = useState(false);

  // Full load (initial mount or filter/admin changes) — never flashes skeleton once data is on screen
  const load = useCallback(async (silent = false) => {
    if (!silent && !hasLoadedRef.current) {
      setLoading(true);
    } else if (silent) {
      setSyncingSilently(true);
    }
    setError("");
    try {
      const [nodesRes, groupsRes, relRes] = await Promise.all([
        fetchNodesV2({ q, status: statusFilter, group_id: groupFilter, limit: 50, offset }),
        fetchGroupsV2(),
        fetchAgentReleasesV2().catch(() => ({ items: [] as V2AgentRelease[], latest_by_arch: {} })),
      ]);
      setNodes((prev) => mergeNodesPreservingIdentity(prev, nodesRes.items || []));
      setTotal(nodesRes.total || 0);
      setGroups(groupsRes.items || []);
      setReleases(relRes.items || []);
      hasLoadedRef.current = true;
      setLastSyncedAt(new Date());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
      setSyncingSilently(false);
    }
  }, [q, statusFilter, groupFilter, offset]);

  // Lightweight partial refresh: ONLY fetches live node metrics/status and patches changed cards in-place
  const refreshNodesPartially = useCallback(async () => {
    setSyncingSilently(true);
    try {
      const nodesRes = await fetchNodesV2({ q, status: statusFilter, group_id: groupFilter, limit: 50, offset });
      setNodes((prev) => mergeNodesPreservingIdentity(prev, nodesRes.items || []));
      setTotal(nodesRes.total || 0);
      hasLoadedRef.current = true;
      setLastSyncedAt(new Date());
    } catch {
      // Keep existing live cards intact on transient background poll error
    } finally {
      setSyncingSilently(false);
    }
  }, [q, statusFilter, groupFilter, offset]);

  const upgrade = useAgentUpgradeDispatcher(language, () => load(true));

  const loadEnrollments = useCallback(async () => {
    if (currentUser?.role !== "admin") return;
    try {
      const res = await fetchEnrollmentsV2();
      setEnrollments(res.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [currentUser?.role]);

  useEffect(() => {
    void load(hasLoadedRef.current);
  }, [load]);

  // Global refreshTick triggers silent partial refresh instead of full page reload
  useEffect(() => {
    if (refreshTick > 0 && hasLoadedRef.current) {
      void refreshNodesPartially();
    }
  }, [refreshTick, refreshNodesPartially]);

  // Auto partial refresh of live probe metrics every 10 seconds while tab is visible
  useEffect(() => {
    if (activeNodeId) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void refreshNodesPartially();
      }
    }, 10000);
    return () => window.clearInterval(timer);
  }, [activeNodeId, refreshNodesPartially]);

  const statusCounts = useMemo(() => {
    let online = 0;
    let stale = 0;
    let offline = 0;
    for (const n of nodes) {
      if (n.status === "fresh") online += 1;
      else if (n.status === "stale") stale += 1;
      else offline += 1;
    }
    return { total: nodes.length, online, stale, offline };
  }, [nodes]);

  const handleSelectNodeStable = useCallback((id: string) => onSelectNode(id), [onSelectNode]);
  const handleTriggerUpgradeStable = useCallback(
    (node: V2NodeRow) => {
      void upgrade.triggerUpgrade(node);
    },
    [upgrade],
  );

  useEffect(() => {
    if (showEnrollPanel && currentUser?.role === "admin") {
      void loadEnrollments();
    }
  }, [showEnrollPanel, currentUser?.role, loadEnrollments]);

  async function submitEnrollment(event: React.FormEvent) {
    event.preventDefault();
    setEnrollBusy(true);
    setError("");
    try {
      const res = await createEnrollmentV2({
        label: enrollLabel.trim() || undefined,
        group_id: enrollGroupId || null,
      });
      setCreatedEnrollment(res);
      setEnrollLabel("");
      await loadEnrollments();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setEnrollBusy(false);
    }
  }

  async function revokeEnrollment(id: string) {
    setError("");
    try {
      await deleteEnrollmentV2(id);
      await loadEnrollments();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function submitGroup(event: React.FormEvent) {
    event.preventDefault();
    if (!groupName.trim()) return;
    try {
      await createGroupV2({ name: groupName.trim(), description: groupDesc.trim() });
      setGroupName("");
      setGroupDesc("");
      setShowGroupForm(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  if (activeNodeId) {
    return (
      <NodeDetailPanel
        nodeId={activeNodeId}
        groups={groups}
        currentUser={currentUser}
        language={language}
        refreshTick={refreshTick}
        onBack={() => onSelectNode(null)}
        onSelectEvent={onSelectEvent}
        onUpdated={load}
      />
    );
  }

  const isAdmin = currentUser?.role === "admin";

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div className="lg-filter-bar" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", flex: "1 1 auto" }}>
          <input
            className="lg-input"
            style={{ width: 220, flex: "0 1 220px" }}
            value={q}
            onChange={(e) => {
              setOffset(0);
              setQ(e.target.value);
            }}
            placeholder={text(language, "搜索节点名 / 主机 / 分组", "Search node, host or group")}
          />
          <select
            className="lg-select"
            value={statusFilter}
            onChange={(e) => {
              setOffset(0);
              setStatusFilter(e.target.value);
            }}
          >
            <option value="all">{text(language, "全部状态", "All States")}</option>
            <option value="fresh">{text(language, "在线", "Online")}</option>
            <option value="stale">{text(language, "延迟", "Stale")}</option>
            <option value="offline">{text(language, "离线", "Offline")}</option>
            <option value="archived">{text(language, "已归档", "Archived")}</option>
          </select>
          <select
            className="lg-select"
            value={groupFilter}
            onChange={(e) => {
              setOffset(0);
              setGroupFilter(e.target.value);
            }}
          >
            <option value="">{text(language, "全部分组", "All Groups")}</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>{g.name} ({g.node_count})</option>
            ))}
          </select>
          <div style={{ display: "inline-flex", gap: 4 }}>
            <button
              type="button"
              className={`lg-btn sm ${viewMode === "card" ? "primary" : ""}`}
              onClick={() => setViewMode("card")}
              title={text(language, "探针卡片视图", "Card View")}
            >
              <LayoutGrid size={13} /> {text(language, "卡片", "Cards")}
            </button>
            <button
              type="button"
              className={`lg-btn sm ${viewMode === "table" ? "primary" : ""}`}
              onClick={() => setViewMode("table")}
              title={text(language, "表格列表视图", "List View")}
            >
              <List size={13} /> {text(language, "列表", "List")}
            </button>
          </div>
        </div>
        {isAdmin && (
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="lg-btn" type="button" onClick={() => setShowGroupForm((v) => !v)}>
              <FolderPlus size={14} /> {text(language, "新建分组", "New Group")}
            </button>
            <button className="lg-btn" type="button" onClick={() => setShowReleasesPanel((v) => !v)}>
              <Package size={14} />{" "}
              {text(
                language,
                `采集端分发 (${releases.filter((r) => r.is_active && r.file_present).length})`,
                `Agent Releases (${releases.filter((r) => r.is_active && r.file_present).length})`,
              )}
            </button>
            <button className="lg-btn primary" type="button" onClick={() => setShowEnrollPanel((v) => !v)}>
              <Plus size={14} /> {text(language, "添加节点向导", "Enroll Node")}
            </button>
          </div>
        )}
      </div>

      {showReleasesPanel && isAdmin && (
        <AgentDistributionCard
          language={language}
          releases={releases}
          onChanged={load}
        />
      )}

      {showGroupForm && isAdmin && (
        <form className="lg-filter-bar" onSubmit={submitGroup}>
          <input
            className="lg-input"
            value={groupName}
            onChange={(e) => setGroupName(e.target.value)}
            placeholder={text(language, "分组名称", "Group name")}
          />
          <input
            className="lg-input"
            value={groupDesc}
            onChange={(e) => setGroupDesc(e.target.value)}
            placeholder={text(language, "分组说明（可选）", "Description (optional)")}
          />
          <button className="lg-btn primary" type="submit">{text(language, "创建分组", "Create Group")}</button>
        </form>
      )}

      {showEnrollPanel && isAdmin && (
        <div className="lg-card">
          <div className="lg-card-head">
            <h3>{text(language, "一次性节点注册凭据（15 分钟有效）", "Node Enrollment Wizard (15 min TTL)")}</h3>
            <button className="lg-btn sm" type="button" onClick={() => void loadEnrollments()}>
              <RefreshCw size={12} /> {text(language, "刷新", "Refresh")}
            </button>
          </div>
          <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
            <form className="lg-filter-bar" onSubmit={submitEnrollment}>
              <input
                className="lg-input"
                value={enrollLabel}
                onChange={(e) => setEnrollLabel(e.target.value)}
                placeholder={text(language, "节点标识/标签（可选）", "Node label (optional)")}
              />
              <select className="lg-select" value={enrollGroupId} onChange={(e) => setEnrollGroupId(e.target.value)}>
                <option value="">{text(language, "默认未分组", "No group")}</option>
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>{g.name}</option>
                ))}
              </select>
              <button className="lg-btn primary" type="submit" disabled={enrollBusy}>
                {text(language, "生成一次性口令", "Issue Single-Use Token")}
              </button>
            </form>

            {createdEnrollment && (() => {
              const panelOrigin = typeof window !== "undefined" ? window.location.origin : "https://your-panel-url";
              const httpFlag = panelOrigin.startsWith("http://") ? " --allow-insecure-http" : "";
              const enrollCmd = `LITEGUARD_ENROLL_TOKEN=${createdEnrollment.enrollment_token} vps-sentinel panel enroll --panel-url ${panelOrigin}${httpFlag}${createdEnrollment.label ? ` --name "${createdEnrollment.label}"` : ""}`;
              const hasActiveReleases = releases.some((r) => r.is_active && r.file_present);
              const bootstrapCmd = `export LITEGUARD_ENROLL_TOKEN=${createdEnrollment.enrollment_token}${createdEnrollment.label ? ` LITEGUARD_NODE_LABEL="${createdEnrollment.label}"` : ""}; curl -fsSL "${panelOrigin}/api/v2/agent/bootstrap.sh" -H "Authorization: Bearer $LITEGUARD_ENROLL_TOKEN" | sudo -E sh`;
              return (
                <div className="lg-notice warn" style={{ display: "grid", gap: 10 }}>
                  {hasActiveReleases && (
                    <div style={{ display: "grid", gap: 6 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <strong>
                          {text(
                            language,
                            "方式 ① 全新主机一步安装并接入（直接由本面板分发二进制，不依赖 Git）：",
                            "Option 1 - Fresh VPS One-Step Install & Enroll (Panel-Hosted, No Git):",
                          )}
                        </strong>
                        <button
                          className="lg-btn sm primary"
                          type="button"
                          onClick={() => {
                            void copyTextToClipboard(bootstrapCmd).then((ok) => {
                              if (ok) {
                                setCopiedBootstrap(true);
                                window.setTimeout(() => setCopiedBootstrap(false), 2000);
                              }
                            });
                          }}
                        >
                          {copiedBootstrap ? <Check size={13} /> : <Copy size={13} />}
                          {copiedBootstrap ? text(language, "已复制安装命令", "Copied") : text(language, "复制一键安装命令", "Copy Bootstrap Command")}
                        </button>
                      </div>
                      <div className="mono" style={{ fontSize: 12, wordBreak: "break-all", padding: "8px 10px", background: "var(--lg-surface)", borderRadius: 6, border: "1px solid var(--lg-border)" }}>
                        {bootstrapCmd}
                      </div>
                    </div>
                  )}
                  <div style={{ display: "grid", gap: 6 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <strong>
                        {text(
                          language,
                          hasActiveReleases
                            ? "方式 ② 已有 vps-sentinel 主机接入（15 分钟内有效）："
                            : "接入步骤（口令仅显示一次，15 分钟内有效）：",
                          "Option 2 - Existing Agent Host Enrollment (15 min TTL):",
                        )}
                      </strong>
                      <button
                        className="lg-btn sm"
                        type="button"
                        onClick={() => {
                          void copyTextToClipboard(enrollCmd).then((ok) => {
                            if (ok) {
                              setCopiedEnroll(true);
                              window.setTimeout(() => setCopiedEnroll(false), 2000);
                            }
                          });
                        }}
                      >
                        {copiedEnroll ? <Check size={13} /> : <Copy size={13} />}
                        {copiedEnroll ? text(language, "已复制命令", "Copied") : text(language, "复制接入命令", "Copy Enroll Command")}
                      </button>
                    </div>
                    <div className="mono" style={{ fontSize: 12, wordBreak: "break-all", padding: "8px 10px", background: "var(--lg-surface)", borderRadius: 6, border: "1px solid var(--lg-border)" }}>
                      {enrollCmd}
                    </div>
                  </div>
                  <small style={{ color: "var(--lg-muted)", lineHeight: 1.5 }}>
                    {text(
                      language,
                      "Expires: ",
                      "Expires: ",
                    )}
                    <span className="mono">{formatTime(createdEnrollment.expires_at, language)}</span>
                  </small>
                </div>
              );
            })()}

            {enrollments.length > 0 && (
              <div className="lg-table-wrap">
                <table className="lg-table">
                  <thead>
                    <tr>
                      <th>{text(language, "标签", "Label")}</th>
                      <th>{text(language, "分组", "Group")}</th>
                      <th>{text(language, "状态", "Status")}</th>
                      <th>{text(language, "签发时间", "Created")}</th>
                      <th>{text(language, "过期时间", "Expires")}</th>
                      <th>{translate(language, "actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {enrollments.slice(0, 10).map((row) => (
                      <tr key={row.id}>
                        <td>{row.label || "-"}</td>
                        <td>{row.group_name || "-"}</td>
                        <td>
                          {row.consumed_at ? (
                            <span className="lg-badge ok">{text(language, "已使用", "Consumed")}</span>
                          ) : new Date(row.expires_at).getTime() < Date.now() ? (
                            <span className="lg-badge muted">{text(language, "已过期", "Expired")}</span>
                          ) : (
                            <span className="lg-badge warn">{text(language, "待注册", "Pending")}</span>
                          )}
                        </td>
                        <td className="mono">{formatTime(row.created_at, language)}</td>
                        <td className="mono">{formatTime(row.expires_at, language)}</td>
                        <td>
                          {!row.consumed_at && (
                            <button className="lg-btn sm danger" type="button" onClick={() => void revokeEnrollment(row.id)}>
                              {text(language, "作废", "Revoke")}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {upgrade.renderUpgradeBanner()}

      {/* Compact Status Filter Pills & Live Partial Refresh Indicator */}
      <div className="lg-probe-toolbar">
        <div className="lg-probe-pill-bar">
          {[
            { id: "all", label: text(language, "全部", "All"), count: statusFilter === "all" ? statusCounts.total : total },
            { id: "fresh", label: text(language, "在线", "Online"), count: statusFilter === "all" ? statusCounts.online : undefined },
            { id: "stale", label: text(language, "延迟", "Stale"), count: statusFilter === "all" ? statusCounts.stale : undefined },
            { id: "offline", label: text(language, "离线", "Offline"), count: statusFilter === "all" ? statusCounts.offline : undefined },
          ].map((pill) => (
            <button
              key={pill.id}
              type="button"
              className={`lg-probe-pill ${statusFilter === pill.id ? "active" : ""}`}
              onClick={() => {
                setOffset(0);
                setStatusFilter(pill.id);
              }}
            >
              <span>{pill.label}</span>
              {pill.count !== undefined && <span className="lg-probe-pill-count">{pill.count}</span>}
            </button>
          ))}
        </div>
        <div className="lg-probe-live-hint">
          <span className="lg-probe-live-dot" />
          <span>
            {text(language, "按名称排序 · 10秒局部刷新", "Sorted A-Z · 10s live update")}
            {lastSyncedAt
              ? ` · ${lastSyncedAt.toLocaleTimeString("zh-CN", { hour12: false })}`
              : ""}
          </span>
          <button
            type="button"
            className="lg-btn sm"
            style={{ height: 26, padding: "0 8px" }}
            disabled={syncingSilently}
            onClick={() => void refreshNodesPartially()}
            title={text(language, "立即局部刷新探针数据", "Refresh live metrics")}
          >
            <RefreshCw size={12} />
          </button>
        </div>
      </div>

      <StatePanel loading={!nodes.length && loading} error={error} empty={!loading && !nodes.length} language={language} />

      {nodes.length > 0 && viewMode === "card" && (
        <div className="lg-probe-grid">
          {nodes.map((node) => (
            <ServerProbeCard
              key={node.node_id}
              node={node}
              language={language}
              isAdmin={isAdmin}
              upgradeBusy={upgrade.busyNodeId === node.node_id}
              onSelectNode={handleSelectNodeStable}
              onOpenSshFirewall={onOpenSshFirewall}
              onTriggerUpgrade={handleTriggerUpgradeStable}
            />
          ))}
        </div>
      )}

      {nodes.length > 0 && viewMode === "table" && (
        <div className="lg-card">
          <div className="lg-card-body">
            <div className="lg-table-wrap">
              <table className="lg-table">
                <thead>
                  <tr>
                    <th>{text(language, "节点名称", "Node Name")}</th>
                    <th>{text(language, "分组", "Group")}</th>
                    <th>{translate(language, "status")}</th>
                    <th>{text(language, "Agent 版本", "Version")}</th>
                    <th>{text(language, "待处理风险", "Pending")}</th>
                    <th>{text(language, "能力模块", "Capabilities")}</th>
                    <th>{text(language, "策略版本", "Policy")}</th>
                    <th>{text(language, "最后上报", "Last Seen")}</th>
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((node) => (
                    <tr className="clickable" key={node.node_id} onClick={() => onSelectNode(node.node_id)}>
                      <td>
                        <strong className="mono">{node.node_name}</strong>
                      </td>
                      <td>{node.group_name || "-"}</td>
                      <td><NodeStatusBadge status={node.status} language={language} /></td>
                      <td className="mono">
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <span>
                            v{node.agent_version}
                            {node.arch ? ` (${node.arch})` : ""}
                          </span>
                          {node.upgrade_available && node.latest_agent_version && (
                            <>
                              <span className="lg-badge warn">
                                {text(language, `可升 v${node.latest_agent_version}`, `-> v${node.latest_agent_version}`)}
                              </span>
                              {isAdmin && (
                                <button
                                  className="lg-btn sm primary"
                                  type="button"
                                  disabled={upgrade.busyNodeId === node.node_id}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    void upgrade.triggerUpgrade(node);
                                  }}
                                >
                                  <ArrowUpCircle size={12} />
                                  {upgrade.busyNodeId === node.node_id
                                    ? text(language, "下发中…", "Sending…")
                                    : text(language, "升级", "Upgrade")}
                                </button>
                              )}
                            </>
                          )}
                          {!node.upgrade_available && node.latest_agent_version && (
                            <span className="lg-badge pass">{text(language, "最新", "Latest")}</span>
                          )}
                        </div>
                      </td>
                      <td className="mono">{node.pending_risks}</td>
                      <td className="mono">{node.enabled_features.length}</td>
                      <td style={{ fontSize: 12.5 }}>
                        {node.policy_revision > 0
                          ? `rev.${node.policy_revision} · ${friendlyStatusLabel("nodePolicy", node.policy_state, language)}`
                          : text(language, "默认本地策略", "Local Default")}
                      </td>
                      <td className="mono">{formatTime(node.last_seen_at, language)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <small style={{ color: "var(--lg-muted)" }}>{offset + 1}-{offset + nodes.length} / {total}</small>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="lg-btn sm" type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>{translate(language, "prevPage")}</button>
                <button className="lg-btn sm" type="button" disabled={offset + 50 >= total} onClick={() => setOffset(offset + 50)}>{translate(language, "nextPage")}</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function EventsConsoleView({
  language,
  currentUser,
  selectedNodeId,
  initialStatusFilter,
  refreshTick,
  onSelectEvent,
  onMutated,
}: {
  language: Language;
  currentUser: AuthUser | null;
  selectedNodeId: string;
  initialStatusFilter?: string;
  refreshTick: number;
  onSelectEvent: (target: { id: string; target_type: string }) => void;
  onMutated?: () => void;
}) {
  const [viewMode, setViewMode] = useState<"triage" | "list" | "suppressions">(() =>
    initialStatusFilter && !["all", "needs_review", "investigating"].includes(initialStatusFilter)
      ? "list"
      : "triage",
  );
  const [targetType, setTargetType] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [category, setCategory] = useState("all");
  const [status, setStatus] = useState(initialStatusFilter || "all");
  const [q, setQ] = useState("");
  const [limit, setLimit] = useState(50);
  const [offset, setOffset] = useState(0);
  const [items, setItems] = useState<V2EventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    if (initialStatusFilter) {
      setStatus(initialStatusFilter);
      if (!["all", "needs_review", "investigating"].includes(initialStatusFilter)) {
        setViewMode("list");
      } else {
        setViewMode("triage");
      }
    }
  }, [initialStatusFilter]);

  useEffect(() => {
    setOffset(0);
  }, [selectedNodeId]);

  const load = useCallback(async () => {
    if (viewMode !== "list") return;
    setLoading(true);
    setError("");
    try {
      const res = await fetchEventsV2({
        target_type: targetType,
        node_id: selectedNodeId || undefined,
        severity,
        category,
        status,
        q,
        limit,
        offset,
      });
      setItems(res.items || []);
      setTotal(res.total || 0);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [viewMode, targetType, selectedNodeId, severity, category, status, q, limit, offset]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  const canExport = Boolean(currentUser?.role === "admin" || currentUser?.can_export);

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <EventsModeTabs language={language} mode={viewMode} onChange={setViewMode} />

      {viewMode === "triage" ? (
        <EventsGroupedTriageSection
          language={language}
          currentUser={currentUser}
          selectedNodeId={selectedNodeId}
          refreshTick={refreshTick}
          onSelectEvent={onSelectEvent}
          onMutated={onMutated}
        />
      ) : viewMode === "suppressions" ? (
        <EventSuppressionsPanel
          language={language}
          currentUser={currentUser}
          refreshTick={refreshTick}
          onMutated={onMutated}
        />
      ) : (
        <>
      <div className="lg-filter-bar">
        <select className="lg-select" value={targetType} onChange={(e) => { setOffset(0); setTargetType(e.target.value); }}>
          <option value="all">{text(language, "全部类型", "All Types")}</option>
          <option value="finding">{text(language, "单条告警", "Finding")}</option>
          <option value="incident">{text(language, "关联事件", "Incident")}</option>
          <option value="baseline_drift">{text(language, "基线漂移", "Baseline Drift")}</option>
        </select>
        <select className="lg-select" value={severity} onChange={(e) => { setOffset(0); setSeverity(e.target.value); }}>
          <option value="all">{text(language, "全部风险", "All Severities")}</option>
          <option value="critical">{text(language, "严重", "Critical")}</option>
          <option value="high">{text(language, "高危", "High")}</option>
          <option value="medium">{text(language, "中危", "Medium")}</option>
          <option value="low">{text(language, "低危", "Low")}</option>
        </select>
        <select className="lg-select" value={category} onChange={(e) => { setOffset(0); setCategory(e.target.value); }}>
          <option value="all">{text(language, "全部类别", "All Categories")}</option>
          <option value="ssh">SSH</option>
          <option value="account">{text(language, "账号", "Accounts")}</option>
          <option value="file">{text(language, "文件", "Files")}</option>
          <option value="persistence">{text(language, "持久化", "Persistence")}</option>
          <option value="process">{text(language, "进程", "Process")}</option>
          <option value="network">{text(language, "网络", "Network")}</option>
        </select>
        <select className="lg-select" value={status} onChange={(e) => { setOffset(0); setStatus(e.target.value); }}>
          <option value="all">{text(language, "全部状态", "All States")}</option>
          <option value="needs_review">{text(language, "待处理", "Needs Review")}</option>
          <option value="investigating">{text(language, "处理中", "Investigating")}</option>
          <option value="confirmed">{text(language, "已确认风险", "Confirmed")}</option>
          <option value="false_positive">{text(language, "误报", "False Positive")}</option>
          <option value="accepted">{text(language, "已接受风险", "Accepted")}</option>
          <option value="closed">{text(language, "已关闭", "Closed")}</option>
        </select>
        <input
          className="lg-input"
          value={q}
          onChange={(e) => { setOffset(0); setQ(e.target.value); }}
          placeholder={text(language, "关键字（规则/路径/摘要）", "Keyword (rule, subject)")}
        />
        <select className="lg-select" value={String(limit)} onChange={(e) => { setOffset(0); setLimit(Number(e.target.value)); }}>
          {[25, 50, 100, 200].map((n) => (
            <option key={n} value={n}>{n} / {text(language, "页", "page")}</option>
          ))}
        </select>
        {canExport && (
          <a
            className="lg-btn"
            href={eventsExportUrlV2({
              target_type: targetType,
              node_id: selectedNodeId || undefined,
              severity,
              category,
              status,
              q,
            })}
            download="liteguard-events.csv"
          >
            <Download size={14} /> {text(language, "导出 CSV", "Export CSV")}
          </a>
        )}
      </div>

      <StatePanel loading={!items.length && loading} error={error} empty={!loading && !items.length} language={language} />

      {items.length > 0 && (
        <div className="lg-card">
          <div className="lg-card-body">
            <div className="lg-table-wrap">
              <table className="lg-table">
                <thead>
                  <tr>
                    <th>{translate(language, "timestamp")}</th>
                    <th>{text(language, "节点", "Node")}</th>
                    <th>{translate(language, "severity")}</th>
                    <th>{translate(language, "category")}</th>
                    <th>{translate(language, "rule_id")}</th>
                    <th>{text(language, "事件摘要", "Summary")}</th>
                    <th>{text(language, "次数", "Count")}</th>
                    <th>{translate(language, "status")}</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr
                      className="clickable"
                      key={`${item.target_type}:${item.id}`}
                      onClick={() => onSelectEvent({ id: item.id, target_type: item.target_type })}
                    >
                      <td className="mono">{formatTime(item.timestamp, language)}</td>
                      <td className="mono">{item.node_name}</td>
                      <td><SeverityBadge severity={item.severity} language={language} /></td>
                      <td>{categoryLabel(item.category, language)}</td>
                      <td className="mono">{item.rule_id}</td>
                      <td>
                        <div>{localizeRuleTitle(item.rule_id, item.title, language)}</div>
                        <small className="mono" style={{ color: "var(--lg-muted)" }}>{localizeEventSubject(item.subject, language)}</small>
                      </td>
                      <td className="mono">{item.count ?? 1}</td>
                      <td><EventStatusBadge status={item.status} language={language} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <small style={{ color: "var(--lg-muted)" }}>{offset + 1}-{offset + items.length} / {total}</small>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="lg-btn sm" type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>{translate(language, "prevPage")}</button>
                <button className="lg-btn sm" type="button" disabled={offset + limit >= total} onClick={() => setOffset(offset + limit)}>{translate(language, "nextPage")}</button>
              </div>
            </div>
          </div>
        </div>
      )}
        </>
      )}
    </div>
  );
}

export function DefenseConsoleView({
  language,
  currentUser,
  selectedNodeId,
  refreshTick,
  onRefreshUser,
}: {
  language: Language;
  currentUser: AuthUser | null;
  selectedNodeId: string;
  refreshTick: number;
  onRefreshUser?: () => Promise<void> | void;
}) {
  const [tab, setTab] = useState<"bans" | "whitelist" | "rules" | "commands">("bans");
  const [bans, setBans] = useState<V2BanRow[]>([]);
  const [bansTotal, setBansTotal] = useState(0);
  const [banStatus, setBanStatus] = useState("active");
  const [banQuery, setBanQuery] = useState("");
  const [banOffset, setBanOffset] = useState(0);
  const [whitelist, setWhitelist] = useState<V2WhitelistEntry[]>([]);
  const [cidr, setCidr] = useState("");
  const [wlScope, setWlScope] = useState<"global" | "group" | "node">("global");
  const [wlTarget, setWlTarget] = useState("");
  const [wlReason, setWlReason] = useState("");
  const [conflictMsg, setConflictMsg] = useState("");
  const [commands, setCommands] = useState<V2CommandRow[]>([]);
  const [cmdNodes, setCmdNodes] = useState<V2NodeRow[]>([]);
  const [wlGroups, setWlGroups] = useState<V2NodeGroup[]>([]);
  const [cmdNodeId, setCmdNodeId] = useState("");
  const [cmdType, setCmdType] = useState<"temp_ban_ip" | "contain_ip" | "remediate_risk" | "unban_ip" | "run_checks" | "apply_policy">("temp_ban_ip");
  const [cmdIp, setCmdIp] = useState("");
  const [cmdTtl, setCmdTtl] = useState("900");
  const [remedAction, setRemedAction] = useState("fix_ssh_key_permissions");
  const [cmdNotice, setCmdNotice] = useState("");
  const [cmdBusy, setCmdBusy] = useState(false);
  const [reauthNeeded, setReauthNeeded] = useState(false);
  const [reauthPassword, setReauthPassword] = useState("");
  const [reauthMfaCode, setReauthMfaCode] = useState("");
  const [reauthBusy, setReauthBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    setBanOffset(0);
  }, [selectedNodeId]);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      if (tab === "bans") {
        const res = await fetchBansV2({
          node_id: selectedNodeId || undefined,
          status: banStatus,
          q: banQuery,
          limit: 50,
          offset: banOffset,
        });
        setBans(res.items || []);
        setBansTotal(res.total || 0);
      } else if (tab === "whitelist") {
        const [res, grpRes, nodesRes] = await Promise.all([
          fetchWhitelistV2(),
          fetchGroupsV2().catch(() => ({ items: [] as V2NodeGroup[] })),
          fetchNodesV2({ limit: 200 }).catch(() => ({ items: [] as V2NodeRow[] })),
        ]);
        setWhitelist(res.items || []);
        setWlGroups(grpRes.items || []);
        setCmdNodes(nodesRes.items || []);
      } else if (tab === "commands") {
        if (!currentUser || currentUser.role === "viewer") {
          setCommands([]);
          setCmdNodes([]);
          return;
        }
        const [cmdRes, nodesRes] = await Promise.all([
          fetchCommandsV2(),
          fetchNodesV2({ limit: 200 }),
        ]);
        setCommands(cmdRes.items || []);
        setCmdNodes(nodesRes.items || []);
        if (!cmdNodeId && selectedNodeId) {
          setCmdNodeId(selectedNodeId);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [tab, selectedNodeId, banStatus, banQuery, banOffset, cmdNodeId, currentUser]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  async function submitWhitelist(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    setConflictMsg("");
    try {
      const res = await createWhitelistV2({
        cidr: cidr.trim(),
        scope: wlScope,
        target_id: wlScope === "global" ? "" : wlTarget.trim(),
        reason: wlReason.trim(),
      });
      setCidr("");
      setWlReason("");
      if (res.conflicting_active_bans > 0) {
        setConflictMsg(
          text(
            language,
            `提示：当前存在 ${res.conflicting_active_bans} 条活跃封禁与该白名单匹配，请按本地授权或 M5 解封流程核实。`,
            `Conflict notice: ${res.conflicting_active_bans} active bans match this whitelist CIDR.`,
          ),
        );
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleDeleteWl(id: string) {
    setError("");
    try {
      await deleteWhitelistV2(id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  const isAdmin = currentUser?.role === "admin";
  const canIssueCommand = Boolean(isAdmin || currentUser?.can_block);
  const canViewCommands = Boolean(currentUser && currentUser.role !== "viewer");
  const effectiveCmdNode = cmdNodeId || selectedNodeId || cmdNodes[0]?.node_id || "";
  const selectedTargetNode = cmdNodes.find((n) => n.node_id === effectiveCmdNode) || null;

  async function queuePendingCommand() {
    const args: Record<string, unknown> =
      cmdType === "temp_ban_ip" || cmdType === "contain_ip"
        ? { ip: cmdIp.trim(), ttl_seconds: Number(cmdTtl) || (cmdType === "contain_ip" ? 3600 : 900) }
        : cmdType === "unban_ip"
          ? { ip: cmdIp.trim() }
          : cmdType === "remediate_risk"
            ? { action: remedAction }
            : {};
    await createCommandV2({
      node_id: effectiveCmdNode,
      command_type: cmdType,
      args,
    });
    setCmdIp("");
    setReauthNeeded(false);
    setCmdNotice(
      text(
        language,
        "签名远控指令已入队（Ed25519 签名校验 + 等待目标节点主动拉取）",
        "Signed command queued (waiting for node pull)",
      ),
    );
    await load();
  }

  async function submitRemoteCommand(event: React.FormEvent) {
    event.preventDefault();
    if (!effectiveCmdNode) return;
    setCmdBusy(true);
    setError("");
    setCmdNotice("");
    try {
      await queuePendingCommand();
    } catch (err) {
      if (err instanceof PanelApiError && err.code === "reauth_required") {
        setReauthNeeded(true);
      }
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setCmdBusy(false);
    }
  }

  async function submitReauthAndRetry(event: React.FormEvent) {
    event.preventDefault();
    setReauthBusy(true);
    setError("");
    try {
      await reauthSession({
        current_password: reauthPassword,
        mfa_code: reauthMfaCode.trim() || undefined,
      });
      setReauthPassword("");
      setReauthMfaCode("");
      setReauthNeeded(false);
      await onRefreshUser?.();
      await queuePendingCommand();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setReauthBusy(false);
    }
  }

  async function handleCancelCmd(id: string) {
    setError("");
    try {
      await cancelCommandV2(id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div className="lg-tabs">
        <button className={`lg-tab-btn ${tab === "bans" ? "active" : ""}`} type="button" onClick={() => setTab("bans")}>
          {text(language, "封禁中心", "Ban Center")}
        </button>
        <button className={`lg-tab-btn ${tab === "whitelist" ? "active" : ""}`} type="button" onClick={() => setTab("whitelist")}>
          {text(language, "白名单与救援免封", "Whitelist")}
        </button>
        <button className={`lg-tab-btn ${tab === "rules" ? "active" : ""}`} type="button" onClick={() => setTab("rules")}>
          {text(language, "响应阈值与边界", "Defense Rules & Bounds")}
        </button>
        {canViewCommands && (
          <button className={`lg-tab-btn ${tab === "commands" ? "active" : ""}`} type="button" onClick={() => setTab("commands")}>
            {text(language, "受限远控队列", "Constrained Commands")}
          </button>
        )}
      </div>

      {tab === "bans" && (
        <>
          <div className="lg-notice">
            {text(
              language,
              "Agent 防火墙封禁在被保护主机本地独立执行（nftables/iptables 自有集合，绝不 flush 用户原规则）；未授权中心远控的节点处于只读查看模式。",
              "Firewall bans execute autonomously on each agent host without flushing existing user rules. Read-only view unless constrained remote control is locally authorized.",
            )}
          </div>
          <div className="lg-filter-bar">
            <select className="lg-select" value={banStatus} onChange={(e) => { setBanOffset(0); setBanStatus(e.target.value); }}>
              <option value="active">{text(language, "当前活跃", "Active")}</option>
              <option value="expired">{text(language, "已过期历史", "Expired")}</option>
              <option value="all">{text(language, "全部记录", "All")}</option>
            </select>
            <input
              className="lg-input"
              value={banQuery}
              onChange={(e) => { setBanOffset(0); setBanQuery(e.target.value); }}
              placeholder={text(language, "搜索 IP / 规则 / 原因", "Filter IP, rule or reason")}
            />
          </div>
          <StatePanel loading={!bans.length && loading} error={error} empty={!loading && !bans.length} language={language} />
          {bans.length > 0 && (
            <div className="lg-card">
              <div className="lg-card-body">
                <div className="lg-table-wrap">
                  <table className="lg-table">
                    <thead>
                      <tr>
                        <th>IP / CIDR</th>
                        <th>{text(language, "节点", "Node")}</th>
                        <th>{translate(language, "rule_id")}</th>
                        <th>{translate(language, "reason")}</th>
                        <th>{text(language, "来源", "Origin")}</th>
                        <th>{text(language, "执行状态", "Firewall")}</th>
                        <th>{translate(language, "blocked_at")}</th>
                        <th>{translate(language, "expires_at")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {bans.map((b) => (
                        <tr key={b.id}>
                          <td className="mono">{b.ip}</td>
                          <td className="mono">{b.node_name || b.node_id}</td>
                          <td className="mono">{b.rule_id}</td>
                          <td>{b.reason}</td>
                          <td>{b.origin === "remote" ? text(language, "中心授权", "Remote") : text(language, "本地自动", "Local")}</td>
                          <td>
                            <span className={`lg-badge ${b.expired ? "closed" : b.firewall_present === false ? "unknown" : "pass"}`}>
                              {b.expired
                                ? text(language, "已过期", "Expired")
                                : b.firewall_present === false
                                  ? text(language, "未确认内核规则", "Unverified")
                                  : b.backend}
                            </span>
                          </td>
                          <td className="mono">{formatTime(b.blocked_at, language)}</td>
                          <td className="mono">{b.expires_at ? formatTime(b.expires_at, language) : text(language, "永久(本地)", "Permanent")}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <small style={{ color: "var(--lg-muted)" }}>{banOffset + 1}-{banOffset + bans.length} / {bansTotal}</small>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button className="lg-btn sm" type="button" disabled={banOffset === 0} onClick={() => setBanOffset(Math.max(0, banOffset - 50))}>{translate(language, "prevPage")}</button>
                    <button className="lg-btn sm" type="button" disabled={banOffset + 50 >= bansTotal} onClick={() => setBanOffset(banOffset + 50)}>{translate(language, "nextPage")}</button>
                  </div>
                </div>
              </div>
            </div>
          )}
        </>
      )}

      {tab === "whitelist" && (
        <>
          <div className="lg-notice">
            {text(
              language,
              "白名单会保留各节点本地救援地址不被覆盖；不自动将整个私网或代理网关加入免封名单。",
              "Local host rescue allowlists always take precedence; private/proxy subnets are never implicitly trusted.",
            )}
          </div>
          {conflictMsg && <div className="lg-notice warn">{conflictMsg}</div>}
          {isAdmin && (
            <form className="lg-filter-bar" onSubmit={submitWhitelist}>
              <input className="lg-input mono" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder={text(language, "输入免封 IP 或网段（如 203.0.113.10）", "IP or CIDR (e.g. 203.0.113.10)")} required />
              <select className="lg-select" value={wlScope} onChange={(e) => { setWlScope(e.target.value as "global" | "group" | "node"); setWlTarget(""); }}>
                <option value="global">{text(language, "全部服务器生效", "Global")}</option>
                <option value="group">{text(language, "按服务器分组", "Group")}</option>
                <option value="node">{text(language, "仅单台服务器", "Single Node")}</option>
              </select>
              {wlScope === "group" && (
                wlGroups.length > 0 ? (
                  <select className="lg-select" value={wlTarget} onChange={(e) => setWlTarget(e.target.value)} required>
                    <option value="">{text(language, "请选择目标分组", "Select group")}</option>
                    {wlGroups.map((g) => (
                      <option key={g.id} value={g.id}>{g.name} ({g.node_count})</option>
                    ))}
                  </select>
                ) : (
                  <input className="lg-input mono" value={wlTarget} onChange={(e) => setWlTarget(e.target.value)} placeholder={text(language, "输入分组 ID", "Group ID")} required />
                )
              )}
              {wlScope === "node" && (
                cmdNodes.length > 0 ? (
                  <select className="lg-select" value={wlTarget} onChange={(e) => setWlTarget(e.target.value)} required>
                    <option value="">{text(language, "请选择目标服务器", "Select server")}</option>
                    {cmdNodes.map((n) => (
                      <option key={n.node_id} value={n.node_id}>{n.node_name}</option>
                    ))}
                  </select>
                ) : (
                  <input className="lg-input mono" value={wlTarget} onChange={(e) => setWlTarget(e.target.value)} placeholder={text(language, "输入服务器 node_id", "Node ID")} required />
                )
              )}
              <input className="lg-input" value={wlReason} onChange={(e) => setWlReason(e.target.value)} placeholder={text(language, "备注原因（如 公司固定出口 IP）", "Reason (e.g. Office static IP)")} />
              <button className="lg-btn primary" type="submit" disabled={!cidr.trim() || (wlScope !== "global" && !wlTarget.trim())}>{text(language, "添加白名单", "Add Whitelist")}</button>
            </form>
          )}
          <StatePanel loading={!whitelist.length && loading} error={error} empty={!loading && !whitelist.length} language={language} />
          {whitelist.length > 0 && (
            <div className="lg-card">
              <div className="lg-card-body">
                <div className="lg-table-wrap">
                  <table className="lg-table">
                    <thead>
                      <tr>
                        <th>IP / CIDR</th>
                        <th>{text(language, "作用范围", "Scope")}</th>
                        <th>{translate(language, "reason")}</th>
                        <th>{text(language, "创建人", "By")}</th>
                        <th>{translate(language, "updated_at")}</th>
                        {isAdmin && <th>{translate(language, "actions")}</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {whitelist.map((w) => {
                        const targetLabel = w.scope === "global"
                          ? text(language, "全部服务器", "Global")
                          : w.scope === "group"
                            ? `${text(language, "分组", "Group")}: ${wlGroups.find((g) => g.id === w.target_id)?.name || w.target_id}`
                            : `${text(language, "服务器", "Node")}: ${cmdNodes.find((n) => n.node_id === w.target_id)?.node_name || w.target_id}`;
                        return (
                        <tr key={w.id}>
                          <td className="mono">{w.cidr}</td>
                          <td>{targetLabel}</td>
                          <td>{w.reason || "-"}</td>
                          <td>{w.created_by}</td>
                          <td className="mono">{formatTime(w.updated_at, language)}</td>
                          {isAdmin && (
                            <td>
                              <button className="lg-btn danger sm" type="button" onClick={() => void handleDeleteWl(w.id)}>
                                <Trash2 size={13} /> {text(language, "移除", "Remove")}
                              </button>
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
        </>
      )}

      {tab === "rules" && (
        <div className="lg-card">
          <div className="lg-card-head"><h3>{text(language, "默认防御策略与硬性安全边界", "Default Response Bounds")}</h3></div>
          <div className="lg-card-body">
            <div className="lg-table-wrap">
              <table className="lg-table">
                <thead>
                  <tr>
                    <th>{text(language, "规则参数", "Rule Parameter")}</th>
                    <th>{text(language, "默认建议", "Default")}</th>
                    <th>{text(language, "允许边界", "Enforced Bounds")}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr><td>SSH 爆破窗口</td><td className="mono">300s</td><td className="mono">60–3600s</td></tr>
                  <tr><td>SSH 失败阈值</td><td className="mono">10 次</td><td className="mono">3–1000 次</td></tr>
                  <tr><td>临时封禁时长</td><td className="mono">900s</td><td className="mono">60–86400s（远程封禁上限 24h）</td></tr>
                  <tr><td>永久封禁</td><td className="mono">默认关闭</td><td>仅本机配置显式开启，禁止中心触发永久封禁</td></tr>
                  <tr><td>单节点最大有效封禁</td><td className="mono">4096 条</td><td>超限保留现有并告警，禁止无限扩张内核表</td></tr>
                  <tr><td>免封地址保护</td><td className="mono">Loopback/Multicast/Unspecified/救援白名单</td><td>本地硬拦截，中心策略与命令不可覆盖</td></tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === "commands" && canViewCommands && (
        <div style={{ display: "grid", gap: 14 }}>
          <div className="lg-notice">
            {text(
              language,
              "独立安全闸门：默认仅监控关闭远控；仅限已在节点本地 CLI 明确授权（控制公钥固定 + 本地白名单/救援边界 + TOTP 近期确认）后方可下发 4 类白名单动作。",
              "Constrained Remote Control Gate: disabled by default until locally opted in via `vps-sentinel control enable`; requires TOTP + recent reauth.",
            )}
          </div>
          {cmdNotice && <div className="lg-notice">{cmdNotice}</div>}
          <StatePanel loading={!commands.length && loading} error={error} empty={false} language={language} />

          {reauthNeeded && canIssueCommand && (
            <form className="lg-card" onSubmit={submitReauthAndRetry}>
              <div className="lg-card-head">
                <h3>{text(language, "敏感操作近期二次验证 (Re-auth)", "Security Re-authentication Required")}</h3>
              </div>
              <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
                <small style={{ color: "var(--lg-muted)" }}>
                  {text(
                    language,
                    "下发签名远控指令前需确认当前账户密码（若已开启 TOTP 还需输入动态码），确认后 5 分钟内有效。",
                    "Verify your current password (and TOTP if enabled) before queuing a remote command. Valid for 5 minutes.",
                  )}
                </small>
                <div className="lg-filter-bar">
                  <input
                    className="lg-input"
                    type="password"
                    autoComplete="current-password"
                    value={reauthPassword}
                    onChange={(e) => setReauthPassword(e.target.value)}
                    placeholder={translate(language, "currentPasswordLabel")}
                    required
                  />
                  {currentUser?.totp_enabled && (
                    <input
                      className="lg-input mono"
                      value={reauthMfaCode}
                      onChange={(e) => setReauthMfaCode(e.target.value)}
                      placeholder={translate(language, "totpCodePlaceholder")}
                      required
                    />
                  )}
                  <button className="lg-btn primary" type="submit" disabled={reauthBusy}>
                    {text(language, "确认验证并下发", "Verify & Dispatch")}
                  </button>
                  <button className="lg-btn" type="button" onClick={() => setReauthNeeded(false)}>
                    {translate(language, "cancelBtn")}
                  </button>
                </div>
              </div>
            </form>
          )}

          {canIssueCommand && (
            <form className="lg-card" onSubmit={submitRemoteCommand}>
              <div className="lg-card-head">
                <h3>{text(language, "发起签名受限控制指令（Ed25519）", "Dispatch Signed Constrained Command")}</h3>
              </div>
              <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
                <div className="lg-filter-bar">
                  <select className="lg-select" value={effectiveCmdNode} onChange={(e) => setCmdNodeId(e.target.value)}>
                    {cmdNodes.map((n) => (
                      <option key={n.node_id} value={n.node_id}>
                        {n.node_name} {n.remote_control_enabled ? "✅ [已授权]" : "🔒 [仅本地监控]"}
                      </option>
                    ))}
                  </select>
                  <select
                    className="lg-select"
                    value={cmdType}
                    onChange={(e) => setCmdType(e.target.value as "temp_ban_ip" | "contain_ip" | "remediate_risk" | "unban_ip" | "run_checks" | "apply_policy")}
                  >
                    <option value="temp_ban_ip">{text(language, "临时封禁入站 IP (<=24h)", "Temp Ban IP")}</option>
                    <option value="contain_ip">{text(language, "双向包围阻断 IP (INPUT+OUTPUT)", "Contain IP Bidirectionally")}</option>
                    <option value="remediate_risk">{text(language, "一键安全加固修复（闭环白名单）", "Remediate Security Risk")}</option>
                    <option value="unban_ip">{text(language, "解除临时封禁/包围", "Unban IP")}</option>
                    <option value="run_checks">{text(language, "触发安全基线全面体检", "Run Checks")}</option>
                    <option value="apply_policy">{text(language, "拉取同步已发布策略", "Sync Policy")}</option>
                  </select>
                  {(cmdType === "temp_ban_ip" || cmdType === "contain_ip" || cmdType === "unban_ip") && (
                    <input
                      className="lg-input mono"
                      value={cmdIp}
                      onChange={(e) => setCmdIp(e.target.value)}
                      placeholder="198.51.100.25 / 100.64.0.99"
                      required
                    />
                  )}
                  {(cmdType === "temp_ban_ip" || cmdType === "contain_ip") && (
                    <input
                      className="lg-input"
                      style={{ width: 130 }}
                      type="number"
                      min={60}
                      max={86400}
                      value={cmdTtl}
                      onChange={(e) => setCmdTtl(e.target.value)}
                      placeholder="TTL(60-86400s)"
                    />
                  )}
                  {cmdType === "remediate_risk" && (
                    <select className="lg-select" value={remedAction} onChange={(e) => setRemedAction(e.target.value)}>
                      <option value="fix_ssh_key_permissions">{text(language, "收紧 SSH 目录与私钥权限 (700/600)", "Fix SSH Key Permissions")}</option>
                      <option value="harden_ssh_root_login">{text(language, "按防失联规则收紧 Root SSH 登录", "Harden SSH Root Login")}</option>
                      <option value="harden_ssh_password_auth">{text(language, "确认公钥存在后关闭密码登录", "Disable SSH Password Auth")}</option>
                      <option value="isolate_mesh_ports">{text(language, "隔离 Tailscale/组网高危内网端口", "Isolate Mesh Lateral Ports")}</option>
                      <option value="unisolate_mesh_ports">{text(language, "解除 Tailscale/组网端口隔离", "Remove Mesh Port Isolation")}</option>
                    </select>
                  )}
                  <button
                    className="lg-btn primary"
                    type="submit"
                    disabled={cmdBusy || !selectedTargetNode || !selectedTargetNode.remote_control_enabled}
                  >
                    {text(language, "签名下发指令", "Sign & Queue")}
                  </button>
                </div>
                {selectedTargetNode && !selectedTargetNode.remote_control_enabled && (
                  <small style={{ color: "var(--lg-warn)" }}>
                    {text(
                      language,
                      `节点 ${selectedTargetNode.node_name} 未开启本地控制授权（AT-17）。请先在“集中策略”复制中心 Ed25519 公钥并在该节点执行 vps-sentinel control enable。`,
                      `Node ${selectedTargetNode.node_name} has remote_control_enabled=false; enable explicitly via CLI first.`,
                    )}
                  </small>
                )}
              </div>
            </form>
          )}

          <div className="lg-card">
            <div className="lg-card-head">
              <h3>{text(language, "最近 100 条远控队列与节点回执", "Command Queue & Execution Receipts")}</h3>
            </div>
            <div className="lg-table-wrap">
              {commands.length === 0 ? (
                <div className="lg-empty">{translate(language, "noData")}</div>
              ) : (
                <table className="lg-table">
                  <thead>
                    <tr>
                      <th>{translate(language, "timestamp")}</th>
                      <th>{text(language, "节点", "Node")}</th>
                      <th>{text(language, "动作", "Action")}</th>
                      <th>{text(language, "参数", "Args")}</th>
                      <th>{text(language, "状态", "State")}</th>
                      <th>{text(language, "执行回执与防火墙确认", "Receipt")}</th>
                      <th>{text(language, "发起人", "By")}</th>
                      <th>{translate(language, "actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {commands.map((c) => (
                      <tr key={c.id}>
                        <td className="mono">{formatTime(c.created_at, language)}</td>
                        <td>{c.node_name || c.node_id}</td>
                        <td className="mono">{c.command_type}</td>
                        <td style={{ fontSize: 12.5 }}>{formatCommandSummary(c.command_type, c.args, language)}</td>
                        <td>
                          <span className={`lg-badge ${c.state === "succeeded" ? "ok" : c.state === "rejected" || c.state === "failed" ? "high" : "info"}`}>
                            {friendlyStatusLabel("cmd", c.state, language)}
                          </span>
                        </td>
                        <td style={{ fontSize: 12 }}>{c.detail || c.actual_firewall_state || "-"}</td>
                        <td>{c.requested_by}</td>
                        <td>
                          {(c.state === "queued" || c.state === "delivered") && canIssueCommand && (
                            <button className="lg-btn sm danger" type="button" onClick={() => void handleCancelCmd(c.id)}>
                              {text(language, "取消", "Cancel")}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function HostConsoleView({
  language,
  currentUser,
  selectedNodeId,
  refreshTick,
  onSelectEvent,
  onRefreshUser,
}: {
  language: Language;
  currentUser?: AuthUser | null;
  selectedNodeId: string;
  refreshTick: number;
  onSelectEvent: (target: { id: string; target_type: string }) => void;
  onRefreshUser?: () => Promise<void> | void;
}) {
  const [section, setSection] = useState("ssh_firewall");
  const [items, setItems] = useState<V2EventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    setOffset(0);
  }, [selectedNodeId]);

  const sections = [
    { id: "ssh_firewall", label: text(language, "安全防护中心 (SSH/防火墙/拦截/权限)", "Protection Center") },
    { id: "live_network", label: text(language, "实时连接与端口", "Live Connections & Ports") },
    { id: "ssh", label: text(language, "SSH 审计", "SSH Audit") },
    { id: "accounts", label: text(language, "账号与权限", "Accounts") },
    { id: "integrity", label: text(language, "文件完整性", "Integrity") },
    { id: "persistence", label: text(language, "持久化项", "Persistence") },
    { id: "processes", label: text(language, "进程安全", "Processes") },
    { id: "network", label: text(language, "网络风险告警", "Network Alerts") },
  ];

  const load = useCallback(async () => {
    if (section === "live_network" || section === "ssh_firewall") {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const res = await fetchHostSummaryV2({
        section,
        node_id: selectedNodeId || undefined,
        limit: 50,
        offset,
      });
      setItems(res.items || []);
      setTotal(res.total || 0);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [section, selectedNodeId, offset]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div className="lg-tabs">
        {sections.map((s) => (
          <button
            key={s.id}
            type="button"
            className={`lg-tab-btn ${section === s.id ? "active" : ""}`}
            onClick={() => {
              setOffset(0);
              setSection(s.id);
            }}
          >
            {s.label}
          </button>
        ))}
      </div>

      {section === "ssh_firewall" ? (
        <SshFirewallControlPanel
          language={language}
          selectedNodeId={selectedNodeId}
          refreshTick={refreshTick}
          currentUser={currentUser}
          onRefreshUser={onRefreshUser}
        />
      ) : section === "live_network" ? (
        <LiveNetworkPanel
          language={language}
          selectedNodeId={selectedNodeId}
          refreshTick={refreshTick}
          currentUser={currentUser}
          onRefreshUser={onRefreshUser}
        />
      ) : (
        <>
          <div className="lg-notice">
            {section === "ssh" && text(language, "展示 SSH 认证趋势与 authorized_keys 公钥指纹漂移；严禁读取或上传用户私钥原文，普通成功登录不触发自动封禁。", "Displays SSH logins and key fingerprints; private keys are never collected.")}
            {section === "accounts" && text(language, "监控 /etc/passwd、UID 0 与 sudoers 权限变化，不读取 /etc/shadow 口令摘要。", "Monitors account/UID 0/sudo drift without reading shadow hashes.")}
            {section === "integrity" && text(language, "展示关键系统文件摘要、属主及权限漂移；严禁通过管理端直接读取或修改服务器任意文件内容。", "Shows file digest/permission drift only; arbitrary file editing is forbidden.")}
            {section === "persistence" && text(language, "监控 cron、systemd、ld.so.preload 等持久化变更；基线刷新须在本机确认后执行。", "Monitors persistence units and cron entries; trusted baseline refresh stays local.")}
            {section === "processes" && text(language, "结合 procfs、包归属与多重行为特征评分；单一高 CPU 不会被判定为挖矿。", "Uses multi-signal procfs behavioral scoring to reduce false positives.")}
            {section === "network" && text(language, "对比新公网监听端口、归属进程与可信代理来源，无法解析客户端 IP 时不误封代理。", "Tracks new listeners and service ownership with trusted proxy isolation.")}
          </div>

          <StatePanel loading={!items.length && loading} error={error} empty={!loading && !items.length} language={language} />

          {items.length > 0 && (
        <div className="lg-card">
          <div className="lg-card-body">
            <div className="lg-table-wrap">
              <table className="lg-table">
                <thead>
                  <tr>
                    <th>{translate(language, "timestamp")}</th>
                    <th>{text(language, "节点", "Node")}</th>
                    <th>{translate(language, "severity")}</th>
                    <th>{translate(language, "rule_id")}</th>
                    <th>{text(language, "对象与摘要", "Subject")}</th>
                    <th>{translate(language, "status")}</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr
                      className="clickable"
                      key={item.id}
                      onClick={() => onSelectEvent({ id: item.id, target_type: item.target_type })}
                    >
                      <td className="mono">{formatTime(item.timestamp, language)}</td>
                      <td className="mono">{item.node_name}</td>
                      <td><SeverityBadge severity={item.severity} language={language} /></td>
                      <td className="mono">{item.rule_id}</td>
                      <td>
                        <div>{localizeRuleTitle(item.rule_id, item.title, language)}</div>
                        <small className="mono" style={{ color: "var(--lg-muted)" }}>{localizeEventSubject(item.subject, language)}</small>
                      </td>
                      <td><EventStatusBadge status={item.status} language={language} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <small style={{ color: "var(--lg-muted)" }}>{offset + 1}-{offset + items.length} / {total}</small>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="lg-btn sm" type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>{translate(language, "prevPage")}</button>
                <button className="lg-btn sm" type="button" disabled={offset + 50 >= total} onClick={() => setOffset(offset + 50)}>{translate(language, "nextPage")}</button>
              </div>
            </div>
          </div>
        </div>
      )}
        </>
      )}
    </div>
  );
}

function scaCheckSafeAction(
  checkId: string,
  nodeId: string,
  language: Language,
): import("@/types").V2AiRecommendedAction[] {
  const map: Record<string, [string, string]> = {
    "SCA-001": ["harden_ssh_password_auth", text(language, "一键关闭 SSH 密码认证（防失联校验公钥）", "Disable SSH Password Auth")],
    "SCA-002": ["harden_ssh_root_login", text(language, "安全收紧 Root SSH 登录", "Harden Root SSH Login")],
    "SCA-004": ["fix_ssh_key_permissions", text(language, "一键收紧 SSH 目录与密钥权限 (700/600)", "Fix SSH Key Permissions")],
    "SCA-011": ["enable_nginx_access_log", text(language, "一键开启 Nginx 访问日志（自动校验回滚）", "Enable Nginx Access Logs")],
    "SCA-016": ["isolate_mesh_ports", text(language, "一键隔离组网敏感内网端口", "Isolate Mesh Lateral Ports")],
    "SCA-017": ["isolate_mesh_ports", text(language, "一键隔离组网敏感内网端口", "Isolate Mesh Lateral Ports")],
    "SCA-020": ["fix_all_improper_permissions", text(language, "一键收紧敏感文件与密钥权限", "Fix Sensitive Permissions")],
    "SCA-021": ["harden_mysql_secure_file_priv", text(language, "一键写入 MySQL secure_file_priv = NULL", "Harden MySQL secure_file_priv")],
  };
  const hit = map[checkId];
  if (!hit) return [];
  return [
    {
      priority: checkId === "SCA-020" || checkId === "SCA-016" || checkId === "SCA-017" || checkId === "SCA-021" ? "P0" : "P1",
      title: hit[1],
      reason: text(
        language,
        "由您手动确认后下发签名指令执行，内置防失联校验与配置语法自动回滚。",
        "Executed only upon explicit admin confirmation with anti-lockout verification & rollback.",
      ),
      node_id: nodeId,
      command_type: "remediate_risk",
      args: { action: hit[0] },
      cli_fallback: `sudo vps-sentinel remediate ${hit[0]}`,
    },
  ];
}

export function ChecksConsoleView({
  language,
  currentUser,
  selectedNodeId,
  refreshTick,
  onRefreshUser,
}: {
  language: Language;
  currentUser?: AuthUser | null;
  selectedNodeId: string;
  refreshTick: number;
  onRefreshUser?: () => Promise<void> | void;
}) {
  const [data, setData] = useState<V2ChecksResponse | null>(null);
  const [statusFilter, setStatusFilter] = useState("all");
  const [sevFilter, setSevFilter] = useState("all");
  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [showReport, setShowReport] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    setOffset(0);
  }, [selectedNodeId]);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetchChecksV2({
        node_id: selectedNodeId || undefined,
        status: statusFilter,
        severity: sevFilter,
        limit: 50,
        offset,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [selectedNodeId, statusFilter, sevFilter, offset]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div className="lg-notice" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <span>
          {text(
            language,
            "覆盖主机、Tailscale 防连锁、防失联、Docker 容器、SSH 审计与虚拟化快照共 24 项安全体检（SCA-001 至 SCA-024）。失败项支持闭环安全加固或复制本机一键修复命令。",
            "24 baseline security checks (SCA-001..024) including Docker, credential metadata, mesh isolation, SSH audit, and anti-lockout verification.",
          )}
        </span>
        <button className="lg-btn sm primary" type="button" onClick={() => setShowReport(true)}>
          <FileText size={13} /> {text(language, "生成完整体检报告", "Open Full Report")}
        </button>
      </div>
      {showReport && (
        <SecurityReportModal
          language={language}
          selectedNodeId={selectedNodeId}
          currentUser={currentUser}
          onClose={() => setShowReport(false)}
          onRefreshUser={onRefreshUser}
        />
      )}

      <StatePanel loading={!data && loading} error={error} language={language} />

      {data && (
        <>
          <section className="lg-kpi-grid">
            <div className="lg-kpi-card">
              <span className="lg-kpi-label">{text(language, "加权通过率", "Weighted Pass Rate")}</span>
              <strong className="lg-kpi-value">{data.summary.score !== null ? `${data.summary.score}%` : "-"}</strong>
              <span className="lg-kpi-sub">{text(language, "权重：严重5/高危3/中危2/低危1", "Weights: Crit 5/High 3/Med 2/Low 1")}</span>
            </div>
            <div className="lg-kpi-card">
              <span className="lg-kpi-label">{text(language, "检查覆盖率", "Check Coverage")}</span>
              <strong className="lg-kpi-value">
                {data.summary.coverage_percent !== null ? `${data.summary.coverage_percent}%` : "-"}
              </strong>
              <span className="lg-kpi-sub">{data.summary.determined} / {data.summary.applicable} {text(language, "已判定/适用", "determined / applicable")}</span>
            </div>
            <div className="lg-kpi-card">
              <span className="lg-kpi-label">{text(language, "不合规失败项", "Failed Checks")}</span>
              <strong className="lg-kpi-value">{data.summary.counts.fail || 0}</strong>
              <span className="lg-kpi-sub">{text(language, "高危失败项强制置顶", "Critical/high failures pinned on top")}</span>
            </div>
            <div className="lg-kpi-card">
              <span className="lg-kpi-label">{text(language, "未知 / 不适用", "Unknown / N/A")}</span>
              <strong className="lg-kpi-value">{(data.summary.counts.unknown || 0)} / {(data.summary.counts.not_applicable || 0)}</strong>
              <span className="lg-kpi-sub">{text(language, "不隐藏盲区", "Blind spots remain explicit")}</span>
            </div>
          </section>

          <div className="lg-filter-bar">
            <select className="lg-select" value={statusFilter} onChange={(e) => { setOffset(0); setStatusFilter(e.target.value); }}>
              <option value="all">{text(language, "全部结果", "All Statuses")}</option>
              <option value="fail">{text(language, "失败", "Fail")}</option>
              <option value="unknown">{text(language, "未知", "Unknown")}</option>
              <option value="pass">{text(language, "通过", "Pass")}</option>
              <option value="not_applicable">{text(language, "不适用", "Not Applicable")}</option>
            </select>
            <select className="lg-select" value={sevFilter} onChange={(e) => { setOffset(0); setSevFilter(e.target.value); }}>
              <option value="all">{text(language, "全部风险", "All Severities")}</option>
              <option value="critical">{text(language, "严重", "Critical")}</option>
              <option value="high">{text(language, "高危", "High")}</option>
              <option value="medium">{text(language, "中危", "Medium")}</option>
              <option value="low">{text(language, "低危", "Low")}</option>
            </select>
          </div>

          {(data.items.length || offset > 0) ? (
            <div className="lg-card">
              <div className="lg-card-body">
                <div className="lg-table-wrap">
                  <table className="lg-table">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>{text(language, "节点", "Node")}</th>
                        <th>{text(language, "检查项", "Title")}</th>
                        <th>{translate(language, "severity")}</th>
                        <th>{translate(language, "status")}</th>
                        <th>{text(language, "检查时间", "Checked At")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((chk) => {
                        const rowKey = `${chk.node_id}:${chk.check_id}`;
                        const isOpen = expanded === rowKey;
                        return (
                          <Fragment key={rowKey}>
                            <tr className="clickable" onClick={() => setExpanded(isOpen ? null : rowKey)}>
                              <td className="mono">
                                {isOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />} {chk.check_id}
                              </td>
                              <td className="mono">{chk.node_name || chk.node_id}</td>
                              <td>{chk.title}</td>
                              <td><SeverityBadge severity={chk.severity} language={language} /></td>
                              <td><CheckStatusBadge status={chk.status} language={language} /></td>
                              <td className="mono">{formatTime(chk.checked_at, language)}</td>
                            </tr>
                            {isOpen && (
                              <tr>
                                <td colSpan={6} style={{ background: "var(--lg-surface-muted)" }}>
                                  <div style={{ display: "grid", gap: 6, fontSize: 12.5 }}>
                                    <div><strong>{text(language, "检查证据：", "Evidence: ")}</strong><span className="mono">{chk.evidence_summary || "-"}</span></div>
                                    <div><strong>{text(language, "为什么有风险：", "Rationale: ")}</strong>{chk.rationale || "-"}</div>
                                    <div><strong>{text(language, "如何处理：", "Remediation: ")}</strong>{chk.remediation || "-"}</div>
                                    <div><strong>{text(language, "可能影响业务：", "Business Impact: ")}</strong>{chk.business_impact || "-"}</div>
                                    <div><strong>{text(language, "如何验证：", "Verification: ")}</strong><span className="mono">{chk.verification || "-"}</span></div>
                                    {chk.status !== "pass" && (
                                      <RecommendedActionsCard
                                        language={language}
                                        actions={scaCheckSafeAction(chk.check_id, chk.node_id || selectedNodeId || "", language)}
                                        currentUser={currentUser}
                                        analysisId={`sca-${chk.check_id}`}
                                        defaultNodeId={chk.node_id || selectedNodeId || ""}
                                        title={text(language, "安全加固与一键修复：", "One-Click Safe Remediation:")}
                                        onExecuted={load}
                                        onRefreshUser={onRefreshUser}
                                      />
                                    )}
                                  </div>
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <small style={{ color: "var(--lg-muted)" }}>
                    {data.items.length ? `${offset + 1}-${offset + data.items.length}` : "0"} / {data.total}
                  </small>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button className="lg-btn sm" type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>
                      {translate(language, "prevPage")}
                    </button>
                    <button className="lg-btn sm" type="button" disabled={offset + 50 >= data.total} onClick={() => setOffset(offset + 50)}>
                      {translate(language, "nextPage")}
                    </button>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="lg-card">
              <div className="lg-empty">
                {text(
                  language,
                  "暂无已上报的安全基线检查数据。Agent 每 24 小时执行一次 SCA 只读检查或手动运行扫描后将在此展示真实结果。",
                  "No SCA check results reported yet.",
                )}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export function PoliciesConsoleView({
  language,
  currentUser,
  refreshTick = 0,
}: {
  language: Language;
  currentUser: AuthUser | null;
  refreshTick?: number;
}) {
  const isAdmin = currentUser?.role === "admin";
  const [versions, setVersions] = useState<V2PolicyVersion[]>([]);
  const [nodeStates, setNodeStates] = useState<V2PolicyNodeState[]>([]);
  const [pubKeyHex, setPubKeyHex] = useState("");
  const [groups, setGroups] = useState<V2NodeGroup[]>([]);
  const [nodes, setNodes] = useState<V2NodeRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [diffView, setDiffView] = useState<V2PolicyDiffResponse | null>(null);

  const [name, setName] = useState("default-hardened");
  const [scope, setScope] = useState<"global" | "group" | "node">("global");
  const [targetId, setTargetId] = useState("");
  const [sshWindow, setSshWindow] = useState("300");
  const [sshFailures, setSshFailures] = useState("10");
  const [sshBan, setSshBan] = useState("900");
  const [webProbe, setWebProbe] = useState("25");
  const [webExploit, setWebExploit] = useState("5");
  const [heartbeatSec, setHeartbeatSec] = useState("60");
  const [arEnabled, setArEnabled] = useState(true);

  const load = useCallback(async () => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const [polRes, grpRes, nodRes] = await Promise.all([
        fetchPoliciesV2(),
        fetchGroupsV2(),
        fetchNodesV2({ limit: 200 }),
      ]);
      setPubKeyHex(polRes.control_public_key_hex || "");
      setVersions(polRes.versions || []);
      setNodeStates(polRes.node_states || []);
      setGroups(grpRes.items || []);
      setNodes(nodRes.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  if (!isAdmin) {
    return (
      <div className="lg-notice warn">
        {text(
          language,
          "仅管理员角色 (admin) 可查看并下发集中策略与 Ed25519 验签公钥。",
          "Administrator role (admin) is required to view or publish central policies.",
        )}
      </div>
    );
  }

  async function submitDraft(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    setNotice("");
    const body: ControlPolicyBody = {
      ssh_window_seconds: Number(sshWindow) || 300,
      ssh_max_failures: Number(sshFailures) || 10,
      ssh_ban_seconds: Number(sshBan) || 900,
      web_probe_block_threshold: Number(webProbe) || 25,
      web_exploit_block_threshold: Number(webExploit) || 5,
      heartbeat_seconds: Number(heartbeatSec) || 60,
      active_response_enabled: arEnabled,
    };
    try {
      const res = await createPolicyV2({
        name: name.trim() || "policy",
        target_scope: scope,
        target_id: scope === "global" ? "" : targetId,
        body,
      });
      setNotice(
        text(
          language,
          `已保存策略草稿修订 rev.${res.version.revision}`,
          `Draft policy rev.${res.version.revision} saved`,
        ),
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handlePublish(id: string) {
    setError("");
    setNotice("");
    try {
      const res = await publishPolicyV2(id);
      setNotice(text(language, `策略 rev.${res.revision} 已发布`, `Published rev.${res.revision}`));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleDiff(id: string) {
    setError("");
    try {
      const diff = await fetchPolicyDiffV2(id);
      setDiffView(diff);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  function downloadExportJson(diff: V2PolicyDiffResponse) {
    const blob = new Blob([JSON.stringify(diff.effective, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `liteguard-policy-rev${diff.revision}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div className="lg-notice">
        <div>
          <strong>{text(language, "四层白名单策略合并模型", "Four-Layer Whitelisted Policy Engine")}:</strong>{" "}
          {text(
            language,
            "全局默认 -> 分组覆盖 -> 节点覆盖 -> 本地不可覆盖安全下限（禁止任意 TOML/Shell 透传）。无远控节点支持导出校验配置并由本地 CLI 应用。",
            "Global -> Group -> Node -> Local Safety Floor. Non-remote-control nodes export verified configs cleanly.",
          )}
        </div>
        {pubKeyHex && (
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap", marginTop: 6 }}>
            <div className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>
              {text(language, "中心 Ed25519 验签公钥（仅开启受限远程控制时才需要）：", "Control Ed25519 PubKey (optional, only for local control opt-in): ")}
              {pubKeyHex}
            </div>
            <button
              className="lg-btn sm"
              type="button"
              onClick={() => void copyTextToClipboard(pubKeyHex).then((ok) => { if (ok) setNotice(text(language, "已复制中心 Ed25519 公钥", "Copied Ed25519 public key")); })}
            >
              <Copy size={12} /> {text(language, "复制公钥", "Copy Key")}
            </button>
          </div>
        )}
      </div>

      {notice && <div className="lg-notice">{notice}</div>}
      <StatePanel loading={!versions.length && loading} error={error} empty={false} language={language} />

      {isAdmin && (
        <form className="lg-card" onSubmit={submitDraft}>
          <div className="lg-card-head">
            <h3>{text(language, "创建结构化策略修订草稿", "Create Policy Draft Revision")}</h3>
          </div>
          <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
            <div className="lg-filter-bar">
              <input className="lg-input" value={name} onChange={(e) => setName(e.target.value)} placeholder={text(language, "策略名称", "Policy name")} required />
              <select className="lg-select" value={scope} onChange={(e) => { setScope(e.target.value as "global" | "group" | "node"); setTargetId(""); }}>
                <option value="global">{text(language, "全局默认 (global)", "Global")}</option>
                <option value="group">{text(language, "节点分组 (group)", "Group")}</option>
                <option value="node">{text(language, "单节点覆盖 (node)", "Node")}</option>
              </select>
              {scope === "group" && (
                <select className="lg-select" value={targetId} onChange={(e) => setTargetId(e.target.value)} required>
                  <option value="">{text(language, "选择目标分组", "Select group")}</option>
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>{g.name}</option>
                  ))}
                </select>
              )}
              {scope === "node" && (
                <select className="lg-select" value={targetId} onChange={(e) => setTargetId(e.target.value)} required>
                  <option value="">{text(language, "选择目标节点", "Select node")}</option>
                  {nodes.map((n) => (
                    <option key={n.node_id} value={n.node_id}>{n.node_name}</option>
                  ))}
                </select>
              )}
            </div>

            <div className="lg-filter-bar">
              <label style={{ fontSize: 12 }}>
                {text(language, "SSH 统计窗口(秒,60-3600):", "SSH Window(60-3600s):")}
                <input className="lg-input" style={{ width: 90, marginLeft: 4 }} type="number" min={60} max={3600} value={sshWindow} onChange={(e) => setSshWindow(e.target.value)} />
              </label>
              <label style={{ fontSize: 12 }}>
                {text(language, "允许失败次数(3-1000):", "Max SSH Fail(3-1000):")}
                <input className="lg-input" style={{ width: 85, marginLeft: 4 }} type="number" min={3} max={1000} value={sshFailures} onChange={(e) => setSshFailures(e.target.value)} />
              </label>
              <label style={{ fontSize: 12 }}>
                {text(language, "封禁秒数(60-86400):", "SSH Ban(60-86400s):")}
                <input className="lg-input" style={{ width: 95, marginLeft: 4 }} type="number" min={60} max={86400} value={sshBan} onChange={(e) => setSshBan(e.target.value)} />
              </label>
              <label style={{ fontSize: 12 }}>
                {text(language, "Web 探测次数(3-500):", "Web Probe(3-500):")}
                <input className="lg-input" style={{ width: 80, marginLeft: 4 }} type="number" min={3} max={500} value={webProbe} onChange={(e) => setWebProbe(e.target.value)} />
              </label>
              <label style={{ fontSize: 12 }}>
                {text(language, "Web 漏洞攻击次数(1-100):", "Web Exploit(1-100):")}
                <input className="lg-input" style={{ width: 80, marginLeft: 4 }} type="number" min={1} max={100} value={webExploit} onChange={(e) => setWebExploit(e.target.value)} />
              </label>
              <label style={{ fontSize: 12 }}>
                {text(language, "心跳间隔(15-600秒):", "Heartbeat(15-600s):")}
                <input className="lg-input" style={{ width: 80, marginLeft: 4 }} type="number" min={15} max={600} value={heartbeatSec} onChange={(e) => setHeartbeatSec(e.target.value)} />
              </label>
              <label style={{ fontSize: 12, display: "flex", gap: 4, alignItems: "center" }}>
                <input type="checkbox" checked={arEnabled} onChange={(e) => setArEnabled(e.target.checked)} />
                {text(language, "启用主动防御", "Active Response")}
              </label>
            </div>

            <div>
              <button className="lg-btn primary" type="submit">
                <Plus size={14} /> {text(language, "保存新草稿版本", "Save Draft Revision")}
              </button>
            </div>
          </div>
        </form>
      )}

      {diffView && (
        <div className="lg-card">
          <div className="lg-card-head">
            <h3>{text(language, `配置差异与离线导出 (rev.${diffView.revision})`, `Diff & Export (rev.${diffView.revision})`)}</h3>
            <div style={{ display: "flex", gap: 6 }}>
              <button className="lg-btn sm primary" type="button" onClick={() => downloadExportJson(diffView)}>
                <Download size={12} /> {text(language, "导出 JSON", "Export JSON")}
              </button>
              <button className="lg-btn sm" type="button" onClick={() => setDiffView(null)}>
                {text(language, "关闭", "Close")}
              </button>
            </div>
          </div>
          <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
            <div className="lg-notice">{diffView.local_apply_hint}</div>
            {diffView.diffs.length > 0 && (
              <div className="lg-table-wrap">
                <table className="lg-table">
                  <thead>
                    <tr>
                      <th>{text(language, "字段", "Field")}</th>
                      <th>{text(language, "原发布值", "Previous")}</th>
                      <th>{text(language, "新值", "New")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {diffView.diffs.map((d) => (
                      <tr key={d.field}>
                        <td className="mono">{d.field}</td>
                        <td className="mono">{d.before}</td>
                        <td className="mono"><strong>{d.after}</strong></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <pre className="mono" style={{ margin: 0, padding: 10, borderRadius: 6, background: "var(--lg-surface-2)", fontSize: 12, overflowX: "auto" }}>
              {diffView.toml_snippet}
            </pre>
          </div>
        </div>
      )}

      <div className="lg-card">
        <div className="lg-card-head">
          <h3>{text(language, "不可变策略版本历史（回滚请发布新版本内容）", "Immutable Policy Revisions")}</h3>
        </div>
        <div className="lg-table-wrap">
          {versions.length === 0 ? (
            <div className="lg-empty">{translate(language, "noData")}</div>
          ) : (
            <table className="lg-table">
              <thead>
                <tr>
                  <th>Rev</th>
                  <th>{text(language, "名称与作用域", "Scope")}</th>
                  <th>Digest</th>
                  <th>{text(language, "状态", "Status")}</th>
                  <th>{text(language, "参数摘要", "Fields")}</th>
                  <th>{text(language, "创建人 / 时间", "Author")}</th>
                  <th>{translate(language, "actions")}</th>
                </tr>
              </thead>
              <tbody>
                {versions.map((v) => (
                  <tr key={v.id}>
                    <td className="mono">rev.{v.revision}</td>
                    <td><strong>{v.name}</strong> ({v.target_scope}{v.target_id ? `:${v.target_id}` : ""})</td>
                    <td className="mono" style={{ fontSize: 12 }}>{v.digest.slice(0, 12)}…</td>
                    <td>
                      <span className={`lg-badge ${v.status === "published" ? "ok" : v.status === "draft" ? "warn" : "muted"}`}>
                        {friendlyStatusLabel("policy", v.status, language)}
                      </span>
                    </td>
                    <td style={{ fontSize: 12.5 }}>{formatPolicySummary(v.body as unknown as Record<string, unknown>, language)}</td>
                    <td style={{ fontSize: 12 }}>{v.created_by} · {formatTime(v.created_at, language)}</td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button className="lg-btn sm" type="button" onClick={() => void handleDiff(v.id)}>
                          {text(language, "差异/导出", "Diff / Export")}
                        </button>
                        {isAdmin && v.status !== "published" && (
                          <button className="lg-btn sm primary" type="button" onClick={() => void handlePublish(v.id)}>
                            {text(language, "校验并发布", "Publish")}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="lg-card">
        <div className="lg-card-head">
          <h3>{text(language, "节点策略应用与回执状态", "Node Policy Applied States")}</h3>
        </div>
        <div className="lg-table-wrap">
          {nodeStates.length === 0 ? (
            <div className="lg-empty">{translate(language, "noData")}</div>
          ) : (
            <table className="lg-table">
              <thead>
                <tr>
                  <th>{text(language, "节点", "Node")}</th>
                  <th>Rev</th>
                  <th>{text(language, "应用状态", "State")}</th>
                  <th>{text(language, "说明", "Detail")}</th>
                  <th>{translate(language, "updated_at")}</th>
                </tr>
              </thead>
              <tbody>
                {nodeStates.map((ns) => (
                  <tr key={ns.node_id}>
                    <td>{ns.node_name}</td>
                    <td className="mono">rev.{ns.revision}</td>
                    <td>
                      <span className={`lg-badge ${ns.state === "applied" ? "ok" : ns.state === "rejected" || ns.state === "rolled_back" ? "high" : "warn"}`}>
                        {friendlyStatusLabel("nodePolicy", ns.state, language)}
                      </span>
                    </td>
                    <td>{ns.reason || "-"}</td>
                    <td className="mono">{formatTime(ns.updated_at, language)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}

export function NotificationsConsoleView({
  language,
  currentUser,
  refreshTick = 0,
}: {
  language: Language;
  currentUser: AuthUser | null;
  refreshTick?: number;
}) {
  const isAdmin = currentUser?.role === "admin";
  const [tab, setTab] = useState<"channels" | "jobs">("channels");
  const [channels, setChannels] = useState<V2NotificationChannel[]>([]);
  const [jobs, setJobs] = useState<V2NotificationJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busyId, setBusyId] = useState("");

  const [name, setName] = useState("");
  const [kind, setKind] = useState<"webhook" | "telegram" | "smtp">("webhook");
  const [minSeverity, setMinSeverity] = useState("high");
  const [dedupSeconds, setDedupSeconds] = useState("300");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [webhookBearer, setWebhookBearer] = useState("");
  const [tgBotToken, setTgBotToken] = useState("");
  const [tgChatId, setTgChatId] = useState("");
  const [smtpHost, setSmtpHost] = useState("");
  const [smtpPort, setSmtpPort] = useState("587");
  const [smtpUser, setSmtpUser] = useState("");
  const [smtpPass, setSmtpPass] = useState("");
  const [smtpFrom, setSmtpFrom] = useState("");
  const [smtpTo, setSmtpTo] = useState("");

  const load = useCallback(async () => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const [chRes, jobRes] = await Promise.all([
        fetchNotificationChannelsV2(),
        fetchNotificationJobsV2(),
      ]);
      setChannels(chRes.items || []);
      setJobs(jobRes.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  if (!isAdmin) {
    return (
      <div className="lg-notice warn">
        {text(
          language,
          "通知渠道与投递队列包含外部接入凭据与系统配置，仅管理员 (admin) 可访问。",
          "Administrator role (admin) is required to manage notification channels and delivery queues.",
        )}
      </div>
    );
  }

  async function submitChannel(event: React.FormEvent) {
    event.preventDefault();
    if (!name.trim()) return;
    setError("");
    setNotice("");
    const config: Record<string, unknown> =
      kind === "webhook"
        ? { url: webhookUrl.trim(), bearer_token: webhookBearer.trim() }
        : kind === "telegram"
          ? { bot_token: tgBotToken.trim(), chat_id: tgChatId.trim() }
          : {
              host: smtpHost.trim(),
              port: Number(smtpPort) || 587,
              username: smtpUser.trim(),
              password: smtpPass,
              from: smtpFrom.trim(),
              to: smtpTo.trim(),
            };
    try {
      await createNotificationChannelV2({
        name: name.trim(),
        kind,
        config,
        min_severity: minSeverity,
        dedup_window_seconds: Math.max(30, Number(dedupSeconds) || 300),
        enabled: true,
      });
      setName("");
      setWebhookUrl("");
      setWebhookBearer("");
      setTgBotToken("");
      setTgChatId("");
      setSmtpPass("");
      setNotice(text(language, "通知渠道已加密保存", "Notification channel saved cleanly"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function toggleChannel(ch: V2NotificationChannel) {
    setBusyId(ch.id);
    setError("");
    try {
      await updateNotificationChannelV2(ch.id, { enabled: !ch.enabled });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId("");
    }
  }

  async function testChannel(ch: V2NotificationChannel) {
    setBusyId(ch.id);
    setError("");
    setNotice("");
    try {
      await testNotificationChannelV2(ch.id);
      setNotice(text(language, `测试通知已发送到 ${ch.name}`, `Test notification delivered to ${ch.name}`));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId("");
    }
  }

  async function removeChannel(id: string) {
    setBusyId(id);
    setError("");
    try {
      await deleteNotificationChannelV2(id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId("");
    }
  }

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div className="lg-filter-bar" style={{ justifyContent: "space-between" }}>
        <div style={{ display: "flex", gap: 6 }}>
          <button className={`lg-btn sm ${tab === "channels" ? "primary" : ""}`} type="button" onClick={() => setTab("channels")}>
            {text(language, "通知渠道与脱敏配置", "Channels")} ({channels.length})
          </button>
          <button className={`lg-btn sm ${tab === "jobs" ? "primary" : ""}`} type="button" onClick={() => setTab("jobs")}>
            {text(language, "投递队列与历史", "Delivery History")} ({jobs.length})
          </button>
        </div>
        <button className="lg-btn sm" type="button" onClick={() => void load()}>
          <RefreshCw size={12} /> {text(language, "刷新", "Refresh")}
        </button>
      </div>

      {notice && <div className="lg-notice">{notice}</div>}
      <StatePanel loading={!channels.length && loading} error={error} empty={false} language={language} />

      {tab === "channels" && (
        <>
          <form className="lg-card" onSubmit={submitChannel}>
            <div className="lg-card-head">
              <h3>{text(language, "新建中心通知渠道（Webhook 防 SSRF / 凭据加密落库）", "Create Central Notification Channel")}</h3>
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
              <div className="lg-filter-bar">
                <input
                  className="lg-input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={text(language, "渠道名称（如 ops-tg）", "Channel name")}
                  required
                />
                <select className="lg-select" value={kind} onChange={(e) => setKind(e.target.value as "webhook" | "telegram" | "smtp")}>
                  <option value="webhook">Webhook (HTTPS/HTTP)</option>
                  <option value="telegram">Telegram Bot</option>
                  <option value="smtp">SMTP Email</option>
                </select>
                <select className="lg-select" value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)} title={text(language, "仅发送达到或高于该级别的告警", "Minimum severity to notify")}>
                  <option value="critical">{text(language, "仅严重告警 (Critical)", "Critical only")}</option>
                  <option value="high">{text(language, "高危及以上 (High+)", "High & Critical")}</option>
                  <option value="medium">{text(language, "中危及以上 (Medium+)", "Medium+")}</option>
                  <option value="low">{text(language, "全部风险 (Low+)", "All severities")}</option>
                </select>
                <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12 }}>
                  <span>{text(language, "合并去重(秒):", "Dedup(s):")}</span>
                  <input
                    className="lg-input lg-input-narrow"
                    style={{ width: 95 }}
                    type="number"
                    min={30}
                    max={86400}
                    value={dedupSeconds}
                    onChange={(e) => setDedupSeconds(e.target.value)}
                    placeholder="300"
                    title={text(language, "相同告警在此时间内只通知一次（推荐 300 秒）", "Dedup window (seconds)")}
                  />
                </label>
              </div>

              {kind === "webhook" && (
                <div className="lg-filter-bar">
                  <input
                    className="lg-input"
                    style={{ flex: "1 1 240px", minWidth: 0 }}
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.target.value)}
                    placeholder="https://hooks.example.com/liteguard"
                    required
                  />
                  <input
                    className="lg-input"
                    type="password"
                    value={webhookBearer}
                    onChange={(e) => setWebhookBearer(e.target.value)}
                    placeholder={text(language, "Bearer Token（可选，仅加密存储）", "Bearer token (optional)")}
                  />
                </div>
              )}

              {kind === "telegram" && (
                <div className="lg-filter-bar">
                  <input
                    className="lg-input"
                    type="password"
                    value={tgBotToken}
                    onChange={(e) => setTgBotToken(e.target.value)}
                    placeholder="Bot Token (123456:ABC...)"
                    required
                  />
                  <input
                    className="lg-input"
                    value={tgChatId}
                    onChange={(e) => setTgChatId(e.target.value)}
                    placeholder="Chat ID (-100...)"
                    required
                  />
                </div>
              )}

              {kind === "smtp" && (
                <div className="lg-filter-bar">
                  <input className="lg-input" value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} placeholder="smtp.example.com" required />
                  <input className="lg-input lg-input-narrow" style={{ width: 90 }} type="number" min={1} max={65535} value={smtpPort} onChange={(e) => setSmtpPort(e.target.value)} placeholder="587" />
                  <input className="lg-input" value={smtpUser} onChange={(e) => setSmtpUser(e.target.value)} placeholder={text(language, "用户名", "Username")} />
                  <input className="lg-input" type="password" value={smtpPass} onChange={(e) => setSmtpPass(e.target.value)} placeholder={text(language, "密码/授权码", "Password")} />
                  <input className="lg-input" value={smtpFrom} onChange={(e) => setSmtpFrom(e.target.value)} placeholder="from@example.com" required />
                  <input className="lg-input" value={smtpTo} onChange={(e) => setSmtpTo(e.target.value)} placeholder="ops@example.com" required />
                </div>
              )}

              <div>
                <button className="lg-btn primary" type="submit">
                  <Plus size={14} /> {text(language, "保存通知渠道", "Save Channel")}
                </button>
              </div>
            </div>
          </form>

          <div className="lg-card">
            <div className="lg-card-head">
              <h3>{text(language, "已配置渠道（凭据始终脱敏显示）", "Configured Channels")}</h3>
            </div>
            <div className="lg-table-wrap">
              {channels.length === 0 ? (
                <div className="lg-empty">{translate(language, "noData")}</div>
              ) : (
                <table className="lg-table">
                  <thead>
                    <tr>
                      <th>{text(language, "名称", "Name")}</th>
                      <th>{text(language, "类型", "Kind")}</th>
                      <th>{text(language, "最低严重度", "Min Severity")}</th>
                      <th>{text(language, "去重窗口", "Dedup")}</th>
                      <th>{text(language, "脱敏目标", "Target")}</th>
                      <th>{text(language, "状态", "Enabled")}</th>
                      <th>{translate(language, "actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {channels.map((ch) => (
                      <tr key={ch.id}>
                        <td><strong>{ch.name}</strong></td>
                        <td className="mono">{ch.kind}</td>
                        <td><SeverityBadge severity={ch.min_severity} language={language} /></td>
                        <td className="mono">{ch.dedup_window_seconds}s</td>
                        <td style={{ fontSize: 12.5 }}>{formatChannelSummary(ch.kind, ch.config_masked, language)}</td>
                        <td>
                          <span className={`lg-badge ${ch.enabled ? "ok" : "muted"}`}>
                            {ch.enabled ? text(language, "启用", "Enabled") : text(language, "停用", "Disabled")}
                          </span>
                        </td>
                        <td>
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                            <button className="lg-btn sm" type="button" disabled={busyId === ch.id} onClick={() => void testChannel(ch)}>
                              {text(language, "测试发送", "Test")}
                            </button>
                            <button className="lg-btn sm" type="button" disabled={busyId === ch.id} onClick={() => void toggleChannel(ch)}>
                              {ch.enabled ? text(language, "停用", "Disable") : text(language, "启用", "Enable")}
                            </button>
                            <button className="lg-btn sm danger" type="button" disabled={busyId === ch.id} onClick={() => void removeChannel(ch.id)}>
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </>
      )}

      {tab === "jobs" && (
        <div className="lg-card">
          <div className="lg-card-head">
            <h3>{text(language, "最近 100 条通知投递与去重抑制记录", "Recent Delivery & Dedup History")}</h3>
          </div>
          <div className="lg-table-wrap">
            {jobs.length === 0 ? (
              <div className="lg-empty">{translate(language, "noData")}</div>
            ) : (
              <table className="lg-table">
                <thead>
                  <tr>
                    <th>{translate(language, "timestamp")}</th>
                    <th>{text(language, "渠道", "Channel")}</th>
                    <th>{text(language, "节点", "Node")}</th>
                    <th>{translate(language, "severity")}</th>
                    <th>{text(language, "状态", "State")}</th>
                    <th>{text(language, "尝试", "Attempts")}</th>
                    <th>{text(language, "脱敏错误信息", "Detail")}</th>
                  </tr>
                </thead>
                <tbody>
                  {jobs.map((job) => (
                    <tr key={job.id}>
                      <td className="mono">{formatTime(job.created_at, language)}</td>
                      <td>{job.channel_name || job.channel_id}</td>
                      <td className="mono">{job.node_id}</td>
                      <td><SeverityBadge severity={job.severity} language={language} /></td>
                      <td>
                        <span className={`lg-badge ${job.state === "sent" ? "ok" : job.state === "suppressed" ? "info" : job.state === "dead_letter" || job.state === "failed" ? "high" : "warn"}`}>
                          {friendlyStatusLabel("job", job.state, language)}
                        </span>
                      </td>
                      <td className="mono">{job.attempts}</td>
                      <td style={{ maxWidth: 320, overflowWrap: "anywhere" }}>{job.last_error || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export function SettingsConsoleView({
  language,
  currentUser,
  initialTab = "general",
  displayTimezone = "Asia/Shanghai",
  onTimezoneChanged,
  onOpenSecurityModal,
  onOpenAdminModal,
}: {
  language: Language;
  currentUser: AuthUser | null;
  initialTab?: "general" | "models" | "account" | "audit" | "health";
  displayTimezone?: string;
  onTimezoneChanged?: (tz: string) => void;
  onOpenSecurityModal: () => void;
  onOpenAdminModal: () => void;
}) {
  const isAdmin = currentUser?.role === "admin";
  const [tab, setTab] = useState<"general" | "models" | "account" | "audit" | "health">(initialTab);
  const [systemSettings, setSystemSettings] = useState<V2SystemSettings | null>(null);
  const [tzInput, setTzInput] = useState(displayTimezone);
  const [customTzMode, setCustomTzMode] = useState(false);
  const [savingTz, setSavingTz] = useState(false);
  const [tzNotice, setTzNotice] = useState("");
  const [tzError, setTzError] = useState("");
  const [nowTick, setNowTick] = useState(() => new Date());

  const [auditItems, setAuditItems] = useState<AuditLogEntryRecord[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditOffset, setAuditOffset] = useState(0);
  const [actionFilter, setActionFilter] = useState("");
  const [health, setHealth] = useState<V2SystemHealth | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (initialTab && (isAdmin || initialTab === "general" || initialTab === "account")) {
      setTab(initialTab);
    }
  }, [initialTab, isAdmin]);

  useEffect(() => {
    const id = window.setInterval(() => setNowTick(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const loadSystemSettings = useCallback(async () => {
    try {
      const res = await fetchSystemSettingsV2();
      setSystemSettings(res);
      setTzInput(res.display_timezone);
      const isPreset = res.timezone_options.some((opt) => opt.id === res.display_timezone);
      setCustomTzMode(!isPreset);
    } catch (err) {
      setTzError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    if (tab === "general") void loadSystemSettings();
  }, [tab, loadSystemSettings]);

  async function saveTimezone(nextTimezone: string) {
    setSavingTz(true);
    setTzError("");
    setTzNotice("");
    try {
      const res = await updateSystemSettingsV2(nextTimezone);
      setSystemSettings(res);
      setTzInput(res.display_timezone);
      const isPreset = res.timezone_options.some((opt) => opt.id === res.display_timezone);
      setCustomTzMode(!isPreset);
      onTimezoneChanged?.(res.display_timezone);
      setTzNotice(
        text(
          language,
          `系统显示时区已更新为 ${res.display_timezone}，全站时间与趋势统计已同步刷新。`,
          `Display timezone saved as ${res.display_timezone}.`,
        ),
      );
    } catch (err) {
      setTzError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingTz(false);
    }
  }

  const loadAudit = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setError("");
    try {
      const res = await fetchAuditLog({ limit: 50, offset: auditOffset, action: actionFilter });
      setAuditItems(res.items || []);
      setAuditTotal(res.total || 0);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin, auditOffset, actionFilter]);

  const loadHealth = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setError("");
    try {
      const res = await fetchSystemHealthV2();
      setHealth(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    if (tab === "audit") void loadAudit();
    if (tab === "health") void loadHealth();
  }, [tab, loadAudit, loadHealth]);

  const activeOptions = systemSettings?.timezone_options || [
    {
      id: "Asia/Shanghai",
      label_zh: "中国标准时间 · 北京/上海 (UTC+08:00)",
      label_en: "China Standard Time · Asia/Shanghai (UTC+08:00)",
    },
    { id: "UTC", label_zh: "协调世界时 · UTC (UTC+00:00)", label_en: "UTC" },
    { id: "browser", label_zh: "跟随浏览器本地时区", label_en: "Browser Local" },
  ];

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div className="lg-tabs">
        <button className={`lg-tab-btn ${tab === "general" ? "active" : ""}`} type="button" onClick={() => setTab("general")}>
          {text(language, "基础参数与时区", "General & Timezone")}
        </button>
        {isAdmin && (
          <button className={`lg-tab-btn ${tab === "models" ? "active" : ""}`} type="button" onClick={() => setTab("models")}>
            {text(language, "大模型接入", "AI Models")}
          </button>
        )}
        <button className={`lg-tab-btn ${tab === "account" ? "active" : ""}`} type="button" onClick={() => setTab("account")}>
          {text(language, "账户与权限", "Account & Users")}
        </button>
        {isAdmin && (
          <>
            <button className={`lg-tab-btn ${tab === "audit" ? "active" : ""}`} type="button" onClick={() => setTab("audit")}>
              {text(language, "操作审计", "Audit Log")}
            </button>
            <button className={`lg-tab-btn ${tab === "health" ? "active" : ""}`} type="button" onClick={() => setTab("health")}>
              {text(language, "系统健康", "System Health")}
            </button>
          </>
        )}
      </div>

      {tab === "general" && (
        <div className="lg-card">
          <div className="lg-card-head">
            <h3>{text(language, "时间与显示时区参数", "Time & Display Timezone")}</h3>
            <span className="lg-badge low mono">{systemSettings?.display_timezone || displayTimezone}</span>
          </div>
          <div className="lg-card-body" style={{ display: "grid", gap: 14 }}>
            <div className="lg-notice">
              {text(
                language,
                `当前预览时间（按所选时区实时渲染）：`,
                `Live preview in selected timezone: `,
              )}
              <strong className="mono">{formatClockNow(nowTick, language, tzInput)}</strong>
              {" · "}
              <small style={{ color: "var(--lg-muted)" }}>
                {text(
                  language,
                  `默认出厂参数：${systemSettings?.default_timezone || "Asia/Shanghai"}（中国标准时间），可随时在此调整为其他时区或自定义偏移。`,
                  `Default parameter: ${systemSettings?.default_timezone || "Asia/Shanghai"}.`,
                )}
              </small>
            </div>

            {tzError && <div className="lg-notice danger">{tzError}</div>}
            {tzNotice && <div className="lg-notice success">{tzNotice}</div>}

            {isAdmin ? (
              <div style={{ display: "grid", gap: 12, maxWidth: 640 }}>
                <label style={{ display: "grid", gap: 6, fontSize: 13 }}>
                  <span>{text(language, "选择控制台统一显示与统计时区", "Panel Display & Trend Bucket Timezone")}</span>
                  <select
                    className="lg-select"
                    value={customTzMode ? "__custom__" : tzInput}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (val === "__custom__") {
                        setCustomTzMode(true);
                      } else {
                        setCustomTzMode(false);
                        setTzInput(val);
                      }
                    }}
                  >
                    {activeOptions.map((opt) => (
                      <option key={opt.id} value={opt.id}>
                        {language === "zh" ? opt.label_zh : opt.label_en}
                      </option>
                    ))}
                    <option value="__custom__">
                      {text(language, "自定义 IANA 时区或固定偏移 (如 Asia/Chongqing / UTC+08:00)", "Custom IANA Zone or UTC Offset")}
                    </option>
                  </select>
                </label>

                {customTzMode && (
                  <label style={{ display: "grid", gap: 6, fontSize: 13 }}>
                    <span>{text(language, "自定义时区参数", "Custom Timezone Value")}</span>
                    <input
                      className="lg-input mono"
                      value={tzInput}
                      onChange={(e) => setTzInput(e.target.value)}
                      placeholder="Asia/Shanghai 或 UTC+08:00"
                    />
                  </label>
                )}

                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <button
                    className="lg-btn primary"
                    type="button"
                    disabled={savingTz || !tzInput.trim()}
                    onClick={() => void saveTimezone(tzInput)}
                  >
                    <Check size={14} /> {savingTz ? text(language, "保存中...", "Saving...") : text(language, "保存时区参数", "Save Timezone")}
                  </button>
                  <button
                    className="lg-btn"
                    type="button"
                    disabled={savingTz}
                    onClick={() => void saveTimezone(systemSettings?.default_timezone || "Asia/Shanghai")}
                  >
                    {text(language, "恢复默认中国时区 (Asia/Shanghai)", "Reset to Asia/Shanghai")}
                  </button>
                </div>
              </div>
            ) : (
              <div style={{ fontSize: 13, color: "var(--lg-muted)" }}>
                {text(
                  language,
                  `当前控制台统一使用参数时区「${systemSettings?.display_timezone || displayTimezone}」显示全部事件与统计时间（仅管理员可更改系统参数）。`,
                  `All timestamps follow panel timezone "${systemSettings?.display_timezone || displayTimezone}" (Admin required to change).`,
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "models" && isAdmin && <AiModelSettingsPanel language={language} />}

      {tab === "account" && (
        <div className="lg-grid-equal">
          <div className="lg-card">
            <div className="lg-card-head"><h3>{translate(language, "accountSecurity")}</h3></div>
            <div className="lg-card-body" style={{ fontSize: 13 }}>
              {currentUser ? (
                <>
                  <div><strong>{text(language, "当前账号：", "Username: ")}</strong><span className="mono">{currentUser.username}</span></div>
                  <div>
                    <strong>{text(language, "角色权限：", "Role: ")}</strong>
                    <span>
                      {currentUser.role === "admin"
                        ? text(language, "管理员 (全部读写与管理权)", "Admin (full access)")
                        : currentUser.role === "operator"
                          ? text(language, "运维员 (可复核告警与封禁)", "Operator (triage & block)")
                          : text(language, "只读观众 (仅查看授权节点)", "Viewer (read-only)")}
                    </span>
                  </div>
                  <div><strong>TOTP：</strong>{currentUser.totp_enabled ? translate(language, "totpEnabledBadge") : translate(language, "totpDisabledBadge")}</div>
                  <div><strong>{text(language, "节点权限：", "Node Scope: ")}</strong>{currentUser.all_nodes ? translate(language, "scopeAllNodes") : currentUser.node_ids.join(", ") || "-"}</div>
                  <div>
                    <button className="lg-btn primary" type="button" onClick={onOpenSecurityModal}>
                      <ShieldCheck size={14} /> {text(language, "打开密码、TOTP 与会话管理", "Manage Password, TOTP & Sessions")}
                    </button>
                  </div>
                </>
              ) : (
                <div className="lg-notice">{text(language, "当前使用传统兼容令牌模式访问。", "Signed in using legacy token mode.")}</div>
              )}
            </div>
          </div>

          {isAdmin && (
            <div className="lg-card">
              <div className="lg-card-head"><h3>{translate(language, "usersAndAudit")}</h3></div>
              <div className="lg-card-body" style={{ fontSize: 13 }}>
                <p style={{ margin: 0, color: "var(--lg-muted)" }}>
                  {text(
                    language,
                    "创建、启用/禁用运维或只读账号，分配限定节点访问作用域与导出授权。",
                    "Manage admin/operator/viewer users, scoped node access and export permissions.",
                  )}
                </p>
                <div>
                  <button className="lg-btn" type="button" onClick={onOpenAdminModal}>
                    {text(language, "打开用户与节点作用域管理器", "Open User & Scope Manager")}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === "audit" && isAdmin && (
        <div className="lg-card">
          <div className="lg-card-head">
            <h3>{translate(language, "tabAuditLog")}</h3>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <input
                className="lg-input"
                value={actionFilter}
                onChange={(e) => { setAuditOffset(0); setActionFilter(e.target.value); }}
                placeholder={translate(language, "auditActionFilterPlaceholder")}
              />
              <button className="lg-btn sm" type="button" onClick={() => void loadAudit()}>
                <RefreshCw size={13} /> {translate(language, "refresh")}
              </button>
              <a
                className="lg-btn sm"
                href={`/api/v2/audit/export${actionFilter.trim() ? `?action=${encodeURIComponent(actionFilter.trim())}` : ""}`}
                download="liteguard-audit.csv"
              >
                <Download size={13} /> CSV
              </a>
            </div>
          </div>
          <div className="lg-card-body">
            <StatePanel loading={!auditItems.length && loading} error={error} empty={!loading && !auditItems.length} language={language} />
            {auditItems.length > 0 && (
              <>
                <div className="lg-table-wrap">
                  <table className="lg-table">
                    <thead>
                      <tr>
                        <th>{translate(language, "timestamp")}</th>
                        <th>{translate(language, "actor")}</th>
                        <th>{translate(language, "action")}</th>
                        <th>{translate(language, "target_type")}</th>
                        <th>{translate(language, "target_id")}</th>
                        <th>{translate(language, "status")}</th>
                        <th>IP</th>
                        <th>Request ID</th>
                      </tr>
                    </thead>
                    <tbody>
                      {auditItems.map((entry) => (
                        <tr key={entry.id}>
                          <td className="mono">{formatTime(entry.created_at, language)}</td>
                          <td className="mono">{entry.actor}</td>
                          <td className="mono">{entry.action}</td>
                          <td className="mono">{entry.target_type}</td>
                          <td className="mono">{entry.target_id}</td>
                          <td className="mono">{entry.result}</td>
                          <td className="mono">{entry.source_ip || "-"}</td>
                          <td className="mono" style={{ fontSize: 11 }}>{entry.request_id}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <small style={{ color: "var(--lg-muted)" }}>{auditOffset + 1}-{auditOffset + auditItems.length} / {auditTotal}</small>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button className="lg-btn sm" type="button" disabled={auditOffset === 0} onClick={() => setAuditOffset(Math.max(0, auditOffset - 50))}>{translate(language, "prevPage")}</button>
                    <button className="lg-btn sm" type="button" disabled={auditOffset + 50 >= auditTotal} onClick={() => setAuditOffset(auditOffset + 50)}>{translate(language, "nextPage")}</button>
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {tab === "health" && isAdmin && (
        <div className="lg-card">
          <div className="lg-card-head">
            <h3>{text(language, "中心运行与容量健康", "Center Health & Capacity")}</h3>
            <button className="lg-btn sm" type="button" onClick={() => void loadHealth()}>
              <RefreshCw size={13} /> {translate(language, "refresh")}
            </button>
          </div>
          <div className="lg-card-body">
            <StatePanel loading={!health && loading} error={error} language={language} />
            {health && (
              <>
                <section className="lg-kpi-grid">
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "数据库容量状态", "Storage Status")}</span>
                    <strong className="lg-kpi-value">{health.status.toUpperCase()}</strong>
                    <span className="lg-kpi-sub">DB {bytes(health.database.db_bytes)} + WAL {bytes(health.database.wal_bytes)}</span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "预算阈值", "Storage Caps")}</span>
                    <strong className="lg-kpi-value">512 MiB / 1 GiB</strong>
                    <span className="lg-kpi-sub">{text(language, "软上限 / 目录硬上限", "Soft / Hard cap")}</span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "在线节点分布", "Node Connectivity")}</span>
                    <strong className="lg-kpi-value">{health.nodes.online} / {health.nodes.total}</strong>
                    <span className="lg-kpi-sub">Stale {health.nodes.stale} · Offline {health.nodes.offline}</span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "最大节点时钟偏差", "Max Clock Skew")}</span>
                    <strong className="lg-kpi-value">{health.nodes.max_clock_skew_seconds}s</strong>
                    <span className="lg-kpi-sub">HTTPS: {health.security.https_required ? "Enforced" : "Allow HTTP"}</span>
                  </div>
                </section>
                <div className="lg-kpi-grid">
                  {Object.entries(health.counts || {}).map(([key, count]) => (
                    <div className="lg-kpi-card" key={key}>
                      <span className="lg-kpi-label">{healthCountLabel(key, language)}</span>
                      <strong className="lg-kpi-value">{number(count)}</strong>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
