"use client";

import {
  Activity,
  ChevronDown,
  ChevronRight,
  Cpu,
  HardDrive,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Skull,
  Terminal,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { EventStatusBadge, SeverityBadge, text } from "@/components/ConsoleCommon";
import {
  PanelApiError,
  fetchNodeProcessesV2,
  killNodeProcessV2,
  reauthSession,
  refreshNodeProcessesV2,
} from "@/lib/api";
import { bytes, formatTime } from "@/lib/format";
import { localizeRuleTitle } from "@/lib/i18n";
import type {
  AuthUser,
  Language,
  V2EventItem,
  V2LiveProcessItem,
  V2NodeProcessesResponse,
} from "@/types";

type ProcSortKey = "cpu" | "mem" | "pid" | "name";
type ProcQuickFilter = "all" | "heavy" | "container" | "killable";

function formatProcUptime(seconds: number, language: Language): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "<1m";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return language === "zh" ? `${d}天${h}时` : `${d}d ${h}h`;
  if (h > 0) return language === "zh" ? `${h}时${m}分` : `${h}h ${m}m`;
  if (m > 0) return language === "zh" ? `${m}分` : `${m}m`;
  return `${Math.floor(seconds)}s`;
}

function procStateLabel(state: string, language: Language): { label: string; cls: string } {
  switch ((state || "").toUpperCase()) {
    case "R":
      return { label: text(language, "运行", "Run"), cls: "pass" };
    case "S":
      return { label: text(language, "休眠", "Sleep"), cls: "unknown" };
    case "D":
      return { label: text(language, "磁盘等待", "I/O Wait"), cls: "warn" };
    case "Z":
      return { label: text(language, "僵尸", "Zombie"), cls: "critical" };
    case "T":
    case "t":
      return { label: text(language, "暂停", "Stop"), cls: "medium" };
    default:
      return { label: state || "-", cls: "unknown" };
  }
}

function pctBarColor(pct: number): string {
  if (pct >= 70) return "#ef4444";
  if (pct >= 30) return "#f59e0b";
  return "#2563eb";
}

export function NodeProcessesPanel({
  nodeId,
  nodeName,
  language,
  currentUser,
  refreshTick = 0,
  processEvents = [],
  onSelectEvent,
  onMetricsRefreshed,
}: {
  nodeId: string;
  nodeName: string;
  language: Language;
  currentUser: AuthUser | null;
  refreshTick?: number;
  processEvents?: V2EventItem[];
  onSelectEvent: (target: { id: string; target_type: string }) => void;
  onMetricsRefreshed?: () => void | Promise<void>;
}) {
  const [data, setData] = useState<V2NodeProcessesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [probing, setProbing] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [subTab, setSubTab] = useState<"live" | "alerts">("live");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<ProcSortKey>("cpu");
  const [sortAsc, setSortAsc] = useState(false);
  const [quickFilter, setQuickFilter] = useState<ProcQuickFilter>("all");
  const [expandedPid, setExpandedPid] = useState<number | null>(null);

  // Kill confirmation modal + inline L2 reauth state
  const [killTarget, setKillTarget] = useState<V2LiveProcessItem | null>(null);
  const [killSignal, setKillSignal] = useState<"TERM" | "KILL">("TERM");
  const [killBusy, setKillBusy] = useState(false);
  const [killError, setKillError] = useState("");
  const [needReauth, setNeedReauth] = useState(false);
  const [reauthPassword, setReauthPassword] = useState("");
  const [reauthMfa, setReauthMfa] = useState("");
  const [reauthBusy, setReauthBusy] = useState(false);

  const canOperate = Boolean(
    currentUser && (currentUser.role === "admin" || currentUser.can_block),
  );
  const canRefreshLive = Boolean(
    currentUser && (currentUser.role === "admin" || currentUser.role === "operator"),
  );

  const loadCached = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      setError("");
      try {
        const res = await fetchNodeProcessesV2(nodeId, { limit: 200 });
        setData(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setLoading(false);
      }
    },
    [nodeId],
  );

  useEffect(() => {
    void loadCached(false);
  }, [loadCached, refreshTick]);

  // Silent auto refresh every 15s while on the live tab
  useEffect(() => {
    if (subTab !== "live") return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void loadCached(true);
      }
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [subTab, loadCached]);

  async function handleLiveProbeRefresh() {
    if (!canRefreshLive || probing) return;
    setProbing(true);
    setError("");
    setNotice("");
    try {
      const res = await refreshNodeProcessesV2(nodeId);
      setData(res);
      setNotice(
        text(
          language,
          `已实时采集 ${res.node_name} 当前 ${res.summary?.total_count ?? res.items.length} 个进程与资源快照。`,
          `Live snapshot collected (${res.summary?.total_count ?? res.items.length} processes).`,
        ),
      );
      await onMetricsRefreshed?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setProbing(false);
    }
  }

  const filteredItems = useMemo(() => {
    const raw = data?.items ?? [];
    const q = search.trim().toLowerCase();
    const list = raw.filter((item) => {
      if (quickFilter === "heavy" && item.cpu_percent < 5 && item.mem_percent < 3) {
        return false;
      }
      if (quickFilter === "container" && !item.container) {
        return false;
      }
      if (quickFilter === "killable" && item.protected) {
        return false;
      }
      if (!q) return true;
      return (
        String(item.pid).includes(q) ||
        String(item.ppid).includes(q) ||
        item.name.toLowerCase().includes(q) ||
        item.user.toLowerCase().includes(q) ||
        item.exe.toLowerCase().includes(q) ||
        item.cmdline.toLowerCase().includes(q) ||
        item.container.toLowerCase().includes(q)
      );
    });
    const sorted = [...list].sort((a, b) => {
      let cmp = 0;
      if (sortBy === "mem") {
        cmp = a.rss_bytes - b.rss_bytes;
      } else if (sortBy === "pid") {
        cmp = a.pid - b.pid;
      } else if (sortBy === "name") {
        cmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      } else {
        cmp = a.cpu_percent - b.cpu_percent || a.rss_bytes - b.rss_bytes;
      }
      return sortAsc ? cmp : -cmp;
    });
    return sorted;
  }, [data?.items, search, quickFilter, sortBy, sortAsc]);

  function openKillModal(item: V2LiveProcessItem) {
    setKillTarget(item);
    setKillSignal("TERM");
    setKillError("");
    setNeedReauth(false);
    setReauthPassword("");
    setReauthMfa("");
  }

  async function executeKill(target: V2LiveProcessItem, signal: "TERM" | "KILL") {
    setKillBusy(true);
    setKillError("");
    try {
      const res = await killNodeProcessV2(nodeId, {
        pid: target.pid,
        signal,
        expected_name: target.name,
        expected_start_ticks: target.start_ticks,
      });
      if (res.state === "failed" || res.state === "rejected") {
        setKillError(res.detail || text(language, "终止进程被拒绝或执行失败", "Terminate process failed"));
        return;
      }
      setKillTarget(null);
      setNeedReauth(false);
      setNotice(
        res.detail ||
          text(
            language,
            `已向 ${target.name} (PID ${target.pid}) 发送 SIG${signal}。`,
            `Sent SIG${signal} to ${target.name} (PID ${target.pid}).`,
          ),
      );
      // Automatically pull fresh process list after termination
      if (canRefreshLive && data?.remote_control_enabled) {
        try {
          const fresh = await refreshNodeProcessesV2(nodeId);
          setData(fresh);
          await onMetricsRefreshed?.();
          return;
        } catch {
          // fallback to cached reload
        }
      }
      await loadCached(true);
    } catch (err) {
      if (err instanceof PanelApiError && err.code === "reauth_required") {
        setNeedReauth(true);
        setKillError(
          text(
            language,
            "结束进程属于高危操作，请完成二次密码 / TOTP 身份验证后自动继续。",
            "Terminating a process requires recent re-authentication.",
          ),
        );
      } else if (err instanceof PanelApiError && err.code === "totp_required") {
        setKillError(
          text(
            language,
            "请先点击右上角头像 →「账户安全」开启 TOTP 双因素认证后再执行远程结束进程。",
            "Enable TOTP in Account Security before executing remote process termination.",
          ),
        );
      } else {
        setKillError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setKillBusy(false);
    }
  }

  async function submitReauthAndKill(e: React.FormEvent) {
    e.preventDefault();
    if (!killTarget || !reauthPassword.trim()) return;
    setReauthBusy(true);
    setKillError("");
    try {
      await reauthSession({
        current_password: reauthPassword,
        mfa_code: reauthMfa.trim() || undefined,
      });
      setReauthPassword("");
      setReauthMfa("");
      setNeedReauth(false);
      await executeKill(killTarget, killSignal);
    } catch (err) {
      setKillError(err instanceof Error ? err.message : String(err));
    } finally {
      setReauthBusy(false);
    }
  }

  function handleSortHeader(key: ProcSortKey) {
    if (sortBy === key) {
      setSortAsc((prev) => !prev);
    } else {
      setSortBy(key);
      setSortAsc(key === "pid" || key === "name");
    }
  }

  const summary = data?.summary;
  const totalCount = summary?.total_count ?? data?.items.length ?? 0;
  const runningCount = summary?.running_count ?? 0;
  const sleepingCount = summary?.sleeping_count ?? 0;
  const zombieCount = summary?.zombie_count ?? 0;

  return (
    <div style={{ display: "grid", gap: 12 }}>
      {/* Sub-mode switcher + Live probe actions */}
      <div className="lg-card">
        <div className="lg-card-head" style={{ flexWrap: "wrap", gap: 8 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <button
              type="button"
              className={`lg-btn sm ${subTab === "live" ? "primary" : ""}`}
              onClick={() => setSubTab("live")}
            >
              <Terminal size={13} />
              {text(language, `实时进程管理 (${totalCount})`, `Live Processes (${totalCount})`)}
            </button>
            <button
              type="button"
              className={`lg-btn sm ${subTab === "alerts" ? "primary" : ""}`}
              onClick={() => setSubTab("alerts")}
            >
              <ShieldAlert size={13} />
              {text(language, `进程安全告警 (${processEvents.length})`, `Process Alerts (${processEvents.length})`)}
            </button>
            {data?.updated_at && (
              <span className="mono" style={{ fontSize: 11.5, color: "var(--lg-muted)" }}>
                {data.source === "live_probe"
                  ? text(language, "实机采样：", "Live: ")
                  : text(language, "心跳同步：", "Synced: ")}
                {formatTime(data.updated_at, language)}
              </span>
            )}
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            {canRefreshLive && data?.remote_control_enabled && (
              <button
                type="button"
                className="lg-btn sm primary"
                disabled={probing || !data?.node_online}
                onClick={() => void handleLiveProbeRefresh()}
                title={text(language, "向节点下发只读实机采样指令，获取最新实时 CPU 与进程列表", "Probe live CPU & process table directly from host")}
              >
                <Activity size={13} className={probing ? "lg-spin" : undefined} />
                {probing
                  ? text(language, "实时采集中…", "Probing…")
                  : text(language, "立即实时刷新", "Live Refresh")}
              </button>
            )}
            <button
              type="button"
              className="lg-btn sm"
              disabled={loading}
              onClick={() => void loadCached(false)}
            >
              <RefreshCw size={13} className={loading ? "lg-spin" : undefined} />
              {text(language, "刷新", "Reload")}
            </button>
          </div>
        </div>

        {subTab === "live" && (
          <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
            {error && (
              <div className="lg-ai-status-bar danger">
                <ShieldAlert size={14} />
                <span style={{ flex: 1 }}>{error}</span>
                <button type="button" className="lg-bot-icon-btn" onClick={() => setError("")} aria-label="dismiss">
                  <X size={13} />
                </button>
              </div>
            )}
            {notice && (
              <div className="lg-ai-status-bar success">
                <ShieldCheck size={14} />
                <span style={{ flex: 1 }}>{notice}</span>
                <button type="button" className="lg-bot-icon-btn" onClick={() => setNotice("")} aria-label="dismiss">
                  <X size={13} />
                </button>
              </div>
            )}

            {/* Compact Process KPI Strip */}
            <div className="lg-proc-kpi-strip">
              <div className="lg-proc-kpi-pill">
                <span>{text(language, "总进程数", "Total")}</span>
                <strong className="mono">{totalCount}</strong>
              </div>
              <div className="lg-proc-kpi-pill">
                <span>{text(language, "运行中 (R)", "Running")}</span>
                <strong className="mono" style={{ color: "var(--lg-ok)" }}>{runningCount}</strong>
              </div>
              <div className="lg-proc-kpi-pill">
                <span>{text(language, "休眠 (S/D)", "Sleeping")}</span>
                <strong className="mono">{sleepingCount}</strong>
              </div>
              <div className="lg-proc-kpi-pill">
                <span>{text(language, "僵尸 (Z)", "Zombie")}</span>
                <strong className="mono" style={{ color: zombieCount > 0 ? "var(--lg-danger)" : undefined }}>
                  {zombieCount}
                </strong>
              </div>
              <div className="lg-proc-kpi-pill">
                <Cpu size={13} />
                <span>{text(language, "主机 CPU", "Host CPU")}</span>
                <strong className="mono">
                  {typeof data?.metrics?.cpu_percent === "number" ? `${data.metrics.cpu_percent}%` : "-"}
                </strong>
              </div>
              <div className="lg-proc-kpi-pill">
                <HardDrive size={13} />
                <span>{text(language, "主机内存", "Host RAM")}</span>
                <strong className="mono">
                  {typeof data?.metrics?.memory_used_percent === "number"
                    ? `${data.metrics.memory_used_percent}%`
                    : "-"}
                </strong>
              </div>
            </div>

            {/* Search, Quick Filter & Sort Toolbar */}
            <div className="lg-proc-toolbar">
              <div style={{ position: "relative", flex: "1 1 240px", minWidth: 200 }}>
                <Search
                  size={14}
                  style={{
                    position: "absolute",
                    left: 10,
                    top: "50%",
                    transform: "translateY(-50%)",
                    color: "var(--lg-muted)",
                  }}
                />
                <input
                  className="lg-input"
                  style={{ paddingLeft: 32, width: "100%" }}
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={text(
                    language,
                    "查询进程：输入 PID / 进程名 / 用户 / 路径 / 命令行 / 容器 ID…",
                    "Search PID, name, user, path, cmdline, or container…",
                  )}
                />
              </div>

              <div className="lg-ai-chip-grid">
                {(
                  [
                    ["all", text(language, `全部 (${data?.items.length ?? 0})`, `All (${data?.items.length ?? 0})`)],
                    ["heavy", text(language, "高占用", "Heavy")],
                    ["container", text(language, "容器/服务", "Container/Svc")],
                    ["killable", text(language, "可管理进程", "Manageable")],
                  ] as Array<[ProcQuickFilter, string]>
                ).map(([k, label]) => (
                  <button
                    key={k}
                    type="button"
                    className={`lg-ai-preset-chip${quickFilter === k ? " active" : ""}`}
                    onClick={() => setQuickFilter(k)}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <select
                className="lg-select"
                style={{ width: "auto", minWidth: 132 }}
                value={`${sortBy}:${sortAsc ? "asc" : "desc"}`}
                onChange={(e) => {
                  const [k, dir] = e.target.value.split(":");
                  setSortBy(k as ProcSortKey);
                  setSortAsc(dir === "asc");
                }}
              >
                <option value="cpu:desc">{text(language, "按 CPU 从高到低", "CPU High → Low")}</option>
                <option value="mem:desc">{text(language, "按内存从高到低", "Memory High → Low")}</option>
                <option value="pid:asc">{text(language, "按 PID 升序", "PID Low → High")}</option>
                <option value="name:asc">{text(language, "按名称 A → Z", "Name A → Z")}</option>
              </select>
            </div>

            {!loading && (data?.items.length ?? 0) === 0 ? (
              <div className="lg-notice" style={{ fontSize: 13 }}>
                {text(
                  language,
                  "暂未收到该节点的实时进程快照（请等待 Agent v0.9.2 下一次心跳上报，或点击右上角「立即实时刷新」主动采集）。",
                  "No live process snapshot received yet. Wait for the next Agent v0.9.2 heartbeat or click Live Refresh.",
                )}
              </div>
            ) : filteredItems.length === 0 ? (
              <div className="lg-empty">
                {text(language, "没有符合当前筛选条件的进程。", "No processes match your current search or filter.")}
              </div>
            ) : (
              <div className="lg-table-wrap">
                <table className="lg-table lg-proc-table">
                  <thead>
                    <tr>
                      <th style={{ width: 88, cursor: "pointer" }} onClick={() => handleSortHeader("pid")}>
                        PID {sortBy === "pid" ? (sortAsc ? "↑" : "↓") : ""}
                      </th>
                      <th style={{ cursor: "pointer" }} onClick={() => handleSortHeader("name")}>
                        {text(language, "进程名 / 命令行", "Process / Cmdline")}{" "}
                        {sortBy === "name" ? (sortAsc ? "↑" : "↓") : ""}
                      </th>
                      <th style={{ width: 92 }}>{text(language, "用户", "User")}</th>
                      <th style={{ width: 72 }}>{text(language, "状态", "State")}</th>
                      <th style={{ width: 108, cursor: "pointer" }} onClick={() => handleSortHeader("cpu")}>
                        CPU % {sortBy === "cpu" ? (sortAsc ? "↑" : "↓") : ""}
                      </th>
                      <th style={{ width: 136, cursor: "pointer" }} onClick={() => handleSortHeader("mem")}>
                        {text(language, "内存 RSS", "Memory")}{" "}
                        {sortBy === "mem" ? (sortAsc ? "↑" : "↓") : ""}
                      </th>
                      <th style={{ width: 82 }}>{text(language, "线程/时长", "Thr/Age")}</th>
                      <th style={{ width: 106, textAlign: "right" }}>{text(language, "操作", "Action")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredItems.map((proc) => {
                      const st = procStateLabel(proc.state, language);
                      const isExpanded = expandedPid === proc.pid;
                      const cpuW = Math.min(100, Math.max(0, proc.cpu_percent));
                      const memW = Math.min(100, Math.max(0, proc.mem_percent));
                      return (
                        <tr
                          key={proc.pid}
                          className={isExpanded ? "lg-proc-row-expanded" : undefined}
                        >
                          <td className="mono" style={{ whiteSpace: "nowrap" }}>
                            <button
                              type="button"
                              className="lg-proc-expand-btn"
                              onClick={() => setExpandedPid(isExpanded ? null : proc.pid)}
                              title={text(language, "展开查看完整路径与命令行", "Inspect full command line & path")}
                            >
                              {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                              <strong>{proc.pid}</strong>
                            </button>
                            <div style={{ fontSize: 10.5, color: "var(--lg-muted)", paddingLeft: 18 }}>
                              PPID {proc.ppid}
                            </div>
                          </td>
                          <td style={{ maxWidth: 360 }}>
                            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                              <strong className="mono" style={{ fontSize: 12.5 }}>{proc.name}</strong>
                              {proc.container && (
                                <span className="lg-badge info" style={{ fontSize: 10, padding: "1px 6px" }}>
                                  {proc.container}
                                </span>
                              )}
                            </div>
                            <div
                              className="mono"
                              style={{
                                fontSize: 11,
                                color: "var(--lg-muted)",
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: isExpanded ? "normal" : "nowrap",
                                wordBreak: isExpanded ? "break-all" : undefined,
                                marginTop: 2,
                              }}
                              title={proc.cmdline || proc.exe}
                            >
                              {proc.cmdline || proc.exe || "-"}
                            </div>
                            {isExpanded && (
                              <div className="lg-proc-detail-box mono">
                                <div>
                                  <strong>EXE:</strong> {proc.exe || "-"}
                                </div>
                                <div>
                                  <strong>CWD:</strong> {proc.cwd || "-"}
                                </div>
                                <div>
                                  <strong>VSZ:</strong> {bytes(proc.vsz_bytes)} · <strong>UID:</strong> {proc.uid} ·{" "}
                                  <strong>Start Ticks:</strong> {proc.start_ticks}
                                </div>
                                {proc.protected && proc.protected_reason && (
                                  <div style={{ color: "var(--lg-ok)" }}>
                                    <strong>{text(language, "防失联保护：", "Protected: ")}</strong>
                                    {proc.protected_reason}
                                  </div>
                                )}
                              </div>
                            )}
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>{proc.user}</td>
                          <td>
                            <span className={`lg-badge ${st.cls}`} style={{ fontSize: 11 }}>
                              {st.label}
                            </span>
                          </td>
                          <td className="mono">
                            <div style={{ fontSize: 12, fontWeight: proc.cpu_percent >= 20 ? 700 : 500 }}>
                              {proc.cpu_percent.toFixed(1)}%
                            </div>
                            <div className="lg-proc-mini-bar">
                              <span style={{ width: `${cpuW}%`, background: pctBarColor(proc.cpu_percent) }} />
                            </div>
                          </td>
                          <td className="mono">
                            <div style={{ fontSize: 12 }}>
                              {bytes(proc.rss_bytes)}{" "}
                              <span style={{ color: "var(--lg-muted)", fontSize: 11 }}>
                                ({proc.mem_percent.toFixed(1)}%)
                              </span>
                            </div>
                            <div className="lg-proc-mini-bar">
                              <span style={{ width: `${memW}%`, background: pctBarColor(proc.mem_percent) }} />
                            </div>
                          </td>
                          <td className="mono" style={{ fontSize: 11.5, color: "var(--lg-muted)" }}>
                            <div>{proc.threads}T</div>
                            <div>{formatProcUptime(proc.uptime_seconds, language)}</div>
                          </td>
                          <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                            {proc.protected ? (
                              <span
                                className="lg-badge pass"
                                style={{ fontSize: 11, display: "inline-flex", alignItems: "center", gap: 4 }}
                                title={proc.protected_reason || text(language, "核心系统进程受保护", "Protected system process")}
                              >
                                <Lock size={11} />
                                {text(language, "系统保护", "Protected")}
                              </span>
                            ) : canOperate && data?.remote_control_enabled ? (
                              <button
                                type="button"
                                className="lg-btn sm danger"
                                onClick={() => openKillModal(proc)}
                                title={text(language, "安全结束该进程（支持 SIGTERM / SIGKILL，含防误杀校验）", "Safely terminate process")}
                              >
                                <Skull size={12} />
                                {text(language, "结束", "Kill")}
                              </button>
                            ) : (
                              <span style={{ fontSize: 11, color: "var(--lg-muted)" }}>-</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {subTab === "alerts" && (
          <div className="lg-card-body">
            {processEvents.length === 0 ? (
              <div className="lg-empty">
                {text(language, "该节点暂无历史进程安全告警。", "No process security alerts recorded on this node.")}
              </div>
            ) : (
              <div className="lg-table-wrap">
                <table className="lg-table">
                  <thead>
                    <tr>
                      <th>{text(language, "时间", "Time")}</th>
                      <th>{text(language, "级别", "Severity")}</th>
                      <th>{text(language, "规则", "Rule")}</th>
                      <th>{text(language, "风险说明 / 对象", "Summary / Subject")}</th>
                      <th>{text(language, "状态", "Status")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {processEvents.map((item) => (
                      <tr
                        className="clickable"
                        key={item.id}
                        onClick={() => onSelectEvent({ id: item.id, target_type: item.target_type })}
                      >
                        <td className="mono">{formatTime(item.timestamp, language)}</td>
                        <td><SeverityBadge severity={item.severity} language={language} /></td>
                        <td className="mono">{item.rule_id}</td>
                        <td>
                          <div>{localizeRuleTitle(item.rule_id, item.title || item.subject, language)}</div>
                          <small className="mono" style={{ color: "var(--lg-muted)" }}>{item.subject}</small>
                        </td>
                        <td><EventStatusBadge status={item.status} language={language} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Safe Kill Process Modal */}
      {killTarget && (
        <div
          className="lg-drawer-backdrop"
          style={{ display: "grid", placeItems: "center", padding: 16 }}
          onClick={() => !killBusy && !reauthBusy && setKillTarget(null)}
        >
          <div
            className="lg-card lg-proc-kill-modal"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="lg-card-head">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <Skull size={16} style={{ color: "var(--lg-danger)" }} />
                <h3>{text(language, "确认结束进程", "Confirm Process Termination")}</h3>
              </div>
              <button
                type="button"
                className="lg-bot-icon-btn"
                disabled={killBusy || reauthBusy}
                onClick={() => setKillTarget(null)}
              >
                <X size={15} />
              </button>
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 12, fontSize: 13 }}>
              <div className="lg-notice warn" style={{ fontSize: 12.5 }}>
                {text(
                  language,
                  `即将向服务器 ${nodeName} 发送 Ed25519 签名指令结束目标进程。Agent 执行前会自动核对进程名与启动时间戳，杜绝 PID 复用误杀，并硬性拦截核心系统与防失联守护进程。`,
                  `An Ed25519-signed command will be dispatched to ${nodeName}. The Agent verifies process name & start_ticks to prevent PID reuse races.`,
                )}
              </div>

              <div className="lg-proc-detail-box mono">
                <div><strong>PID:</strong> {killTarget.pid} (PPID {killTarget.ppid}) · <strong>User:</strong> {killTarget.user}</div>
                <div><strong>Name:</strong> {killTarget.name} · <strong>CPU:</strong> {killTarget.cpu_percent.toFixed(1)}% · <strong>RSS:</strong> {bytes(killTarget.rss_bytes)}</div>
                <div><strong>EXE:</strong> {killTarget.exe || "-"}</div>
                <div style={{ wordBreak: "break-all" }}><strong>CMD:</strong> {killTarget.cmdline || "-"}</div>
              </div>

              <div style={{ display: "grid", gap: 6 }}>
                <strong>{text(language, "选择终止信号：", "Termination Signal:")}</strong>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <label className="lg-proc-sig-opt">
                    <input
                      type="radio"
                      name="kill-sig"
                      checked={killSignal === "TERM"}
                      onChange={() => setKillSignal("TERM")}
                    />
                    <span>
                      <strong>SIGTERM (15)</strong> · {text(language, "优雅终止（推荐，允许保存状态）", "Graceful stop (Recommended)")}
                    </span>
                  </label>
                  <label className="lg-proc-sig-opt">
                    <input
                      type="radio"
                      name="kill-sig"
                      checked={killSignal === "KILL"}
                      onChange={() => setKillSignal("KILL")}
                    />
                    <span>
                      <strong>SIGKILL (9)</strong> · {text(language, "强制立即杀死（无响应/恶意木马）", "Force kill immediately")}
                    </span>
                  </label>
                </div>
              </div>

              {killError && <div className="lg-notice danger">{killError}</div>}

              {needReauth ? (
                <form onSubmit={submitReauthAndKill} style={{ display: "grid", gap: 8, borderTop: "1px solid var(--lg-border)", paddingTop: 10 }}>
                  <strong style={{ fontSize: 12.5 }}>
                    {text(language, "二次身份验证（验证后自动执行结束进程）", "Re-authenticate to Proceed")}
                  </strong>
                  <input
                    className="lg-input"
                    type="password"
                    required
                    value={reauthPassword}
                    onChange={(e) => setReauthPassword(e.target.value)}
                    placeholder={text(language, "当前账户密码", "Current password")}
                  />
                  <input
                    className="lg-input mono"
                    value={reauthMfa}
                    onChange={(e) => setReauthMfa(e.target.value)}
                    placeholder={text(language, "TOTP 6 位验证码（如已开启）", "6-digit TOTP code (if enabled)")}
                  />
                  <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
                    <button
                      type="button"
                      className="lg-btn sm"
                      disabled={reauthBusy}
                      onClick={() => setKillTarget(null)}
                    >
                      {text(language, "取消", "Cancel")}
                    </button>
                    <button type="submit" className="lg-btn sm danger" disabled={reauthBusy}>
                      {reauthBusy
                        ? text(language, "验证执行中…", "Verifying…")
                        : text(language, "验证并结束进程", "Verify & Terminate")}
                    </button>
                  </div>
                </form>
              ) : (
                <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
                  <button
                    type="button"
                    className="lg-btn sm"
                    disabled={killBusy}
                    onClick={() => setKillTarget(null)}
                  >
                    {text(language, "取消", "Cancel")}
                  </button>
                  <button
                    type="button"
                    className="lg-btn sm danger"
                    disabled={killBusy}
                    onClick={() => void executeKill(killTarget, killSignal)}
                  >
                    <Skull size={13} />
                    {killBusy
                      ? text(language, "正在执行终止…", "Terminating…")
                      : text(language, `确认发送 SIG${killSignal}`, `Send SIG${killSignal}`)}
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
