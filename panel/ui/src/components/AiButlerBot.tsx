"use client";

import {
  Bot,
  Brain,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Clock,
  GripHorizontal,
  Loader2,
  Lock,
  Maximize2,
  MessageSquarePlus,
  Minimize2,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  RotateCcw,
  Send,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  X,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { text } from "@/components/ConsoleCommon";
import { emitToast } from "@/components/EmergencyAlertsCenter";
import {
  approveBotProposalV2,
  batchApproveBotProposalsV2,
  createBotMemoryV2,
  createBotSessionV2,
  deleteBotMemoryV2,
  deleteBotSessionV2,
  fetchBotMemoriesV2,
  fetchBotPatrolSettingsV2,
  fetchBotProposalsV2,
  fetchBotSessionMessagesV2,
  fetchBotSessionsV2,
  PanelApiError,
  reauthSession,
  rejectBotProposalV2,
  runBotPatrolV2,
  sendBotChatMessageV2,
  updateBotPatrolSettingsV2,
} from "@/lib/api";
import { formatTime } from "@/lib/format";
import type {
  AuthUser,
  Language,
  V2BotMemory,
  V2BotMessage,
  V2BotPatrolSettings,
  V2BotProposal,
  V2BotSession,
  V2NodeRow,
} from "@/types";

function renderInlineMarkdown(textStr: string): React.ReactNode {
  const parts = textStr.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((p, i) => {
    if (p.startsWith("**") && p.endsWith("**") && p.length > 4) {
      return <strong key={i} style={{ fontWeight: 650, color: "var(--lg-text)" }}>{p.slice(2, -2)}</strong>;
    }
    if (p.startsWith("`") && p.endsWith("`") && p.length > 2) {
      return (
        <code
          key={i}
          className="mono"
          style={{
            background: "var(--lg-surface-2, rgba(148,163,184,0.16))",
            border: "1px solid var(--lg-border-soft)",
            padding: "1px 5px",
            borderRadius: 5,
            fontSize: "0.88em",
          }}
        >
          {p.slice(1, -1)}
        </code>
      );
    }
    return <span key={i}>{p}</span>;
  });
}

function renderFormattedReply(content: string): React.ReactNode {
  const lines = content.split("\n");
  return (
    <div style={{ display: "grid", gap: 6, lineHeight: 1.65, fontSize: 13.5, wordBreak: "break-word" }}>
      {lines.map((line, idx) => {
        const trimmed = line.trim();
        if (!trimmed) return <div key={idx} style={{ height: 3 }} />;
        if (/^-{3,}$/.test(trimmed)) {
          return <hr key={idx} style={{ border: "none", borderTop: "1px solid var(--lg-border-soft)", margin: "4px 0" }} />;
        }
        if (trimmed.startsWith("### ")) {
          return (
            <div key={idx} style={{ fontSize: 13.5, fontWeight: 700, marginTop: 4, color: "var(--lg-text)" }}>
              {renderInlineMarkdown(trimmed.slice(4))}
            </div>
          );
        }
        if (trimmed.startsWith("## ") || trimmed.startsWith("# ")) {
          const body = trimmed.replace(/^#+\s+/, "");
          return (
            <div key={idx} style={{ fontSize: 14.5, fontWeight: 700, marginTop: 6, color: "var(--lg-text)" }}>
              {renderInlineMarkdown(body)}
            </div>
          );
        }
        if (trimmed.startsWith("> ")) {
          return (
            <div
              key={idx}
              style={{
                borderLeft: "3px solid var(--lg-accent)",
                padding: "4px 10px",
                borderRadius: "0 6px 6px 0",
                background: "var(--lg-accent-soft)",
                color: "var(--lg-text)",
                fontSize: 12.5,
              }}
            >
              {renderInlineMarkdown(trimmed.slice(2))}
            </div>
          );
        }
        const bulletMatch = trimmed.match(/^[-*•]\s+(.*)$/);
        if (bulletMatch) {
          return (
            <div key={idx} style={{ display: "flex", gap: 8, paddingLeft: 4 }}>
              <span style={{ color: "var(--lg-accent)", fontWeight: 700, flexShrink: 0 }}>•</span>
              <span style={{ flex: 1, minWidth: 0 }}>{renderInlineMarkdown(bulletMatch[1])}</span>
            </div>
          );
        }
        const numMatch = trimmed.match(/^(\d+\.)\s+(.*)$/);
        if (numMatch) {
          return (
            <div key={idx} style={{ display: "flex", gap: 7, paddingLeft: 2 }}>
              <span className="mono" style={{ color: "var(--lg-accent)", fontWeight: 650, flexShrink: 0, fontSize: 12.5 }}>
                {numMatch[1]}
              </span>
              <span style={{ flex: 1, minWidth: 0 }}>{renderInlineMarkdown(numMatch[2])}</span>
            </div>
          );
        }
        return <div key={idx}>{renderInlineMarkdown(trimmed)}</div>;
      })}
    </div>
  );
}

export function AiButlerProposalCard({
  proposal,
  language,
  canOperate,
  onUpdated,
  compact = false,
}: {
  proposal: V2BotProposal;
  language: Language;
  canOperate: boolean;
  onUpdated: () => void;
  compact?: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState("");
  const [needReauth, setNeedReauth] = useState(false);
  const [reauthPwd, setReauthPwd] = useState("");
  const [reauthTotp, setReauthTotp] = useState("");
  const [showAllSteps, setShowAllSteps] = useState(false);
  const [showRawCmd, setShowRawCmd] = useState(false);

  const isL2 = proposal.risk_tier === "L2";
  const isPending = proposal.status === "pending" || proposal.status === "failed";
  const isNodeOffline = proposal.action_kind === "node_command" && proposal.node_online === false;
  const planSteps = Array.isArray(proposal.execution_plan) && proposal.execution_plan.length > 0
    ? proposal.execution_plan
    : [];
  const visibleSteps = showAllSteps ? planSteps : planSteps.slice(0, 4);

  async function doApprove() {
    setBusy(true);
    setErrMsg("");
    try {
      const res = await approveBotProposalV2(proposal.id);
      setNeedReauth(false);
      emitToast(
        res.status === "succeeded"
          ? text(language, `已完成：${proposal.title}`, `Done: ${proposal.title}`)
          : text(language, `已下发至节点执行：${proposal.title}`, `Dispatched: ${proposal.title}`),
        "ok",
      );
      onUpdated();
    } catch (e) {
      if (e instanceof PanelApiError && e.code === "reauth_required") {
        setNeedReauth(true);
        setErrMsg(text(language, "L2 高危操作需要 5 分钟内二次身份确认", "L2 high-risk action requires 5-minute reauthentication"));
      } else {
        setErrMsg(e instanceof Error ? e.message : String(e));
      }
    } finally {
      setBusy(false);
    }
  }

  async function submitReauthAndApprove(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrMsg("");
    try {
      await reauthSession({
        current_password: reauthPwd,
        mfa_code: reauthTotp.trim() || undefined,
      });
      setReauthPwd("");
      setReauthTotp("");
      setNeedReauth(false);
      await doApprove();
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  async function doReject() {
    setBusy(true);
    setErrMsg("");
    try {
      await rejectBotProposalV2(proposal.id);
      emitToast(text(language, `已拒绝提案：${proposal.title}`, `Rejected: ${proposal.title}`), "info");
      onUpdated();
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const statusBadge =
    proposal.status === "succeeded" ? (
      <span className="lg-badge pass" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <CheckCircle2 size={12} /> {text(language, "已执行完成", "Done")}
      </span>
    ) : proposal.status === "executing" ? (
      <span className="lg-badge info" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <Loader2 size={12} className="lg-spin" /> {text(language, "节点执行中", "Executing")}
      </span>
    ) : proposal.status === "rejected" ? (
      <span className="lg-badge unknown" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <XCircle size={12} /> {text(language, "已拒绝", "Rejected")}
      </span>
    ) : proposal.status === "failed" ? (
      <span className="lg-badge high" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <ShieldAlert size={12} /> {text(language, "执行失败", "Failed")}
      </span>
    ) : (
      <span className="lg-badge warn" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
        <Clock size={12} /> {text(language, "待您拍板", "Pending")}
      </span>
    );

  return (
    <div
      style={{
        border: "1px solid var(--lg-border)",
        borderLeft: `3px solid ${
          proposal.status === "succeeded"
            ? "#16a34a"
            : proposal.status === "rejected"
              ? "#94a3b8"
              : isL2
                ? "#f59e0b"
                : "#2563eb"
        }`,
        borderRadius: 10,
        padding: compact ? "10px 12px" : "12px 14px",
        background: "var(--lg-surface)",
        display: "grid",
        gap: 6,
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8, flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <span className={`lg-badge ${isL2 ? "warn" : "pass"}`}>
            {isL2 ? text(language, "L2 高危·二次确认", "L2 High Risk") : text(language, "L1 低风险·一键直执", "L1 One-Click")}
          </span>
          {proposal.node_name && (
            <span className="lg-badge info mono" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
              <Server size={11} /> {proposal.node_name}
            </span>
          )}
          {isNodeOffline && (
            <span className="lg-badge high">
              {text(language, "节点离线", "Offline")}
            </span>
          )}
          {statusBadge}
        </div>
        {isPending && canOperate && (
          <div style={{ display: "flex", gap: 6 }}>
            <button
              type="button"
              className="lg-btn sm primary"
              disabled={busy || isNodeOffline}
              title={
                isNodeOffline
                  ? text(language, "目标节点当前离线，上线后才能下发执行", "Target node is offline")
                  : undefined
              }
              onClick={() => void doApprove()}
            >
              {busy ? <Loader2 size={13} className="lg-spin" /> : <Check size={13} />}
              {proposal.status === "failed"
                ? text(language, "重试执行", "Retry")
                : text(language, "同意执行", "Approve & Run")}
            </button>
            <button
              type="button"
              className="lg-btn sm"
              disabled={busy}
              onClick={() => void doReject()}
            >
              <X size={13} /> {text(language, "拒绝", "Reject")}
            </button>
          </div>
        )}
      </div>

      <div style={{ fontWeight: 600, fontSize: compact ? 13.5 : 14 }}>{proposal.title}</div>
      {proposal.plain_reason && (
        <div style={{ fontSize: 12.5, color: "var(--lg-muted)", lineHeight: 1.5 }}>{proposal.plain_reason}</div>
      )}

      {planSteps.length > 0 && (
        <div
          style={{
            padding: "8px 10px",
            borderRadius: 8,
            background: "var(--lg-surface-muted, rgba(148,163,184,0.08))",
            border: "1px solid var(--lg-border)",
            display: "grid",
            gap: 5,
          }}
        >
          <div style={{ fontSize: 11.5, fontWeight: 600, color: "var(--lg-text)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span>
              {text(language, "点「同意执行」后将执行以下具体操作：", "Exact actions to execute on approval:")}
            </span>
            {planSteps.length > 4 && (
              <button
                type="button"
                className="lg-btn sm"
                style={{ height: 22, padding: "0 6px", fontSize: 11 }}
                onClick={() => setShowAllSteps((v) => !v)}
              >
                {showAllSteps
                  ? text(language, "收起", "Collapse")
                  : text(language, `展开全部 ${planSteps.length} 项`, `Show all ${planSteps.length}`)}
              </button>
            )}
          </div>
          <ul style={{ margin: 0, paddingLeft: 18, display: "grid", gap: 3, fontSize: 12, lineHeight: 1.45, color: "var(--lg-text)" }}>
            {visibleSteps.map((step, idx) => (
              <li key={idx} style={{ wordBreak: "break-word" }}>
                {step}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div style={{ fontSize: 11.5, color: "var(--lg-muted)", display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", justifyContent: "space-between" }}>
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
          {proposal.impact_summary && <span>{text(language, "影响：", "Impact: ")}{proposal.impact_summary}</span>}
          {proposal.rollback_hint && <span>{text(language, "回滚：", "Rollback: ")}{proposal.rollback_hint}</span>}
        </div>
        <button
          type="button"
          className="lg-btn sm"
          style={{ height: 24, padding: "0 8px", fontSize: 11 }}
          onClick={() => setShowRawCmd((v) => !v)}
        >
          <Terminal size={11} />
          {text(language, "底层指令", "Command")}
          {showRawCmd ? <ChevronUp size={11} /> : <ChevronDown size={11} />}
        </button>
      </div>

      {showRawCmd && (
        <div
          className="mono"
          style={{
            fontSize: 11.5,
            padding: "8px 10px",
            borderRadius: 7,
            background: "var(--lg-surface-muted, rgba(15,23,42,0.06))",
            border: "1px dashed var(--lg-border)",
            display: "grid",
            gap: 4,
            wordBreak: "break-all",
          }}
        >
          <div><strong>{text(language, "受控动作：", "Action: ")}</strong>{proposal.command_type} · {JSON.stringify(proposal.args)}</div>
          {proposal.cli_preview && (
            <div><strong>{text(language, "等价本机命令：", "CLI: ")}</strong>{proposal.cli_preview}</div>
          )}
        </div>
      )}

      {proposal.result_detail && (
        <div
          className="mono"
          style={{
            fontSize: 11.5,
            padding: "6px 8px",
            borderRadius: 6,
            background: "var(--lg-surface-2, rgba(148,163,184,0.1))",
            color: proposal.status === "failed" ? "#dc2626" : "var(--lg-text)",
          }}
        >
          {proposal.result_detail}
        </div>
      )}

      {errMsg && <div className="lg-notice error" style={{ fontSize: 12, padding: "6px 8px" }}>{errMsg}</div>}

      {needReauth && (
        <form
          onSubmit={(e) => void submitReauthAndApprove(e)}
          style={{
            display: "flex",
            gap: 6,
            flexWrap: "wrap",
            alignItems: "center",
            padding: "8px 10px",
            borderRadius: 8,
            background: "rgba(245, 158, 11, 0.08)",
            border: "1px solid rgba(245, 158, 11, 0.35)",
          }}
        >
          <Lock size={14} style={{ color: "#d97706" }} />
          <input
            type="password"
            className="lg-input"
            style={{ width: 150, height: 30, fontSize: 12 }}
            placeholder={text(language, "当前登录密码", "Password")}
            value={reauthPwd}
            onChange={(e) => setReauthPwd(e.target.value)}
            required
          />
          <input
            type="text"
            className="lg-input mono"
            style={{ width: 130, height: 30, fontSize: 12 }}
            placeholder={text(language, "6位 TOTP 验证码", "TOTP 6-digit")}
            value={reauthTotp}
            onChange={(e) => setReauthTotp(e.target.value)}
          />
          <button type="submit" className="lg-btn sm primary" disabled={busy}>
            {text(language, "验证并执行", "Verify & Run")}
          </button>
        </form>
      )}
    </div>
  );
}

const QUICK_PROMPTS = [
  "全面体检所有服务器，把真风险和误报分开，能一键修的直接出提案让我点同意",
  "检查哪些服务器有文件权限、SSH 日志或数据库水位问题，帮我出修复提案",
  "把待处理告警里属于正常业务或噪音的挑出来，给我批量静默提案",
  "总结目前全部服务器的安全态势，用大白话出一份简明运维报告",
];

export function AiButlerWorkspace({
  language,
  currentUser,
  nodes,
  defaultNodeId = "",
  compact = false,
  onDataChanged,
}: {
  language: Language;
  currentUser: AuthUser | null;
  nodes: V2NodeRow[];
  defaultNodeId?: string;
  compact?: boolean;
  onDataChanged?: () => void;
}) {
  const canOperate = Boolean(currentUser && (currentUser.role === "admin" || currentUser.role === "operator"));
  const isAdmin = currentUser?.role === "admin";
  const [sessions, setSessions] = useState<V2BotSession[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string>("");
  const [messages, setMessages] = useState<V2BotMessage[]>([]);
  const [proposals, setProposals] = useState<V2BotProposal[]>([]);
  const [memories, setMemories] = useState<V2BotMemory[]>([]);
  const [patrolSettings, setPatrolSettings] = useState<V2BotPatrolSettings | null>(null);

  const [nodeScope, setNodeScope] = useState<string>(defaultNodeId);
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [patrolling, setPatrolling] = useState(false);
  const [showMemories, setShowMemories] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [newMemFact, setNewMemFact] = useState("");
  const [newMemNode, setNewMemNode] = useState("");
  const [error, setError] = useState("");

  const bottomRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (defaultNodeId) setNodeScope(defaultNodeId);
  }, [defaultNodeId]);

  const loadSessions = useCallback(async () => {
    try {
      const res = await fetchBotSessionsV2();
      setSessions(res.items);
      setActiveSessionId((prev) => {
        if (prev && res.items.some((s) => s.id === prev)) return prev;
        return res.items[0]?.id ?? "";
      });
    } catch {
      /* ignore transient */
    }
  }, []);

  const loadActiveSession = useCallback(async (sid: string) => {
    if (!sid) {
      setMessages([]);
      setProposals([]);
      return;
    }
    try {
      const res = await fetchBotSessionMessagesV2(sid);
      setMessages(res.messages);
      setProposals(res.proposals);
    } catch {
      /* ignore */
    }
  }, []);

  const loadMemoriesAndPatrol = useCallback(async () => {
    try {
      const [m, p] = await Promise.all([fetchBotMemoriesV2(), fetchBotPatrolSettingsV2()]);
      setMemories(m.items);
      setPatrolSettings(p);
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    void loadSessions();
    void loadMemoriesAndPatrol();
  }, [loadSessions, loadMemoriesAndPatrol]);

  useEffect(() => {
    if (activeSessionId) {
      void loadActiveSession(activeSessionId);
    }
  }, [activeSessionId, loadActiveSession]);

  // Auto-poll executing proposals every 3s until nodes finish and report receipts
  const hasExecuting = proposals.some((p) => p.status === "executing");
  useEffect(() => {
    if (!hasExecuting || !activeSessionId) return;
    const timer = window.setInterval(() => {
      void loadActiveSession(activeSessionId);
      onDataChanged?.();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [hasExecuting, activeSessionId, loadActiveSession, onDataChanged]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length, proposals.length]);

  const { proposalsByMessage, unattachedProposals } = useMemo(() => {
    const msgIds = new Set(messages.map((m) => m.id));
    const map = new Map<string, V2BotProposal[]>();
    const loose: V2BotProposal[] = [];
    for (const p of proposals) {
      if (p.message_id && msgIds.has(p.message_id)) {
        const list = map.get(p.message_id) ?? [];
        list.push(p);
        map.set(p.message_id, list);
      } else {
        loose.push(p);
      }
    }
    return { proposalsByMessage: map, unattachedProposals: loose };
  }, [proposals, messages]);

  async function handleNewSession() {
    setError("");
    try {
      const created = await createBotSessionV2({
        title: text(language, "新安全运维对话", "New Security Chat"),
        node_scope: nodeScope,
      });
      await loadSessions();
      setActiveSessionId(created.id);
      setMessages([]);
      setProposals([]);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleDeleteSession(sid: string) {
    try {
      await deleteBotSessionV2(sid);
      await loadSessions();
      if (activeSessionId === sid) {
        setActiveSessionId("");
        setMessages([]);
        setProposals([]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleSend(customText?: string) {
    const content = (customText ?? draft).trim();
    if (!content || sending) return;
    setSending(true);
    setError("");
    if (!customText) setDraft("");
    try {
      let sid = activeSessionId;
      if (!sid) {
        const created = await createBotSessionV2({
          title: content.slice(0, 18),
          node_scope: nodeScope,
        });
        sid = created.id;
        setActiveSessionId(sid);
      }
      // Optimistically show user message immediately
      const tempUserMsg: V2BotMessage = {
        id: `temp-${Date.now()}`,
        role: "user",
        content,
        tool_calls_count: 0,
        provider_name: "",
        model_name: "",
        created_at: new Date().toISOString(),
      };
      setMessages((prev) => [...prev, tempUserMsg]);

      const res = await sendBotChatMessageV2(sid, {
        message: content,
        node_scope: nodeScope,
      });
      await Promise.all([loadActiveSession(sid), loadSessions(), loadMemoriesAndPatrol()]);
      if (res.saved_memories.length > 0) {
        emitToast(
          text(
            language,
            `AI 管家已记住 ${res.saved_memories.length} 条长期业务事实`,
            `Remembered ${res.saved_memories.length} security facts`,
          ),
          "info",
        );
      }
      onDataChanged?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSending(false);
    }
  }

  async function handleRunPatrol() {
    if (patrolling) return;
    setPatrolling(true);
    setError("");
    try {
      const res = await runBotPatrolV2({ node_id: nodeScope });
      await Promise.all([loadSessions(), loadMemoriesAndPatrol()]);
      setActiveSessionId(res.session_id);
      await loadActiveSession(res.session_id);
      emitToast(
        text(
          language,
          `全盘巡检完成，新增 ${res.new_proposals_count} 项待拍板提案`,
          `Patrol complete (${res.new_proposals_count} new proposals)`,
        ),
        "ok",
      );
      onDataChanged?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setPatrolling(false);
    }
  }

  async function handleAddMemory(e: React.FormEvent) {
    e.preventDefault();
    if (!newMemFact.trim()) return;
    try {
      await createBotMemoryV2({
        node_id: newMemNode,
        category: "ops_preference",
        fact_text: newMemFact.trim(),
      });
      setNewMemFact("");
      await loadMemoriesAndPatrol();
      emitToast(text(language, "已写入管家长期记忆", "Memory saved"), "ok");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleTogglePatrol(
    enabled: boolean,
    hours: number,
    autonomyMode?: string,
    intelAutoRefresh?: boolean,
  ) {
    try {
      const res = await updateBotPatrolSettingsV2({
        enabled,
        interval_hours: hours,
        autonomy_mode: autonomyMode ?? patrolSettings?.autonomy_mode,
        intel_auto_refresh: intelAutoRefresh ?? patrolSettings?.intel_auto_refresh,
      });
      setPatrolSettings((prev) =>
        prev
          ? {
              ...prev,
              enabled: res.enabled,
              interval_hours: res.interval_hours,
              autonomy_mode: res.autonomy_mode ?? prev.autonomy_mode,
              intel_auto_refresh: res.intel_auto_refresh ?? prev.intel_auto_refresh,
            }
          : null,
      );
      emitToast(text(language, "管家自治与巡检设置已更新", "Butler autonomy & patrol settings updated"), "ok");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  const pendingL1InSession = proposals.filter((p) => p.status === "pending" && p.risk_tier === "L1" && p.node_online !== false);
  const activeSession = sessions.find((s) => s.id === activeSessionId) ?? null;

  return (
    <div className={`lg-bot-workspace${compact ? " compact" : ""}${!compact && !sidebarOpen ? " sidebar-collapsed" : ""}`}>
      {/* Session Sidebar (full workspace mode) */}
      {!compact && sidebarOpen && (
        <aside className="lg-bot-sidebar">
          <div className="lg-bot-sidebar-head">
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <strong style={{ fontSize: 13 }}>{text(language, "历史对话", "Sessions")}</strong>
              <span className="lg-badge unknown" style={{ fontSize: 10.5, padding: "0 6px" }}>
                {sessions.length}
              </span>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 4 }}>
              {canOperate && (
                <button type="button" className="lg-btn sm primary" onClick={() => void handleNewSession()}>
                  <MessageSquarePlus size={13} /> {text(language, "新对话", "New")}
                </button>
              )}
              <button
                type="button"
                className="lg-btn sm"
                style={{ padding: "0 6px" }}
                title={text(language, "收起侧栏", "Hide sidebar")}
                onClick={() => setSidebarOpen(false)}
              >
                <PanelLeftClose size={14} />
              </button>
            </div>
          </div>
          <div className="lg-bot-session-list">
            {sessions.length === 0 ? (
              <div style={{ fontSize: 12, color: "var(--lg-muted)", padding: "14px 10px", textAlign: "center" }}>
                {text(language, "暂无对话，发一句话即自动创建持久会话。", "Start chatting to create a session.")}
              </div>
            ) : (
              sessions.map((s) => (
                <div
                  key={s.id}
                  className={`lg-bot-session-item${s.id === activeSessionId && !showMemories ? " active" : ""}`}
                  title={s.title || "未命名对话"}
                  onClick={() => {
                    setShowMemories(false);
                    setActiveSessionId(s.id);
                  }}
                >
                  <div className="lg-bot-session-meta">
                    <div className="lg-bot-session-title">{s.title || "未命名对话"}</div>
                    <div className="lg-bot-session-sub">
                      <span>{formatTime(s.updated_at, language)}</span>
                      {(s.pending_proposals ?? 0) > 0 && (
                        <span
                          style={{
                            color: "var(--lg-warn)",
                            background: "var(--lg-warn-soft)",
                            borderRadius: 999,
                            padding: "0 6px",
                            fontSize: 10.5,
                            fontWeight: 700,
                          }}
                        >
                          {s.pending_proposals} 待批
                        </span>
                      )}
                    </div>
                  </div>
                  {canOperate && s.id !== "butler-patrol-feed" && (
                    <button
                      type="button"
                      className="lg-bot-session-del"
                      title={text(language, "删除会话", "Delete")}
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleDeleteSession(s.id);
                      }}
                    >
                      <Trash2 size={13} />
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
          {patrolSettings && (
            <div className="lg-bot-patrol-card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                <span style={{ fontWeight: 600, color: "var(--lg-text)", display: "inline-flex", alignItems: "center", gap: 5, fontSize: 12 }}>
                  <ShieldCheck size={13} style={{ color: "var(--lg-ok)" }} />
                  {text(language, "L1 自主排查修复", "L1 Autonomy")}
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={(patrolSettings.autonomy_mode ?? "autonomous_l1") === "autonomous_l1"}
                  disabled={!isAdmin}
                  className={`lg-switch${(patrolSettings.autonomy_mode ?? "autonomous_l1") === "autonomous_l1" ? " on" : ""}`}
                  onClick={() =>
                    void handleTogglePatrol(
                      patrolSettings.enabled,
                      patrolSettings.interval_hours,
                      (patrolSettings.autonomy_mode ?? "autonomous_l1") === "autonomous_l1"
                        ? "approval_only"
                        : "autonomous_l1",
                      patrolSettings.intel_auto_refresh,
                    )
                  }
                  title={text(language, "开启后，管家会自动取证归档已证实误报并修复 L1 安全隐患；L2 高危或涉及失联的操作仍强制由您拍板", "Auto-verify and execute L1 safe fixes; L2 always requires human approval")}
                >
                  <span className="lg-switch-thumb" />
                </button>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                <span style={{ fontWeight: 600, color: "var(--lg-text)", display: "inline-flex", alignItems: "center", gap: 5, fontSize: 12 }}>
                  <Clock size={13} style={{ color: "var(--lg-accent)" }} />
                  {text(language, "后台定时巡检", "Auto Patrol")}
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={patrolSettings.enabled}
                  disabled={!isAdmin}
                  className={`lg-switch${patrolSettings.enabled ? " on" : ""}`}
                  onClick={() => void handleTogglePatrol(!patrolSettings.enabled, patrolSettings.interval_hours)}
                  title={isAdmin ? text(language, "开启或关闭后台定时巡检", "Toggle auto patrol") : undefined}
                >
                  <span className="lg-switch-thumb" />
                </button>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ color: "var(--lg-muted)", fontSize: 11.5, flexShrink: 0 }}>
                  {text(language, "周期", "Every")}
                </span>
                <select
                  className="lg-select"
                  disabled={!isAdmin}
                  style={{ height: 28, fontSize: 12, flex: 1, minWidth: 0, padding: "0 8px" }}
                  value={patrolSettings.interval_hours}
                  onChange={(e) => void handleTogglePatrol(patrolSettings.enabled, Number(e.target.value))}
                >
                  <option value={6}>每 6 小时</option>
                  <option value={12}>每 12 小时</option>
                  <option value={24}>每天 1 次</option>
                </select>
              </div>
              {patrolSettings.last_run_at && (
                <div style={{ fontSize: 11, color: "var(--lg-muted)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
                  {text(language, "上次巡检：", "Last: ")}{formatTime(patrolSettings.last_run_at, language)}
                </div>
              )}
            </div>
          )}
        </aside>
      )}

      {/* Main Chat + Proposal Column */}
      <section className="lg-bot-main">
        {/* Top Controls Bar */}
        <div className="lg-bot-header">
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", minWidth: 0 }}>
            {!compact && !sidebarOpen && (
              <button
                type="button"
                className="lg-btn sm"
                style={{ padding: "0 7px" }}
                title={text(language, "展开对话历史", "Show sessions")}
                onClick={() => setSidebarOpen(true)}
              >
                <PanelLeftOpen size={14} />
              </button>
            )}
            {!compact && (
              <div className="lg-bot-avatar" style={{ width: 26, height: 26, borderRadius: 8, marginTop: 0 }}>
                <Bot size={15} />
              </div>
            )}
            <strong style={{ fontSize: 13.5, maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {showMemories
                ? text(language, "长期安全记忆库", "Security Memory Bank")
                : !compact && activeSession?.title
                  ? activeSession.title
                  : text(language, "AI 安全运维超级管家", "AI Security Butler Bot")}
            </strong>
            {compact && (
              <select
                className="lg-select"
                style={{ height: 28, fontSize: 12, maxWidth: 145 }}
                value={activeSessionId}
                onChange={(e) => {
                  setShowMemories(false);
                  setActiveSessionId(e.target.value);
                }}
              >
                {sessions.length === 0 && <option value="">新对话</option>}
                {sessions.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.title}
                  </option>
                ))}
              </select>
            )}
            <select
              className="lg-select"
              style={{ height: 28, fontSize: 12, maxWidth: 140 }}
              value={nodeScope}
              onChange={(e) => setNodeScope(e.target.value)}
            >
              <option value="">{text(language, "全部服务器", "All Servers")}</option>
              {nodes.map((n) => (
                <option key={n.node_id} value={n.node_id}>
                  {n.node_name}
                </option>
              ))}
            </select>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            {compact && canOperate && (
              <button
                type="button"
                className="lg-btn sm"
                onClick={() => {
                  setShowMemories(false);
                  void handleNewSession();
                }}
                title={text(language, "新对话", "New Chat")}
              >
                <MessageSquarePlus size={13} />
              </button>
            )}
            <button
              type="button"
              className={`lg-btn sm ${showMemories ? "primary" : ""}`}
              onClick={() => setShowMemories((v) => !v)}
            >
              <Brain size={13} /> {text(language, `记忆库 (${memories.length})`, `Memory (${memories.length})`)}
            </button>
            {canOperate && (
              <button
                type="button"
                className="lg-btn sm"
                disabled={patrolling}
                onClick={() => void handleRunPatrol()}
              >
                {patrolling ? <Loader2 size={13} className="lg-spin" /> : <Sparkles size={13} />}
                {text(language, "立即巡检", "Patrol")}
              </button>
            )}
          </div>
        </div>

        {error && (
          <div className="lg-notice error" style={{ margin: "8px 14px 0", fontSize: 12, flexShrink: 0 }}>
            {error}
          </div>
        )}

        {/* Memory Panel OR Chat Stream */}
        {showMemories ? (
          <div className="lg-bot-stream">
            <div className="lg-bot-stream-inner" style={{ gap: 12 }}>
              <div style={{ fontSize: 12.5, color: "var(--lg-muted)", lineHeight: 1.55 }}>
                {text(
                  language,
                  "管家会在对话中自动记住您确认的业务端口、可信程序和运维偏好（跨会话永久生效）；您也可以手动补充或删除。",
                  "Long-term business facts and security preferences remembered across all conversations.",
                )}
              </div>
              {canOperate && (
                <form onSubmit={(e) => void handleAddMemory(e)} style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <select
                    className="lg-select"
                    style={{ width: 140, height: 36 }}
                    value={newMemNode}
                    onChange={(e) => setNewMemNode(e.target.value)}
                  >
                    <option value="">{text(language, "全局通用", "Global")}</option>
                    {nodes.map((n) => (
                      <option key={n.node_id} value={n.node_id}>
                        {n.node_name}
                      </option>
                    ))}
                  </select>
                  <input
                    className="lg-input"
                    style={{ flex: 1, minWidth: 200, height: 36 }}
                    placeholder={text(language, "例：dmit.io 的 5029 端口是我自用的 AI 服务，不要禁", "e.g. dmit.io port 5029 is my normal AI service")}
                    value={newMemFact}
                    onChange={(e) => setNewMemFact(e.target.value)}
                  />
                  <button type="submit" className="lg-btn primary" style={{ height: 36 }}>
                    {text(language, "记住这条", "Save")}
                  </button>
                </form>
              )}
              <div style={{ display: "grid", gap: 8 }}>
                {memories.length === 0 ? (
                  <div className="lg-empty">{text(language, "暂无已记住的业务偏好。", "No memories yet.")}</div>
                ) : (
                  memories.map((m) => (
                    <div
                      key={m.id}
                      className="lg-evidence-item"
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 10,
                        background: "var(--lg-surface)",
                      }}
                    >
                      <div>
                        <div style={{ display: "flex", gap: 6, alignItems: "center", marginBottom: 4 }}>
                          <span className="lg-badge unknown">{m.node_name || text(language, "全局", "Global")}</span>
                          <span className="lg-badge info">{m.category}</span>
                          <span style={{ fontSize: 11, color: "var(--lg-muted)" }}>{formatTime(m.updated_at, language)}</span>
                        </div>
                        <div style={{ fontSize: 13 }}>{m.fact_text}</div>
                      </div>
                      {canOperate && (
                        <button
                          type="button"
                          className="lg-btn sm"
                          onClick={async () => {
                            try {
                              await deleteBotMemoryV2(m.id);
                              await loadMemoriesAndPatrol();
                            } catch (err) {
                              emitToast(err instanceof Error ? err.message : String(err), "danger");
                            }
                          }}
                        >
                          <Trash2 size={13} />
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        ) : (
          <>
            {/* Batch approve bar if multiple pending L1 proposals in session */}
            {pendingL1InSession.length >= 2 && canOperate && (
              <div
                style={{
                  padding: "8px 16px",
                  borderBottom: "1px solid var(--lg-border-soft)",
                  background: "var(--lg-accent-soft)",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 8,
                  fontSize: 12.5,
                  flexShrink: 0,
                }}
              >
                <span style={{ fontWeight: 500 }}>
                  {text(
                    language,
                    `本会话有 ${pendingL1InSession.length} 项 L1 低风险提案待您拍板`,
                    `${pendingL1InSession.length} L1 low-risk proposals ready`,
                  )}
                </span>
                <button
                  type="button"
                  className="lg-btn sm primary"
                  onClick={async () => {
                    try {
                      await batchApproveBotProposalsV2(pendingL1InSession.map((p) => p.id));
                      emitToast(text(language, "已批量下发 L1 低风险提案", "Batch approved L1 proposals"), "ok");
                      await loadActiveSession(activeSessionId);
                      onDataChanged?.();
                    } catch (e) {
                      setError(e instanceof Error ? e.message : String(e));
                    }
                  }}
                >
                  <ShieldCheck size={13} /> {text(language, "一键同意全部 L1", "Approve All L1")}
                </button>
              </div>
            )}

            {/* Chat Message Timeline (Inner Scroll Only) */}
            <div className="lg-bot-stream">
              <div className="lg-bot-stream-inner">
                {messages.length === 0 && unattachedProposals.length === 0 ? (
                  <div style={{ display: "grid", gap: 18, padding: compact ? "10px 4px" : "28px 6px", maxWidth: 680, margin: "0 auto", width: "100%" }}>
                    <div style={{ textAlign: "center", display: "grid", justifyItems: "center", gap: 8 }}>
                      <div
                        className="lg-bot-avatar"
                        style={{ width: 48, height: 48, borderRadius: 15, boxShadow: "0 8px 24px rgba(37, 99, 235, 0.28)" }}
                      >
                        <Bot size={26} />
                      </div>
                      <div style={{ fontWeight: 700, fontSize: 16.5, letterSpacing: "-0.01em" }}>
                        {text(language, "LiteGuard AI 安全运维超级管家", "LiteGuard AI Security Butler")}
                      </div>
                      <div style={{ fontSize: 13, color: "var(--lg-muted)", maxWidth: 520, lineHeight: 1.6 }}>
                        {text(
                          language,
                          "支持多轮连续追问与长期业务记忆；自动甄别真假风险并生成清晰的待拍板操作清单，确认后安全下发并复检。",
                          "Multi-turn context + long-term memory + clear guarded execution cards.",
                        )}
                      </div>
                    </div>
                    <div className="lg-bot-quick-grid">
                      {QUICK_PROMPTS.map((q) => (
                        <button
                          key={q}
                          type="button"
                          className="lg-bot-quick-card"
                          disabled={!canOperate}
                          onClick={() => void handleSend(q)}
                        >
                          <Sparkles size={14} style={{ flexShrink: 0, marginTop: 2, color: "var(--lg-accent)" }} />
                          <span>{q}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                ) : (
                  messages.map((msg) => {
                    if (msg.role === "system_note") {
                      return (
                        <div key={msg.id} className="lg-bot-receipt">
                          <CheckCircle2 size={13} style={{ color: "var(--lg-ok)", flexShrink: 0 }} />
                          <span style={{ minWidth: 0, wordBreak: "break-word" }}>{msg.content}</span>
                          <span style={{ flexShrink: 0, fontSize: 11, opacity: 0.78 }}>{formatTime(msg.created_at, language)}</span>
                        </div>
                      );
                    }
                    const isUser = msg.role === "user";
                    const attached = proposalsByMessage.get(msg.id) ?? [];
                    return (
                      <div
                        key={msg.id}
                        style={{
                          display: "flex",
                          flexDirection: "column",
                          gap: 10,
                          minWidth: 0,
                        }}
                      >
                        {isUser ? (
                          <div className="lg-bot-bubble-user">{msg.content}</div>
                        ) : (
                          <div className="lg-bot-msg-row-ai">
                            {!compact && (
                              <div className="lg-bot-avatar">
                                <Bot size={16} />
                              </div>
                            )}
                            <div className="lg-bot-bubble-ai">
                              <div
                                style={{
                                  display: "flex",
                                  justifyContent: "space-between",
                                  alignItems: "center",
                                  gap: 8,
                                  marginBottom: 10,
                                  paddingBottom: 7,
                                  borderBottom: "1px solid var(--lg-border-soft)",
                                  fontSize: 11.5,
                                  color: "var(--lg-muted)",
                                }}
                              >
                                <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0, flexWrap: "wrap" }}>
                                  <strong style={{ color: "var(--lg-text)" }}>{msg.provider_name || "AI 安全管家"}</strong>
                                  {msg.model_name && (
                                    <span className="lg-badge unknown mono" style={{ fontSize: 10.5, padding: "0 6px" }}>
                                      {msg.model_name}
                                    </span>
                                  )}
                                  {msg.tool_calls_count > 0 && (
                                    <span className="lg-badge info" style={{ fontSize: 10.5, padding: "0 6px" }}>
                                      已现场查证/处置 {msg.tool_calls_count} 步
                                    </span>
                                  )}
                                </span>
                                <span style={{ flexShrink: 0 }}>{formatTime(msg.created_at, language)}</span>
                              </div>
                              {Array.isArray(msg.tool_trace) && msg.tool_trace.length > 0 && (
                                <details
                                  style={{
                                    marginBottom: 10,
                                    borderRadius: 8,
                                    border: "1px solid var(--lg-border-soft)",
                                    background: "var(--lg-surface-2, rgba(148,163,184,0.08))",
                                    padding: "6px 10px",
                                    fontSize: 12,
                                  }}
                                >
                                  <summary style={{ cursor: "pointer", fontWeight: 600, color: "var(--lg-muted)", userSelect: "none" }}>
                                    {text(
                                      language,
                                      `查看管家现场取证与自主处置轨迹（共 ${msg.tool_trace.length} 步）`,
                                      `Inspect forensic & autonomous execution trace (${msg.tool_trace.length} steps)`,
                                    )}
                                  </summary>
                                  <div style={{ display: "grid", gap: 5, marginTop: 8 }}>
                                    {msg.tool_trace.map((st) => (
                                      <div
                                        key={`${msg.id}-tr-${st.step}`}
                                        style={{
                                          display: "flex",
                                          alignItems: "center",
                                          justifyContent: "space-between",
                                          gap: 8,
                                          fontSize: 11.5,
                                          padding: "3px 6px",
                                          borderRadius: 6,
                                          background: "var(--lg-surface)",
                                        }}
                                      >
                                        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                                          <span
                                            className={`lg-badge ${
                                              st.kind === "auto_action"
                                                ? st.ok
                                                  ? "low"
                                                  : "medium"
                                                : st.kind === "forensic"
                                                  ? "info"
                                                  : "unknown"
                                            }`}
                                            style={{ fontSize: 10, padding: "0 5px", flexShrink: 0 }}
                                          >
                                            {st.kind === "auto_action"
                                              ? "自主处置"
                                              : st.kind === "forensic"
                                                ? "现场取证"
                                                : "查证"}
                                          </span>
                                          <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                                            {st.summary}
                                            {st.target ? ` (${st.target})` : ""}
                                          </span>
                                        </span>
                                        <span className="mono" style={{ fontSize: 10.5, color: "var(--lg-muted)", flexShrink: 0 }}>
                                          {st.duration_ms}ms
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                </details>
                              )}
                              {renderFormattedReply(msg.content)}
                            </div>
                          </div>
                        )}
                        {attached.length > 0 && (
                          <div style={{ display: "grid", gap: 8, paddingLeft: compact ? 0 : 40 }}>
                            {attached.map((p) => (
                              <AiButlerProposalCard
                                key={p.id}
                                proposal={p}
                                language={language}
                                canOperate={canOperate}
                                compact={compact}
                                onUpdated={() => {
                                  void loadActiveSession(activeSessionId);
                                  void loadSessions();
                                  onDataChanged?.();
                                }}
                              />
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
                {unattachedProposals.length > 0 && (
                  <div style={{ display: "grid", gap: 8, paddingLeft: compact ? 0 : 40 }}>
                    <div style={{ fontSize: 12, fontWeight: 600, color: "var(--lg-muted)" }}>
                      {text(
                        language,
                        `本会话自主执行记录与独立提案（${unattachedProposals.length}）`,
                        `Autonomous actions & session proposals (${unattachedProposals.length})`,
                      )}
                    </div>
                    {unattachedProposals.map((p) => (
                      <AiButlerProposalCard
                        key={p.id}
                        proposal={p}
                        language={language}
                        canOperate={canOperate}
                        compact={compact}
                        onUpdated={() => {
                          void loadActiveSession(activeSessionId);
                          void loadSessions();
                          onDataChanged?.();
                        }}
                      />
                    ))}
                  </div>
                )}
                {sending && (
                  <div className="lg-bot-msg-row-ai">
                    {!compact && (
                      <div className="lg-bot-avatar">
                        <Bot size={16} />
                      </div>
                    )}
                    <div
                      className="lg-bot-bubble-ai"
                      style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 13, color: "var(--lg-muted)", flex: "0 1 auto" }}
                    >
                      <Loader2 size={14} className="lg-spin" style={{ color: "var(--lg-accent)" }} />
                      {text(
                        language,
                        "管家正在并发现场取证（日志/进程/Docker/Tailscale）并自主处理低风险隐患…",
                        "Butler is running live forensics and autonomous L1 verification...",
                      )}
                    </div>
                  </div>
                )}
                <div ref={bottomRef} />
              </div>
            </div>

            {/* Modern Unified Bottom Composer */}
            <div className="lg-bot-composer">
              <div className="lg-bot-composer-inner">
                <div className="lg-bot-composer-box">
                  <textarea
                    className="lg-bot-textarea"
                    rows={compact ? 2 : 2}
                    disabled={!canOperate || sending}
                    placeholder={
                      canOperate
                        ? text(
                            language,
                            "直接交代任务或追问，例如：“把 dmit.io 的 5029 加入白名单，并把几台机器异常权限修了”",
                            "Ask or instruct your Security Butler...",
                          )
                        : text(language, "当前只读账号仅可查看对话与提案记录", "Read-only account cannot send Bot commands")
                    }
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !e.shiftKey && canOperate) {
                        e.preventDefault();
                        void handleSend();
                      }
                    }}
                  />
                  <div className="lg-bot-composer-foot">
                    <div style={{ fontSize: 11, color: "var(--lg-muted)", display: "flex", alignItems: "center", gap: 8, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      <span>
                        {text(
                          language,
                          "Enter 发送 · Shift+Enter 换行 · L1 一键直执 / L2 二次确认",
                          "Enter to send · Guarded L1/L2 execution",
                        )}
                      </span>
                      {hasExecuting && (
                        <span style={{ color: "var(--lg-accent)", fontWeight: 600 }}>
                          · {text(language, "同步节点回执中…", "Syncing receipts...")}
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      className="lg-btn sm primary"
                      style={{ height: 30, padding: "0 12px", borderRadius: 9, flexShrink: 0 }}
                      disabled={!canOperate || sending || !draft.trim()}
                      onClick={() => void handleSend()}
                    >
                      {sending ? <Loader2 size={14} className="lg-spin" /> : <Send size={13} />}
                      <span>{text(language, "发送", "Send")}</span>
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </>
        )}
      </section>
    </div>
  );
}

export function AiButlerInboxCard({
  language,
  currentUser,
  selectedNodeId,
  refreshTick,
  onOpenButler,
  onDataChanged,
}: {
  language: Language;
  currentUser: AuthUser | null;
  selectedNodeId: string;
  refreshTick: number;
  onOpenButler: () => void;
  onDataChanged: () => void;
}) {
  const canOperate = Boolean(currentUser && (currentUser.role === "admin" || currentUser.role === "operator"));
  const isAdmin = currentUser?.role === "admin";
  const [proposals, setProposals] = useState<V2BotProposal[]>([]);
  const [patrol, setPatrol] = useState<V2BotPatrolSettings | null>(null);
  const [patrolling, setPatrolling] = useState(false);

  const load = useCallback(async () => {
    try {
      const [pRes, sRes] = await Promise.all([
        fetchBotProposalsV2({ status: "pending", node_id: selectedNodeId || undefined, limit: 8 }),
        fetchBotPatrolSettingsV2(),
      ]);
      setProposals(pRes.items);
      setPatrol(sRes);
    } catch {
      /* ignore */
    }
  }, [selectedNodeId]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  const l1Pending = proposals.filter((p) => p.risk_tier === "L1" && p.node_online !== false);
  const [showAllProposals, setShowAllProposals] = useState(false);
  const visibleProposals = showAllProposals ? proposals : proposals.slice(0, 6);
  const cleanSummary = (patrol?.last_summary ?? "").replace(/\*\*/g, "").replace(/`/g, "").replace(/\s+/g, " ").trim();

  return (
    <div className="lg-card" style={{ borderLeft: "3px solid var(--lg-accent)" }}>
      <div className="lg-card-head" style={{ flexWrap: "wrap", gap: 8 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <Bot size={17} style={{ color: "var(--lg-accent)" }} />
          <h3 style={{ margin: 0 }}>
            {text(language, "AI 安全管家 · 待您拍板", "AI Security Butler · Approvals")}
          </h3>
          <span className={`lg-badge ${proposals.length > 0 ? "warn" : "pass"}`}>
            {proposals.length > 0
              ? text(language, `${proposals.length} 项待决断`, `${proposals.length} pending`)
              : text(language, "暂无待批项", "All clear")}
          </span>
        </div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          {l1Pending.length >= 2 && canOperate && (
            <button
              type="button"
              className="lg-btn sm primary"
              onClick={async () => {
                try {
                  const res = await batchApproveBotProposalsV2(l1Pending.map((p) => p.id));
                  if (res.errors.length > 0) {
                    emitToast(
                      text(
                        language,
                        `批量执行：成功 ${res.results.length} 项，失败 ${res.errors.length} 项（${res.errors[0].message}）`,
                        `Batch partial: ${res.results.length} ok, ${res.errors.length} failed`,
                      ),
                      "danger",
                    );
                  } else {
                    emitToast(
                      text(language, `已批量同意 ${res.results.length} 项 L1 优化`, "Batch approved L1"),
                      "ok",
                    );
                  }
                  void load();
                  onDataChanged();
                } catch (err) {
                  emitToast(err instanceof Error ? err.message : String(err), "danger");
                }
              }}
            >
              <ShieldCheck size={13} /> {text(language, `批量同意 L1 (${l1Pending.length})`, `Approve L1 (${l1Pending.length})`)}
            </button>
          )}
          {canOperate && (
            <button
              type="button"
              className="lg-btn sm"
              disabled={patrolling}
              onClick={async () => {
                setPatrolling(true);
                try {
                  const res = await runBotPatrolV2({ node_id: selectedNodeId });
                  emitToast(
                    text(language, `巡检完成，新增 ${res.new_proposals_count} 项提案`, `Patrol finished (${res.new_proposals_count} new)`),
                    "ok",
                  );
                  await load();
                  onDataChanged();
                } catch (err) {
                  emitToast(err instanceof Error ? err.message : String(err), "danger");
                } finally {
                  setPatrolling(false);
                }
              }}
            >
              {patrolling ? <Loader2 size={13} className="lg-spin" /> : <RefreshCw size={13} />}
              {text(language, "立即全盘巡检", "Run Patrol")}
            </button>
          )}
          <button type="button" className="lg-btn sm primary" onClick={onOpenButler}>
            <Bot size={13} /> {text(language, "打开管家对话", "Open Bot")}
          </button>
        </div>
      </div>
      <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
        {cleanSummary && (
          <div
            style={{
              fontSize: 12.5,
              color: "var(--lg-muted)",
              padding: "8px 10px",
              borderRadius: 8,
              background: "var(--lg-surface-muted, rgba(148,163,184,0.08))",
              lineHeight: 1.55,
            }}
          >
            <strong style={{ color: "var(--lg-text)" }}>{text(language, "最近巡检简报", "Latest Patrol")}：</strong>
            {cleanSummary.slice(0, 260)}
            {cleanSummary.length > 260 ? "…" : ""}
            {patrol?.last_run_at && (
              <span style={{ marginLeft: 8, fontSize: 11 }}>({formatTime(patrol.last_run_at, language)})</span>
            )}
          </div>
        )}
        {proposals.length === 0 ? (
          <div style={{ fontSize: 12.5, color: "var(--lg-muted)" }}>
            {text(
              language,
              "目前没有待您拍板的运维提案。点击「立即全盘巡检」或「打开管家对话」，随时让 AI 帮您检查和执行加固。",
              "No pending approvals. Click Run Patrol or Open Bot anytime.",
            )}
          </div>
        ) : (
          <div style={{ display: "grid", gap: 8 }}>
            {visibleProposals.map((p) => (
              <AiButlerProposalCard
                key={p.id}
                proposal={p}
                language={language}
                canOperate={canOperate}
                compact
                onUpdated={() => {
                  void load();
                  onDataChanged();
                }}
              />
            ))}
            {proposals.length > 6 && (
              <button
                type="button"
                className="lg-btn sm"
                style={{ justifySelf: "start" }}
                onClick={() => setShowAllProposals((v) => !v)}
              >
                {showAllProposals
                  ? text(language, "收起部分提案", "Show fewer")
                  : text(language, `展开全部 ${proposals.length} 项待批提案`, `Show all ${proposals.length} proposals`)}
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

const DRAWER_POS_KEY = "lg_bot_drawer_pos_v1";
const FAB_POS_KEY = "lg_bot_fab_pos_v1";
const FAB_DOCKED_KEY = "lg_bot_fab_docked_v1";

function clampFloatingPos(x: number, y: number, w: number, h: number): { x: number; y: number } {
  if (typeof window === "undefined") return { x, y };
  const margin = 10;
  const maxX = Math.max(margin, window.innerWidth - w - margin);
  const maxY = Math.max(margin, window.innerHeight - h - margin);
  return {
    x: Math.min(Math.max(margin, Math.round(x)), maxX),
    y: Math.min(Math.max(margin, Math.round(y)), maxY),
  };
}

export function AiButlerFloatingLauncher({
  language,
  pendingCount,
  onOpen,
}: {
  language: Language;
  pendingCount: number;
  onOpen: () => void;
}) {
  const [docked, setDocked] = useState<boolean>(() => {
    if (typeof window === "undefined") return false;
    try {
      return window.localStorage.getItem(FAB_DOCKED_KEY) === "1";
    } catch {
      return false;
    }
  });
  const [pos, setPos] = useState<{ x: number; y: number } | null>(() => {
    if (typeof window === "undefined") return null;
    try {
      const raw = window.localStorage.getItem(FAB_POS_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as { x?: number; y?: number };
      if (typeof parsed.x === "number" && typeof parsed.y === "number") {
        return clampFloatingPos(parsed.x, parsed.y, 180, 44);
      }
    } catch {
      /* ignore */
    }
    return null;
  });
  const dragRef = useRef<{ startX: number; startY: number; origX: number; origY: number; moved: boolean } | null>(null);

  useEffect(() => {
    function handleResize() {
      setPos((prev) => (prev ? clampFloatingPos(prev.x, prev.y, 180, 44) : prev));
    }
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, []);

  function toggleDocked(next: boolean) {
    setDocked(next);
    try {
      window.localStorage.setItem(FAB_DOCKED_KEY, next ? "1" : "0");
    } catch {
      /* ignore */
    }
  }

  function handlePointerDown(e: React.PointerEvent<HTMLButtonElement>) {
    if (e.button !== 0) return;
    const rect = e.currentTarget.parentElement?.getBoundingClientRect();
    const origX = pos ? pos.x : rect ? rect.left : window.innerWidth - 196;
    const origY = pos ? pos.y : rect ? rect.top : window.innerHeight - 66;
    dragRef.current = { startX: e.clientX, startY: e.clientY, origX, origY, moved: false };

    const onMove = (ev: PointerEvent) => {
      const d = dragRef.current;
      if (!d) return;
      const dx = ev.clientX - d.startX;
      const dy = ev.clientY - d.startY;
      if (Math.abs(dx) > 5 || Math.abs(dy) > 5) {
        d.moved = true;
      }
      if (d.moved) {
        const clamped = clampFloatingPos(d.origX + dx, d.origY + dy, rect?.width ?? 180, rect?.height ?? 44);
        setPos(clamped);
      }
    };
    const onUp = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      const d = dragRef.current;
      dragRef.current = null;
      if (d?.moved) {
        setPos((latest) => {
          if (latest) {
            try {
              window.localStorage.setItem(FAB_POS_KEY, JSON.stringify(latest));
            } catch {
              /* ignore */
            }
          }
          return latest;
        });
      }
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  }

  if (docked) {
    return (
      <button
        type="button"
        className="lg-bot-fab-dock"
        style={{ bottom: 26 }}
        title={text(language, "展开 AI 安全管家", "Expand AI Security Bot")}
        onClick={() => {
          toggleDocked(false);
          onOpen();
        }}
      >
        <ChevronLeft size={14} />
        <Bot size={16} />
        {pendingCount > 0 && (
          <span
            style={{
              background: "#ef4444",
              color: "#fff",
              borderRadius: 999,
              padding: "0 5px",
              fontSize: 10,
              fontWeight: 700,
              lineHeight: "16px",
            }}
          >
            {pendingCount}
          </span>
        )}
      </button>
    );
  }

  return (
    <div
      className="lg-bot-fab-wrap"
      style={pos ? { left: pos.x, top: pos.y } : { right: 20, bottom: 20 }}
    >
      <button
        type="button"
        className="lg-bot-fab-main"
        title={text(language, "点击打开 AI 管家 · 按住可拖动位置", "Click to open · Drag to reposition")}
        onPointerDown={handlePointerDown}
        onClick={() => {
          if (dragRef.current?.moved) return;
          onOpen();
        }}
      >
        <Bot size={17} />
        <span>{text(language, "AI 管家", "AI Bot")}</span>
        {pendingCount > 0 && (
          <span
            style={{
              background: "#ef4444",
              color: "#fff",
              borderRadius: 999,
              padding: "1px 6px",
              fontSize: 10.5,
              fontWeight: 700,
            }}
          >
            {pendingCount}
          </span>
        )}
      </button>
      <button
        type="button"
        className="lg-bot-fab-collapse"
        title={text(language, "收起到右侧边缘", "Dock to right edge")}
        onClick={() => toggleDocked(true)}
      >
        <ChevronRight size={14} />
      </button>
    </div>
  );
}

export function AiButlerFloatingDrawer({
  open,
  onClose,
  language,
  currentUser,
  nodes,
  selectedNodeId,
  pendingCount = 0,
  onDataChanged,
}: {
  open: boolean;
  onClose: () => void;
  language: Language;
  currentUser: AuthUser | null;
  nodes: V2NodeRow[];
  selectedNodeId: string;
  pendingCount?: number;
  onDataChanged: () => void;
}) {
  const [collapsed, setCollapsed] = useState(false);
  const [expandedSize, setExpandedSize] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [pos, setPos] = useState<{ x: number; y: number } | null>(() => {
    if (typeof window === "undefined") return null;
    try {
      const raw = window.localStorage.getItem(DRAWER_POS_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as { x?: number; y?: number };
      if (typeof parsed.x === "number" && typeof parsed.y === "number") {
        return clampFloatingPos(parsed.x, parsed.y, 480, 620);
      }
    } catch {
      /* ignore */
    }
    return null;
  });

  const panelWidth = collapsed ? 308 : expandedSize ? 680 : 490;
  const panelHeight = collapsed ? 46 : expandedSize ? 720 : 620;

  useEffect(() => {
    function handleResize() {
      setPos((prev) =>
        prev
          ? clampFloatingPos(
              prev.x,
              prev.y,
              Math.min(panelWidth, window.innerWidth - 20),
              Math.min(panelHeight, window.innerHeight - 20),
            )
          : prev,
      );
    }
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, [panelWidth, panelHeight]);

  if (!open) return null;

  const actualW = typeof window !== "undefined" ? Math.min(panelWidth, window.innerWidth - 20) : panelWidth;
  const actualH = typeof window !== "undefined" ? Math.min(panelHeight, window.innerHeight - 24) : panelHeight;
  const clampedPos = pos ? clampFloatingPos(pos.x, pos.y, actualW, actualH) : null;

  function startDrag(e: React.PointerEvent<HTMLDivElement>) {
    if (e.button !== 0) return;
    if ((e.target as HTMLElement).closest("button")) return;
    e.preventDefault();
    const rect = e.currentTarget.parentElement?.getBoundingClientRect();
    const origX = clampedPos ? clampedPos.x : rect ? rect.left : window.innerWidth - actualW - 18;
    const origY = clampedPos ? clampedPos.y : rect ? rect.top : window.innerHeight - actualH - 18;
    const startX = e.clientX;
    const startY = e.clientY;
    setDragging(true);

    let lastPos = { x: origX, y: origY };
    const onMove = (ev: PointerEvent) => {
      lastPos = clampFloatingPos(origX + (ev.clientX - startX), origY + (ev.clientY - startY), actualW, actualH);
      setPos(lastPos);
    };
    const onUp = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      setDragging(false);
      try {
        window.localStorage.setItem(DRAWER_POS_KEY, JSON.stringify(lastPos));
      } catch {
        /* ignore */
      }
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  }

  function resetPosition() {
    setPos(null);
    try {
      window.localStorage.removeItem(DRAWER_POS_KEY);
    } catch {
      /* ignore */
    }
  }

  return (
    <div
      className={`lg-bot-floating-drawer${dragging ? " dragging" : ""}${collapsed ? " collapsed" : ""}`}
      style={{
        width: actualW,
        height: collapsed ? undefined : actualH,
        ...(clampedPos ? { left: clampedPos.x, top: clampedPos.y } : { right: 18, bottom: 18 }),
      }}
    >
      <div
        className="lg-bot-floating-header"
        onPointerDown={startDrag}
        onDoubleClick={() => setCollapsed((v) => !v)}
        title={text(language, "按住拖动位置 · 双击收起/展开", "Drag to move · Double-click to collapse")}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
          <GripHorizontal size={15} style={{ opacity: 0.72, flexShrink: 0 }} />
          <Bot size={16} style={{ flexShrink: 0 }} />
          <span style={{ fontWeight: 600, fontSize: 13, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {text(language, "AI 安全管家", "AI Security Bot")}
          </span>
          {pendingCount > 0 && (
            <span
              style={{
                background: "#ef4444",
                color: "#fff",
                borderRadius: 999,
                padding: "0 6px",
                fontSize: 10.5,
                fontWeight: 700,
                lineHeight: "17px",
                flexShrink: 0,
              }}
            >
              {pendingCount}
            </span>
          )}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
          {pos && (
            <button
              type="button"
              className="lg-bot-floating-icon-btn"
              onClick={resetPosition}
              title={text(language, "还原默认位置", "Reset position")}
              aria-label="reset position"
            >
              <RotateCcw size={13} />
            </button>
          )}
          {!collapsed && (
            <button
              type="button"
              className="lg-bot-floating-icon-btn"
              onClick={() => setExpandedSize((v) => !v)}
              title={expandedSize ? text(language, "标准窗口", "Compact size") : text(language, "加宽窗口", "Wide size")}
              aria-label="toggle size"
            >
              {expandedSize ? <Minimize2 size={13} /> : <Maximize2 size={13} />}
            </button>
          )}
          <button
            type="button"
            className="lg-bot-floating-icon-btn"
            onClick={() => setCollapsed((v) => !v)}
            title={collapsed ? text(language, "展开面板", "Expand panel") : text(language, "收起面板", "Collapse panel")}
            aria-label={collapsed ? "expand" : "collapse"}
          >
            {collapsed ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
          </button>
          <button
            type="button"
            className="lg-bot-floating-icon-btn"
            onClick={onClose}
            title={text(language, "关闭", "Close")}
            aria-label="close"
          >
            <X size={14} />
          </button>
        </div>
      </div>
      {!collapsed && (
        <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
          <AiButlerWorkspace
            language={language}
            currentUser={currentUser}
            nodes={nodes}
            defaultNodeId={selectedNodeId}
            compact
            onDataChanged={onDataChanged}
          />
        </div>
      )}
    </div>
  );
}
