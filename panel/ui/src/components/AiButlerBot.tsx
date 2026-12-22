"use client";

import {
  Activity,
  Bot,
  Brain,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  ClipboardCheck,
  Clock,
  Copy,
  Database,
  Filter,
  GripHorizontal,
  Loader2,
  Lock,
  Maximize2,
  MessageSquare,
  MessageSquarePlus,
  Minimize2,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightClose,
  PanelRightOpen,
  Radio,
  RefreshCw,
  RotateCcw,
  Send,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  Trash2,
  Wrench,
  X,
  XCircle,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { copyTextToClipboard, text } from "@/components/ConsoleCommon";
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
  const parts = textStr.split(/(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\(https?:\/\/[^)\s]+\))/g);
  return parts.map((p, i) => {
    if (p.startsWith("**") && p.endsWith("**") && p.length > 4) {
      return (
        <strong key={i} className="lg-md-strong">
          {p.slice(2, -2)}
        </strong>
      );
    }
    if (p.startsWith("`") && p.endsWith("`") && p.length > 2) {
      return (
        <code key={i} className="lg-md-code mono">
          {p.slice(1, -1)}
        </code>
      );
    }
    const linkMatch = p.match(/^\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)$/);
    if (linkMatch) {
      return (
        <a
          key={i}
          href={linkMatch[2]}
          target="_blank"
          rel="noopener noreferrer"
          className="lg-md-link"
        >
          {linkMatch[1]}
        </a>
      );
    }
    return <span key={i}>{p}</span>;
  });
}

function CodeBlock({ lang, code, language = "zh" }: { lang: string; code: string; language?: Language }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="lg-md-codeblock">
      <div className="lg-md-codeblock-head">
        <span className="mono">{lang || "code"}</span>
        <button
          type="button"
          className="lg-md-copy-btn"
          onClick={async () => {
            if (await copyTextToClipboard(code)) {
              setCopied(true);
              setTimeout(() => setCopied(false), 1800);
            }
          }}
        >
          {copied ? <Check size={12} /> : <Copy size={12} />}
          <span>{copied ? text(language, "已复制", "Copied") : text(language, "复制", "Copy")}</span>
        </button>
      </div>
      <pre className="mono">{code}</pre>
    </div>
  );
}

function splitTableCells(row: string): string[] {
  const trimmed = row.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split("|").map((c) => c.trim());
}

export function RichMarkdown({ content, language = "zh" }: { content: string; language?: Language }) {
  const lines = content.split("\n");
  const blocks: React.ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const raw = lines[i];
    const trimmed = raw.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith("```")) {
      const lang = trimmed.slice(3).trim();
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push(<CodeBlock key={`code-${i}`} lang={lang} code={codeLines.join("\n")} language={language} />);
      continue;
    }

    // Markdown table
    if (
      trimmed.includes("|") &&
      i + 1 < lines.length &&
      /^\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1].trim())
    ) {
      const headers = splitTableCells(trimmed);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].trim().includes("|") && !lines[i].trim().startsWith("```")) {
        rows.push(splitTableCells(lines[i]));
        i += 1;
      }
      blocks.push(
        <div key={`tbl-${i}`} className="lg-md-table-wrap">
          <table className="lg-md-table">
            <thead>
              <tr>
                {headers.map((h, hi) => (
                  <th key={hi}>{renderInlineMarkdown(h)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, ri) => (
                <tr key={ri}>
                  {headers.map((_, ci) => (
                    <td key={ci}>{renderInlineMarkdown(r[ci] ?? "")}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    if (/^-{3,}$/.test(trimmed) || /^\*{3,}$/.test(trimmed)) {
      blocks.push(<hr key={`hr-${i}`} className="lg-md-hr" />);
      i += 1;
      continue;
    }

    if (/^#{3,6}\s+/.test(trimmed)) {
      blocks.push(
        <div key={`h3-${i}`} className="lg-md-h3">
          {renderInlineMarkdown(trimmed.replace(/^#{3,6}\s+/, ""))}
        </div>,
      );
      i += 1;
      continue;
    }

    if (trimmed.startsWith("## ") || trimmed.startsWith("# ")) {
      blocks.push(
        <div key={`h2-${i}`} className="lg-md-h2">
          {renderInlineMarkdown(trimmed.replace(/^#+\s+/, ""))}
        </div>,
      );
      i += 1;
      continue;
    }

    if (trimmed.startsWith("> ")) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith("> ")) {
        quoteLines.push(lines[i].trim().slice(2));
        i += 1;
      }
      blocks.push(
        <div key={`q-${i}`} className="lg-md-quote">
          {quoteLines.map((ql, qi) => (
            <div key={qi}>{renderInlineMarkdown(ql)}</div>
          ))}
        </div>,
      );
      continue;
    }

    const bulletMatch = trimmed.match(/^[-*•]\s+(.*)$/);
    if (bulletMatch) {
      const items: string[] = [];
      while (i < lines.length) {
        const m = lines[i].trim().match(/^[-*•]\s+(.*)$/);
        if (!m) break;
        items.push(m[1]);
        i += 1;
      }
      blocks.push(
        <ul key={`ul-${i}`} className="lg-md-list">
          {items.map((it, idx) => (
            <li key={idx}>{renderInlineMarkdown(it)}</li>
          ))}
        </ul>,
      );
      continue;
    }

    const numMatch = trimmed.match(/^(\d+\.)\s+(.*)$/);
    if (numMatch) {
      const items: Array<{ num: string; body: string }> = [];
      while (i < lines.length) {
        const m = lines[i].trim().match(/^(\d+\.)\s+(.*)$/);
        if (!m) break;
        items.push({ num: m[1], body: m[2] });
        i += 1;
      }
      blocks.push(
        <div key={`ol-${i}`} className="lg-md-olist">
          {items.map((it, idx) => (
            <div key={idx} className="lg-md-olist-row">
              <span className="lg-md-olist-num mono">{it.num}</span>
              <span className="lg-md-olist-body">{renderInlineMarkdown(it.body)}</span>
            </div>
          ))}
        </div>,
      );
      continue;
    }

    blocks.push(
      <p key={`p-${i}`} className="lg-md-p">
        {renderInlineMarkdown(trimmed)}
      </p>,
    );
    i += 1;
  }

  return <div className="lg-md-root">{blocks}</div>;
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
  const isL2 = proposal.risk_tier === "L2";
  const isPending = proposal.status === "pending" || proposal.status === "failed";
  const isResolved = proposal.status === "succeeded" || proposal.status === "rejected";
  const isNodeOffline = proposal.action_kind === "node_command" && proposal.node_online === false;

  const [expanded, setExpanded] = useState(!isResolved);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState("");
  const [needReauth, setNeedReauth] = useState(false);
  const [reauthPwd, setReauthPwd] = useState("");
  const [reauthTotp, setReauthTotp] = useState("");
  const [showAllSteps, setShowAllSteps] = useState(false);
  const [showRawCmd, setShowRawCmd] = useState(false);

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

  if (isResolved && !expanded) {
    return (
      <button
        type="button"
        className={`lg-prop-compact ${proposal.status}`}
        onClick={() => setExpanded(true)}
      >
        <span className="lg-prop-compact-left">
          {proposal.status === "succeeded" ? (
            <CheckCircle2 size={14} style={{ color: "var(--lg-ok)", flexShrink: 0 }} />
          ) : (
            <XCircle size={14} style={{ color: "var(--lg-muted)", flexShrink: 0 }} />
          )}
          <span className={`lg-badge ${proposal.status === "succeeded" ? "pass" : "unknown"}`} style={{ fontSize: 10.5, padding: "0 6px" }}>
            {proposal.status === "succeeded" ? text(language, "已完成", "Done") : text(language, "已拒绝", "Rejected")}
          </span>
          {proposal.node_name && (
            <span className="lg-prop-node mono">{proposal.node_name}</span>
          )}
          <span className="lg-prop-compact-title">{proposal.title}</span>
        </span>
        <span className="lg-prop-compact-more">
          <span>{text(language, "详情", "Details")}</span>
          <ChevronDown size={13} />
        </span>
      </button>
    );
  }

  const statusBadge =
    proposal.status === "succeeded" ? (
      <span className="lg-badge pass">
        <CheckCircle2 size={11} /> {text(language, "已执行完成", "Done")}
      </span>
    ) : proposal.status === "executing" ? (
      <span className="lg-badge info">
        <Loader2 size={11} className="lg-spin" /> {text(language, "节点执行中", "Executing")}
      </span>
    ) : proposal.status === "rejected" ? (
      <span className="lg-badge unknown">
        <XCircle size={11} /> {text(language, "已拒绝", "Rejected")}
      </span>
    ) : proposal.status === "failed" ? (
      <span className="lg-badge high">
        <ShieldAlert size={11} /> {text(language, "执行失败", "Failed")}
      </span>
    ) : (
      <span className="lg-badge warn">
        <Clock size={11} /> {text(language, "待您拍板", "Pending")}
      </span>
    );

  const toneClass =
    proposal.status === "succeeded"
      ? "tone-ok"
      : proposal.status === "rejected"
        ? "tone-muted"
        : proposal.status === "failed"
          ? "tone-danger"
          : isL2
            ? "tone-warn"
            : "tone-accent";

  return (
    <div className={`lg-prop-card ${toneClass}${compact ? " compact" : ""}`}>
      <div className="lg-prop-head">
        <div className="lg-prop-tags">
          <span className={`lg-badge ${isL2 ? "warn" : "pass"}`}>
            {isL2 ? text(language, "L2 需二次确认", "L2 High Risk") : text(language, "L1 低风险", "L1 Safe")}
          </span>
          {proposal.node_name && (
            <span className="lg-prop-node mono">
              <Server size={11} /> {proposal.node_name}
            </span>
          )}
          {isNodeOffline && (
            <span className="lg-badge high">{text(language, "节点离线", "Offline")}</span>
          )}
          {statusBadge}
        </div>
        <div className="lg-prop-actions">
          {isPending && canOperate && (
            <>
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
                  : text(language, "同意执行", "Approve")}
              </button>
              <button
                type="button"
                className="lg-btn sm"
                disabled={busy}
                onClick={() => void doReject()}
              >
                <X size={13} /> {text(language, "拒绝", "Reject")}
              </button>
            </>
          )}
          {isResolved && (
            <button
              type="button"
              className="lg-btn sm"
              style={{ height: 26, padding: "0 8px", fontSize: 11.5 }}
              onClick={() => setExpanded(false)}
            >
              <ChevronUp size={12} /> {text(language, "收起", "Hide")}
            </button>
          )}
        </div>
      </div>

      <div className="lg-prop-title">{proposal.title}</div>
      {proposal.plain_reason && <div className="lg-prop-reason">{proposal.plain_reason}</div>}

      {planSteps.length > 0 && (
        <div className="lg-prop-plan">
          <div className="lg-prop-plan-head">
            <span>{text(language, "将执行的具体步骤", "Execution Steps")}</span>
            {planSteps.length > 4 && (
              <button
                type="button"
                className="lg-prop-text-btn"
                onClick={() => setShowAllSteps((v) => !v)}
              >
                {showAllSteps
                  ? text(language, "收起", "Collapse")
                  : text(language, `展开全部 ${planSteps.length} 项`, `Show all ${planSteps.length}`)}
              </button>
            )}
          </div>
          <ul>
            {visibleSteps.map((step, idx) => (
              <li key={idx}>{step}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="lg-prop-foot">
        <div className="lg-prop-meta-text">
          {proposal.impact_summary && (
            <span>
              <strong>{text(language, "影响：", "Impact: ")}</strong>
              {proposal.impact_summary}
            </span>
          )}
          {proposal.rollback_hint && (
            <span>
              <strong>{text(language, "回滚：", "Rollback: ")}</strong>
              {proposal.rollback_hint}
            </span>
          )}
        </div>
        <button
          type="button"
          className="lg-prop-text-btn"
          onClick={() => setShowRawCmd((v) => !v)}
        >
          <Terminal size={11} />
          <span>{text(language, "底层指令", "Command")}</span>
          {showRawCmd ? <ChevronUp size={11} /> : <ChevronDown size={11} />}
        </button>
      </div>

      {showRawCmd && (
        <div className="lg-prop-raw mono">
          <div>
            <strong>{text(language, "受控动作：", "Action: ")}</strong>
            {proposal.command_type} · {JSON.stringify(proposal.args)}
          </div>
          {proposal.cli_preview && (
            <div>
              <strong>{text(language, "等价本机命令：", "CLI: ")}</strong>
              {proposal.cli_preview}
            </div>
          )}
        </div>
      )}

      {proposal.result_detail && (
        <div className={`lg-prop-receipt mono${proposal.status === "failed" ? " failed" : ""}`}>
          {proposal.result_detail}
        </div>
      )}

      {errMsg && (
        <div className="lg-notice danger" style={{ fontSize: 12, padding: "6px 10px" }}>
          {errMsg}
        </div>
      )}

      {needReauth && (
        <form onSubmit={(e) => void submitReauthAndApprove(e)} className="lg-prop-reauth">
          <Lock size={14} style={{ color: "var(--lg-warn)", flexShrink: 0 }} />
          <input
            type="password"
            className="lg-input"
            style={{ width: 150, minHeight: 30, fontSize: 12 }}
            placeholder={text(language, "当前登录密码", "Password")}
            value={reauthPwd}
            onChange={(e) => setReauthPwd(e.target.value)}
            required
          />
          <input
            type="text"
            className="lg-input mono"
            style={{ width: 130, minHeight: 30, fontSize: 12 }}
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

interface StarterCard {
  icon: React.ReactNode;
  titleZh: string;
  titleEn: string;
  descZh: string;
  descEn: string;
  promptZh: string;
  promptEn: string;
}

const STARTER_CARDS: StarterCard[] = [
  {
    icon: <ShieldCheck size={16} />,
    titleZh: "全盘体检与排雷",
    titleEn: "Full Fleet Security Audit",
    descZh: "甄别真风险与误报，低危项直接给出修复提案",
    descEn: "Separate real risks from false positives and prepare safe fixes",
    promptZh: "全面体检所有服务器，把真风险和误报分开，能一键修的直接出提案让我点同意",
    promptEn: "Audit all servers, separate real risks from false positives, and generate safe fix proposals.",
  },
  {
    icon: <Wrench size={16} />,
    titleZh: "排查异常权限与基线",
    titleEn: "Audit Permissions & Baselines",
    descZh: "定位文件权限过宽、SSH 日志与高危命令拦截缺口",
    descEn: "Check overly broad permissions, SSH logging, and command guard gaps",
    promptZh: "检查哪些服务器有文件权限、SSH 日志或数据库水位问题，帮我出修复提案",
    promptEn: "Check all servers for permission, SSH logging, and baseline hardening gaps.",
  },
  {
    icon: <Filter size={16} />,
    titleZh: "待办告警智能降噪",
    titleEn: "Triage & Denoise Alerts",
    descZh: "现场查证正常业务噪音，安全归档减少干扰",
    descEn: "Verify routine operational alerts with live forensics and quiet confirmed noise",
    promptZh: "把待处理告警里属于正常业务或噪音的挑出来，现场核实后帮我归档降噪",
    promptEn: "Verify routine pending alerts with live forensics and triage confirmed noise.",
  },
  {
    icon: <Activity size={16} />,
    titleZh: "安全态势简明简报",
    titleEn: "Plain Security Briefing",
    descZh: "汇总各主机负载、暴露面与最需优先处理的事项",
    descEn: "Summarize host health, exposure, and top prioritized actions",
    promptZh: "总结目前全部服务器的安全态势，给出清晰结论与优先处理顺序",
    promptEn: "Summarize overall security posture across all servers with clear priorities.",
  },
];

type WorkspaceMode = "chat" | "approvals" | "memory";
type OpsInspectorTab = "ops" | "memory" | "fleet";

export function AiButlerWorkspace({
  language,
  currentUser,
  nodes,
  defaultNodeId = "",
  providerId,
  compact = false,
  hideScopeSelect = false,
  refreshTick = 0,
  onNodeScopeChange,
  onDataChanged,
  onPendingCountChange,
}: {
  language: Language;
  currentUser: AuthUser | null;
  nodes: V2NodeRow[];
  defaultNodeId?: string;
  providerId?: string;
  compact?: boolean;
  hideScopeSelect?: boolean;
  refreshTick?: number;
  onNodeScopeChange?: (nodeId: string) => void;
  onDataChanged?: () => void;
  onPendingCountChange?: (count: number) => void;
}) {
  const canOperate = Boolean(currentUser && (currentUser.role === "admin" || currentUser.role === "operator"));
  const isAdmin = currentUser?.role === "admin";
  const [sessions, setSessions] = useState<V2BotSession[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string>("");
  const [messages, setMessages] = useState<V2BotMessage[]>([]);
  const [proposals, setProposals] = useState<V2BotProposal[]>([]);
  const [fleetProposals, setFleetProposals] = useState<V2BotProposal[]>([]);
  const [pendingQueue, setPendingQueue] = useState<V2BotProposal[]>([]);
  const [memories, setMemories] = useState<V2BotMemory[]>([]);
  const [patrolSettings, setPatrolSettings] = useState<V2BotPatrolSettings | null>(null);

  const [nodeScope, setNodeScope] = useState<string>(defaultNodeId);
  const [viewMode, setViewMode] = useState<WorkspaceMode>("chat");
  const [approvalFilter, setApprovalFilter] = useState<"all" | "L1" | "L2">("all");
  const [isWideDesktop, setIsWideDesktop] = useState<boolean>(true);
  const [rightPanelOpen, setRightPanelOpen] = useState(!compact);
  const [rightTab, setRightTab] = useState<OpsInspectorTab>("ops");
  const [opsFilter, setOpsFilter] = useState<"all" | "pending" | "succeeded" | "rejected">("all");
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [patrolling, setPatrolling] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [showSettings, setShowSettings] = useState(false);
  const [newMemFact, setNewMemFact] = useState("");
  const [newMemNode, setNewMemNode] = useState("");
  const [error, setError] = useState("");

  const bottomRef = useRef<HTMLDivElement | null>(null);
  const prevSessionRef = useRef<string>("");
  const settingsRef = useRef<HTMLDivElement | null>(null);
  const onDataChangedRef = useRef(onDataChanged);
  const onPendingCountChangeRef = useRef(onPendingCountChange);

  useEffect(() => {
    onDataChangedRef.current = onDataChanged;
  }, [onDataChanged]);

  useEffect(() => {
    onPendingCountChangeRef.current = onPendingCountChange;
  }, [onPendingCountChange]);

  useEffect(() => {
    if (compact || typeof window === "undefined" || !window.matchMedia) return undefined;
    const mq = window.matchMedia("(min-width: 1200px)");
    const sync = () => setIsWideDesktop(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, [compact]);

  const showRightWorkbench = !compact && rightPanelOpen && isWideDesktop;

  useEffect(() => {
    if (showRightWorkbench && viewMode !== "chat") {
      setViewMode("chat");
    }
  }, [showRightWorkbench, viewMode]);

  useEffect(() => {
    setNodeScope(defaultNodeId);
  }, [defaultNodeId]);

  const updateNodeScope = useCallback(
    (nextId: string) => {
      setNodeScope(nextId);
      onNodeScopeChange?.(nextId);
    },
    [onNodeScopeChange],
  );

  useEffect(() => {
    if (!showSettings) return undefined;
    function onDocDown(e: PointerEvent) {
      if (!settingsRef.current?.contains(e.target as Node)) {
        setShowSettings(false);
      }
    }
    document.addEventListener("pointerdown", onDocDown);
    return () => document.removeEventListener("pointerdown", onDocDown);
  }, [showSettings]);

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

  const loadPendingQueue = useCallback(async () => {
    try {
      const [pendingRes, allRes] = await Promise.all([
        fetchBotProposalsV2({
          status: "pending",
          node_id: nodeScope || undefined,
          limit: 50,
        }),
        fetchBotProposalsV2({
          status: "all",
          node_id: nodeScope || undefined,
          limit: 60,
        }),
      ]);
      setPendingQueue(pendingRes.items || []);
      setFleetProposals(allRes.items || []);
      onPendingCountChangeRef.current?.(pendingRes.pending_count ?? (pendingRes.items || []).length);
    } catch {
      /* ignore */
    }
  }, [nodeScope]);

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
  }, [loadSessions, loadMemoriesAndPatrol, refreshTick]);

  useEffect(() => {
    void loadPendingQueue();
  }, [loadPendingQueue, refreshTick]);

  useEffect(() => {
    if (activeSessionId) {
      void loadActiveSession(activeSessionId);
    }
  }, [activeSessionId, loadActiveSession, refreshTick]);

  const hasExecuting =
    proposals.some((p) => p.status === "executing") ||
    pendingQueue.some((p) => p.status === "executing") ||
    fleetProposals.some((p) => p.status === "executing");
  useEffect(() => {
    if (!hasExecuting) return;
    const timer = window.setInterval(() => {
      if (activeSessionId) void loadActiveSession(activeSessionId);
      void loadPendingQueue();
      void loadSessions();
      onDataChangedRef.current?.();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [hasExecuting, activeSessionId, loadActiveSession, loadPendingQueue, loadSessions]);

  useEffect(() => {
    if (viewMode !== "chat") return;
    const sessionSwitched = prevSessionRef.current !== activeSessionId;
    prevSessionRef.current = activeSessionId;
    bottomRef.current?.scrollIntoView({ behavior: sessionSwitched ? "auto" : "smooth" });
  }, [messages.length, proposals.length, activeSessionId, viewMode]);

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

  const { patrolSession, chatSessions } = useMemo(() => {
    const patrol = sessions.find((s) => s.id === "butler-patrol-feed") ?? null;
    const others = sessions.filter((s) => s.id !== "butler-patrol-feed");
    return { patrolSession: patrol, chatSessions: others };
  }, [sessions]);

  const mergedOpsItems = useMemo(() => {
    const byId = new Map<string, V2BotProposal>();
    for (const p of pendingQueue) byId.set(p.id, p);
    for (const p of proposals) {
      if (!nodeScope || p.node_id === nodeScope) {
        byId.set(p.id, p);
      }
    }
    for (const p of fleetProposals) {
      if (!byId.has(p.id)) byId.set(p.id, p);
    }
    const rank = (s: string) =>
      s === "pending" ? 0 : s === "failed" ? 1 : s === "executing" ? 2 : s === "succeeded" ? 3 : 4;
    return Array.from(byId.values()).sort((a, b) => {
      const dr = rank(a.status) - rank(b.status);
      if (dr !== 0) return dr;
      return (b.updated_at || b.created_at || "").localeCompare(a.updated_at || a.created_at || "");
    });
  }, [pendingQueue, proposals, fleetProposals, nodeScope]);

  const opsCounts = useMemo(() => {
    let pending = 0;
    let succeeded = 0;
    let rejected = 0;
    for (const p of mergedOpsItems) {
      if (p.status === "pending" || p.status === "failed" || p.status === "executing") pending += 1;
      else if (p.status === "succeeded") succeeded += 1;
      else if (p.status === "rejected") rejected += 1;
    }
    return { pending, succeeded, rejected, total: mergedOpsItems.length };
  }, [mergedOpsItems]);

  const filteredOpsItems = useMemo(() => {
    if (opsFilter === "all") return mergedOpsItems;
    if (opsFilter === "pending") {
      return mergedOpsItems.filter((p) => p.status === "pending" || p.status === "failed" || p.status === "executing");
    }
    return mergedOpsItems.filter((p) => p.status === opsFilter);
  }, [mergedOpsItems, opsFilter]);

  const activeFleetNodes = useMemo(
    () => nodes.filter((n) => n.meta_status !== "archived" && n.meta_status !== "revoked"),
    [nodes],
  );

  async function refreshAllAfterAction() {
    await Promise.all([
      activeSessionId ? loadActiveSession(activeSessionId) : Promise.resolve(),
      loadSessions(),
      loadPendingQueue(),
    ]);
    onDataChanged?.();
  }

  async function handleNewSession() {
    setError("");
    try {
      const created = await createBotSessionV2({
        title: text(language, "新安全运维对话", "New Security Chat"),
        node_scope: nodeScope,
      });
      await loadSessions();
      setActiveSessionId(created.id);
      setViewMode("chat");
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
    setViewMode("chat");
    if (!customText) setDraft("");
    const tempId = `temp-${Date.now()}`;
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
      const tempUserMsg: V2BotMessage = {
        id: tempId,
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
        provider_id: providerId || undefined,
      });
      await Promise.all([
        loadActiveSession(sid),
        loadSessions(),
        loadPendingQueue(),
        loadMemoriesAndPatrol(),
      ]);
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
      onDataChangedRef.current?.();
    } catch (e) {
      setMessages((prev) => prev.filter((m) => m.id !== tempId));
      if (!customText) setDraft(content);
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
      const res = await runBotPatrolV2({
        node_id: nodeScope || undefined,
        provider_id: providerId || undefined,
      });
      await Promise.all([loadSessions(), loadPendingQueue(), loadMemoriesAndPatrol()]);
      setActiveSessionId(res.session_id);
      setViewMode("chat");
      await loadActiveSession(res.session_id);
      emitToast(
        text(
          language,
          `全盘巡检完成，新增 ${res.new_proposals_count} 项待拍板提案`,
          `Patrol complete (${res.new_proposals_count} new proposals)`,
        ),
        "ok",
      );
      onDataChangedRef.current?.();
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
  const pendingL1InQueue = pendingQueue.filter((p) => p.status === "pending" && p.risk_tier === "L1" && p.node_online !== false);
  const filteredPendingQueue = pendingQueue.filter((p) =>
    approvalFilter === "all" ? true : p.risk_tier === approvalFilter,
  );
  const activeSession = sessions.find((s) => s.id === activeSessionId) ?? null;
  const activeNodeName = nodes.find((n) => n.node_id === nodeScope)?.node_name ?? "";
  const isAutonomousL1 = (patrolSettings?.autonomy_mode ?? "autonomous_l1") === "autonomous_l1";

  return (
    <div
      className={`lg-bot-workspace${compact ? " compact" : ""}${!compact && !sidebarOpen ? " sidebar-collapsed" : ""}${showRightWorkbench ? " has-right" : ""}`}
    >
      {/* Clean Session Rail (full workspace mode) */}
      {!compact && sidebarOpen && (
        <aside className="lg-bot-sidebar">
          <div className="lg-bot-sidebar-head">
            {canOperate ? (
              <button
                type="button"
                className="lg-btn sm primary lg-bot-new-btn"
                onClick={() => void handleNewSession()}
              >
                <MessageSquarePlus size={14} /> {text(language, "新建对话", "New Chat")}
              </button>
            ) : (
              <strong style={{ fontSize: 13 }}>{text(language, "对话历史", "Sessions")}</strong>
            )}
            <button
              type="button"
              className="lg-bot-icon-btn"
              title={text(language, "收起侧栏", "Hide sidebar")}
              onClick={() => setSidebarOpen(false)}
            >
              <PanelLeftClose size={15} />
            </button>
          </div>

          <div className="lg-bot-session-list">
            {patrolSession && (
              <div className="lg-bot-rail-group">
                <div className="lg-bot-rail-label">{text(language, "自主巡检频道", "AUTONOMOUS FEED")}</div>
                <div
                  className={`lg-bot-session-item patrol${patrolSession.id === activeSessionId && viewMode === "chat" ? " active" : ""}`}
                  title={patrolSession.title || "管家主动巡检简报"}
                  onClick={() => {
                    setViewMode("chat");
                    setActiveSessionId(patrolSession.id);
                  }}
                >
                  <span className={`lg-bot-live-dot${patrolSettings?.enabled ? " on" : ""}`} />
                  <div className="lg-bot-session-meta">
                    <div className="lg-bot-session-title">
                      {patrolSession.title || text(language, "管家主动巡检简报", "Patrol Briefing")}
                    </div>
                    <div className="lg-bot-session-sub">
                      <span>{formatTime(patrolSession.updated_at, language)}</span>
                      {(patrolSession.pending_proposals ?? 0) > 0 && (
                        <span className="lg-bot-pending-pill">{patrolSession.pending_proposals} 待批</span>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            )}

            <div className="lg-bot-rail-group">
              <div className="lg-bot-rail-label">
                <span>{text(language, "我的对话", "CONVERSATIONS")}</span>
                <span className="mono">{chatSessions.length}</span>
              </div>
              {chatSessions.length === 0 ? (
                <div className="lg-bot-rail-empty">
                  {text(language, "发送一句话即自动创建持久会话", "Start chatting to create a session")}
                </div>
              ) : (
                chatSessions.map((s) => (
                  <div
                    key={s.id}
                    className={`lg-bot-session-item${s.id === activeSessionId && viewMode === "chat" ? " active" : ""}`}
                    title={s.title || "未命名对话"}
                    onClick={() => {
                      setViewMode("chat");
                      setActiveSessionId(s.id);
                    }}
                  >
                    <MessageSquare size={13} className="lg-bot-session-ico" />
                    <div className="lg-bot-session-meta">
                      <div className="lg-bot-session-title">{s.title || "未命名对话"}</div>
                      <div className="lg-bot-session-sub">
                        <span>{formatTime(s.updated_at, language)}</span>
                        {(s.pending_proposals ?? 0) > 0 && (
                          <span className="lg-bot-pending-pill">{s.pending_proposals} 待批</span>
                        )}
                      </div>
                    </div>
                    {canOperate && (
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
          </div>

          {/* Compact Autonomy Status Dock + Popover Settings */}
          {patrolSettings && (
            <div className="lg-bot-autonomy-wrap" ref={settingsRef}>
              {showSettings && (
                <div className="lg-bot-settings-popover">
                  <div className="lg-bot-settings-head">
                    <strong>{text(language, "管家自治与巡检设置", "Butler Autonomy & Patrol")}</strong>
                    <button
                      type="button"
                      className="lg-bot-icon-btn"
                      onClick={() => setShowSettings(false)}
                      aria-label="close"
                    >
                      <X size={13} />
                    </button>
                  </div>

                  <div className="lg-bot-setting-row">
                    <div>
                      <div className="lg-bot-setting-title">
                        <ShieldCheck size={13} style={{ color: "var(--lg-ok)" }} />
                        <span>{text(language, "L1 自主排查修复", "L1 Auto-Verify & Fix")}</span>
                      </div>
                      <div className="lg-bot-setting-desc">
                        {text(language, "自动取证归档误报并修复低危项，L2 仍需人工拍板", "Auto-handle verified L1 fixes; L2 always requires approval")}
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={isAutonomousL1}
                      disabled={!isAdmin}
                      className={`lg-switch${isAutonomousL1 ? " on" : ""}`}
                      onClick={() =>
                        void handleTogglePatrol(
                          patrolSettings.enabled,
                          patrolSettings.interval_hours,
                          isAutonomousL1 ? "approval_only" : "autonomous_l1",
                          patrolSettings.intel_auto_refresh,
                        )
                      }
                    >
                      <span className="lg-switch-thumb" />
                    </button>
                  </div>

                  <div className="lg-bot-setting-row">
                    <div>
                      <div className="lg-bot-setting-title">
                        <Clock size={13} style={{ color: "var(--lg-accent)" }} />
                        <span>{text(language, "后台定时巡检", "Scheduled Patrol")}</span>
                      </div>
                      <div className="lg-bot-setting-desc">
                        {text(language, "按周期全盘体检在线主机并产出简报", "Periodically inspect all online servers")}
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={patrolSettings.enabled}
                      disabled={!isAdmin}
                      className={`lg-switch${patrolSettings.enabled ? " on" : ""}`}
                      onClick={() => void handleTogglePatrol(!patrolSettings.enabled, patrolSettings.interval_hours)}
                    >
                      <span className="lg-switch-thumb" />
                    </button>
                  </div>

                  {patrolSettings.enabled && (
                    <div className="lg-bot-setting-inline">
                      <span>{text(language, "巡检频率", "Interval")}</span>
                      <select
                        className="lg-select"
                        disabled={!isAdmin}
                        style={{ minHeight: 28, fontSize: 12, padding: "2px 8px" }}
                        value={patrolSettings.interval_hours}
                        onChange={(e) => void handleTogglePatrol(patrolSettings.enabled, Number(e.target.value))}
                      >
                        <option value={6}>{text(language, "每 6 小时", "Every 6h")}</option>
                        <option value={12}>{text(language, "每 12 小时", "Every 12h")}</option>
                        <option value={24}>{text(language, "每天 1 次", "Daily")}</option>
                      </select>
                    </div>
                  )}

                  <div className="lg-bot-setting-row">
                    <div>
                      <div className="lg-bot-setting-title">
                        <Database size={13} style={{ color: "var(--lg-accent)" }} />
                        <span>{text(language, "自动更新危险知识库", "Auto-Enrich Threat KB")}</span>
                      </div>
                      <div className="lg-bot-setting-desc">
                        {text(language, "巡检时联动同步 CrowdSec 与威胁知识卡片", "Sync feeds & update threat cards during patrol")}
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={patrolSettings.intel_auto_refresh !== false}
                      disabled={!isAdmin}
                      className={`lg-switch${patrolSettings.intel_auto_refresh !== false ? " on" : ""}`}
                      onClick={() =>
                        void handleTogglePatrol(
                          patrolSettings.enabled,
                          patrolSettings.interval_hours,
                          patrolSettings.autonomy_mode,
                          !(patrolSettings.intel_auto_refresh !== false),
                        )
                      }
                    >
                      <span className="lg-switch-thumb" />
                    </button>
                  </div>

                  {patrolSettings.last_run_at && (
                    <div className="lg-bot-settings-foot">
                      {text(language, "上次巡检：", "Last patrol: ")}
                      {formatTime(patrolSettings.last_run_at, language)}
                    </div>
                  )}
                </div>
              )}

              <button
                type="button"
                className={`lg-bot-autonomy-dock${showSettings ? " active" : ""}`}
                onClick={() => setShowSettings((v) => !v)}
              >
                <div className="lg-bot-autonomy-status">
                  <span className={`lg-bot-live-dot${isAutonomousL1 ? " on" : ""}`} />
                  <div className="lg-bot-autonomy-copy">
                    <strong>
                      {isAutonomousL1
                        ? text(language, "L1 自主防护已开启", "L1 Autonomy Active")
                        : text(language, "仅提案待审批", "Approval-Only Mode")}
                    </strong>
                    <span>
                      {patrolSettings.enabled
                        ? text(language, `定时巡检 · 每 ${patrolSettings.interval_hours}h`, `Patrol every ${patrolSettings.interval_hours}h`)
                        : text(language, "定时巡检已暂停", "Auto patrol paused")}
                    </span>
                  </div>
                </div>
                <SlidersHorizontal size={14} className="lg-bot-autonomy-gear" />
              </button>
            </div>
          )}
        </aside>
      )}

      {/* Main Workspace Column */}
      <section className="lg-bot-main">
        {/* Crisp Single-Row Header */}
        <div className="lg-bot-header">
          <div className="lg-bot-header-left">
            {!compact && !sidebarOpen && (
              <button
                type="button"
                className="lg-bot-icon-btn"
                title={text(language, "展开对话历史", "Show sessions")}
                onClick={() => setSidebarOpen(true)}
              >
                <PanelLeftOpen size={15} />
              </button>
            )}
            <div className="lg-bot-header-title-wrap">
              <strong className="lg-bot-header-title">
                {viewMode === "approvals"
                  ? text(language, "待拍板安全提案", "Pending Approvals")
                  : viewMode === "memory"
                    ? text(language, "长期安全记忆库", "Security Memory Bank")
                    : !compact && activeSession?.title
                      ? activeSession.title
                      : text(language, "灵盾 · 安全管家", "Aegis · Security Butler")}
              </strong>
              {hideScopeSelect && activeNodeName && (
                <span className="lg-badge info mono" style={{ fontSize: 10.5, padding: "1px 7px" }}>
                  <Server size={10} /> {activeNodeName}
                </span>
              )}
            </div>

            {compact && (
              <select
                className="lg-select"
                style={{ minHeight: 28, fontSize: 12, maxWidth: 145, padding: "2px 8px" }}
                value={activeSessionId}
                onChange={(e) => {
                  setViewMode("chat");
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

            {!hideScopeSelect && (
              <select
                className="lg-select"
                style={{ minHeight: 28, fontSize: 12, maxWidth: 136, padding: "2px 8px" }}
                value={nodeScope}
                onChange={(e) => updateNodeScope(e.target.value)}
              >
                <option value="">{text(language, "全部服务器", "All Servers")}</option>
                {activeFleetNodes.map((n) => (
                  <option key={n.node_id} value={n.node_id}>
                    {n.node_name}
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="lg-bot-header-right">
            {compact && canOperate && (
              <button
                type="button"
                className="lg-bot-icon-btn"
                onClick={() => void handleNewSession()}
                title={text(language, "新对话", "New Chat")}
              >
                <MessageSquarePlus size={14} />
              </button>
            )}

            <div className={`lg-bot-mode-tabs${showRightWorkbench ? " lg-bot-mode-tabs-narrow" : ""}`} role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === "chat"}
                className={`lg-bot-mode-btn${viewMode === "chat" ? " active" : ""}`}
                onClick={() => setViewMode("chat")}
              >
                <MessageSquare size={12} />
                <span>{text(language, "对话", "Chat")}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === "approvals"}
                className={`lg-bot-mode-btn${viewMode === "approvals" ? " active" : ""}`}
                onClick={() => {
                  setViewMode("approvals");
                  void loadPendingQueue();
                }}
              >
                <ClipboardCheck size={12} />
                <span>{text(language, "待拍板", "Queue")}</span>
                {pendingQueue.length > 0 && (
                  <span className="lg-bot-mode-badge warn">{pendingQueue.length}</span>
                )}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === "memory"}
                className={`lg-bot-mode-btn${viewMode === "memory" ? " active" : ""}`}
                onClick={() => setViewMode("memory")}
              >
                <Brain size={12} />
                <span>{text(language, "记忆", "Memory")}</span>
                {memories.length > 0 && (
                  <span className="lg-bot-mode-badge">{memories.length}</span>
                )}
              </button>
            </div>

            {canOperate && (
              <button
                type="button"
                className="lg-btn sm"
                disabled={patrolling}
                onClick={() => void handleRunPatrol()}
                title={text(language, "立即执行一次全盘现场取证巡检", "Run live fleet patrol now")}
              >
                {patrolling ? <Loader2 size={13} className="lg-spin" /> : <Sparkles size={13} />}
                <span>{text(language, "立即巡检", "Patrol")}</span>
              </button>
            )}

            {!compact && (
              <button
                type="button"
                className={`lg-bot-icon-btn lg-bot-right-toggle${rightPanelOpen ? " active" : ""}`}
                onClick={() => {
                  setRightPanelOpen((v) => {
                    const next = !v;
                    if (next) setViewMode("chat");
                    return next;
                  });
                }}
                title={
                  rightPanelOpen
                    ? text(language, "收起右侧运维工作台", "Hide Ops Workbench")
                    : text(language, "展开右侧运维工作台（待批/执行/记忆/主机）", "Show Ops Workbench")
                }
              >
                {rightPanelOpen ? <PanelRightClose size={15} /> : <PanelRightOpen size={15} />}
              </button>
            )}
          </div>
        </div>

        {error && (
          <div className="lg-notice danger" style={{ margin: "10px 16px 0", fontSize: 12, flexShrink: 0 }}>
            {error}
          </div>
        )}

        {/* VIEW 1: Dedicated Pending Approvals Queue */}
        {viewMode === "approvals" ? (
          <div className="lg-bot-stream">
            <div className="lg-bot-stream-inner" style={{ gap: 12 }}>
              <div className="lg-bot-subview-bar">
                <div className="lg-bot-filter-pills">
                  {(["all", "L1", "L2"] as const).map((tier) => {
                    const count =
                      tier === "all"
                        ? pendingQueue.length
                        : pendingQueue.filter((p) => p.risk_tier === tier).length;
                    return (
                      <button
                        key={tier}
                        type="button"
                        className={`lg-probe-pill${approvalFilter === tier ? " active" : ""}`}
                        onClick={() => setApprovalFilter(tier)}
                      >
                        <span>
                          {tier === "all"
                            ? text(language, "全部待批", "All Pending")
                            : tier === "L1"
                              ? text(language, "L1 低风险", "L1 Low Risk")
                              : text(language, "L2 高危确认", "L2 High Risk")}
                        </span>
                        <span className="lg-probe-pill-count">{count}</span>
                      </button>
                    );
                  })}
                </div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {pendingL1InQueue.length >= 2 && canOperate && (
                    <button
                      type="button"
                      className="lg-btn sm primary"
                      onClick={async () => {
                        try {
                          await batchApproveBotProposalsV2(pendingL1InQueue.map((p) => p.id));
                          emitToast(text(language, `已批量执行 ${pendingL1InQueue.length} 项 L1 低风险提案`, "Batch approved L1"), "ok");
                          await refreshAllAfterAction();
                        } catch (e) {
                          setError(e instanceof Error ? e.message : String(e));
                        }
                      }}
                    >
                      <ShieldCheck size={13} />
                      {text(language, `一键同意全部 L1 (${pendingL1InQueue.length})`, `Approve All L1 (${pendingL1InQueue.length})`)}
                    </button>
                  )}
                  <button type="button" className="lg-btn sm" onClick={() => void loadPendingQueue()}>
                    <RefreshCw size={12} /> {text(language, "刷新", "Refresh")}
                  </button>
                </div>
              </div>

              {filteredPendingQueue.length === 0 ? (
                <div className="lg-bot-empty-state">
                  <div className="lg-bot-empty-ico ok">
                    <ShieldCheck size={24} />
                  </div>
                  <strong>{text(language, "当前没有待拍板的安全提案", "No pending security proposals")}</strong>
                  <p>
                    {text(
                      language,
                      "常规低危加固与已证实误报已由管家自主处理完毕；涉及 SSH、防火墙或组网隔离的高危操作会在此处等待您最终拍板。",
                      "Verified routine fixes are handled autonomously; high-impact changes will queue here for your sign-off.",
                    )}
                  </p>
                  {canOperate && (
                    <button type="button" className="lg-btn sm primary" disabled={patrolling} onClick={() => void handleRunPatrol()}>
                      <Sparkles size={13} /> {text(language, "立即执行一次全盘巡检", "Run Full Patrol")}
                    </button>
                  )}
                </div>
              ) : (
                <div style={{ display: "grid", gap: 10 }}>
                  {filteredPendingQueue.map((p) => (
                    <AiButlerProposalCard
                      key={p.id}
                      proposal={p}
                      language={language}
                      canOperate={canOperate}
                      compact={compact}
                      onUpdated={() => void refreshAllAfterAction()}
                    />
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : viewMode === "memory" ? (
          /* VIEW 2: Long-Term Memory Bank */
          <div className="lg-bot-stream">
            <div className="lg-bot-stream-inner" style={{ gap: 14 }}>
              <div className="lg-bot-subview-desc">
                <Brain size={15} style={{ color: "var(--lg-accent)", flexShrink: 0 }} />
                <span>
                  {text(
                    language,
                    "管家会在对话中自动记住您确认过的业务端口、可信程序和运维偏好（跨会话永久生效）；您也可以在此手动补充或删除。",
                    "Long-term business facts and security preferences remembered across all conversations.",
                  )}
                </span>
              </div>
              {canOperate && (
                <form onSubmit={(e) => void handleAddMemory(e)} className="lg-inline-input-row">
                  <select
                    className="lg-select"
                    style={{ width: 140 }}
                    value={newMemNode}
                    onChange={(e) => setNewMemNode(e.target.value)}
                  >
                    <option value="">{text(language, "全局通用", "Global")}</option>
                    {activeFleetNodes.map((n) => (
                      <option key={n.node_id} value={n.node_id}>
                        {n.node_name}
                      </option>
                    ))}
                  </select>
                  <input
                    className="lg-input"
                    style={{ flex: 1, minWidth: 200 }}
                    placeholder={text(language, "例：dmit.io 的 5029 端口是我自用的 AI 服务，不要禁", "e.g. dmit.io port 5029 is my normal AI service")}
                    value={newMemFact}
                    onChange={(e) => setNewMemFact(e.target.value)}
                  />
                  <button type="submit" className="lg-btn primary" disabled={!newMemFact.trim()}>
                    {text(language, "记住这条", "Save")}
                  </button>
                </form>
              )}
              <div style={{ display: "grid", gap: 8 }}>
                {memories.length === 0 ? (
                  <div className="lg-bot-empty-state">
                    <div className="lg-bot-empty-ico">
                      <Brain size={22} />
                    </div>
                    <strong>{text(language, "暂无已记住的业务偏好", "No saved memories yet")}</strong>
                    <p>
                      {text(
                        language,
                        "在对话中告诉管家某个端口或服务是自用正常业务，它会自动沉淀到这里，避免以后反复误报。",
                        "Tell the Butler about your trusted services or ports and it will remember them here.",
                      )}
                    </p>
                  </div>
                ) : (
                  memories.map((m) => (
                    <div key={m.id} className="lg-bot-mem-card">
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", marginBottom: 4 }}>
                          <span className="lg-prop-node mono">{m.node_name || text(language, "全局", "Global")}</span>
                          <span className="lg-badge info" style={{ fontSize: 10.5, padding: "0 6px" }}>{m.category}</span>
                          <span style={{ fontSize: 11, color: "var(--lg-muted)" }}>{formatTime(m.updated_at, language)}</span>
                        </div>
                        <div style={{ fontSize: 13.5, lineHeight: 1.5 }}>{m.fact_text}</div>
                      </div>
                      {canOperate && (
                        <button
                          type="button"
                          className="lg-bot-icon-btn danger"
                          title={text(language, "删除记忆", "Delete")}
                          onClick={async () => {
                            try {
                              await deleteBotMemoryV2(m.id);
                              await loadMemoriesAndPatrol();
                            } catch (err) {
                              emitToast(err instanceof Error ? err.message : String(err), "danger");
                            }
                          }}
                        >
                          <Trash2 size={14} />
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        ) : (
          /* VIEW 3: Primary Chat Workspace */
          <>
            {pendingL1InSession.length >= 2 && canOperate && (
              <div className="lg-bot-batch-strip">
                <span>
                  <Radio size={13} style={{ color: "var(--lg-accent)" }} />
                  {text(
                    language,
                    `本会话有 ${pendingL1InSession.length} 项 L1 低风险提案待您拍板`,
                    `${pendingL1InSession.length} L1 low-risk proposals awaiting approval`,
                  )}
                </span>
                <button
                  type="button"
                  className="lg-btn sm primary"
                  onClick={async () => {
                    try {
                      await batchApproveBotProposalsV2(pendingL1InSession.map((p) => p.id));
                      emitToast(text(language, "已批量下发 L1 低风险提案", "Batch approved L1 proposals"), "ok");
                      await refreshAllAfterAction();
                    } catch (e) {
                      setError(e instanceof Error ? e.message : String(e));
                    }
                  }}
                >
                  <ShieldCheck size={13} /> {text(language, "一键同意全部 L1", "Approve All L1")}
                </button>
              </div>
            )}

            <div className="lg-bot-stream">
              <div className="lg-bot-stream-inner">
                {messages.length === 0 && unattachedProposals.length === 0 ? (
                  <div className={`lg-bot-welcome${compact ? " compact" : ""}`}>
                    <div className="lg-bot-welcome-hero">
                      <div className="lg-bot-avatar lg">
                        <Bot size={24} />
                      </div>
                      <h2>{text(language, "灵盾 · 安全管家", "Aegis · Security Butler")}</h2>
                      <p>
                        {text(
                          language,
                          "自主连线主机现场取证、甄别误报与真实威胁；低危安全项自动修复，高危变更生成清晰提案等您拍板。",
                          "Live host forensics, false-positive verification, autonomous L1 fixes, and guarded L2 approvals.",
                        )}
                      </p>
                    </div>
                    <div className="lg-bot-quick-grid">
                      {STARTER_CARDS.map((card) => (
                        <button
                          key={card.titleZh}
                          type="button"
                          className="lg-bot-quick-card"
                          disabled={!canOperate}
                          onClick={() => void handleSend(language === "zh" ? card.promptZh : card.promptEn)}
                        >
                          <span className="lg-bot-quick-ico">{card.icon}</span>
                          <span className="lg-bot-quick-copy">
                            <strong>{language === "zh" ? card.titleZh : card.titleEn}</strong>
                            <small>{language === "zh" ? card.descZh : card.descEn}</small>
                          </span>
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
                          <span className="lg-bot-receipt-time">{formatTime(msg.created_at, language)}</span>
                        </div>
                      );
                    }
                    const isUser = msg.role === "user";
                    const attached = proposalsByMessage.get(msg.id) ?? [];
                    return (
                      <div key={msg.id} className="lg-bot-turn">
                        {isUser ? (
                          <div className="lg-bot-bubble-user">{msg.content}</div>
                        ) : (
                          <div className="lg-bot-msg-row-ai">
                            {!compact && (
                              <div className="lg-bot-avatar">
                                <Bot size={15} />
                              </div>
                            )}
                            <div className="lg-bot-msg-col">
                              <div className="lg-bot-ai-meta">
                                <div className="lg-bot-ai-meta-left">
                                  <strong
                                    title={
                                      msg.provider_name || msg.model_name
                                        ? text(
                                            language,
                                            `驱动引擎：${[msg.provider_name, msg.model_name].filter(Boolean).join(" / ")}`,
                                            `Engine: ${[msg.provider_name, msg.model_name].filter(Boolean).join(" / ")}`,
                                          )
                                        : undefined
                                    }
                                  >
                                    {text(language, "灵盾", "Aegis")}
                                  </strong>
                                  <span
                                    className="lg-bot-model-chip"
                                    title={
                                      msg.provider_name || msg.model_name
                                        ? text(
                                            language,
                                            `底层引擎：${[msg.provider_name, msg.model_name].filter(Boolean).join(" · ")}`,
                                            `Powered by ${[msg.provider_name, msg.model_name].filter(Boolean).join(" · ")}`,
                                          )
                                        : undefined
                                    }
                                  >
                                    {!msg.model_name &&
                                    (!msg.provider_name ||
                                      msg.provider_name.includes("离线") ||
                                      msg.provider_name.includes("本地") ||
                                      msg.provider_name.toLowerCase().includes("local"))
                                      ? text(language, "本地安全引擎", "Local Engine")
                                      : text(language, "安全管家", "Security Butler")}
                                  </span>
                                  {msg.tool_calls_count > 0 && (
                                    <span className="lg-bot-trace-chip">
                                      <Sparkles size={11} />
                                      {text(language, `现场查证/处置 ${msg.tool_calls_count} 步`, `${msg.tool_calls_count} live checks`)}
                                    </span>
                                  )}
                                </div>
                                <span className="lg-bot-ai-time">{formatTime(msg.created_at, language)}</span>
                              </div>

                              <div className="lg-bot-bubble-ai">
                                {Array.isArray(msg.tool_trace) && msg.tool_trace.length > 0 && (
                                  <details className="lg-bot-trace-box">
                                    <summary>
                                      <span>
                                        {text(
                                          language,
                                          `查看现场取证与自主处置轨迹（${msg.tool_trace.length} 步）`,
                                          `Inspect live forensic & execution trace (${msg.tool_trace.length} steps)`,
                                        )}
                                      </span>
                                    </summary>
                                    <div className="lg-bot-trace-list">
                                      {msg.tool_trace.map((st) => (
                                        <div key={`${msg.id}-tr-${st.step}`} className="lg-bot-trace-step">
                                          <span className="lg-bot-trace-step-main">
                                            <span
                                              className={`lg-badge ${
                                                st.kind === "auto_action"
                                                  ? st.ok
                                                    ? "pass"
                                                    : "warn"
                                                  : st.kind === "forensic"
                                                    ? "info"
                                                    : "unknown"
                                              }`}
                                              style={{ fontSize: 10, padding: "0 5px", flexShrink: 0 }}
                                            >
                                              {st.kind === "auto_action"
                                                ? text(language, "自主处置", "Auto")
                                                : st.kind === "forensic"
                                                  ? text(language, "现场取证", "Forensic")
                                                  : text(language, "查证", "Check")}
                                            </span>
                                            <span className="lg-bot-trace-summary">
                                              {st.summary}
                                              {st.target ? ` (${st.target})` : ""}
                                            </span>
                                          </span>
                                          <span className="mono lg-bot-trace-ms">{st.duration_ms}ms</span>
                                        </div>
                                      ))}
                                    </div>
                                  </details>
                                )}
                                <RichMarkdown content={msg.content} language={language} />
                              </div>

                              {attached.length > 0 && (
                                <div className="lg-bot-proposals-stack">
                                  {attached.map((p) => (
                                    <AiButlerProposalCard
                                      key={p.id}
                                      proposal={p}
                                      language={language}
                                      canOperate={canOperate}
                                      compact={compact}
                                      onUpdated={() => void refreshAllAfterAction()}
                                    />
                                  ))}
                                </div>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}

                {unattachedProposals.length > 0 && (
                  showRightWorkbench ? (
                    <div className="lg-bot-ops-link-row" style={{ paddingLeft: 40 }}>
                      <button
                        type="button"
                        className="lg-bot-ops-link-pill"
                        onClick={() => setRightTab("ops")}
                      >
                        <CheckCircle2 size={13} style={{ color: "var(--lg-ok)" }} />
                        <span>
                          {text(
                            language,
                            `本会话关联 ${unattachedProposals.length} 条自主执行与提案记录 · 已在右侧「运维工作台」分组展示`,
                            `${unattachedProposals.length} autonomous execution & proposal records synced in Ops Workbench →`,
                          )}
                        </span>
                      </button>
                    </div>
                  ) : (
                    <div className="lg-bot-proposals-stack" style={{ paddingLeft: compact ? 0 : 40 }}>
                      {unattachedProposals
                        .filter((p) => p.status === "pending" || p.status === "failed" || p.status === "executing")
                        .map((p) => (
                          <AiButlerProposalCard
                            key={p.id}
                            proposal={p}
                            language={language}
                            canOperate={canOperate}
                            compact={compact}
                            onUpdated={() => void refreshAllAfterAction()}
                          />
                        ))}
                      {unattachedProposals.some((p) => p.status === "succeeded" || p.status === "rejected") && (
                        <details className="lg-bot-trace-box">
                          <summary>
                            {text(
                              language,
                              `已完成的自主执行记录（${unattachedProposals.filter((p) => p.status === "succeeded" || p.status === "rejected").length} 条）`,
                              `Completed autonomous actions (${unattachedProposals.filter((p) => p.status === "succeeded" || p.status === "rejected").length})`,
                            )}
                          </summary>
                          <div style={{ display: "grid", gap: 6, marginTop: 8 }}>
                            {unattachedProposals
                              .filter((p) => p.status === "succeeded" || p.status === "rejected")
                              .map((p) => (
                                <AiButlerProposalCard
                                  key={p.id}
                                  proposal={p}
                                  language={language}
                                  canOperate={canOperate}
                                  compact
                                  onUpdated={() => void refreshAllAfterAction()}
                                />
                              ))}
                          </div>
                        </details>
                      )}
                    </div>
                  )
                )}

                {sending && (
                  <div className="lg-bot-msg-row-ai">
                    {!compact && (
                      <div className="lg-bot-avatar">
                        <Bot size={15} />
                      </div>
                    )}
                    <div className="lg-bot-thinking">
                      <Loader2 size={14} className="lg-spin" style={{ color: "var(--lg-accent)" }} />
                      <span>
                        {text(
                          language,
                          "管家正在并发现场取证（日志 / 进程 / Docker / Tailscale）并核验低危隐患…",
                          "Butler is running live host forensics and autonomous verification...",
                        )}
                      </span>
                    </div>
                  </div>
                )}
                <div ref={bottomRef} />
              </div>
            </div>

            {/* Clean Elevated Bottom Composer */}
            <div className="lg-bot-composer">
              <div className="lg-bot-composer-inner">
                {!compact && messages.length > 0 && canOperate && (
                  <div className="lg-bot-quick-bar">
                    <span className="lg-bot-quick-bar-label">
                      <Zap size={11} /> {text(language, "快捷指令：", "Quick:")}
                    </span>
                    {STARTER_CARDS.map((card) => (
                      <button
                        key={card.titleZh}
                        type="button"
                        className="lg-bot-quick-pill"
                        disabled={sending}
                        onClick={() => void handleSend(language === "zh" ? card.promptZh : card.promptEn)}
                      >
                        {language === "zh" ? card.titleZh : card.titleEn}
                      </button>
                    ))}
                  </div>
                )}
                <div className="lg-bot-composer-box">
                  <textarea
                    className="lg-bot-textarea"
                    rows={2}
                    disabled={!canOperate || sending}
                    placeholder={
                      canOperate
                        ? text(
                            language,
                            "直接向安全管家提问或下达排查任务（例如：“排查 aliyun-shanghai 最近的告警是不是误报”）",
                            "Ask or instruct your Security Butler...",
                          )
                        : text(language, "当前只读账号仅可查看对话与提案记录", "Read-only account cannot send commands")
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
                    <div className="lg-bot-composer-hint">
                      <span>
                        {text(
                          language,
                          "Enter 发送 · Shift+Enter 换行 · L1/L2 防失联护栏生效中",
                          "Enter to send · Guarded L1/L2 execution",
                        )}
                      </span>
                      {hasExecuting && (
                        <span className="lg-bot-syncing">
                          · {text(language, "同步节点回执中…", "Syncing receipts...")}
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      className="lg-btn sm primary lg-bot-send-btn"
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

      {/* Right Live Ops Workbench (fills wide screens purposefully) */}
      {showRightWorkbench && (
        <aside className="lg-bot-ops-panel">
          <div className="lg-bot-ops-head">
            <div className="lg-bot-ops-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={rightTab === "ops"}
                className={`lg-bot-ops-tab${rightTab === "ops" ? " active" : ""}`}
                onClick={() => setRightTab("ops")}
              >
                <ClipboardCheck size={13} />
                <span>{text(language, "待批 & 执行", "Ops Log")}</span>
                {opsCounts.pending > 0 ? (
                  <span className="lg-bot-mode-badge warn">{opsCounts.pending}</span>
                ) : opsCounts.total > 0 ? (
                  <span className="lg-bot-mode-badge">{opsCounts.total}</span>
                ) : null}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={rightTab === "memory"}
                className={`lg-bot-ops-tab${rightTab === "memory" ? " active" : ""}`}
                onClick={() => setRightTab("memory")}
              >
                <Brain size={13} />
                <span>{text(language, "记忆库", "Memory")}</span>
                {memories.length > 0 && <span className="lg-bot-mode-badge">{memories.length}</span>}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={rightTab === "fleet"}
                className={`lg-bot-ops-tab${rightTab === "fleet" ? " active" : ""}`}
                onClick={() => setRightTab("fleet")}
              >
                <Server size={13} />
                <span>{text(language, "主机", "Nodes")}</span>
                <span className="lg-bot-mode-badge">{activeFleetNodes.length}</span>
              </button>
            </div>
          </div>

          {rightTab === "ops" ? (
            <div className="lg-bot-ops-body">
              <div className="lg-ops-kpis">
                <button
                  type="button"
                  className={`lg-ops-kpi${opsFilter === "pending" ? " active" : ""}`}
                  onClick={() => setOpsFilter((f) => (f === "pending" ? "all" : "pending"))}
                >
                  <span>{text(language, "待拍板", "Pending")}</span>
                  <strong style={{ color: opsCounts.pending > 0 ? "var(--lg-warn)" : "var(--lg-ok)" }}>
                    {opsCounts.pending}
                  </strong>
                </button>
                <button
                  type="button"
                  className={`lg-ops-kpi${opsFilter === "succeeded" ? " active" : ""}`}
                  onClick={() => setOpsFilter((f) => (f === "succeeded" ? "all" : "succeeded"))}
                >
                  <span>{text(language, "已自主执行", "Executed")}</span>
                  <strong style={{ color: "var(--lg-ok)" }}>{opsCounts.succeeded}</strong>
                </button>
                <button
                  type="button"
                  className={`lg-ops-kpi${opsFilter === "all" ? " active" : ""}`}
                  onClick={() => setOpsFilter("all")}
                >
                  <span>{text(language, "全部记录", "All")}</span>
                  <strong>{opsCounts.total}</strong>
                </button>
              </div>

              {pendingL1InQueue.length >= 2 && canOperate && (
                <button
                  type="button"
                  className="lg-btn sm primary"
                  style={{ width: "100%", justifyContent: "center" }}
                  onClick={async () => {
                    try {
                      await batchApproveBotProposalsV2(pendingL1InQueue.map((p) => p.id));
                      emitToast(
                        text(language, `已批量执行 ${pendingL1InQueue.length} 项 L1 低风险提案`, "Batch approved L1"),
                        "ok",
                      );
                      await refreshAllAfterAction();
                    } catch (e) {
                      setError(e instanceof Error ? e.message : String(e));
                    }
                  }}
                >
                  <ShieldCheck size={13} />
                  {text(language, `一键同意全部 L1 (${pendingL1InQueue.length})`, `Approve All L1 (${pendingL1InQueue.length})`)}
                </button>
              )}

              <div className="lg-ops-filter-row">
                {(
                  [
                    ["all", text(language, "全部", "All"), opsCounts.total],
                    ["pending", text(language, "待拍板", "Pending"), opsCounts.pending],
                    ["succeeded", text(language, "已完成", "Done"), opsCounts.succeeded],
                    ["rejected", text(language, "已拒绝", "Rejected"), opsCounts.rejected],
                  ] as const
                ).map(([key, label, cnt]) => (
                  <button
                    key={key}
                    type="button"
                    className={`lg-ops-chip${opsFilter === key ? " active" : ""}`}
                    onClick={() => setOpsFilter(key)}
                  >
                    <span>{label}</span>
                    <span className="mono">{cnt}</span>
                  </button>
                ))}
              </div>

              <div className="lg-ops-scroll">
                {filteredOpsItems.length === 0 ? (
                  <div className="lg-ops-empty">
                    <ShieldCheck size={20} style={{ color: "var(--lg-ok)" }} />
                    <strong>{text(language, "当前筛选下暂无记录", "No records in this filter")}</strong>
                    <span>
                      {text(
                        language,
                        "管家自主执行的修复、误报归档与待拍板高危提案都会实时汇总在这里。",
                        "Autonomous fixes, verified triages, and pending proposals appear here.",
                      )}
                    </span>
                  </div>
                ) : (
                  filteredOpsItems.map((p) => (
                    <AiButlerProposalCard
                      key={p.id}
                      proposal={p}
                      language={language}
                      canOperate={canOperate}
                      compact
                      onUpdated={() => void refreshAllAfterAction()}
                    />
                  ))
                )}
              </div>
            </div>
          ) : rightTab === "memory" ? (
            <div className="lg-bot-ops-body">
              {canOperate && (
                <form onSubmit={(e) => void handleAddMemory(e)} className="lg-ops-mem-form">
                  <select
                    className="lg-select"
                    style={{ minHeight: 30, fontSize: 12, padding: "2px 8px" }}
                    value={newMemNode}
                    onChange={(e) => setNewMemNode(e.target.value)}
                  >
                    <option value="">{text(language, "全局通用", "Global")}</option>
                    {activeFleetNodes.map((n) => (
                      <option key={n.node_id} value={n.node_id}>
                        {n.node_name}
                      </option>
                    ))}
                  </select>
                  <div style={{ display: "flex", gap: 6 }}>
                    <input
                      className="lg-input"
                      style={{ flex: 1, minHeight: 30, fontSize: 12 }}
                      placeholder={text(language, "例：dmit.io:5029 为自用端口", "e.g. trusted port/service")}
                      value={newMemFact}
                      onChange={(e) => setNewMemFact(e.target.value)}
                    />
                    <button type="submit" className="lg-btn sm primary" disabled={!newMemFact.trim()}>
                      {text(language, "记住", "Save")}
                    </button>
                  </div>
                </form>
              )}
              <div className="lg-ops-scroll">
                {memories.length === 0 ? (
                  <div className="lg-ops-empty">
                    <Brain size={20} style={{ color: "var(--lg-accent)" }} />
                    <strong>{text(language, "暂无长期业务记忆", "No saved memories")}</strong>
                    <span>
                      {text(language, "在左侧对话告知业务事实或在此添加，跨会话永久生效。", "Add trusted facts here or mention them in chat.")}
                    </span>
                  </div>
                ) : (
                  memories.map((m) => (
                    <div key={m.id} className="lg-ops-mem-item">
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div style={{ display: "flex", gap: 5, alignItems: "center", flexWrap: "wrap", marginBottom: 4 }}>
                          <span className="lg-prop-node mono">{m.node_name || text(language, "全局", "Global")}</span>
                          <span style={{ fontSize: 10.5, color: "var(--lg-muted)" }}>{formatTime(m.updated_at, language)}</span>
                        </div>
                        <div style={{ fontSize: 12.5, lineHeight: 1.5 }}>{m.fact_text}</div>
                      </div>
                      {canOperate && (
                        <button
                          type="button"
                          className="lg-bot-icon-btn danger"
                          style={{ width: 26, height: 26 }}
                          onClick={async () => {
                            try {
                              await deleteBotMemoryV2(m.id);
                              await loadMemoriesAndPatrol();
                            } catch (err) {
                              emitToast(err instanceof Error ? err.message : String(err), "danger");
                            }
                          }}
                        >
                          <Trash2 size={12} />
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          ) : (
            <div className="lg-bot-ops-body">
              <div className="lg-ops-section-head">
                <span>{text(language, "点击主机切换对话分析范围", "Click a server to scope chat")}</span>
                {nodeScope && (
                  <button type="button" className="lg-prop-text-btn" onClick={() => updateNodeScope("")}>
                    {text(language, "全部主机", "All")}
                  </button>
                )}
              </div>
              <div className="lg-ops-scroll">
                <div style={{ display: "grid", gap: 7 }}>
                  {activeFleetNodes.map((n) => {
                    const isOnline = n.status === "fresh" || n.status === "online";
                    const isScoped = nodeScope === n.node_id;
                    const cpu = typeof n.metrics?.cpu_percent === "number" ? `${Math.round(n.metrics.cpu_percent)}%` : "-";
                    const mem = typeof n.metrics?.memory_used_percent === "number" ? `${Math.round(n.metrics.memory_used_percent)}%` : "-";
                    const disk = typeof n.metrics?.disk_used_percent === "number" ? `${Math.round(n.metrics.disk_used_percent)}%` : "-";
                    return (
                      <button
                        key={n.node_id}
                        type="button"
                        className={`lg-ops-node-card${isScoped ? " active" : ""}`}
                        onClick={() => updateNodeScope(isScoped ? "" : n.node_id)}
                      >
                        <div className="lg-ops-node-top">
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}>
                            <span className={`lg-bot-live-dot${isOnline ? " on" : ""}`} />
                            <strong className="lg-ops-node-name">{n.node_name}</strong>
                          </span>
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                            {n.pending_risks > 0 && (
                              <span className="lg-badge warn" style={{ fontSize: 10, padding: "0 5px" }}>
                                {n.pending_risks} 风险
                              </span>
                            )}
                            <span className="lg-bot-model-chip mono">v{n.agent_version}</span>
                          </span>
                        </div>
                        <div className="lg-ops-node-metrics mono">
                          <span>CPU {cpu}</span>
                          <span>MEM {mem}</span>
                          <span>DISK {disk}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>

                {canOperate && (
                  <div style={{ display: "grid", gap: 6, marginTop: 10 }}>
                    <div className="lg-ops-section-head">
                      <span>{text(language, "一键下发安全指令", "Instant Security Playbooks")}</span>
                    </div>
                    {STARTER_CARDS.map((card) => (
                      <button
                        key={card.titleZh}
                        type="button"
                        className="lg-ops-playbook-btn"
                        disabled={sending}
                        onClick={() => void handleSend(language === "zh" ? card.promptZh : card.promptEn)}
                      >
                        <span className="lg-bot-quick-ico" style={{ width: 28, height: 28 }}>
                          {card.icon}
                        </span>
                        <span className="lg-bot-quick-copy">
                          <strong>{language === "zh" ? card.titleZh : card.titleEn}</strong>
                          <small>{language === "zh" ? card.descZh : card.descEn}</small>
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </aside>
      )}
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
            {text(language, "灵盾管家 · 待您拍板", "Aegis · Approvals")}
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
  const justDraggedRef = useRef(false);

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
    justDraggedRef.current = false;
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
        justDraggedRef.current = true;
        window.setTimeout(() => {
          justDraggedRef.current = false;
        }, 0);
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
        title={text(language, "展开灵盾安全管家", "Expand Aegis Security Butler")}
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
        title={text(language, "点击打开灵盾管家 · 按住可拖动位置", "Click to open Aegis · Drag to reposition")}
        onPointerDown={handlePointerDown}
        onClick={() => {
          if (justDraggedRef.current) {
            justDraggedRef.current = false;
            return;
          }
          onOpen();
        }}
      >
        <Bot size={17} />
        <span>{text(language, "灵盾管家", "Aegis")}</span>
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
            {text(language, "灵盾 · 安全管家", "Aegis · Security Butler")}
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
