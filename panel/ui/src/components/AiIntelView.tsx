"use client";

import {
  Activity,
  Bot,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Database,
  Plus,
  RefreshCw,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Waypoints,
  X,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { AiButlerProposalCard, AiButlerWorkspace, RichMarkdown } from "@/components/AiButlerBot";
import { copyTextToClipboard, SeverityBadge, text } from "@/components/ConsoleCommon";
import { RecommendedActionsCard } from "@/components/SecurityActions";
import { SecurityBrainView } from "@/components/SecurityBrainView";
import {
  analyzeFleetAiV2,
  askAiCopilotV2,
  batchReviewAiEventsV2,
  createIntelFeedV2,
  deleteIntelFeedV2,
  fetchAiAnalysesV2,
  fetchAiProvidersV2,
  fetchBotProposalsV2,
  fetchIntelFeedsV2,
  fetchIntelSummaryV2,
  fetchKnowledgeOverviewV2,
  fetchMeshSummaryV2,
  fetchNodesV2,
  lookupIntelIpV2,
  recommendPolicyAiV2,
  refreshIntelAiKbV2,
  runMeshAiAuditV2,
  syncIntelFeedV2,
} from "@/lib/api";
import { formatTime } from "@/lib/format";
import type {
  AuthUser,
  ControlPolicyBody,
  Language,
  V2AiAnalysis,
  V2AiProvider,
  V2CopilotBatchReviewPlan,
  V2CopilotGuardrailBlock,
  V2IntelAiRefreshResponse,
  V2IntelFeed,
  V2IntelLookup,
  V2IntelPreset,
  V2IntelSummary,
  V2MeshAiAuditResponse,
  V2MeshSummary,
  V2NodeRow,
} from "@/types";

type AiTab = "butler" | "brain" | "advisor" | "intel" | "tailscale";

function formatPolicyFieldZh(key: string, val: unknown, language: Language): { label: string; value: string } {
  switch (key) {
    case "ssh_window_seconds":
      return {
        label: text(language, "SSH 失败统计时间窗", "SSH Window"),
        value: text(language, `${val} 秒（约 ${Math.round(Number(val) / 60)} 分钟）`, `${val}s`),
      };
    case "ssh_max_failures":
      return {
        label: text(language, "SSH 最多允许密码输错次数", "Max SSH Failures"),
        value: text(language, `${val} 次后自动拦截`, `${val} attempts`),
      };
    case "ssh_ban_seconds":
      return {
        label: text(language, "SSH 自动封禁时长", "SSH Ban Duration"),
        value: text(language, `${val} 秒（约 ${Math.round(Number(val) / 60)} 分钟）`, `${val}s`),
      };
    case "web_probe_block_threshold":
      return {
        label: text(language, "Web 敏感路径扫描拦截次数", "Web Probe Threshold"),
        value: text(language, `${val} 次恶意探测后封禁`, `${val} probes`),
      };
    case "web_exploit_block_threshold":
      return {
        label: text(language, "Web 漏洞攻击尝试拦截次数", "Web Exploit Threshold"),
        value: text(language, `${val} 次立即拦截`, `${val} exploits`),
      };
    case "heartbeat_seconds":
      return {
        label: text(language, "节点汇报心跳间隔", "Heartbeat Interval"),
        value: `${val}s`,
      };
    case "checks_interval_seconds":
      return {
        label: text(language, "主机只读体检巡检周期", "Checks Interval"),
        value: text(language, `${val} 秒（约 ${Math.round(Number(val) / 60)} 分钟）`, `${val}s`),
      };
    case "active_response_enabled":
      return {
        label: text(language, "主动自动防御开关", "Active Response"),
        value: val ? text(language, "已开启（自动封禁陌生攻击者）", "Enabled") : text(language, "仅观察不自动封禁", "Observe only"),
      };
    default:
      return { label: key, value: String(val) };
  }
}

export function AiIntelView({
  language,
  currentUser,
  selectedNodeId,
  onSelectNodeId,
  pendingProposalsCount = 0,
  refreshTick = 0,
  onDataChanged,
  onRefreshUser,
  onOpenModelSettings,
}: {
  language: Language;
  currentUser: AuthUser | null;
  selectedNodeId?: string;
  onSelectNodeId?: (nodeId: string) => void;
  pendingProposalsCount?: number;
  refreshTick?: number;
  onDataChanged?: () => void;
  onRefreshUser?: () => Promise<void> | void;
  onOpenModelSettings?: () => void;
}) {
  const isAdmin = currentUser?.role === "admin";
  const canOperate = currentUser?.role === "admin" || currentUser?.role === "operator";
  const [tab, setTab] = useState<AiTab>("butler");
  const [loading, setLoading] = useState(true);
  const [busyMsg, setBusyMsg] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [livePendingCount, setLivePendingCount] = useState(pendingProposalsCount);
  const [activeQuarantineCount, setActiveQuarantineCount] = useState(0);
  const [quarantineByNode, setQuarantineByNode] = useState<Array<{ node_id: string; status: string }>>([]);
  const [localRefreshTick, setLocalRefreshTick] = useState(0);

  const [nodes, setNodes] = useState<V2NodeRow[]>([]);
  const [internalNode, setInternalNode] = useState(selectedNodeId ?? "");
  const selectedNode = selectedNodeId !== undefined ? selectedNodeId : internalNode;
  const setSelectedNode = useCallback(
    (next: string) => {
      setInternalNode(next);
      onSelectNodeId?.(next);
    },
    [onSelectNodeId],
  );

  const [providers, setProviders] = useState<V2AiProvider[]>([]);
  const [selectedProviderId, setSelectedProviderId] = useState("");
  const [analyses, setAnalyses] = useState<V2AiAnalysis[]>([]);
  const [latestAnalysis, setLatestAnalysis] = useState<V2AiAnalysis | null>(null);
  const [copilotQuestion, setCopilotQuestion] = useState("");
  const [guardrailBlocks, setGuardrailBlocks] = useState<V2CopilotGuardrailBlock[]>([]);
  const [batchReviewPlan, setBatchReviewPlan] = useState<V2CopilotBatchReviewPlan | null>(null);
  const [batchReviewBusy, setBatchReviewBusy] = useState(false);
  const [policyGoal, setPolicyGoal] = useState("");
  const [createdDraft, setCreatedDraft] = useState<Record<string, unknown> | null>(null);

  const [intelSummary, setIntelSummary] = useState<V2IntelSummary | null>(null);
  const [feeds, setFeeds] = useState<V2IntelFeed[]>([]);
  const [showAddFeed, setShowAddFeed] = useState(false);
  const [lookupIp, setLookupIp] = useState("");
  const [lookupResult, setLookupResult] = useState<V2IntelLookup | null>(null);
  const [feedName, setFeedName] = useState("");
  const [feedKind, setFeedKind] = useState("crowdsec_lapi");
  const [feedUrl, setFeedUrl] = useState("http://127.0.0.1:8080/v1/decisions");
  const [feedApiKey, setFeedApiKey] = useState("");
  const [feedAllowPrivate, setFeedAllowPrivate] = useState(true);
  const [feedInline, setFeedInline] = useState("");

  const [meshSummary, setMeshSummary] = useState<V2MeshSummary | null>(null);
  const [copiedAcl, setCopiedAcl] = useState(false);
  const [showAclJson, setShowAclJson] = useState(false);
  const [intelAiResult, setIntelAiResult] = useState<V2IntelAiRefreshResponse | null>(null);
  const [meshAiResult, setMeshAiResult] = useState<V2MeshAiAuditResponse | null>(null);

  useEffect(() => {
    setLivePendingCount(pendingProposalsCount);
  }, [pendingProposalsCount]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [nodeRes, analysisRes, intelSum, feedRes, meshRes, provRes, kbOverview] = await Promise.all([
        fetchNodesV2().catch(() => ({ items: [] as V2NodeRow[] })),
        fetchAiAnalysesV2({ limit: 15 }).catch(() => ({ items: [] as V2AiAnalysis[] })),
        fetchIntelSummaryV2().catch(() => null),
        fetchIntelFeedsV2().catch(() => ({ items: [] as V2IntelFeed[] })),
        fetchMeshSummaryV2().catch(() => null),
        isAdmin ? fetchAiProvidersV2().catch(() => ({ items: [] as V2AiProvider[] })) : Promise.resolve({ items: [] as V2AiProvider[] }),
        fetchKnowledgeOverviewV2().catch(() => null),
      ]);
      if (kbOverview) {
        const entries = (kbOverview.quarantine_entries || []).map((e) => ({
          node_id: e.node_id,
          status: e.status,
        }));
        setQuarantineByNode(entries);
      }
      setNodes(nodeRes.items || []);
      const nextAnalyses = analysisRes.items || [];
      setAnalyses(nextAnalyses);
      if (nextAnalyses.length) {
        setLatestAnalysis((prev) => prev ?? nextAnalyses[0]);
      }
      setIntelSummary(intelSum);
      const nextFeeds = feedRes.items || [];
      setFeeds(nextFeeds);
      if (nextFeeds.length === 0) setShowAddFeed(true);
      setMeshSummary(meshRes);
      const nextProviders = provRes.items || [];
      setProviders(nextProviders);
      if (!isAdmin) {
        setSelectedProviderId("");
      } else if (!nextProviders.length) {
        setSelectedProviderId("offline-rule-engine");
      } else {
        setSelectedProviderId((prev) => {
          const curExists =
            prev === "offline-rule-engine" ||
            nextProviders.some((p) => p.id === prev && p.enabled);
          if (prev && curExists) return prev;
          const def =
            nextProviders.find((p) => p.is_default && p.enabled) ||
            nextProviders.find((p) => p.enabled);
          return def ? def.id : "offline-rule-engine";
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshTick]);

  useEffect(() => {
    const active = quarantineByNode.filter(
      (e) => e.status === "quarantined" && (!selectedNode || e.node_id === selectedNode),
    ).length;
    setActiveQuarantineCount(active);
  }, [quarantineByNode, selectedNode]);

  async function runCopilotAsk(presetQuestion?: string) {
    const q = (presetQuestion ?? copilotQuestion).trim();
    if (!q) return;
    if (presetQuestion) setCopilotQuestion(presetQuestion);
    setBusyMsg(text(language, "AI 安全顾问正在结合实时态势生成受护栏保护的处置方案...", "AI Advisor is generating a guarded action plan..."));
    setError("");
    setNotice("");
    setCreatedDraft(null);
    setGuardrailBlocks([]);
    setBatchReviewPlan(null);
    try {
      const res = await askAiCopilotV2({
        question: q,
        node_id: selectedNode || undefined,
        provider_id: selectedProviderId || undefined,
      });
      setLatestAnalysis(res.analysis);
      setGuardrailBlocks(res.guardrail_blocks || []);
      setBatchReviewPlan(res.batch_review_plan || null);
      setNotice(
        res.guardrail_blocks?.length
          ? text(
              language,
              `方案已生成（安全护栏自动拦截了 ${res.guardrail_blocks.length} 项高危/防失联操作）。所有动作均需您确认后执行。`,
              `Plan ready (${res.guardrail_blocks.length} unsafe suggestions vetoed by guardrails).`,
            )
          : text(language, "安全处置方案已生成，请核对后按需执行。", "Guarded security plan ready for review."),
      );
      const updated = await fetchAiAnalysesV2({ limit: 15 });
      setAnalyses(updated.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function applyBatchReviewPlan() {
    if (!batchReviewPlan || !batchReviewPlan.items.length) return;
    setBatchReviewBusy(true);
    setError("");
    setNotice("");
    try {
      const res = await batchReviewAiEventsV2({
        items: batchReviewPlan.items.map((i) => ({
          target_type: i.target_type,
          target_id: i.target_id,
          node_id: i.node_id,
        })),
        state: "accepted",
        reason: batchReviewPlan.reason,
      });
      setBatchReviewPlan(null);
      setNotice(
        text(
          language,
          `已批量标记 ${res.updated_count} 条常规告警为「已接受」（后台实时检测规则保持开启）。`,
          `Batch marked ${res.updated_count} routine events as accepted.`,
        ),
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBatchReviewBusy(false);
    }
  }

  async function runFleetAnalysis() {
    setBusyMsg(text(language, "正在汇总节点状态、异常权限与待处理风险...", "Running fleet posture diagnosis..."));
    setError("");
    setNotice("");
    setGuardrailBlocks([]);
    setBatchReviewPlan(null);
    try {
      const res = await analyzeFleetAiV2({
        node_id: selectedNode || undefined,
        provider_id: selectedProviderId || undefined,
      });
      setLatestAnalysis(res.analysis);
      setCreatedDraft(null);
      setNotice(text(language, "已完成全网安全全景诊断！", "Security diagnosis completed."));
      const updated = await fetchAiAnalysesV2({ limit: 15 });
      setAnalyses(updated.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function runPolicyRecommend(saveAsDraft: boolean) {
    setBusyMsg(
      saveAsDraft
        ? text(language, "AI 正在生成防失联安全策略并存入草稿箱...", "Generating & saving policy draft...")
        : text(language, "AI 正在分析攻击基线并测算安全阈值...", "Generating policy recommendation..."),
    );
    setError("");
    setNotice("");
    setCreatedDraft(null);
    try {
      const res = await recommendPolicyAiV2({
        node_id: selectedNode || undefined,
        provider_id: selectedProviderId || undefined,
        goal: policyGoal || undefined,
        save_as_draft: saveAsDraft,
        target_scope: selectedNode ? "node" : "global",
        target_id: selectedNode || undefined,
      });
      setLatestAnalysis(res.analysis);
      if (res.created_draft) {
        setCreatedDraft(res.created_draft);
        setNotice(text(language, "已保存为策略草稿（请前往「策略管理」审核并手动发布后才生效）。", "Policy draft saved. Review & publish in Policies."));
      } else {
        setNotice(text(language, "已生成 AI 策略建议（所有参数均已自动校验防失联上下限）。", "Policy recommendation ready."));
      }
      const updated = await fetchAiAnalysesV2({ limit: 15 });
      setAnalyses(updated.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  function applyFeedPreset(p: V2IntelPreset) {
    setFeedName(p.name);
    setFeedKind(p.provider_kind);
    setFeedUrl(p.url);
    setFeedAllowPrivate(p.allow_private_network);
    if (p.provider_kind === "manual" && !feedInline.trim()) {
      setFeedInline(
        JSON.stringify(
          [
            {
              value: "185.220.101.1",
              scope: "Ip",
              scenario: "crowdsecurity/ssh-bf",
              origin: "crowdsec",
              type: "ban",
            },
            {
              value: "198.51.100.0/24",
              scope: "Range",
              scenario: "crowdsecurity/http-probing",
              origin: "cscli",
              type: "ban",
            },
          ],
          null,
          2,
        ),
      );
    }
  }

  async function handleCreateFeed(e: React.FormEvent) {
    e.preventDefault();
    setBusyMsg(text(language, "正在添加并初始化威胁情报源...", "Creating threat intel feed..."));
    setError("");
    setNotice("");
    try {
      await createIntelFeedV2({
        name: feedName,
        provider_kind: feedKind,
        url: feedUrl,
        api_key: feedApiKey,
        allow_private_network: feedAllowPrivate,
        inline_content: feedInline,
      });
      setFeedApiKey("");
      setFeedInline("");
      setShowAddFeed(false);
      setNotice(text(language, "情报源已添加！若是远程订阅可点击「立即同步」。", "Threat intel feed saved."));
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleSyncFeed(id: string) {
    setBusyMsg(text(language, "正在拉取并解析 CrowdSec / CIDR 情报列表...", "Syncing threat intel feed..."));
    setError("");
    setNotice("");
    try {
      const res = await syncIntelFeedV2(id);
      setNotice(
        text(
          language,
          `情报同步成功，共入库 ${res.indicator_count} 条有效恶意 IP/网段指标！`,
          `Synced ${res.indicator_count} indicators.`,
        ),
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleLookup(e: React.FormEvent) {
    e.preventDefault();
    if (!lookupIp.trim()) return;
    setError("");
    try {
      const res = await lookupIntelIpV2(lookupIp);
      setLookupResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function copyTailscaleAcl() {
    const aclText = meshAiResult?.tailscale_acl_json || meshSummary?.tailscale_acl_template;
    if (!aclText) return;
    if (await copyTextToClipboard(aclText)) {
      setCopiedAcl(true);
      setTimeout(() => setCopiedAcl(false), 2000);
    }
  }

  async function handleIntelAiRefresh() {
    setBusyMsg(text(language, "AI 正在同步上游威胁情报并提炼全网危险知识库...", "AI is syncing threat intel & updating KB..."));
    setError("");
    setNotice("");
    try {
      const res = await refreshIntelAiKbV2({
        provider_id: selectedProviderId || undefined,
      });
      setIntelAiResult(res);
      setNotice(
        text(
          language,
          `AI 危险知识库已更新：同步 ${res.feed_sync?.feeds_synced ?? 0} 个情报源，知识库新增 ${res.kb_update?.added_indicators ?? 0} 条公网威胁指标、${res.kb_update?.upserted_kb_entries ?? 0} 条威胁知识卡片。`,
          `Threat KB refreshed (${res.kb_update?.added_indicators ?? 0} indicators, ${res.kb_update?.upserted_kb_entries ?? 0} KB entries).`,
        ),
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleMeshAiAudit() {
    setBusyMsg(text(language, "AI 正在实时连线各在线节点核查 Tailscale 拓扑、暴露端口与防失联底线...", "AI is running live Tailscale & anti-lockout forensic audit..."));
    setError("");
    setNotice("");
    try {
      const res = await runMeshAiAuditV2({
        node_id: selectedNode || undefined,
        provider_id: selectedProviderId || undefined,
      });
      setMeshAiResult(res);
      setNotice(
        text(
          language,
          `已完成 ${res.audited_nodes} 台在线节点的 Tailscale 防连锁与防失联深度体检！`,
          `Completed live Tailscale & anti-lockout audit across ${res.audited_nodes} online nodes.`,
        ),
      );
      await loadAll();
      onDataChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  const activeNodes = nodes.filter(
    (n) => (n.meta_status !== "archived" && n.meta_status !== "revoked") || n.node_id === selectedNode,
  );
  const kbCount = intelSummary?.kb_entries?.length ?? 0;
  const meshFindingsCount = meshSummary?.mesh_findings?.length ?? 0;
  const antiLockoutNodes = meshSummary?.anti_lockout_nodes ?? [];
  const activeDefenseNodes = antiLockoutNodes.filter((n) => n.active_response_enabled).length;
  const meshChecks = meshSummary?.mesh_sca_checks ?? [];
  const passMeshChecks = meshChecks.filter((c) => c.status === "pass").length;
  const aclText = meshAiResult?.tailscale_acl_json || meshSummary?.tailscale_acl_template || "{}";

  return (
    <div className="lg-ai-page">
      {/* Unified Single-Line Studio Header */}
      <div className="lg-ai-tabbar">
        <div className="lg-ai-tab-strip" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "butler"}
            className={`lg-ai-tab-btn${tab === "butler" ? " active" : ""}`}
            onClick={() => setTab("butler")}
          >
            <Bot size={15} />
            <span>{text(language, "安全管家", "Butler")}</span>
            {livePendingCount > 0 && (
              <span className="lg-ai-tab-pill warn">{livePendingCount}</span>
            )}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "brain"}
            className={`lg-ai-tab-btn${tab === "brain" ? " active" : ""}`}
            onClick={() => setTab("brain")}
          >
            <Cpu size={15} />
            <span>{text(language, "自学习引擎", "Local Engine")}</span>
            {activeQuarantineCount > 0 && (
              <span className="lg-ai-tab-pill danger">{activeQuarantineCount}</span>
            )}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "advisor"}
            className={`lg-ai-tab-btn${tab === "advisor" ? " active" : ""}`}
            onClick={() => setTab("advisor")}
          >
            <Sparkles size={15} />
            <span>{text(language, "策略与诊断", "Advisor")}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "intel"}
            className={`lg-ai-tab-btn${tab === "intel" ? " active" : ""}`}
            onClick={() => setTab("intel")}
          >
            <Database size={15} />
            <span>{text(language, "威胁情报库", "Threat Intel")}</span>
            {kbCount > 0 && <span className="lg-ai-tab-pill">{kbCount}</span>}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "tailscale"}
            className={`lg-ai-tab-btn${tab === "tailscale" ? " active" : ""}`}
            onClick={() => setTab("tailscale")}
          >
            <Waypoints size={15} />
            <span>{text(language, "组网防失联", "Tailscale Mesh")}</span>
            {meshFindingsCount > 0 && (
              <span className="lg-ai-tab-pill danger">{meshFindingsCount}</span>
            )}
          </button>
        </div>

        <div className="lg-ai-studio-tools">
          <select
            className="lg-select lg-ai-tool-select"
            aria-label={text(language, "作用范围", "Scope")}
            value={selectedNode}
            onChange={(e) => setSelectedNode(e.target.value)}
          >
            <option value="">{text(language, "全部服务器", "All Servers")}</option>
            {activeNodes.map((n) => (
              <option key={n.node_id} value={n.node_id}>
                {n.node_name}
              </option>
            ))}
          </select>

          {isAdmin && (
            <div className="lg-ai-model-cluster">
              <select
                className="lg-select lg-ai-tool-select"
                aria-label={text(language, "AI 模型引擎", "AI Engine")}
                value={selectedProviderId || "offline-rule-engine"}
                onChange={(e) => setSelectedProviderId(e.target.value)}
              >
                <option value="offline-rule-engine">
                  {text(language, "离线引擎", "Offline Engine")}
                </option>
                {providers.map((p) => (
                  <option key={p.id} value={p.id} disabled={!p.enabled}>
                    {`${p.name} · ${p.model}${!p.enabled ? " [停用]" : ""}`}
                  </option>
                ))}
              </select>
              {onOpenModelSettings && (
                <button
                  type="button"
                  className="lg-bot-icon-btn"
                  title={
                    providers.length === 0
                      ? text(language, "配置外部大模型", "Add External LLM")
                      : text(language, "管理外部大模型", "Manage AI Models")
                  }
                  onClick={onOpenModelSettings}
                >
                  <Settings size={14} />
                </button>
              )}
            </div>
          )}

          <button
            type="button"
            className="lg-bot-icon-btn"
            onClick={() => {
              setLocalRefreshTick((n) => n + 1);
              void loadAll();
            }}
            disabled={loading}
            title={text(language, "刷新数据", "Refresh")}
          >
            <RefreshCw size={14} className={loading ? "lg-spin" : undefined} />
          </button>
        </div>
      </div>

      {busyMsg && (
        <div className="lg-ai-status-bar info">
          <Activity size={14} className="lg-spin" />
          <span>{busyMsg}</span>
        </div>
      )}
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

      {/* TAB 1: AI Security Butler Workspace */}
      {tab === "butler" ? (
        <AiButlerWorkspace
          language={language}
          currentUser={currentUser}
          nodes={nodes}
          defaultNodeId={selectedNode}
          providerId={selectedProviderId}
          hideScopeSelect
          refreshTick={refreshTick + localRefreshTick}
          onNodeScopeChange={setSelectedNode}
          onPendingCountChange={setLivePendingCount}
          onDataChanged={() => {
            void loadAll();
            onDataChanged?.();
          }}
        />
      ) : (
        <div className="lg-ai-tab-panel">
          <div className="lg-stack">
            {/* TAB 1.5: Self-Evolving Offline Security Engine & Quarantine Vault */}
            {tab === "brain" && (
              <SecurityBrainView
                language={language}
                currentUser={currentUser}
                selectedNodeId={selectedNode}
                refreshTick={refreshTick + localRefreshTick}
                onQuarantineCountChange={setActiveQuarantineCount}
                onDataChanged={() => {
                  void loadAll();
                  onDataChanged?.();
                }}
              />
            )}

            {/* TAB 2: Advisor & Historical Reports */}
            {tab === "advisor" && (
              <>
                <div className={`lg-ai-advisor-grid${!isAdmin ? " single" : ""}`}>
                  {/* Left: Quick Guarded Security Ask */}
                  <div className="lg-card">
                    <div className="lg-card-head">
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <Bot size={16} style={{ color: "var(--lg-accent)" }} />
                        <h3>{text(language, "快速安全问诊", "Guarded Security Ask")}</h3>
                      </div>
                      <span
                        className="lg-badge pass"
                        title={text(
                          language,
                          "禁止任意 Shell · 强制人工确认 · 双端防失联锁定 · 单次动作≤8 · 全可逆回滚 · 全流程审计",
                          "No arbitrary shell · Human approval · Anti-lockout locked · Max 8 actions · Reversible · Full audit",
                        )}
                      >
                        <ShieldCheck size={12} /> {text(language, "6 层防失联护栏", "6-Layer Guardrails")}
                      </span>
                    </div>
                    <div className="lg-card-body" style={{ gap: 12 }}>
                      {canOperate ? (
                        <>
                          <form
                            className="lg-inline-input-row"
                            onSubmit={(e) => {
                              e.preventDefault();
                              void runCopilotAsk();
                            }}
                          >
                            <input
                              className="lg-input"
                              style={{ flex: 1, minWidth: 200 }}
                              value={copilotQuestion}
                              onChange={(e) => setCopilotQuestion(e.target.value)}
                              placeholder={text(
                                language,
                                "描述要排查的问题，例如：哪些节点没开高危指令拦截、公网暴露了哪些端口...",
                                "Ask about improper permissions, command guard, exposed ports, noisy alerts...",
                              )}
                            />
                            <button
                              type="submit"
                              className="lg-btn primary"
                              disabled={Boolean(busyMsg) || !copilotQuestion.trim()}
                            >
                              <Sparkles size={14} /> {text(language, "生成方案", "Generate")}
                            </button>
                            <button
                              type="button"
                              className="lg-btn"
                              disabled={Boolean(busyMsg)}
                              onClick={() => void runFleetAnalysis()}
                            >
                              {text(language, "全网诊断", "Fleet Check")}
                            </button>
                          </form>

                          <div className="lg-ai-chip-grid">
                            {[
                              {
                                label: text(language, "全面体检与修复", "Full Audit & Fix"),
                                q: "对当前服务器进行全面体检，并给出按优先级排序的一键安全修复方案",
                              },
                              {
                                label: text(language, "排查异常权限", "Audit Permissions"),
                                q: "排查所有服务器的异常文件与目录权限，并生成安全收敛方案",
                              },
                              {
                                label: text(language, "高危指令拦截覆盖", "Cmd Guard Rollout"),
                                q: "检查所有节点的危险指令拦截覆盖状态，并为未开启节点生成部署方案",
                              },
                              {
                                label: text(language, "公网端口与 SSH 风险", "Public Ports & SSH"),
                                q: "排查各节点公网暴露端口与 SSH 登录风险，排除受保护管理端口",
                              },
                              {
                                label: text(language, "常规告警批量降噪", "Batch Denoise"),
                                q: "筛选常规低噪告警并生成批量降噪复核清单",
                              },
                              {
                                label: text(language, "资源负载简报", "Resource Brief"),
                                q: "生成全网服务器 CPU、内存、磁盘与容器资源健康简报",
                              },
                            ].map((chip) => (
                              <button
                                key={chip.label}
                                type="button"
                                className="lg-ai-preset-chip"
                                disabled={Boolean(busyMsg)}
                                onClick={() => void runCopilotAsk(chip.q)}
                              >
                                <Sparkles size={12} />
                                <span>{chip.label}</span>
                              </button>
                            ))}
                          </div>
                        </>
                      ) : (
                        <div className="lg-notice">
                          {text(language, "当前只读账号可查看下方历史研判报告；执行问诊与修复需操作员或管理员权限。", "Read-only account can inspect historical reports below.")}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Right: Anti-Lockout Policy Generator (Admin) */}
                  {isAdmin && (
                    <div className="lg-card">
                      <div className="lg-card-head">
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <Shield size={16} style={{ color: "var(--lg-accent)" }} />
                          <h3>{text(language, "防失联策略生成器", "Policy Generator")}</h3>
                        </div>
                        <span className="lg-badge info">{text(language, "草稿审核生效", "Draft-First")}</span>
                      </div>
                      <div className="lg-card-body" style={{ gap: 11 }}>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {[
                            {
                              short: text(language, "均衡防护", "Balanced"),
                              full: text(language, "均衡防护：防 SSH 爆破并保留容错", "Balanced SSH & Web defense"),
                            },
                            {
                              short: text(language, "强化 Web 拦截", "Tight Web Block"),
                              full: text(language, "强化 Web 扫描与漏洞攻击拦截", "Tighten web exploit blocking"),
                            },
                            {
                              short: text(language, "仅观察不封禁", "Observe Only"),
                              full: text(language, "观察模式：仅告警不自动封禁", "Observe-only mode"),
                            },
                          ].map((preset) => (
                            <button
                              key={preset.short}
                              type="button"
                              className={`lg-ai-preset-chip${policyGoal === preset.full ? " active" : ""}`}
                              onClick={() => setPolicyGoal(preset.full)}
                            >
                              {preset.short}
                            </button>
                          ))}
                        </div>
                        <input
                          className="lg-input"
                          value={policyGoal}
                          onChange={(e) => setPolicyGoal(e.target.value)}
                          placeholder={text(language, "输入防护目标（留空按均衡防失联基线测算）", "Describe security policy goal...")}
                        />
                        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="lg-btn"
                            disabled={Boolean(busyMsg)}
                            onClick={() => void runPolicyRecommend(false)}
                          >
                            {text(language, "预览建议参数", "Preview")}
                          </button>
                          <button
                            type="button"
                            className="lg-btn primary"
                            disabled={Boolean(busyMsg)}
                            onClick={() => void runPolicyRecommend(true)}
                          >
                            <Plus size={14} /> {text(language, "生成并存为草稿", "Save as Draft")}
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>

                {/* Current Selected Diagnosis Report + Historical Analyses Side-by-Side on Wide Screens */}
                {(latestAnalysis || analyses.length > 0) && (
                  <div className={`lg-ai-wide-split-report${!latestAnalysis || analyses.length === 0 ? " single" : ""}`}>
                {latestAnalysis && (
                  <div className="lg-card">
                    <div className="lg-card-head">
                      <div style={{ minWidth: 0 }}>
                        <h3 style={{ margin: 0 }}>{latestAnalysis.title}</h3>
                        <small style={{ color: "var(--lg-muted)", display: "block", marginTop: 2 }}>
                          {latestAnalysis.provider_name} ({latestAnalysis.model}) ·{" "}
                          {text(language, `内部工具核查 ${latestAnalysis.tool_calls_count} 次`, `${latestAnalysis.tool_calls_count} tool checks`)} ·{" "}
                          {formatTime(latestAnalysis.created_at, language)}
                        </small>
                      </div>
                      <SeverityBadge severity={latestAnalysis.risk_level} language={language} />
                    </div>
                    <div className="lg-card-body" style={{ gap: 14 }}>
                      <div className="lg-ai-report-summary">
                        <RichMarkdown content={latestAnalysis.summary_plain} language={language} />
                      </div>

                      {latestAnalysis.evidence_chain?.length > 0 && (
                        <details className="lg-bot-trace-box" open={latestAnalysis.evidence_chain.length <= 5}>
                          <summary>
                            {text(
                              language,
                              `核心依据链（${latestAnalysis.evidence_chain.length} 项）`,
                              `Evidence Chain (${latestAnalysis.evidence_chain.length})`,
                            )}
                          </summary>
                          <ul className="lg-evidence-list" style={{ marginTop: 8 }}>
                            {latestAnalysis.evidence_chain.map((ev, i) => (
                              <li className="lg-evidence-item" key={i}>
                                {ev}
                              </li>
                            ))}
                          </ul>
                        </details>
                      )}

                      {latestAnalysis.recommendations?.length > 0 && (
                        <div style={{ display: "grid", gap: 8 }}>
                          <strong style={{ fontSize: 13 }}>{text(language, "推荐处理步骤", "Recommended Steps")}</strong>
                          <div className="lg-ai-rec-grid">
                            {latestAnalysis.recommendations.map((rec, i) => {
                              const safeAction = (rec as { safe_action?: string }).safe_action;
                              const prio = (rec.priority || "").toUpperCase();
                              const badgeClass =
                                prio === "P0" || prio === "URGENT"
                                  ? "high"
                                  : prio === "P1"
                                    ? "medium"
                                    : "low";
                              return (
                                <div className="lg-ai-rec-card" key={i}>
                                  <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                                    <span className={`lg-badge ${badgeClass}`}>
                                      {rec.priority || text(language, "建议", "Advice")}
                                    </span>
                                    <strong style={{ fontSize: 13 }}>{rec.title || text(language, "安全建议", "Recommendation")}</strong>
                                  </div>
                                  {rec.detail && <div style={{ fontSize: 12.5, lineHeight: 1.6, color: "var(--lg-muted)" }}>{rec.detail}</div>}
                                  {safeAction && safeAction !== rec.detail && (
                                    <div style={{ fontSize: 12.5, lineHeight: 1.55, color: "var(--lg-accent)" }}>
                                      <strong>{text(language, "建议操作：", "Action: ")}</strong>
                                      {safeAction}
                                    </div>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      )}

                      {latestAnalysis.safety_notes && latestAnalysis.safety_notes.length > 0 && (
                        <div className="lg-notice" style={{ fontSize: 12, lineHeight: 1.6 }}>
                          {latestAnalysis.safety_notes.map((n, idx) => (
                            <div key={idx}>• {n}</div>
                          ))}
                        </div>
                      )}

                      {guardrailBlocks.length > 0 && (
                        <div className="lg-notice danger" style={{ display: "grid", gap: 6, fontSize: 12.5 }}>
                          <strong>
                            <ShieldAlert size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
                            {text(
                              language,
                              `AI 安全护栏已拦截 ${guardrailBlocks.length} 项高危或可能引发失联的操作建议：`,
                              `Safety guardrails vetoed ${guardrailBlocks.length} unsafe action(s):`,
                            )}
                          </strong>
                          {guardrailBlocks.map((b, i) => (
                            <div key={i}>
                              • [{b.command_type}] {b.reason}
                            </div>
                          ))}
                        </div>
                      )}

                      {batchReviewPlan && batchReviewPlan.items.length > 0 && (
                        <div className="lg-card" style={{ borderColor: "var(--lg-accent)", margin: 0 }}>
                          <div className="lg-card-head">
                            <h3 style={{ margin: 0, fontSize: 13.5 }}>
                              {text(
                                language,
                                `常规告警批量降噪预览（共 ${batchReviewPlan.count} 条候选）`,
                                `Routine Alert Batch Triage Preview (${batchReviewPlan.count} candidates)`,
                              )}
                            </h3>
                            {canOperate && (
                              <button
                                type="button"
                                className="lg-btn primary sm"
                                disabled={batchReviewBusy}
                                onClick={() => void applyBatchReviewPlan()}
                              >
                                <Check size={13} />{" "}
                                {batchReviewBusy
                                  ? text(language, "批量复核中...", "Applying...")
                                  : text(language, `确认标记 ${batchReviewPlan.count} 条已接受`, `Mark ${batchReviewPlan.count} Accepted`)}
                              </button>
                            )}
                          </div>
                          <div className="lg-card-body" style={{ gap: 8 }}>
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              {batchReviewPlan.breakdown.map((b) => (
                                <span key={b.rule_id} className="lg-badge info">
                                  {b.rule_id}: {b.count}
                                </span>
                              ))}
                            </div>
                            <div style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                              {batchReviewPlan.safety_notice ||
                                text(
                                  language,
                                  "批量复核仅清理待办队列，绝不会关闭后台实时检测规则；严重入侵链与持久化告警已硬编码排除。",
                                  "Batch review never disables detection rules; critical intrusion rules are hard-excluded.",
                                )}
                            </div>
                          </div>
                        </div>
                      )}

                      {latestAnalysis.recommended_actions && latestAnalysis.recommended_actions.length > 0 && (
                        <div style={{ borderTop: "1px solid var(--lg-border-soft)", paddingTop: 12 }}>
                          <RecommendedActionsCard
                            language={language}
                            actions={latestAnalysis.recommended_actions}
                            currentUser={currentUser}
                            analysisId={latestAnalysis.id}
                            defaultNodeId={selectedNode}
                            title={text(language, "一键安全修复 / 双向包围处置", "Guarded Fix & Containment Actions")}
                            onExecuted={loadAll}
                            onRefreshUser={onRefreshUser}
                          />
                        </div>
                      )}

                      {latestAnalysis.suggested_policy && (
                        <div style={{ borderTop: "1px solid var(--lg-border-soft)", paddingTop: 12, display: "grid", gap: 8 }}>
                          <strong style={{ fontSize: 13 }}>
                            {text(language, "AI 建议的安全策略参数（已通过防失联下限校验）", "Validated Policy Suggestions")}
                          </strong>
                          <div className="lg-ai-policy-grid">
                            {Object.entries(latestAnalysis.suggested_policy as ControlPolicyBody)
                              .filter(([, v]) => v !== undefined && v !== null)
                              .map(([k, v]) => {
                                const f = formatPolicyFieldZh(k, v, language);
                                return (
                                  <div className="lg-ai-policy-tile" key={k}>
                                    <span>{f.label}</span>
                                    <strong>{f.value}</strong>
                                  </div>
                                );
                              })}
                          </div>
                          {createdDraft && (
                            <div className="lg-notice success">
                              {text(
                                language,
                                `已创建策略草稿 revision #${createdDraft.revision}，请前往左侧「策略管理」审核并点击「发布」生效。`,
                                `Saved draft revision #${createdDraft.revision}. Open Policies to review & publish.`,
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* Historical Analyses Table */}
                {analyses.length > 0 && (
                  <div className="lg-card">
                    <div className="lg-card-head">
                      <h3>{text(language, "历史 AI 研判记录", "Recent AI Analyses")}</h3>
                      <span className="lg-badge unknown mono">{analyses.length}</span>
                    </div>
                    <div className="lg-card-body" style={{ padding: 0 }}>
                      <div className="lg-table-wrap">
                        <table className="lg-table">
                          <thead>
                            <tr>
                              <th>{text(language, "时间", "Time")}</th>
                              <th>{text(language, "类型", "Scope")}</th>
                              <th>{text(language, "风险", "Risk")}</th>
                              <th>{text(language, "标题与模型", "Title & Model")}</th>
                              <th>{text(language, "操作", "Action")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {analyses.map((a) => {
                              const isSelected = latestAnalysis?.id === a.id;
                              return (
                                <tr
                                  key={a.id}
                                  className="clickable"
                                  style={isSelected ? { background: "var(--lg-accent-soft)" } : undefined}
                                  onClick={() => setLatestAnalysis(a)}
                                >
                                  <td className="mono" style={{ whiteSpace: "nowrap" }}>{formatTime(a.created_at, language)}</td>
                                  <td>
                                    <span className="lg-badge unknown">
                                      {a.scope === "copilot"
                                        ? text(language, "安全问诊", "Ask")
                                        : a.scope === "fleet"
                                          ? text(language, "全网诊断", "Fleet")
                                          : a.scope === "policy"
                                            ? text(language, "策略建议", "Policy")
                                            : a.scope}
                                    </span>
                                  </td>
                                  <td><SeverityBadge severity={a.risk_level} language={language} /></td>
                                  <td>
                                    <div style={{ fontWeight: isSelected ? 650 : 500 }}>{a.title}</div>
                                    <small style={{ color: "var(--lg-muted)" }}>{a.provider_name} · {a.model}</small>
                                  </td>
                                  <td>
                                    <button
                                      type="button"
                                      className={`lg-btn sm${isSelected ? " primary" : ""}`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setLatestAnalysis(a);
                                      }}
                                    >
                                      {isSelected ? text(language, "当前查看", "Viewing") : text(language, "查看", "View")}
                                    </button>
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
                )}
              </>
            )}

            {/* TAB 3: CrowdSec & Threat Intelligence Knowledge Base */}
            {tab === "intel" && (
              <>
                <section className="lg-kpi-grid">
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "已启用情报源", "Active Feeds")}</span>
                    <strong className="lg-kpi-value">{intelSummary ? `${intelSummary.enabled_feeds} / ${intelSummary.feed_count}` : "0 / 0"}</strong>
                    <span className="lg-kpi-sub">{text(language, "CrowdSec / Spamhaus / AI KB", "CrowdSec / Spamhaus / AI KB")}</span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "已加载黑名单指标", "Loaded Indicators")}</span>
                    <strong className="lg-kpi-value">{intelSummary?.indicator_count ?? 0}</strong>
                    <span className="lg-kpi-sub">{text(language, "单 IP 与安全前缀 CIDR 网段", "IPs and prefix-safe CIDRs")}</span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "AI 危险知识卡片", "AI Threat Cards")}</span>
                    <strong className="lg-kpi-value">{kbCount}</strong>
                    <span className="lg-kpi-sub">{text(language, "已豁免内网/Tailscale/逃生IP", "Private & rescue IPs auto-vetoed")}</span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "全网交叉命中", "Fleet Intel Hits")}</span>
                    <strong className="lg-kpi-value">{intelSummary?.recent_hits?.length ?? 0}</strong>
                    <span className="lg-kpi-sub">{text(language, "自动标记攻击源黑产场景", "Auto-tagged attacker scenarios")}</span>
                  </div>
                </section>

                {/* AI Threat Knowledge Base Cards */}
                <div className="lg-card">
                  <div className="lg-card-head">
                    <div>
                      <h3>{text(language, "AI 危险知识库", "AI Threat Knowledge Base")}</h3>
                      <small style={{ color: "var(--lg-muted)", display: "block", marginTop: 2 }}>
                        {text(
                          language,
                          "联动 CrowdSec / Spamhaus 与全网拦截数据自动提炼，永久豁免私网、Tailscale、SSH 与逃生 IP",
                          "Distilled from upstream feeds & live fleet telemetry; hard-vetoes private, Tailscale & rescue IPs",
                        )}
                      </small>
                    </div>
                    {isAdmin && (
                      <button
                        type="button"
                        className="lg-btn sm primary"
                        disabled={Boolean(busyMsg)}
                        onClick={() => void handleIntelAiRefresh()}
                      >
                        <Sparkles size={13} /> {text(language, "AI 同步情报并更新知识库", "AI Sync & Enrich KB")}
                      </button>
                    )}
                  </div>
                  <div className="lg-card-body" style={{ gap: 12 }}>
                    {intelAiResult && (
                      <div className="lg-notice success" style={{ fontSize: 12.5 }}>
                        <strong>{intelAiResult.provider_used}：</strong> {intelAiResult.summary}
                      </div>
                    )}
                    {intelSummary?.kb_entries && intelSummary.kb_entries.length > 0 ? (
                      <div className="lg-ai-kb-grid">
                        {intelSummary.kb_entries.slice(0, 12).map((kb) => (
                          <div key={kb.id} className={`lg-ai-kb-card risk-${(kb.risk_level || "medium").toLowerCase()}`}>
                            <div className="lg-ai-kb-head">
                              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap", minWidth: 0 }}>
                                <SeverityBadge severity={kb.risk_level} language={language} />
                                <strong style={{ fontSize: 13 }}>{kb.title}</strong>
                              </div>
                              <span style={{ fontSize: 11, color: "var(--lg-muted)", whiteSpace: "nowrap" }}>
                                {formatTime(kb.updated_at, language)}
                              </span>
                            </div>
                            <div className="lg-ai-kb-tag mono">{kb.scenario || kb.category}</div>
                            <div className="lg-ai-kb-desc">{kb.summary_plain}</div>
                            {kb.countermeasure && (
                              <div className="lg-ai-kb-action">
                                <strong>{text(language, "处置建议：", "Action: ")}</strong>
                                {kb.countermeasure}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="lg-bot-empty-state" style={{ padding: "24px 16px" }}>
                        <div className="lg-bot-empty-ico">
                          <Database size={20} />
                        </div>
                        <strong>{text(language, "威胁知识库尚未初始化", "Threat KB not initialized yet")}</strong>
                        <p>
                          {text(
                            language,
                            "点击右上角「AI 同步情报并更新知识库」，一键拉取上游情报并生成贴合当前全网环境的威胁卡片。",
                            "Click 'AI Sync & Enrich KB' above to populate threat intelligence cards.",
                          )}
                        </p>
                      </div>
                    )}
                  </div>
                </div>

                {/* IP Lookup + Threat Intel Feeds Side-by-Side on Wide Screens */}
                <div className="lg-ai-wide-split-intel">
                {/* IP Lookup Card */}
                <div className="lg-card">
                  <div className="lg-card-head">
                    <h3>{text(language, "IP 威胁极速查询", "IP Threat Lookup")}</h3>
                    <small style={{ color: "var(--lg-muted)" }}>
                      {text(language, "核查 IP 是否命中 CrowdSec / Spamhaus / 本地封禁", "Check against blocklists & fleet telemetry")}
                    </small>
                  </div>
                  <div className="lg-card-body" style={{ gap: 10 }}>
                    <form className="lg-inline-input-row" onSubmit={handleLookup}>
                      <input
                        className="lg-input mono"
                        style={{ flex: 1, minWidth: 220 }}
                        value={lookupIp}
                        onChange={(e) => setLookupIp(e.target.value)}
                        placeholder={text(language, "输入任意 IP，例如 198.51.100.42 或 100.64.0.10", "Enter IP to query...")}
                      />
                      <button className="lg-btn primary" type="submit" disabled={!lookupIp.trim()}>
                        <Search size={14} /> {text(language, "查询情报", "Lookup")}
                      </button>
                    </form>
                    {lookupResult && (
                      <div className={`lg-notice ${lookupResult.matched ? "danger" : "success"}`} style={{ display: "grid", gap: 6 }}>
                        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                          <strong className="mono">{lookupResult.ip}</strong>
                          {lookupResult.is_mesh_ip && <span className="lg-badge medium">Tailscale / Mesh IP</span>}
                          {lookupResult.matched ? (
                            <span className="lg-badge high">{text(language, `命中 ${lookupResult.intel_hits.length} 条威胁情报`, `${lookupResult.intel_hits.length} Matches`)}</span>
                          ) : (
                            <span className="lg-badge pass">{text(language, "情报库未命中", "Not Listed")}</span>
                          )}
                          <span className="lg-badge unknown">
                            {text(
                              language,
                              `活跃封禁 ${lookupResult.active_blocks_count} · 关联告警 ${lookupResult.recent_findings_count}`,
                              `Bans ${lookupResult.active_blocks_count} · Findings ${lookupResult.recent_findings_count}`,
                            )}
                          </span>
                        </div>
                        <div style={{ fontSize: 13 }}>{lookupResult.plain_advice}</div>
                        {lookupResult.intel_hits.map((h, i) => (
                          <div className="lg-evidence-item" key={i} style={{ fontFamily: "inherit" }}>
                            <strong>{h.feed_name}</strong> · {h.reason} ({h.scenario || h.provider_kind})
                            {h.network_cidr ? ` [${h.network_cidr}]` : ""}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                {/* Threat Intel Feeds Management (Add form collapsed by default) */}
                <div className="lg-card">
                  <div className="lg-card-head">
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <h3>{text(language, "情报源管理", "Threat Intel Feeds")}</h3>
                      <span className="lg-badge unknown mono">{feeds.length}</span>
                    </div>
                    {isAdmin && (
                      <button
                        type="button"
                        className={`lg-btn sm${showAddFeed ? "" : " primary"}`}
                        onClick={() => setShowAddFeed((v) => !v)}
                      >
                        {showAddFeed ? <ChevronUp size={13} /> : <Plus size={13} />}
                        {showAddFeed ? text(language, "收起表单", "Hide Form") : text(language, "添加情报源", "Add Feed")}
                      </button>
                    )}
                  </div>

                  {isAdmin && showAddFeed && (
                    <form className="lg-ai-add-feed-panel" onSubmit={handleCreateFeed}>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                        <span style={{ fontSize: 12, color: "var(--lg-muted)", fontWeight: 600 }}>
                          {text(language, "快速模板：", "Presets:")}
                        </span>
                        {(intelSummary?.presets || []).map((p) => (
                          <button
                            key={p.key}
                            type="button"
                            className="lg-ai-preset-chip"
                            onClick={() => applyFeedPreset(p)}
                            title={p.description}
                          >
                            <Plus size={11} /> {p.name}
                          </button>
                        ))}
                      </div>
                      <div className="lg-inline-input-row">
                        <input
                          className="lg-input"
                          style={{ minWidth: 160 }}
                          value={feedName}
                          onChange={(e) => setFeedName(e.target.value)}
                          placeholder={text(language, "情报源名称", "Feed name")}
                          required
                        />
                        <select className="lg-select" value={feedKind} onChange={(e) => setFeedKind(e.target.value)}>
                          <option value="crowdsec_lapi">CrowdSec LAPI (/v1/decisions)</option>
                          <option value="spamhaus_drop">Spamhaus DROP (CIDR)</option>
                          <option value="emerging_threats">EmergingThreats IP List</option>
                          <option value="crowdsec_blocklist">CrowdSec / Custom HTTP List</option>
                          <option value="manual">{text(language, "离线粘贴/JSON手工导入", "Manual / Inline JSON or IPs")}</option>
                        </select>
                        {feedKind !== "manual" && (
                          <input
                            className="lg-input mono"
                            style={{ flex: 1, minWidth: 220 }}
                            value={feedUrl}
                            onChange={(e) => setFeedUrl(e.target.value)}
                            placeholder="https://... 或 http://127.0.0.1:8080/v1/decisions"
                            required
                          />
                        )}
                        <input
                          className="lg-input"
                          type="password"
                          style={{ width: 200 }}
                          value={feedApiKey}
                          onChange={(e) => setFeedApiKey(e.target.value)}
                          placeholder={text(language, "可选：API Key / Token", "Optional API Key")}
                        />
                      </div>
                      {feedKind !== "manual" && (
                        <label style={{ fontSize: 12, color: "var(--lg-muted)", display: "flex", gap: 6, alignItems: "center" }}>
                          <input
                            type="checkbox"
                            checked={feedAllowPrivate}
                            onChange={(e) => setFeedAllowPrivate(e.target.checked)}
                          />
                          {text(
                            language,
                            "允许连接本机或局域网 CrowdSec LAPI（127.0.0.1 / 192.168.x.x，永久禁止云元数据 SSRF）",
                            "Allow private/localhost CrowdSec LAPI (cloud metadata always blocked)",
                          )}
                        </label>
                      )}
                      {feedKind === "manual" && (
                        <textarea
                          className="lg-input mono"
                          rows={4}
                          value={feedInline}
                          onChange={(e) => setFeedInline(e.target.value)}
                          placeholder={text(language, "粘贴 CrowdSec JSON 数组或每行一个 IP / CIDR", "Paste CrowdSec JSON array or IP/CIDR lines...")}
                        />
                      )}
                      <div style={{ display: "flex", gap: 8 }}>
                        <button className="lg-btn sm primary" type="submit" disabled={Boolean(busyMsg)}>
                          <Plus size={13} /> {text(language, "保存情报源", "Save Feed")}
                        </button>
                        <button type="button" className="lg-btn sm" onClick={() => setShowAddFeed(false)}>
                          {text(language, "取消", "Cancel")}
                        </button>
                      </div>
                    </form>
                  )}

                  <div className="lg-card-body" style={{ padding: feeds.length ? 0 : "16px" }}>
                    {feeds.length === 0 ? (
                      <div className="lg-notice">{text(language, "尚未配置威胁情报源，可点击上方模板快速添加。", "No feeds configured yet.")}</div>
                    ) : (
                      <div className="lg-table-wrap">
                        <table className="lg-table">
                          <thead>
                            <tr>
                              <th>{text(language, "名称与类型", "Feed")}</th>
                              <th>{text(language, "指标数", "Indicators")}</th>
                              <th>{text(language, "同步状态", "Status")}</th>
                              <th>{text(language, "最后同步", "Last Sync")}</th>
                              {isAdmin && <th>{text(language, "操作", "Actions")}</th>}
                            </tr>
                          </thead>
                          <tbody>
                            {feeds.map((f) => (
                              <tr key={f.id}>
                                <td>
                                  <div><strong>{f.name}</strong></div>
                                  <small className="mono" style={{ color: "var(--lg-muted)" }}>
                                    {f.provider_kind} {f.url ? `· ${f.url}` : ""}
                                  </small>
                                </td>
                                <td className="mono">{f.indicator_count}</td>
                                <td>
                                  <span className={`lg-badge ${f.last_status === "error" ? "high" : f.last_status === "synced" ? "pass" : "medium"}`}>
                                    {f.last_status}
                                  </span>
                                  {f.last_error && <div style={{ fontSize: 11.5, color: "var(--lg-danger)", marginTop: 2 }}>{f.last_error}</div>}
                                </td>
                                <td className="mono" style={{ whiteSpace: "nowrap" }}>{f.last_sync_at ? formatTime(f.last_sync_at, language) : "-"}</td>
                                {isAdmin && (
                                  <td>
                                    <div style={{ display: "flex", gap: 6, flexWrap: "nowrap" }}>
                                      {f.provider_kind === "ai_butler_kb" ? (
                                        <button
                                          type="button"
                                          className="lg-btn sm"
                                          disabled={Boolean(busyMsg)}
                                          onClick={() => void handleIntelAiRefresh()}
                                        >
                                          <Sparkles size={12} /> {text(language, "AI 更新", "AI Refresh")}
                                        </button>
                                      ) : f.provider_kind !== "manual" ? (
                                        <button type="button" className="lg-btn sm" onClick={() => void handleSyncFeed(f.id)}>
                                          <RefreshCw size={12} /> {text(language, "同步", "Sync")}
                                        </button>
                                      ) : null}
                                      <button
                                        type="button"
                                        className="lg-btn sm danger"
                                        onClick={() => void deleteIntelFeedV2(f.id).then(loadAll)}
                                      >
                                        <Trash2 size={12} />
                                      </button>
                                    </div>
                                  </td>
                                )}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
                </div>
              </>
            )}

            {/* TAB 4: Tailscale Anti-Lateral & Anti-Lockout Defense */}
            {tab === "tailscale" && (
              <>
                <section className="lg-kpi-grid">
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "防失联受保护节点", "Protected Nodes")}</span>
                    <strong className="lg-kpi-value">{antiLockoutNodes.length}</strong>
                    <span className="lg-kpi-sub">{text(language, "SSH/网关/面板IP硬编码豁免", "Hardcoded SSH & panel veto")}</span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "主动自动拦截", "Active Firewall")}</span>
                    <strong className="lg-kpi-value">{`${activeDefenseNodes} / ${antiLockoutNodes.length}`}</strong>
                    <span className="lg-kpi-sub">{text(language, "nftables / iptables 防火墙联动", "Kernel firewall defense")}</span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "组网防连锁体检", "Mesh Checks Pass")}</span>
                    <strong className="lg-kpi-value">{meshChecks.length ? `${passMeshChecks} / ${meshChecks.length}` : "-"}</strong>
                    <span className="lg-kpi-sub">{text(language, "SCA-016..018 组网隔离基线", "SCA-016..018 benchmarks")}</span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "横向探测告警", "Lateral Alerts")}</span>
                    <strong
                      className="lg-kpi-value"
                      style={{ color: meshFindingsCount > 0 ? "var(--lg-danger)" : "var(--lg-ok)" }}
                    >
                      {meshFindingsCount}
                    </strong>
                    <span className="lg-kpi-sub">
                      {meshFindingsCount > 0
                        ? text(language, "需核查跨组网敏感端口访问", "Review lateral mesh traffic")
                        : text(language, "当前无跨组网横向探测", "No lateral probing detected")}
                    </span>
                  </div>
                </section>

                {/* AI Live Mesh Audit Hero */}
                <div className="lg-card">
                  <div className="lg-card-head">
                    <div>
                      <h3>{text(language, "AI 现场深度体检：Tailscale 防连锁 & 防失联底线", "AI Live Tailscale & Anti-Lockout Audit")}</h3>
                      <small style={{ color: "var(--lg-muted)", display: "block", marginTop: 2 }}>
                        {text(
                          language,
                          "直连在线节点实时核查 tailscale status 拓扑、ip_forward、暴露端口与 SSH 公钥备份，生成定制防连锁 ACL",
                          "Inspects live Tailscale topology, ip_forward, exposed ports & SSH keys to craft tailored ACLs",
                        )}
                      </small>
                    </div>
                    {canOperate && (
                      <button
                        type="button"
                        className="lg-btn sm primary"
                        disabled={Boolean(busyMsg)}
                        onClick={() => void handleMeshAiAudit()}
                      >
                        <Sparkles size={13} /> {text(language, "AI 现场深度体检", "Run Live AI Audit")}
                      </button>
                    )}
                  </div>
                  {meshAiResult && (
                    <div className="lg-card-body" style={{ gap: 12 }}>
                      <div className="lg-ai-audit-banner">
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <SeverityBadge severity={meshAiResult.risk_level} language={language} />
                          <strong>{meshAiResult.provider_used}</strong>
                          <span style={{ color: "var(--lg-muted)" }}>
                            · {text(language, `已现场核查 ${meshAiResult.audited_nodes} 台在线节点`, `Audited ${meshAiResult.audited_nodes} online nodes`)}
                          </span>
                        </span>
                        <span style={{ fontSize: 11.5, color: "var(--lg-muted)" }}>
                          {formatTime(meshAiResult.audited_at, language)}
                        </span>
                      </div>
                      <div className="lg-ai-report-summary">
                        <RichMarkdown content={meshAiResult.report_markdown} language={language} />
                      </div>
                      {meshAiResult.proposals && meshAiResult.proposals.length > 0 && (
                        <div style={{ display: "grid", gap: 8 }}>
                          <strong style={{ fontSize: 13 }}>
                            {text(language, "防连锁加固提案（需您确认后执行）", "Mesh Hardening Proposals (Approval Required)")}
                          </strong>
                          {meshAiResult.proposals.map((p) => (
                            <AiButlerProposalCard
                              key={p.id}
                              proposal={p}
                              language={language}
                              canOperate={canOperate}
                              onUpdated={() => {
                                void loadAll();
                                onDataChanged?.();
                                void fetchBotProposalsV2({ status: "all", limit: 40 })
                                  .then((res) => {
                                    const byId = new Map((res.items || []).map((item) => [item.id, item]));
                                    setMeshAiResult((prev) =>
                                      prev
                                        ? {
                                            ...prev,
                                            proposals: (prev.proposals || []).map((old) => byId.get(old.id) ?? old),
                                          }
                                        : prev,
                                    );
                                  })
                                  .catch(() => {});
                              }}
                            />
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* Anti-Lockout Shield Table + Tailscale ACL Policy Side-by-Side on Wide Screens */}
                <div className="lg-ai-wide-split-equal">
                {/* Anti-Lockout Shield Table */}
                <div className="lg-card">
                  <div className="lg-card-head">
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <ShieldCheck size={16} style={{ color: "var(--lg-ok)" }} />
                      <h3>{text(language, "防失联底线实时状态", "Anti-Lockout Shield Status")}</h3>
                    </div>
                    <span className="lg-badge pass">
                      {text(language, "在线 SSH · 面板 IP · 网关 · 逃生 IP 永久免封", "SSH / Panel / Gateway / Rescue Hard-Vetoed")}
                    </span>
                  </div>
                  <div className="lg-card-body" style={{ padding: antiLockoutNodes.length ? 0 : "16px" }}>
                    {!antiLockoutNodes.length ? (
                      <div className="lg-notice">{text(language, "暂无在线节点上报防失联快照。", "No nodes registered yet.")}</div>
                    ) : (
                      <div className="lg-table-wrap">
                        <table className="lg-table">
                          <thead>
                            <tr>
                              <th>{text(language, "节点", "Node")}</th>
                              <th>{text(language, "防火墙防御", "Firewall")}</th>
                              <th>{text(language, "SSH 端口 & 在线对端", "SSH Ports & Active Peers")}</th>
                              <th>{text(language, "受保护入口数", "Protected Entries")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {antiLockoutNodes.map((n) => (
                              <tr key={n.node_id}>
                                <td><strong>{n.node_name}</strong></td>
                                <td>
                                  <span className={`lg-badge ${n.active_response_enabled ? "pass" : "medium"}`}>
                                    {n.active_response_enabled ? `${n.firewall_backend} 自动拦截` : "仅观察"}
                                  </span>
                                </td>
                                <td className="mono" style={{ fontSize: 12 }}>
                                  <span>{text(language, "端口: ", "Ports: ")}{(n.anti_lockout?.ssh_listen_ports || [22]).join(", ")}</span>
                                  <br />
                                  <span style={{ color: "var(--lg-muted)" }}>
                                    {text(language, "活跃SSH: ", "SSH: ")}
                                    {n.anti_lockout?.active_ssh_peers?.length
                                      ? n.anti_lockout.active_ssh_peers.join(", ")
                                      : text(language, "无活跃会话", "None")}
                                  </span>
                                </td>
                                <td className="mono">
                                  <strong>{n.anti_lockout?.protected_count ?? n.rescue_ips.length}</strong>
                                  {n.rescue_ips.length ? (
                                    <span style={{ color: "var(--lg-muted)", marginLeft: 6, fontSize: 11.5 }}>
                                      ({text(language, "逃生 ", "Rescue ")}{n.rescue_ips.join(", ")})
                                    </span>
                                  ) : null}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>

                {/* Tailscale ACL Policy Card */}
                <div className="lg-card">
                  <div className="lg-card-head">
                    <div>
                      <h3>{text(language, "Tailscale 防连锁隔离 ACL 策略", "Tailscale Anti-Lateral ACL Policy")}</h3>
                      <small style={{ color: "var(--lg-muted)", display: "block", marginTop: 2 }}>
                        {text(language, "防止公网 VPS 失陷后横向扫描家里 NAS / SMB / Docker 端口", "Prevents compromised edge VPS nodes from probing home NAS/SMB/Docker")}
                      </small>
                    </div>
                    <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                      <button
                        type="button"
                        className="lg-btn sm"
                        onClick={() => setShowAclJson((v) => !v)}
                      >
                        {showAclJson ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                        {showAclJson ? text(language, "收起 JSON", "Collapse") : text(language, "展开完整 ACL", "Expand ACL")}
                      </button>
                      <button type="button" className="lg-btn sm primary" onClick={() => void copyTailscaleAcl()}>
                        {copiedAcl ? <Check size={13} /> : <Copy size={13} />}
                        {copiedAcl ? text(language, "已复制", "Copied") : text(language, "复制 ACL", "Copy ACL")}
                      </button>
                    </div>
                  </div>
                  <div className="lg-card-body" style={{ padding: 12 }}>
                    <pre className={`lg-ai-acl-pre mono${showAclJson ? " expanded" : ""}`}>
                      {aclText}
                    </pre>
                  </div>
                </div>
                </div>

                {/* Mesh Lateral Defense Checks */}
                <div className="lg-card">
                  <div className="lg-card-head">
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <Waypoints size={16} style={{ color: "var(--lg-accent)" }} />
                      <h3>{text(language, "Tailscale 组网横向威胁体检", "Tailscale Lateral Defense Checks")}</h3>
                    </div>
                    <span className="lg-badge unknown mono">MESH-001..003 · SCA-016..018</span>
                  </div>
                  <div className="lg-card-body" style={{ gap: 12 }}>
                    {meshFindingsCount > 0 ? (
                      <div className="lg-notice danger">
                        <strong>{text(language, `发现 ${meshFindingsCount} 条 Tailscale/组网横向告警：`, `${meshFindingsCount} Mesh Findings:`)}</strong>
                        <ul style={{ margin: "6px 0 0 18px" }}>
                          {(meshSummary?.mesh_findings ?? []).slice(0, 8).map((f) => (
                            <li key={f.id}>
                              [{f.node_name}] {f.rule_id} - {f.title} ({f.subject})
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : (
                      <div className="lg-notice success" style={{ display: "flex", alignItems: "center", gap: 8 }}>
                        <ShieldCheck size={15} />
                        <span>{text(language, "当前未检测到跨 Tailscale / Mesh 组网的横向扫描或内网爆破信号。", "No mesh lateral probing alerts detected.")}</span>
                      </div>
                    )}

                    {meshChecks.length > 0 ? (
                      <div className="lg-table-wrap">
                        <table className="lg-table">
                          <thead>
                            <tr>
                              <th>{text(language, "节点", "Node")}</th>
                              <th>{text(language, "检查项", "Check")}</th>
                              <th>{text(language, "状态", "Status")}</th>
                              <th>{text(language, "详情与建议", "Details")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {meshChecks.map((c) => (
                              <tr key={`${c.node_id}-${c.check_id}`}>
                                <td><strong>{c.node_name}</strong></td>
                                <td className="mono">{c.check_id} · {c.title}</td>
                                <td>
                                  <span className={`lg-badge ${c.status === "pass" ? "pass" : c.status === "fail" ? "high" : "medium"}`}>
                                    {c.status === "pass" ? text(language, "安全", "Pass") : c.status === "fail" ? text(language, "有风险", "Fail") : c.status}
                                  </span>
                                </td>
                                <td style={{ fontSize: 12.5 }}>
                                  <div>{c.evidence_summary}</div>
                                  {c.status === "fail" && <div style={{ color: "var(--lg-muted)", marginTop: 4 }}>{c.remediation}</div>}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <div className="lg-notice">{text(language, "节点执行下一轮安全检查后，此处会显示 SCA-016..018 组网防连锁评估结果。", "SCA-016..018 checks will appear after the next scan.")}</div>
                    )}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
