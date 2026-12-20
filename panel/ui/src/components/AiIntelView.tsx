"use client";

import {
  Activity,
  Bot,
  Check,
  Copy,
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
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { AiButlerProposalCard, AiButlerWorkspace } from "@/components/AiButlerBot";
import { copyTextToClipboard, SeverityBadge, text } from "@/components/ConsoleCommon";
import { RecommendedActionsCard } from "@/components/SecurityActions";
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

type AiTab = "butler" | "advisor" | "intel" | "tailscale";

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
        value: val ? text(language, "已开启（自动封禁陌生恶意攻击者）", "Enabled") : text(language, "仅观察不自动封禁", "Observe only"),
      };
    default:
      return { label: key, value: String(val) };
  }
}

export function AiIntelView({
  language,
  currentUser,
  refreshTick = 0,
  onRefreshUser,
  onOpenModelSettings,
}: {
  language: Language;
  currentUser: AuthUser | null;
  refreshTick?: number;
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

  const [nodes, setNodes] = useState<V2NodeRow[]>([]);
  const [selectedNode, setSelectedNode] = useState("");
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
  const [intelAiResult, setIntelAiResult] = useState<V2IntelAiRefreshResponse | null>(null);
  const [meshAiResult, setMeshAiResult] = useState<V2MeshAiAuditResponse | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [nodeRes, analysisRes, intelSum, feedRes, meshRes, provRes] = await Promise.all([
        fetchNodesV2().catch(() => ({ items: [] as V2NodeRow[] })),
        fetchAiAnalysesV2({ limit: 15 }).catch(() => ({ items: [] as V2AiAnalysis[] })),
        fetchIntelSummaryV2().catch(() => null),
        fetchIntelFeedsV2().catch(() => ({ items: [] as V2IntelFeed[] })),
        fetchMeshSummaryV2().catch(() => null),
        isAdmin ? fetchAiProvidersV2().catch(() => ({ items: [] as V2AiProvider[] })) : Promise.resolve({ items: [] as V2AiProvider[] }),
      ]);
      setNodes(nodeRes.items || []);
      setAnalyses(analysisRes.items || []);
      if (analysisRes.items?.length && !latestAnalysis) {
        setLatestAnalysis(analysisRes.items[0]);
      }
      setIntelSummary(intelSum);
      setFeeds(feedRes.items || []);
      setMeshSummary(meshRes);
      const nextProviders = provRes.items || [];
      setProviders(nextProviders);
      if (!nextProviders.length) {
        if (selectedProviderId !== "offline-rule-engine") setSelectedProviderId("offline-rule-engine");
      } else {
        const curExists =
          selectedProviderId === "offline-rule-engine" ||
          nextProviders.some((p) => p.id === selectedProviderId && p.enabled);
        if (!selectedProviderId || !curExists) {
          const def =
            nextProviders.find((p) => p.is_default && p.enabled) ||
            nextProviders.find((p) => p.enabled);
          setSelectedProviderId(def ? def.id : "offline-rule-engine");
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin, latestAnalysis, selectedProviderId]);

  useEffect(() => {
    void loadAll();
  }, [refreshTick, isAdmin]); // eslint-disable-line react-hooks/exhaustive-deps

  async function runCopilotAsk(presetQuestion?: string) {
    const q = (presetQuestion ?? copilotQuestion).trim();
    if (!q) return;
    if (presetQuestion) setCopilotQuestion(presetQuestion);
    setBusyMsg(text(language, "AI 安全副驾驶正在结合实时态势生成受护栏保护的处置方案...", "AI Copilot is generating a guarded action plan..."));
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
          : text(language, "AI 副驾驶处置方案已生成，请核对后按需执行。", "AI Copilot plan ready for review."),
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
          `Batch marked ${res.updated_count} routine events as accepted (detection rules remain active).`,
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
        setNotice(text(language, "已保存为策略草稿（需您到「策略管理」审核并手动发布后才下发节点，不会擅自生效）！", "Policy draft saved. Review & publish in Policies before enforcement."));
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
        provider_id: selectedProviderId && selectedProviderId !== "offline-rule-engine" ? selectedProviderId : undefined,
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
        provider_id: selectedProviderId && selectedProviderId !== "offline-rule-engine" ? selectedProviderId : undefined,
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
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  return (
    <div className="lg-ai-page">
      <div className="lg-ai-tabbar">
        <div className="lg-ai-tab-strip" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "butler"}
            className={`lg-ai-tab-btn${tab === "butler" ? " active" : ""}`}
            onClick={() => setTab("butler")}
          >
            <Bot size={15} /> {text(language, "AI 安全管家 Bot", "AI Security Bot")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "advisor"}
            className={`lg-ai-tab-btn${tab === "advisor" ? " active" : ""}`}
            onClick={() => setTab("advisor")}
          >
            <Sparkles size={15} /> {text(language, "策略顾问与历史研判", "Advisor & History")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "intel"}
            className={`lg-ai-tab-btn${tab === "intel" ? " active" : ""}`}
            onClick={() => setTab("intel")}
          >
            <Database size={15} /> {text(language, "CrowdSec 与威胁情报", "CrowdSec & Threat Intel")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "tailscale"}
            className={`lg-ai-tab-btn${tab === "tailscale" ? " active" : ""}`}
            onClick={() => setTab("tailscale")}
          >
            <Waypoints size={15} /> {text(language, "Tailscale 防连锁 & 防失联底线", "Tailscale & Anti-Lockout")}
          </button>
        </div>
        <button type="button" className="lg-btn sm" onClick={() => void loadAll()} disabled={loading}>
          <RefreshCw size={13} className={loading ? "lg-spin" : undefined} /> {text(language, "刷新", "Refresh")}
        </button>
      </div>

      {busyMsg && (
        <div className="lg-notice" style={{ flexShrink: 0 }}>
          <Activity size={14} style={{ marginRight: 6 }} />
          {busyMsg}
        </div>
      )}
      {error && <div className="lg-notice danger" style={{ flexShrink: 0 }}>{error}</div>}
      {notice && <div className="lg-notice success" style={{ flexShrink: 0 }}>{notice}</div>}

      {tab === "butler" ? (
        <AiButlerWorkspace
          language={language}
          currentUser={currentUser}
          nodes={nodes}
          defaultNodeId={selectedNode}
          onDataChanged={() => void loadAll()}
        />
      ) : (
        <div className="lg-ai-tab-panel">
          <div className="lg-stack">
            <div className="lg-notice">
              <div style={{ display: "flex", gap: 8, alignItems: "flex-start" }}>
                <Sparkles size={18} style={{ flexShrink: 0, marginTop: 2 }} />
                <div>
                  <strong>{text(language, "安全诊断（支持离线） · 威胁情报 · 组网隔离", "Security Advisor (Offline & AI), Threat Intel & Mesh Defense")}</strong>
                  <div style={{ fontSize: 12.5, marginTop: 4 }}>
                    {text(
                      language,
                      "内置离线引擎无需外部 API 即可汇总节点健康、未处理风险与处置建议；如需接入外部大模型，可在「系统设置 -> 大模型接入」手动配置。",
                      "Built-in offline engine summarizes fleet posture and safe actions with zero API keys. Optionally add external LLMs in Settings -> AI Models.",
                    )}
                  </div>
                </div>
              </div>
            </div>

      {tab === "advisor" && (
        <div className="lg-stack">
          <div className="lg-card">
            <div className="lg-card-head">
              <h3>
                <Bot size={16} style={{ verticalAlign: "middle", marginRight: 6 }} />
                {text(language, "AI 安全副驾驶（自然语言排查 · 受护栏约束）", "AI Security Copilot (Guarded)")}
              </h3>
              <span className="lg-badge low">
                <ShieldCheck size={12} style={{ verticalAlign: "middle", marginRight: 4 }} />
                {text(language, "6 层硬编码护栏生效中", "6-Layer Guardrails Active")}
              </span>
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
              <div
                style={{
                  display: "flex",
                  gap: 6,
                  flexWrap: "wrap",
                  padding: "8px 10px",
                  borderRadius: 8,
                  background: "var(--lg-surface)",
                  border: "1px solid var(--lg-border)",
                  fontSize: 11.5,
                  color: "var(--lg-muted)",
                }}
              >
                <strong style={{ color: "var(--lg-text)", marginRight: 4 }}>
                  <Shield size={12} style={{ verticalAlign: "middle", marginRight: 4 }} />
                  {text(language, "安全护栏：", "Guardrails:")}
                </strong>
                {[
                  text(language, "禁止任意 Shell", "No Arbitrary Shell"),
                  text(language, "强制人工确认", "Human Approval Required"),
                  text(language, "双端防失联锁定", "Anti-Lockout Locked"),
                  text(language, "单次动作≤8", "Max 8 Actions"),
                  text(language, "全可逆回滚", "Reversible Rollback"),
                  text(language, "全流程审计", "Full Audit Trail"),
                ].map((tag) => (
                  <span key={tag} className="lg-badge info" style={{ fontSize: 11 }}>
                    {tag}
                  </span>
                ))}
              </div>

              <div className="lg-filter-bar">
                <select
                  className="lg-select"
                  value={selectedNode}
                  onChange={(e) => setSelectedNode(e.target.value)}
                >
                  <option value="">{text(language, "分析范围：全部服务器", "Scope: Entire Fleet")}</option>
                  {nodes.map((n) => (
                    <option key={n.node_id} value={n.node_id}>
                      {text(language, `节点：${n.node_name}`, `Node: ${n.node_name}`)}
                    </option>
                  ))}
                </select>
                {isAdmin && (
                  <>
                    <select
                      className="lg-select"
                      value={selectedProviderId || "offline-rule-engine"}
                      onChange={(e) => setSelectedProviderId(e.target.value)}
                    >
                      <option value="offline-rule-engine">
                        {text(language, "离线安全引擎（免配置）", "Offline Rule Engine (No API Key)")}
                      </option>
                      {providers.map((p) => (
                        <option key={p.id} value={p.id} disabled={!p.enabled}>
                          {`${p.name} (${p.protocol} / ${p.model})${p.is_default ? " [默认]" : ""}${!p.enabled ? " [已停用]" : ""}`}
                        </option>
                      ))}
                    </select>
                    {onOpenModelSettings && (
                      <button type="button" className="lg-btn sm" onClick={onOpenModelSettings}>
                        <Settings size={13} />{" "}
                        {providers.length === 0
                          ? text(language, "配置外部模型", "Add External LLM")
                          : text(language, "管理外部模型", "Manage Models")}
                      </button>
                    )}
                  </>
                )}
                {canOperate && (
                  <button
                    type="button"
                    className="lg-btn"
                    disabled={Boolean(busyMsg)}
                    onClick={() => void runFleetAnalysis()}
                  >
                    <Sparkles size={14} /> {text(language, "全网诊断报告", "Fleet Diagnosis")}
                  </button>
                )}
              </div>

              {canOperate && (
                <>
                  <form
                    className="lg-filter-bar"
                    onSubmit={(e) => {
                      e.preventDefault();
                      void runCopilotAsk();
                    }}
                  >
                    <input
                      className="lg-input"
                      style={{ flex: 1, minWidth: 260 }}
                      value={copilotQuestion}
                      onChange={(e) => setCopilotQuestion(e.target.value)}
                      placeholder={text(
                        language,
                        "直接提问，例如：帮我排查异常权限、哪些节点没开危险指令拦截、公网暴露了哪些端口...",
                        "Ask anything: check improper permissions, dangerous command guard, public ports, noisy alerts...",
                      )}
                    />
                    <button
                      type="submit"
                      className="lg-btn primary"
                      disabled={Boolean(busyMsg) || !copilotQuestion.trim()}
                    >
                      <Sparkles size={14} /> {text(language, "生成受控方案", "Generate Plan")}
                    </button>
                  </form>

                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {[
                      {
                        label: text(language, "全面体检与一键修复", "Full Audit & Fix Plan"),
                        q: "对当前服务器进行全面体检，并给出按优先级排序的一键安全修复方案",
                      },
                      {
                        label: text(language, "排查并修复异常权限", "Audit & Fix Permissions"),
                        q: "排查所有服务器的异常文件与目录权限，并生成安全收敛方案",
                      },
                      {
                        label: text(language, "批量开启危险指令拦截", "Rollout Cmd Guard"),
                        q: "检查所有节点的危险指令拦截覆盖状态，并为未开启节点生成部署方案",
                      },
                      {
                        label: text(language, "排查公网暴露端口", "Audit Public Ports & SSH"),
                        q: "排查各节点公网暴露端口与 SSH 登录风险，排除受保护管理端口",
                      },
                      {
                        label: text(language, "筛选常规告警批量降噪", "Batch Triage Routine Alerts"),
                        q: "筛选常规低噪告警并生成批量降噪复核清单",
                      },
                      {
                        label: text(language, "资源负载健康简报", "Resource Health Brief"),
                        q: "生成全网服务器 CPU、内存、磁盘与容器资源健康简报",
                      },
                    ].map((chip) => (
                      <button
                        key={chip.label}
                        type="button"
                        className="lg-btn sm"
                        disabled={Boolean(busyMsg)}
                        onClick={() => void runCopilotAsk(chip.q)}
                      >
                        {chip.label}
                      </button>
                    ))}
                  </div>
                </>
              )}

              {isAdmin && (
                <div style={{ borderTop: "1px solid var(--lg-border)", paddingTop: 12, display: "grid", gap: 8 }}>
                  <div style={{ fontSize: 13, fontWeight: 600 }}>
                    {text(language, "防失联策略建议（离线可用，审核后生效）", "Policy Advisor (Anti-Lockout Clamped)")}
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {[
                      text(language, "均衡防护：防 SSH 爆破并保留容错", "Balanced SSH & Web defense"),
                      text(language, "强化 Web 扫描与漏洞攻击拦截", "Tighten web exploit blocking"),
                      text(language, "观察模式：仅告警不自动封禁", "Observe-only mode"),
                    ].map((preset) => (
                      <button
                        key={preset}
                        type="button"
                        className="lg-btn sm"
                        onClick={() => setPolicyGoal(preset)}
                      >
                        {preset}
                      </button>
                    ))}
                  </div>
                  <div className="lg-filter-bar">
                    <input
                      className="lg-input"
                      style={{ flex: 1, minWidth: 240 }}
                      value={policyGoal}
                      onChange={(e) => setPolicyGoal(e.target.value)}
                      placeholder={text(language, "输入防护目标（留空按均衡基线生成）", "Describe security goal...")}
                    />
                    <button
                      type="button"
                      className="lg-btn"
                      disabled={Boolean(busyMsg)}
                      onClick={() => void runPolicyRecommend(false)}
                    >
                      {text(language, "预览建议", "Preview")}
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
              )}
            </div>
          </div>

          {latestAnalysis && (
            <div className="lg-card">
              <div className="lg-card-head">
                <div>
                  <h3 style={{ margin: 0 }}>{latestAnalysis.title}</h3>
                  <small style={{ color: "var(--lg-muted)" }}>
                    {text(language, "模型：", "Model: ")}
                    {latestAnalysis.provider_name} ({latestAnalysis.model}) ·{" "}
                    {text(language, `内部工具核查 ${latestAnalysis.tool_calls_count} 次`, `${latestAnalysis.tool_calls_count} tool checks`)} ·{" "}
                    {formatTime(latestAnalysis.created_at, language)}
                  </small>
                </div>
                <SeverityBadge severity={latestAnalysis.risk_level} language={language} />
              </div>
              <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
                <div className="lg-notice" style={{ fontSize: 13.5, lineHeight: 1.65 }}>
                  <strong>{text(language, "诊断结论：", "Summary:")}</strong>
                  <div style={{ marginTop: 4, whiteSpace: "pre-wrap" }}>{latestAnalysis.summary_plain}</div>
                </div>

                {latestAnalysis.evidence_chain?.length > 0 && (
                  <div>
                    <strong style={{ fontSize: 13 }}>{text(language, "核心依据链：", "Evidence Chain:")}</strong>
                    <ul className="lg-evidence-list" style={{ marginTop: 6 }}>
                      {latestAnalysis.evidence_chain.map((ev, i) => (
                        <li className="lg-evidence-item" key={i}>
                          {ev}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {latestAnalysis.recommendations?.length > 0 && (
                  <div>
                    <strong style={{ fontSize: 13 }}>{text(language, "推荐处理步骤：", "Recommended Steps:")}</strong>
                    <div style={{ display: "grid", gap: 8, marginTop: 6 }}>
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
                          <div className="lg-evidence-item" key={i} style={{ fontFamily: "inherit" }}>
                            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                              <span className={`lg-badge ${badgeClass}`}>
                                {rec.priority || text(language, "建议", "advice")}
                              </span>
                              <strong>{rec.title || text(language, "安全建议", "Recommendation")}</strong>
                            </div>
                            {rec.detail && <div style={{ marginTop: 4, fontSize: 12.5, lineHeight: 1.6 }}>{rec.detail}</div>}
                            {safeAction && safeAction !== rec.detail && (
                              <div style={{ marginTop: 6, fontSize: 12.5, lineHeight: 1.55, color: "var(--lg-accent, #2563eb)" }}>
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
                  <div
                    className="lg-card"
                    style={{ borderColor: "var(--lg-accent, #2563eb)", margin: 0 }}
                  >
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
                            : text(
                                language,
                                `确认批量标记为已接受 (${batchReviewPlan.count} 条)`,
                                `Confirm Mark ${batchReviewPlan.count} Accepted`,
                              )}
                        </button>
                      )}
                    </div>
                    <div className="lg-card-body" style={{ display: "grid", gap: 8 }}>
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
                  <div style={{ borderTop: "1px solid var(--lg-border)", paddingTop: 10 }}>
                    <RecommendedActionsCard
                      language={language}
                      actions={latestAnalysis.recommended_actions}
                      currentUser={currentUser}
                      analysisId={latestAnalysis.id}
                      defaultNodeId={selectedNode}
                      title={text(language, "AI 诊断 -> 一键安全修复 / 双向包围处置：", "Diagnose -> Fix -> Contain Actions:")}
                      onExecuted={loadAll}
                      onRefreshUser={onRefreshUser}
                    />
                  </div>
                )}

                {latestAnalysis.suggested_policy && (
                  <div style={{ borderTop: "1px solid var(--lg-border)", paddingTop: 10 }}>
                    <strong style={{ fontSize: 13 }}>
                      {text(language, "AI 建议的安全策略参数（已通过安全下限校验）：", "Validated Policy Suggestions:")}
                    </strong>
                    <div className="lg-evidence-list" style={{ marginTop: 6 }}>
                      {Object.entries(latestAnalysis.suggested_policy as ControlPolicyBody)
                        .filter(([, v]) => v !== undefined && v !== null)
                        .map(([k, v]) => {
                          const f = formatPolicyFieldZh(k, v, language);
                          return (
                            <div className="lg-evidence-item" key={k} style={{ display: "flex", justifyContent: "space-between", gap: 10, flexWrap: "wrap", fontFamily: "inherit" }}>
                              <span>{f.label}</span>
                              <strong>{f.value}</strong>
                            </div>
                          );
                        })}
                    </div>
                    {createdDraft && (
                      <div className="lg-notice success" style={{ marginTop: 8 }}>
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

          {analyses.length > 0 && (
            <div className="lg-card">
              <div className="lg-card-head">
                <h3>{text(language, "最近 AI 研判记录", "Recent AI Analyses")}</h3>
              </div>
              <div className="lg-card-body">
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
                      {analyses.map((a) => (
                        <tr key={a.id}>
                          <td className="mono">{formatTime(a.created_at, language)}</td>
                          <td>
                            {a.scope === "copilot"
                              ? text(language, "副驾驶", "Copilot")
                              : a.scope === "fleet"
                                ? text(language, "全网诊断", "Fleet")
                                : a.scope === "policy"
                                  ? text(language, "策略建议", "Policy")
                                  : a.scope}
                          </td>
                          <td><SeverityBadge severity={a.risk_level} language={language} /></td>
                          <td>
                            <div>{a.title}</div>
                            <small style={{ color: "var(--lg-muted)" }}>{a.provider_name} / {a.model}</small>
                          </td>
                          <td>
                            <button type="button" className="lg-btn sm" onClick={() => setLatestAnalysis(a)}>
                              {text(language, "查看全文", "Inspect")}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === "intel" && (
        <div className="lg-stack">
          <section className="lg-kpi-grid">
            <div className="lg-kpi-card">
              <span className="lg-kpi-label">{text(language, "已启用情报源", "Active Feeds")}</span>
              <strong className="lg-kpi-value">{intelSummary ? `${intelSummary.enabled_feeds} / ${intelSummary.feed_count}` : "0 / 0"}</strong>
              <span className="lg-kpi-sub">{text(language, "CrowdSec / Spamhaus / 自定义", "CrowdSec / Spamhaus / Custom")}</span>
            </div>
            <div className="lg-kpi-card">
              <span className="lg-kpi-label">{text(language, "已加载黑名单指标", "Loaded Indicators")}</span>
              <strong className="lg-kpi-value">{intelSummary?.indicator_count ?? 0}</strong>
              <span className="lg-kpi-sub">{text(language, "含单 IP 与安全前缀 CIDR 网段", "IPs and prefix-safe CIDRs")}</span>
            </div>
            <div className="lg-kpi-card">
              <span className="lg-kpi-label">{text(language, "告警/封禁交叉命中", "Fleet Intel Hits")}</span>
              <strong className="lg-kpi-value">{intelSummary?.recent_hits?.length ?? 0}</strong>
              <span className="lg-kpi-sub">{text(language, "自动标记攻击源所属黑产场景", "Auto-tagged attacker scenarios")}</span>
            </div>
          </section>

          <div className="lg-card">
            <div className="lg-card-head">
              <h3>{text(language, "AI 自动更新危险知识库 & 上游情报联动", "AI Threat Knowledge Base Auto-Enrichment")}</h3>
              {isAdmin && (
                <button
                  type="button"
                  className="lg-btn sm primary"
                  disabled={Boolean(busyMsg)}
                  onClick={() => void handleIntelAiRefresh()}
                >
                  <Sparkles size={13} /> {text(language, "AI 同步情报并更新危险知识库", "AI Sync & Enrich Threat KB")}
                </button>
              )}
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
              <div style={{ fontSize: 12.5, color: "var(--lg-muted)", lineHeight: 1.55 }}>
                {text(
                  language,
                  "AI 管家会在定时巡检或您点击按钮时，自动同步 CrowdSec / Spamhaus / EmergingThreats，并结合全网真实拦截与高频探测特征提炼中文威胁知识库；底层自动豁免私网、Tailscale、SSH 与逃生 IP，绝不误伤管理通道。",
                  "Automatically syncs external feeds and distills real fleet attack patterns into the Threat Knowledge Base while hard-vetoing private, Tailscale, SSH, and rescue IPs.",
                )}
              </div>
              {intelAiResult && (
                <div className="lg-notice success" style={{ fontSize: 12.5 }}>
                  <strong>{intelAiResult.provider_used}：</strong> {intelAiResult.summary}
                </div>
              )}
              {intelSummary?.kb_entries && intelSummary.kb_entries.length > 0 ? (
                <div style={{ display: "grid", gap: 8 }}>
                  {intelSummary.kb_entries.slice(0, 10).map((kb) => (
                    <div
                      key={kb.id}
                      style={{
                        border: "1px solid var(--lg-border-soft)",
                        borderRadius: 10,
                        padding: "10px 12px",
                        background: "var(--lg-surface)",
                        display: "grid",
                        gap: 5,
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <SeverityBadge severity={kb.risk_level} language={language} />
                          <strong style={{ fontSize: 13 }}>{kb.title}</strong>
                          <span className="lg-badge unknown mono" style={{ fontSize: 10.5 }}>{kb.scenario || kb.category}</span>
                        </div>
                        <span style={{ fontSize: 11, color: "var(--lg-muted)" }}>{formatTime(kb.updated_at, language)}</span>
                      </div>
                      <div style={{ fontSize: 12.5, lineHeight: 1.55 }}>{kb.summary_plain}</div>
                      {kb.countermeasure && (
                        <div style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                          <strong>{text(language, "建议处置：", "Countermeasure: ")}</strong>
                          {kb.countermeasure}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="lg-notice">{text(language, "点击右上角「AI 同步情报并更新危险知识库」，立即生成贴合您全网环境的威胁知识库。", "Click 'AI Sync & Enrich Threat KB' to initialize the AI Threat Knowledge Base.")}</div>
              )}
            </div>
          </div>

          <div className="lg-card">
            <div className="lg-card-head">
              <h3>{text(language, "一键查 IP：它是不是 CrowdSec 已知坏人？", "IP Threat Intel Lookup")}</h3>
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
              <form className="lg-filter-bar" onSubmit={handleLookup}>
                <input
                  className="lg-input mono"
                  style={{ flex: 1, minWidth: 220 }}
                  value={lookupIp}
                  onChange={(e) => setLookupIp(e.target.value)}
                  placeholder={text(language, "输入任意可疑 IP，例如 198.51.100.42 或 100.64.0.10", "Enter IP to query...")}
                />
                <button className="lg-btn primary" type="submit">
                  <Search size={14} /> {text(language, "查询情报", "Lookup IP")}
                </button>
              </form>
              {lookupResult && (
                <div className={`lg-notice ${lookupResult.matched ? "danger" : "success"}`} style={{ display: "grid", gap: 6 }}>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                    <strong className="mono">{lookupResult.ip}</strong>
                    {lookupResult.is_mesh_ip && <span className="lg-badge medium">Tailscale / Mesh IP</span>}
                    {lookupResult.matched ? (
                      <span className="lg-badge high">{text(language, `命中 ${lookupResult.intel_hits.length} 条威胁情报`, `${lookupResult.intel_hits.length} Intel Matches`)}</span>
                    ) : (
                      <span className="lg-badge low">{text(language, "情报库未命中", "Not in blocklists")}</span>
                    )}
                    <span className="lg-badge">{text(language, `活跃封禁 ${lookupResult.active_blocks_count} · 关联告警 ${lookupResult.recent_findings_count}`, `Bans ${lookupResult.active_blocks_count} · Findings ${lookupResult.recent_findings_count}`)}</span>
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

          {isAdmin && (
            <div className="lg-card">
              <div className="lg-card-head">
                <h3>{text(language, "添加 / 一键套用 CrowdSec 与上游威胁情报源", "Add / Preset Threat Intel Feeds")}</h3>
              </div>
              <form className="lg-card-body" style={{ display: "grid", gap: 10 }} onSubmit={handleCreateFeed}>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  {(intelSummary?.presets || []).map((p) => (
                    <button
                      key={p.key}
                      type="button"
                      className="lg-btn sm"
                      onClick={() => applyFeedPreset(p)}
                      title={p.description}
                    >
                      <Plus size={12} /> {p.name}
                    </button>
                  ))}
                </div>
                <div className="lg-filter-bar">
                  <input
                    className="lg-input"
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
                      style={{ flex: 1, minWidth: 240 }}
                      value={feedUrl}
                      onChange={(e) => setFeedUrl(e.target.value)}
                      placeholder="https://... 或 http://127.0.0.1:8080/v1/decisions"
                      required
                    />
                  )}
                  <input
                    className="lg-input"
                    type="password"
                    value={feedApiKey}
                    onChange={(e) => setFeedApiKey(e.target.value)}
                    placeholder={text(language, "可选：CrowdSec Bouncer Key / Token", "Optional API Key")}
                  />
                </div>
                {feedKind !== "manual" && (
                  <label style={{ fontSize: 12.5, display: "flex", gap: 6, alignItems: "center" }}>
                    <input
                      type="checkbox"
                      checked={feedAllowPrivate}
                      onChange={(e) => setFeedAllowPrivate(e.target.checked)}
                    />
                    {text(
                      language,
                      "允许连接本机或局域网 CrowdSec LAPI（例如 127.0.0.1 / 192.168.x.x，仍永久禁止云厂商元数据 SSRF）",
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
                    placeholder={text(language, "可直接粘贴 CrowdSec /v1/decisions JSON 数组，或每行一个 IP / CIDR / Spamhaus DROP 行", "Paste CrowdSec JSON array or IP/CIDR lines...")}
                  />
                )}
                <div>
                  <button className="lg-btn primary" type="submit" disabled={Boolean(busyMsg)}>
                    <Plus size={14} /> {text(language, "保存情报源", "Save Intel Feed")}
                  </button>
                </div>
              </form>
            </div>
          )}

          <div className="lg-card">
            <div className="lg-card-head">
              <h3>{text(language, "已配置情报源列表", "Configured Threat Intel Feeds")}</h3>
            </div>
            <div className="lg-card-body">
              {feeds.length === 0 ? (
                <div className="lg-notice">{text(language, "尚未配置威胁情报源，可点击上方模板一键添加 CrowdSec 或公开情报源。", "No feeds configured yet.")}</div>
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
                            <span className={`lg-badge ${f.last_status === "error" ? "high" : f.last_status === "synced" ? "low" : "medium"}`}>
                              {f.last_status}
                            </span>
                            {f.last_error && <div style={{ fontSize: 11.5, color: "var(--lg-danger)" }}>{f.last_error}</div>}
                          </td>
                          <td className="mono">{f.last_sync_at ? formatTime(f.last_sync_at, language) : "-"}</td>
                          {isAdmin && (
                            <td>
                              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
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
                                    <RefreshCw size={12} /> {text(language, "立即同步", "Sync")}
                                  </button>
                                ) : null}
                                <button
                                  type="button"
                                  className="lg-btn sm danger"
                                  onClick={() => void deleteIntelFeedV2(f.id).then(loadAll)}
                                >
                                  <Trash2 size={12} /> {text(language, "删除", "Delete")}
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
      )}

      {tab === "tailscale" && (
        <div className="lg-stack">
          <div className="lg-card">
            <div className="lg-card-head">
              <h3>{text(language, "AI 现场深度体检：Tailscale 防连锁 & 防失联底线", "AI Live Tailscale & Anti-Lockout Deep Audit")}</h3>
              {canOperate && (
                <button
                  type="button"
                  className="lg-btn sm primary"
                  disabled={Boolean(busyMsg)}
                  onClick={() => void handleMeshAiAudit()}
                >
                  <Sparkles size={13} /> {text(language, "AI 现场深度体检并生成定制 ACL", "Run Live AI Mesh Audit")}
                </button>
              )}
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
              <div style={{ fontSize: 12.5, color: "var(--lg-muted)", lineHeight: 1.55 }}>
                {text(
                  language,
                  "直连各在线节点实时采集 tailscale status 拓扑、ip_forward、暴露在 0.0.0.0/tailscale0 的敏感端口、活跃 SSH 会话与非 root 公钥备份情况，由 AI 评估防失联底线并生成贴合您真实节点的 Tailscale ACL；涉及断网/隔离的 L2 动作会生成待拍板提案交由您最终确认。",
                  "Collects live Tailscale topology, ip_forward, mesh-exposed ports, active SSH sessions, and non-root key readiness across online nodes to generate tailored ACLs and safe L2 proposals.",
                )}
              </div>
              {meshAiResult && (
                <div style={{ display: "grid", gap: 10 }}>
                  <div className="lg-notice info" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                      <SeverityBadge severity={meshAiResult.risk_level} language={language} />
                      <strong>{meshAiResult.provider_used}</strong> · {text(language, `已现场核查 ${meshAiResult.audited_nodes} 台在线节点`, `Audited ${meshAiResult.audited_nodes} online nodes`)}
                    </span>
                    <span style={{ fontSize: 11.5 }}>{formatTime(meshAiResult.audited_at, language)}</span>
                  </div>
                  <div
                    style={{
                      border: "1px solid var(--lg-border-soft)",
                      borderRadius: 10,
                      padding: "12px 14px",
                      background: "var(--lg-surface)",
                      whiteSpace: "pre-wrap",
                      fontSize: 13,
                      lineHeight: 1.65,
                    }}
                  >
                    {meshAiResult.report_markdown}
                  </div>
                  {meshAiResult.proposals && meshAiResult.proposals.length > 0 && (
                    <div style={{ display: "grid", gap: 8 }}>
                      <strong style={{ fontSize: 13 }}>
                        {text(language, "高危/防连锁加固提案（需您确认后执行）：", "High-Risk Mesh Hardening Proposals (Approval Required):")}
                      </strong>
                      {meshAiResult.proposals.map((p) => (
                        <AiButlerProposalCard
                          key={p.id}
                          proposal={p}
                          language={language}
                          canOperate={canOperate}
                          onUpdated={() => {
                            void loadAll();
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
          </div>

          <div className="lg-card">
            <div className="lg-card-head">
              <h3>{text(language, "防失联底线保护实时状态（绝对不会把你自己的管理入口锁死）", "Anti-Lockout Shield Status")}</h3>
              <ShieldCheck size={18} />
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
              <div className="lg-notice success">
                {text(
                  language,
                  "LiteGuard 在主动防御与远程下发封禁命令最底层写死了防失联白名单校验：当前在线 SSH 来源 IP、管理面板主机 IP、服务器默认网关、回环地址以及您保存的逃生 IP/白名单网段，任何情况下均无法被自动封禁或远程拉黑。",
                  "Active response and remote commands enforce a hard anti-lockout veto across active SSH peer IPs, Panel control IP, default gateway, loopback, and configured rescue/whitelist CIDRs.",
                )}
              </div>
              {!meshSummary?.anti_lockout_nodes?.length ? (
                <div className="lg-notice">{text(language, "暂无在线节点上报防失联快照。", "No nodes registered yet.")}</div>
              ) : (
                <div className="lg-table-wrap">
                  <table className="lg-table">
                    <thead>
                      <tr>
                        <th>{text(language, "节点", "Node")}</th>
                        <th>{text(language, "防火墙防御", "Firewall")}</th>
                        <th>{text(language, "已识别 SSH 端口 & 在线对端", "SSH Ports & Active Peers")}</th>
                        <th>{text(language, "逃生/受保护总条数", "Protected Entries")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {meshSummary.anti_lockout_nodes.map((n) => (
                        <tr key={n.node_id}>
                          <td><strong>{n.node_name}</strong></td>
                          <td>
                            <span className={`lg-badge ${n.active_response_enabled ? "low" : "medium"}`}>
                              {n.active_response_enabled ? `${n.firewall_backend} 自动拦截` : "仅观察"}
                            </span>
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {text(language, "端口: ", "Ports: ")}
                            {(n.anti_lockout?.ssh_listen_ports || [22]).join(", ")}
                            <br />
                            {text(language, "活跃SSH: ", "Active SSH: ")}
                            {n.anti_lockout?.active_ssh_peers?.length
                              ? n.anti_lockout.active_ssh_peers.join(", ")
                              : text(language, "当前无或未上报", "None observed")}
                          </td>
                          <td className="mono">
                            {n.anti_lockout?.protected_count ?? n.rescue_ips.length}
                            {n.rescue_ips.length ? ` (${text(language, "逃生IP ", "Rescue ")}${n.rescue_ips.join(", ")})` : ""}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          <div className="lg-card">
            <div className="lg-card-head">
              <h3>{text(language, "Tailscale / Mesh 组网横向威胁检测 (MESH-001..003 & SCA-016..018)", "Tailscale Lateral Defense & Checks")}</h3>
              <ShieldAlert size={18} />
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
              <div style={{ fontSize: 13 }}>
                {text(
                  language,
                  "当公网 VPS 与家里 NAS/内网机器同处一个 Tailscale 网段 (100.64.0.0/10) 时，若 VPS 被攻破可能被当成跳板扫描群晖 (5000/5001)、SMB (445)、NFS (2049) 或 Docker API (2375)。LiteGuard 会持续监测跨组网横向探测、暴露端口及组网路由转发状态。",
                  "Detects outbound SYN_SENT lateral probing toward NAS/SMB/Docker ports over 100.64.0.0/10, mesh-exposed sensitive services, and unsafe ip_forward subnet routing.",
                )}
              </div>
              {meshSummary?.mesh_sca_checks?.length ? (
                <div className="lg-table-wrap">
                  <table className="lg-table">
                    <thead>
                      <tr>
                        <th>{text(language, "节点", "Node")}</th>
                        <th>{text(language, "检查项", "Check")}</th>
                        <th>{text(language, "状态", "Status")}</th>
                        <th>{text(language, "人话详情与建议", "Details")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {meshSummary.mesh_sca_checks.map((c) => (
                        <tr key={`${c.node_id}-${c.check_id}`}>
                          <td>{c.node_name}</td>
                          <td className="mono">{c.check_id} · {c.title}</td>
                          <td>
                            <span className={`lg-badge ${c.status === "pass" ? "low" : c.status === "fail" ? "high" : "medium"}`}>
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
                <div className="lg-notice">{text(language, "节点执行下一轮安全检查后，此处会显示 SCA-016 / SCA-017 / SCA-018 组网防连锁评估结果。", "SCA-016..018 checks will appear after the next node scan.")}</div>
              )}

              {meshSummary?.mesh_findings?.length ? (
                <div className="lg-notice danger">
                  <strong>{text(language, `发现 ${meshSummary.mesh_findings.length} 条 Tailscale/组网横向告警：`, `${meshSummary.mesh_findings.length} Mesh Findings:`)}</strong>
                  <ul style={{ margin: "6px 0 0 18px" }}>
                    {meshSummary.mesh_findings.slice(0, 8).map((f) => (
                      <li key={f.id}>
                        [{f.node_name}] {f.rule_id} - {f.title} ({f.subject})
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <div className="lg-notice success">
                  <Shield size={14} style={{ marginRight: 6 }} />
                  {text(language, "当前未检测到跨 Tailscale / Mesh 组网的横向扫描或内网爆破信号。", "No mesh lateral probing alerts detected.")}
                </div>
              )}

              <div style={{ borderTop: "1px solid var(--lg-border)", paddingTop: 10 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <strong style={{ fontSize: 13 }}>
                    {text(language, "【新手推荐】一键复制 Tailscale 防连锁隔离 ACL（彻底防止 VPS 失陷波及家里 NAS）", "Recommended Tailscale Anti-Lateral ACL Template")}
                  </strong>
                  <button type="button" className="lg-btn sm primary" onClick={() => void copyTailscaleAcl()}>
                    {copiedAcl ? <Check size={13} /> : <Copy size={13} />}
                    {copiedAcl ? text(language, "已复制 ACL", "Copied") : text(language, "复制 ACL 策略", "Copy ACL JSON")}
                  </button>
                </div>
                <pre
                  className="mono"
                  style={{
                    marginTop: 8,
                    padding: 12,
                    borderRadius: 8,
                    background: "var(--lg-surface-2)",
                    fontSize: 12,
                    overflowX: "auto",
                  }}
                >
                  {meshAiResult?.tailscale_acl_json || meshSummary?.tailscale_acl_template || "{}"}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
          </div>
        </div>
      )}
    </div>
  );
}
