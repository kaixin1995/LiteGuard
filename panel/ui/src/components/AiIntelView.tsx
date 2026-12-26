"use client";

import {
  Activity,
  Bot,
  Bug,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Cpu,
  Database,
  ExternalLink,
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
import { SecurityBrainView } from "@/components/SecurityBrainView";
import {
  createIntelFeedV2,
  deleteIntelFeedV2,
  fetchAiProvidersV2,
  fetchBotProposalsV2,
  fetchCveListV2,
  fetchCveSummaryV2,
  fetchIntelFeedsV2,
  fetchIntelSummaryV2,
  fetchKnowledgeOverviewV2,
  fetchMeshSummaryV2,
  fetchNodesV2,
  lookupIntelIpV2,
  refreshIntelAiKbV2,
  runMeshAiAuditV2,
  syncAllIntelFeedsV2,
  syncCveCatalogV2,
  syncIntelFeedV2,
} from "@/lib/api";
import { formatTime } from "@/lib/format";
import type {
  AuthUser,
  Language,
  V2AiProvider,
  V2CveItem,
  V2CveSummary,
  V2IntelAiRefreshResponse,
  V2IntelFeed,
  V2IntelLookup,
  V2IntelPreset,
  V2IntelSummary,
  V2MeshAiAuditResponse,
  V2MeshSummary,
  V2NodeRow,
} from "@/types";

type AiTab = "butler" | "brain" | "intel" | "cve" | "tailscale";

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
  const [cveSummary, setCveSummary] = useState<V2CveSummary | null>(null);
  const [cveItems, setCveItems] = useState<V2CveItem[]>([]);
  const [cveKevOnly, setCveKevOnly] = useState(false);
  const [cveQuery, setCveQuery] = useState("");
  const [copiedCmdId, setCopiedCmdId] = useState("");

  useEffect(() => {
    setLivePendingCount(pendingProposalsCount);
  }, [pendingProposalsCount]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [nodeRes, intelSum, feedRes, meshRes, provRes, kbOverview, cveSum, cveList] = await Promise.all([
        fetchNodesV2().catch(() => ({ items: [] as V2NodeRow[] })),
        fetchIntelSummaryV2().catch(() => null),
        fetchIntelFeedsV2().catch(() => ({ items: [] as V2IntelFeed[] })),
        fetchMeshSummaryV2().catch(() => null),
        isAdmin ? fetchAiProvidersV2().catch(() => ({ items: [] as V2AiProvider[] })) : Promise.resolve({ items: [] as V2AiProvider[] }),
        fetchKnowledgeOverviewV2().catch(() => null),
        fetchCveSummaryV2().catch(() => null),
        fetchCveListV2({ node_id: selectedNode || undefined, limit: 150 }).catch(() => ({ items: [] as V2CveItem[], total: 0 })),
      ]);
      setCveSummary(cveSum);
      setCveItems(cveList.items || []);
      if (kbOverview) {
        const entries = (kbOverview.quarantine_entries || []).map((e) => ({
          node_id: e.node_id,
          status: e.status,
        }));
        setQuarantineByNode(entries);
      }
      setNodes(nodeRes.items || []);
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
  }, [isAdmin, selectedNode]);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshTick]);

  useEffect(() => {
    const active = quarantineByNode.filter(
      (e) => e.status === "quarantined" && (!selectedNode || e.node_id === selectedNode),
    ).length;
    setActiveQuarantineCount(active);
  }, [quarantineByNode, selectedNode]);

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

  async function handleSyncAllFeeds() {
    setBusyMsg(text(language, "正在同步全部已启用上游威胁源与病毒哈希库...", "Syncing all enabled upstream threat & malware feeds..."));
    setError("");
    setNotice("");
    try {
      const res = await syncAllIntelFeedsV2();
      setNotice(
        text(
          language,
          `上游情报源批量同步完成：共处理 ${res.feeds_synced} 个源，入库 ${res.total_indicators} 条指标（下发包 v${res.bundle_version ?? 1}，各节点将自动同步）。`,
          `Synced ${res.feeds_synced} feeds (${res.total_indicators} indicators, bundle v${res.bundle_version ?? 1}).`,
        ),
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleSyncCveCatalog() {
    setBusyMsg(text(language, "正在同步 CISA KEV 在野利用库并调用 OSV.dev 扫描全网软件包漏洞...", "Syncing CISA KEV & scanning fleet packages via OSV.dev..."));
    setError("");
    setNotice("");
    try {
      const res = await syncCveCatalogV2();
      setNotice(
        text(
          language,
          `漏洞情报更新完成：CISA KEV 库共 ${res.kev.kev_count} 条，已扫描 ${res.scan.scanned_nodes} 台服务器，检出 ${res.scan.total_open_vulns} 项待修 CVE（其中 ${res.scan.kev_open_vulns} 项为在野利用 KEV）。`,
          `CISA KEV (${res.kev.kev_count}) synced; scanned ${res.scan.scanned_nodes} nodes (${res.scan.total_open_vulns} open, ${res.scan.kev_open_vulns} KEV).`,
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
            <span>{text(language, "离线引擎与隔离", "Local Engine")}</span>
            {activeQuarantineCount > 0 && (
              <span className="lg-ai-tab-pill danger">{activeQuarantineCount}</span>
            )}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "intel"}
            className={`lg-ai-tab-btn${tab === "intel" ? " active" : ""}`}
            onClick={() => setTab("intel")}
          >
            <Database size={15} />
            <span>{text(language, "威胁与病毒库", "Threat & Virus DB")}</span>
            {(intelSummary?.indicator_count ?? 0) > 0 && (
              <span className="lg-ai-tab-pill">{intelSummary?.indicator_count}</span>
            )}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "cve"}
            className={`lg-ai-tab-btn${tab === "cve" ? " active" : ""}`}
            onClick={() => setTab("cve")}
          >
            <Bug size={15} />
            <span>{text(language, "漏洞情报 (CVE)", "CVE & KEV")}</span>
            {(cveSummary?.open_kev ?? 0) > 0 ? (
              <span className="lg-ai-tab-pill danger">{cveSummary?.open_kev}</span>
            ) : (cveSummary?.open_total ?? 0) > 0 ? (
              <span className="lg-ai-tab-pill warn">{cveSummary?.open_total}</span>
            ) : null}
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

            {/* TAB 3: Upstream Threat Intel, Virus Hash DB & AI Threat KB */}
            {tab === "intel" && (
              <>
                <section className="lg-kpi-grid">
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "上游自动订阅源", "Upstream Auto-Sync Feeds")}</span>
                    <strong className="lg-kpi-value">{intelSummary ? `${intelSummary.enabled_feeds} / ${intelSummary.feed_count}` : "0 / 0"}</strong>
                    <span className="lg-kpi-sub">
                      {intelSummary?.last_auto_sync_at
                        ? text(language, `上次同步：${formatTime(intelSummary.last_auto_sync_at, language)}`, `Last sync: ${formatTime(intelSummary.last_auto_sync_at, language)}`)
                        : text(language, "后台每 6~12h 自动定时拉取", "Auto-syncs every 6-12h")}
                    </span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "恶意 IP / 网段黑名单", "Malicious IP / CIDR")}</span>
                    <strong className="lg-kpi-value">{(intelSummary?.ip_count ?? 0) + (intelSummary?.cidr_count ?? 0)}</strong>
                    <span className="lg-kpi-sub">
                      {text(
                        language,
                        `IP ${intelSummary?.ip_count ?? 0} · CIDR ${intelSummary?.cidr_count ?? 0} · C2域名 ${intelSummary?.domain_count ?? 0}`,
                        `IP ${intelSummary?.ip_count ?? 0} · CIDR ${intelSummary?.cidr_count ?? 0} · Domains ${intelSummary?.domain_count ?? 0}`,
                      )}
                    </span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "病毒 SHA256 哈希库", "Virus SHA256 DB")}</span>
                    <strong className="lg-kpi-value">{intelSummary?.hash_count ?? 0}</strong>
                    <span className="lg-kpi-sub">
                      {text(
                        language,
                        `下发包 v${intelSummary?.bundle_version ?? 0} · Agent 本地秒杀隔离`,
                        `Bundle v${intelSummary?.bundle_version ?? 0} · Agent local match`,
                      )}
                    </span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "AI 危险知识卡片", "AI Threat Cards")}</span>
                    <strong className="lg-kpi-value">{kbCount}</strong>
                    <span className="lg-kpi-sub">
                      {text(
                        language,
                        `全网交叉命中 ${intelSummary?.recent_hits?.length ?? 0} 次`,
                        `${intelSummary?.recent_hits?.length ?? 0} fleet cross-hits`,
                      )}
                    </span>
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
                          "联动 Spamhaus / FireHOL / Abuse.ch / Signature-Base 病毒库自动更新并推送至所有 Agent，永久豁免私网、Tailscale、SSH 与逃生 IP",
                          "Synced with Spamhaus / FireHOL / Abuse.ch / Signature-Base & pushed to Agents; hard-vetoes private, Tailscale & rescue IPs",
                        )}
                      </small>
                    </div>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      {canOperate && (
                        <button
                          type="button"
                          className="lg-btn sm"
                          disabled={Boolean(busyMsg)}
                          onClick={() => void handleSyncAllFeeds()}
                        >
                          <RefreshCw size={13} /> {text(language, "同步全部上游源", "Sync All Feeds")}
                        </button>
                      )}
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
                          <option value="spamhaus_drop">Spamhaus DROP (CIDR)</option>
                          <option value="firehol_level1">FireHOL Level 1 (Netset)</option>
                          <option value="emerging_threats">EmergingThreats Compromised IPs</option>
                          <option value="feodo_tracker">Abuse.ch Feodo C2 IPs</option>
                          <option value="ipsum_l3">IPsum L3 Multi-List Attackers</option>
                          <option value="malware_hash_feed">{text(language, "恶意软件 SHA256 病毒库", "Malware SHA256 Hash Feed")}</option>
                          <option value="c2_ioc_feed">{text(language, "远控 C2 域名/IP 指标库", "C2 Domain/IP IOC Feed")}</option>
                          <option value="crowdsec_lapi">CrowdSec LAPI (/v1/decisions)</option>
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

            {/* TAB 3.5: Upstream CVE & CISA KEV Actively-Exploited Vulnerability Scanner */}
            {tab === "cve" && (
              <>
                <section className="lg-kpi-grid">
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "CISA KEV 在野利用库", "CISA KEV Catalog")}</span>
                    <strong className="lg-kpi-value">{cveSummary?.kev_catalog_count ?? 0}</strong>
                    <span className="lg-kpi-sub">
                      {cveSummary?.kev_last_sync_at
                        ? text(language, `上次同步：${formatTime(cveSummary.kev_last_sync_at, language)}`, `Synced: ${formatTime(cveSummary.kev_last_sync_at, language)}`)
                        : text(language, "官方正在被黑客实战利用的高危清单", "Actively exploited in the wild")}
                    </span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "本机命中 KEV 严重漏洞", "Active KEV Hits")}</span>
                    <strong
                      className="lg-kpi-value"
                      style={{ color: (cveSummary?.open_kev ?? 0) > 0 ? "var(--lg-danger)" : "var(--lg-ok)" }}
                    >
                      {cveSummary?.open_kev ?? 0}
                    </strong>
                    <span className="lg-kpi-sub">
                      {(cveSummary?.open_kev ?? 0) > 0
                        ? text(language, "最高优先级！请立即升级对应软件包", "Urgent! Patch immediately")
                        : text(language, "当前未命中在野利用高危漏洞", "No actively exploited KEV hits")}
                    </span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "本机待修 CVE 总数", "Open Package CVEs")}</span>
                    <strong className="lg-kpi-value">{cveSummary?.open_total ?? 0}</strong>
                    <span className="lg-kpi-sub">
                      {text(
                        language,
                        `涉及 ${cveSummary?.affected_nodes_count ?? 0} 台主机 · 严重 ${cveSummary?.open_critical ?? 0} / 高危 ${cveSummary?.open_high ?? 0}`,
                        `${cveSummary?.affected_nodes_count ?? 0} host(s) · Crit ${cveSummary?.open_critical ?? 0} / High ${cveSummary?.open_high ?? 0}`,
                      )}
                    </span>
                  </div>
                  <div className="lg-kpi-card">
                    <span className="lg-kpi-label">{text(language, "已纳入扫描主机", "Inventoried Nodes")}</span>
                    <strong className="lg-kpi-value">{cveSummary?.nodes_with_inventory ?? 0}</strong>
                    <span className="lg-kpi-sub">
                      {cveSummary?.last_scan_at
                        ? text(language, `上次扫描：${formatTime(cveSummary.last_scan_at, language)}`, `Last scan: ${formatTime(cveSummary.last_scan_at, language)}`)
                        : text(language, "每 12 小时自动比对 OSV.dev", "Auto-scans via OSV.dev every 12h")}
                    </span>
                  </div>
                </section>

                <div className="lg-card">
                  <div className="lg-card-head">
                    <div>
                      <h3>{text(language, "上游 CVE / CISA KEV 软件包漏洞清单", "Upstream CVE & CISA KEV Package Vulnerabilities")}</h3>
                      <small style={{ color: "var(--lg-muted)", display: "block", marginTop: 2 }}>
                        {text(
                          language,
                          "自动对照美国 CISA KEV 在野利用目录与 OSV.dev 发行版安全公告，仅对 KEV 实战利用漏洞触发严重告警（零误报干扰）",
                          "Cross-references installed OS packages against OSV.dev and CISA KEV; alerts loudly only on actively exploited KEVs",
                        )}
                      </small>
                    </div>
                    {canOperate && (
                      <button
                        type="button"
                        className="lg-btn sm primary"
                        disabled={Boolean(busyMsg)}
                        onClick={() => void handleSyncCveCatalog()}
                      >
                        <RefreshCw size={13} /> {text(language, "立即同步 KEV 并扫描全网", "Sync KEV & Scan Fleet")}
                      </button>
                    )}
                  </div>
                  <div className="lg-card-body" style={{ gap: 12 }}>
                    <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
                      <input
                        className="lg-input"
                        style={{ flex: 1, minWidth: 220 }}
                        value={cveQuery}
                        onChange={(e) => setCveQuery(e.target.value)}
                        placeholder={text(language, "按 CVE 编号、软件包名或主机名搜索...", "Filter by CVE ID, package or host...")}
                      />
                      <label style={{ display: "flex", gap: 6, alignItems: "center", fontSize: 12.5 }}>
                        <input
                          type="checkbox"
                          checked={cveKevOnly}
                          onChange={(e) => setCveKevOnly(e.target.checked)}
                        />
                        {text(language, "仅看 CISA KEV 在野利用", "CISA KEV only")}
                      </label>
                    </div>

                    {(() => {
                      const q = cveQuery.trim().toLowerCase();
                      const filtered = cveItems.filter((item) => {
                        if (cveKevOnly && !item.is_kev) return false;
                        if (q) {
                          const hay = `${item.cve_id} ${item.package_name} ${item.node_name} ${item.summary}`.toLowerCase();
                          if (!hay.includes(q)) return false;
                        }
                        return true;
                      });
                      if (filtered.length === 0) {
                        return (
                          <div className="lg-notice">
                            {cveSummary?.nodes_with_inventory === 0
                              ? text(
                                  language,
                                  "暂无节点上报软件包清单（请确保客户端已升级到 v0.11.0 并点击右上角「立即同步 KEV 并扫描全网」）。",
                                  "No nodes have reported OS package inventory yet. Upgrade agents to v0.11.0 and click Sync.",
                                )
                              : text(
                                  language,
                                  "当前筛选条件下未检出待修漏洞！",
                                  "No matching open vulnerabilities found.",
                                )}
                          </div>
                        );
                      }
                      return (
                        <div className="lg-table-wrap">
                          <table className="lg-table">
                            <thead>
                              <tr>
                                <th>{text(language, "主机", "Node")}</th>
                                <th>{text(language, "CVE / 风险等级", "CVE & Severity")}</th>
                                <th>{text(language, "受影响软件包与版本", "Package & Version")}</th>
                                <th>{text(language, "漏洞说明", "Summary")}</th>
                                <th>{text(language, "一键复制修复命令", "Upgrade Command")}</th>
                              </tr>
                            </thead>
                            <tbody>
                              {filtered.slice(0, 120).map((item) => (
                                <tr key={item.id}>
                                  <td>
                                    <strong>{item.node_name}</strong>
                                    <div className="mono" style={{ fontSize: 11, color: "var(--lg-muted)" }}>
                                      {item.ecosystem}
                                    </div>
                                  </td>
                                  <td>
                                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                                      <SeverityBadge severity={item.severity} language={language} />
                                      {item.is_kev && (
                                        <span className="lg-badge critical">KEV 在野利用</span>
                                      )}
                                    </div>
                                    <div style={{ marginTop: 4 }}>
                                      <a
                                        href={item.reference_url}
                                        target="_blank"
                                        rel="noreferrer"
                                        className="mono"
                                        style={{ fontSize: 12, display: "inline-flex", alignItems: "center", gap: 4 }}
                                      >
                                        {item.cve_id} <ExternalLink size={11} />
                                      </a>
                                    </div>
                                  </td>
                                  <td className="mono" style={{ fontSize: 12 }}>
                                    <div><strong>{item.package_name}</strong></div>
                                    <div style={{ color: "var(--lg-muted)" }}>
                                      {item.installed_version}
                                      {item.fixed_version ? ` → ${item.fixed_version}` : ""}
                                    </div>
                                  </td>
                                  <td style={{ fontSize: 12.5, maxWidth: 340 }}>
                                    {item.summary}
                                  </td>
                                  <td>
                                    <button
                                      type="button"
                                      className="lg-btn sm"
                                      onClick={() => {
                                        void copyTextToClipboard(item.upgrade_command).then((ok) => {
                                          if (ok) {
                                            setCopiedCmdId(item.id);
                                            setTimeout(() => setCopiedCmdId(""), 2000);
                                          }
                                        });
                                      }}
                                    >
                                      {copiedCmdId === item.id ? <Check size={12} /> : <Copy size={12} />}
                                      {copiedCmdId === item.id
                                        ? text(language, "已复制", "Copied")
                                        : text(language, "复制升级命令", "Copy Upgrade")}
                                    </button>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      );
                    })()}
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
