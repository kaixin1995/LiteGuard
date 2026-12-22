"use client";

import {
  Activity,
  ArchiveRestore,
  Cpu,
  Globe,
  Lock,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { text } from "@/components/ConsoleCommon";
import {
  createKnowledgeFeedV2,
  createKnowledgeRuleV2,
  deleteKnowledgeFeedV2,
  deleteKnowledgeRuleV2,
  fetchKnowledgeOverviewV2,
  patchKnowledgeRuleV2,
  restoreQuarantineFileV2,
  syncKnowledgeFeedV2,
  triggerOfflineKnowledgeSweepV2,
  updateKnowledgeSettingsV2,
} from "@/lib/api";
import { bytes, formatTime } from "@/lib/format";
import type {
  AuthUser,
  Language,
  V2KnowledgeOverview,
  V2KnowledgeRule,
  V2QuarantineEntry,
} from "@/types";

type SourceFilter = "all" | "human_locked" | "builtin" | "ai_distilled" | "remote_feed";

function sourceBadgeMeta(source: string, language: Language): { label: string; cls: string } {
  switch (source) {
    case "human_locked":
      return { label: text(language, "人工锁定 · P100", "Human Lock · P100"), cls: "pass" };
    case "builtin":
      return { label: text(language, "官方内置 · P80", "Built-in · P80"), cls: "info" };
    case "remote_feed":
      return { label: text(language, "远程订阅 · P78", "Remote Feed · P78"), cls: "info" };
    case "ai_distilled":
      return { label: text(language, "AI 蒸馏 · P75", "AI Distilled · P75"), cls: "warn" };
    default:
      return { label: source, cls: "unknown" };
  }
}

function verdictMeta(verdict: string, action: string, language: Language): { label: string; cls: string } {
  if (verdict === "benign") {
    return { label: text(language, "可信误报 · 自动降噪", "Benign · Suppress"), cls: "pass" };
  }
  if (action === "auto_quarantine") {
    return { label: text(language, "恶意脚本 · 自动无损隔离", "Malicious · Auto-Quarantine"), cls: "critical" };
  }
  if (verdict === "malicious") {
    return { label: text(language, "确认恶意 · 高危告警", "Malicious · Escalate"), cls: "high" };
  }
  return { label: text(language, "可疑特征 · 观察核查", "Suspicious · Observe"), cls: "medium" };
}

export function SecurityBrainView({
  language,
  currentUser,
  selectedNodeId,
  refreshTick = 0,
  onDataChanged,
  onQuarantineCountChange,
}: {
  language: Language;
  currentUser: AuthUser | null;
  selectedNodeId?: string;
  refreshTick?: number;
  onDataChanged?: () => void;
  onQuarantineCountChange?: (count: number) => void;
}) {
  const isAdmin = currentUser?.role === "admin";
  const canOperate = currentUser?.role === "admin" || currentUser?.role === "operator";
  const canManageGlobalRules = isAdmin || Boolean(currentUser?.all_nodes);
  const canCreateInCurrentScope = canOperate && (canManageGlobalRules || Boolean(selectedNodeId));

  const [data, setData] = useState<V2KnowledgeOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyMsg, setBusyMsg] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [sourceFilter, setSourceFilter] = useState<SourceFilter>("all");
  const [searchText, setSearchText] = useState("");
  const [showAddRule, setShowAddRule] = useState(false);
  const [showAddFeed, setShowAddFeed] = useState(false);

  // Add custom rule form
  const [ruleTitle, setRuleTitle] = useState("");
  const [ruleVerdict, setRuleVerdict] = useState<"benign" | "malicious">("benign");
  const [ruleAction, setRuleAction] = useState<"suppress_noise" | "auto_quarantine" | "escalate_alert">("suppress_noise");
  const [ruleIdMatch, setRuleIdMatch] = useState("");
  const [rulePathGlob, setRulePathGlob] = useState("");
  const [ruleSubject, setRuleSubject] = useState("");
  const [ruleSha256, setRuleSha256] = useState("");
  const [ruleTokens, setRuleTokens] = useState("");
  const [ruleExplain, setRuleExplain] = useState("");

  // Add remote signed feed form
  const [feedName, setFeedName] = useState("");
  const [feedUrl, setFeedUrl] = useState("");
  const [feedPubKey, setFeedPubKey] = useState("");
  const [feedAllowPrivate, setFeedAllowPrivate] = useState(false);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetchKnowledgeOverviewV2();
      setData(res);
      const scopedActive = (res.quarantine_entries ?? []).filter(
        (e) => e.status === "quarantined" && (!selectedNodeId || e.node_id === selectedNodeId),
      ).length;
      onQuarantineCountChange?.(scopedActive);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [onQuarantineCountChange, selectedNodeId]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview, refreshTick]);

  const filteredRules = useMemo(() => {
    const list = data?.rules ?? [];
    const q = searchText.trim().toLowerCase();
    return list.filter((r) => {
      if (sourceFilter !== "all" && r.source !== sourceFilter) return false;
      if (selectedNodeId && r.scope_node_id && r.scope_node_id !== selectedNodeId) return false;
      if (!q) return true;
      return (
        r.id.toLowerCase().includes(q) ||
        r.title.toLowerCase().includes(q) ||
        (r.explanation_zh || "").toLowerCase().includes(q) ||
        JSON.stringify(r.match_spec || {}).toLowerCase().includes(q)
      );
    });
  }, [data?.rules, sourceFilter, searchText, selectedNodeId]);

  const visibleQuarantine = useMemo(() => {
    const list = data?.quarantine_entries ?? [];
    if (!selectedNodeId) return list;
    return list.filter((e) => e.node_id === selectedNodeId);
  }, [data?.quarantine_entries, selectedNodeId]);

  const visibleCorrections = useMemo(() => {
    const list = data?.recent_corrections ?? [];
    if (!selectedNodeId) return list;
    return list.filter((c) => !c.node_id || c.node_id === selectedNodeId);
  }, [data?.recent_corrections, selectedNodeId]);

  async function handleToggleAutoQuarantine(enabled: boolean, threshold: number) {
    if (!isAdmin) return;
    setBusyMsg(text(language, "正在更新自动隔离策略并签发新版本知识包...", "Updating auto-quarantine settings..."));
    setError("");
    setNotice("");
    try {
      const res = await updateKnowledgeSettingsV2({
        auto_quarantine_enabled: enabled,
        auto_quarantine_threshold: threshold,
      });
      setNotice(
        text(
          language,
          `已更新本地引擎隔离策略（知识库已升至 v${res.pack_version}，全网节点将在下次心跳自动同步）。`,
          `Settings updated (KB v${res.pack_version}).`,
        ),
      );
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleOfflineSweep() {
    if (!canOperate) return;
    setBusyMsg(text(language, "正在执行 100% 离线自学习引擎全量扫描（零大模型消耗）...", "Running 100% offline knowledge sweep..."));
    setError("");
    setNotice("");
    try {
      const res = await triggerOfflineKnowledgeSweepV2();
      setNotice(
        text(
          language,
          `离线引擎扫描完成：核查 ${res.summary.scanned} 条待处理告警，自动消化可信误报 ${res.summary.auto_resolved_benign} 条，命中恶意特征 ${res.summary.matched_malicious} 条。`,
          `Offline sweep scanned ${res.summary.scanned}, auto-resolved ${res.summary.auto_resolved_benign}.`,
        ),
      );
      await loadOverview();
      onDataChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleRestoreQuarantine(entry: V2QuarantineEntry, trustAsBenign: boolean) {
    if (!canOperate) return;
    setBusyMsg(
      trustAsBenign
        ? text(language, `正在向 ${entry.node_name} 下发无损还原指令并锁定 SHA-256 人工信任...`, "Restoring file and locking trust...")
        : text(language, `正在向 ${entry.node_name} 下发无损还原指令...`, "Dispatching lossless restore..."),
    );
    setError("");
    setNotice("");
    try {
      const res = await restoreQuarantineFileV2({
        node_id: entry.node_id,
        entry_id: entry.id,
        sha256: entry.sha256,
        original_path: entry.original_path,
        trust_as_benign: trustAsBenign,
        overwrite: false,
      });
      setNotice(
        trustAsBenign
          ? text(
              language,
              `已向 ${entry.node_name} 下发无损还原指令，并写入最高优先级人工信任规则 ${res.trusted_rule_id}（知识库 v${res.pack_version}），引擎今后不再重复隔离此文件。`,
              `Restore dispatched and trust rule ${res.trusted_rule_id} locked.`,
            )
          : text(language, `已向 ${entry.node_name} 下发文件无损还原指令。`, "Restore command dispatched."),
      );
      await loadOverview();
      onDataChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleToggleRule(rule: V2KnowledgeRule) {
    if (!canOperate) return;
    if (!canManageGlobalRules && !rule.scope_node_id) {
      setError(text(language, "全局规则仅限管理员或全节点运维调整。", "Only admins or all-node operators can modify global rules."));
      return;
    }
    setError("");
    try {
      await patchKnowledgeRuleV2(rule.id, { enabled: !rule.enabled });
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleDeleteRule(rule: V2KnowledgeRule) {
    if (!canOperate) return;
    if (
      typeof window !== "undefined" &&
      !window.confirm(
        text(
          language,
          `确定删除规则「${rule.title}」？删除后将立即签发新版本知识包下发至节点。`,
          `Delete rule "${rule.title}"? A new knowledge pack version will be pushed to nodes.`,
        ),
      )
    ) {
      return;
    }
    setError("");
    try {
      const res = await deleteKnowledgeRuleV2(rule.id);
      setNotice(text(language, `已删除规则「${rule.title}」（知识库升至 v${res.pack_version}）。`, `Deleted rule ${rule.id}.`));
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleCreateRule(e: React.FormEvent) {
    e.preventDefault();
    if (!canCreateInCurrentScope || !ruleTitle.trim()) return;
    setBusyMsg(text(language, "正在校验防投毒护栏并签发新版本知识包...", "Validating & saving knowledge rule..."));
    setError("");
    setNotice("");
    try {
      const tokens = ruleTokens
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await createKnowledgeRuleV2({
        title: ruleTitle.trim(),
        kind: ruleSha256.trim() ? "ioc_hash" : ruleVerdict === "benign" ? "benign_baseline" : "script_dna",
        source: "human_locked",
        verdict: ruleVerdict,
        action: ruleVerdict === "benign" ? "suppress_noise" : ruleAction,
        confidence: 100,
        scope_node_id: selectedNodeId || "",
        match_spec: {
          rule_id: ruleIdMatch.trim() || undefined,
          path_glob: rulePathGlob.trim() || undefined,
          subject_contains: ruleSubject.trim() || undefined,
          sha256: ruleSha256.trim() || undefined,
          content_tokens_all: tokens.length > 0 ? tokens : undefined,
        },
        explanation_zh: ruleExplain.trim() || ruleTitle.trim(),
        enabled: true,
        override_lock: true,
      });
      setNotice(
        text(
          language,
          `已创建人工锁定规则「${res.rule.title}」（知识库 v${res.pack_version}），全网节点将自动验签生效。`,
          `Created human-locked rule (KB v${res.pack_version}).`,
        ),
      );
      setRuleTitle("");
      setRuleIdMatch("");
      setRulePathGlob("");
      setRuleSubject("");
      setRuleSha256("");
      setRuleTokens("");
      setRuleExplain("");
      setShowAddRule(false);
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleCreateFeed(e: React.FormEvent) {
    e.preventDefault();
    if (!isAdmin || !feedName.trim() || !feedUrl.trim()) return;
    setBusyMsg(text(language, "正在验证远程签名特征库地址...", "Adding remote signed feed..."));
    setError("");
    try {
      const created = await createKnowledgeFeedV2({
        name: feedName.trim(),
        url: feedUrl.trim(),
        public_key_hex: feedPubKey.trim(),
        allow_private_network: feedAllowPrivate,
        enabled: true,
      });
      setFeedName("");
      setFeedUrl("");
      setFeedPubKey("");
      setShowAddFeed(false);
      setNotice(text(language, `已添加远程特征库订阅「${created.name}」，可点击「立即同步」拉取规则。`, `Feed ${created.name} added.`));
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleSyncFeed(id: string, name: string) {
    if (!isAdmin) return;
    setBusyMsg(text(language, `正在验签并同步远程特征库「${name}」...`, `Syncing ${name}...`));
    setError("");
    try {
      const res = await syncKnowledgeFeedV2(id);
      setNotice(
        text(
          language,
          `远程特征库「${name}」同步完成：导入 ${res.imported} 条（跳过/拒绝 ${res.rejected} 条），本地知识库升至 v${res.pack_version}。`,
          `Synced ${name}: ${res.imported} imported, KB v${res.pack_version}.`,
        ),
      );
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleDeleteFeed(id: string, name: string) {
    if (!isAdmin) return;
    if (
      typeof window !== "undefined" &&
      !window.confirm(
        text(
          language,
          `确定移除远程特征库订阅「${name}」？已导入的规则不会自动删除。`,
          `Remove remote feed "${name}"? Already imported rules remain until deleted.`,
        ),
      )
    ) {
      return;
    }
    setError("");
    try {
      await deleteKnowledgeFeedV2(id);
      await loadOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  const offlineTotal =
    (data?.offline_metrics?.panel_offline_resolved_total ?? 0) +
    (data?.offline_metrics?.agent_benign_suppressed_total ?? 0) +
    (data?.offline_metrics?.agent_quarantined_total ?? 0);

  return (
    <div className="lg-stack">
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

      {/* KPI Cards */}
      <div className="lg-brain-kpi-grid">
        <div className="lg-card lg-brain-kpi-card">
          <div className="lg-brain-kpi-label">
            <Cpu size={14} />
            <span>{text(language, "本地安全知识包", "Signed Knowledge Pack")}</span>
          </div>
          <div className="lg-brain-kpi-val">
            v{data?.pack_version ?? 1}
            <span className="lg-badge pass" style={{ fontSize: 11 }}>
              {text(
                language,
                `${data?.counts?.synced_nodes ?? 0}/${data?.counts?.total_nodes ?? 0} 节点已验签同步`,
                `${data?.counts?.synced_nodes ?? 0}/${data?.counts?.total_nodes ?? 0} synced`,
              )}
            </span>
          </div>
          <div className="lg-brain-kpi-sub mono">
            {data?.pack_label || "kb-builtin"} · Ed25519 {(data?.signer_public_key_hex || "").slice(0, 12)}…
          </div>
        </div>

        <div className="lg-card lg-brain-kpi-card">
          <div className="lg-brain-kpi-label">
            <Lock size={14} />
            <span>{text(language, "特征与 DNA 规则库", "DNA & Signature Rules")}</span>
          </div>
          <div className="lg-brain-kpi-val">
            {data?.counts?.enabled ?? 0}
            <span style={{ fontSize: 12, fontWeight: 500, color: "var(--lg-muted)" }}>
              / {data?.counts?.total ?? 0} {text(language, "启用", "enabled")}
            </span>
          </div>
          <div className="lg-brain-kpi-sub">
            {text(
              language,
              `人工锁定 ${data?.counts?.human_locked ?? 0} · 官方 ${data?.counts?.builtin ?? 0} · AI 蒸馏 ${data?.counts?.ai_distilled ?? 0} · 订阅 ${data?.counts?.remote_feed ?? 0}`,
              `Human ${data?.counts?.human_locked ?? 0} · Builtin ${data?.counts?.builtin ?? 0} · AI ${data?.counts?.ai_distilled ?? 0} · Feed ${data?.counts?.remote_feed ?? 0}`,
            )}
          </div>
        </div>

        <div className="lg-card lg-brain-kpi-card">
          <div className="lg-brain-kpi-label">
            <Sparkles size={14} />
            <span>{text(language, "离线自主决策（零 AI 消耗）", "Offline Autonomous Decisions")}</span>
          </div>
          <div className="lg-brain-kpi-val">{offlineTotal}</div>
          <div className="lg-brain-kpi-sub">
            {text(
              language,
              `脚本 DNA 扫描 ${data?.offline_metrics?.agent_dna_analyzed_total ?? 0} · 端侧降噪 ${data?.offline_metrics?.agent_benign_suppressed_total ?? 0} · 面板离线归档 ${data?.offline_metrics?.panel_offline_resolved_total ?? 0}`,
              `DNA ${data?.offline_metrics?.agent_dna_analyzed_total ?? 0} · Agent ${data?.offline_metrics?.agent_benign_suppressed_total ?? 0} · Panel ${data?.offline_metrics?.panel_offline_resolved_total ?? 0}`,
            )}
          </div>
        </div>

        <div className="lg-card lg-brain-kpi-card">
          <div className="lg-brain-kpi-label">
            <ArchiveRestore size={14} />
            <span>{text(language, "安全隔离区（无损可逆）", "Lossless Quarantine Vault")}</span>
          </div>
          <div className="lg-brain-kpi-val">
            {data?.counts?.active_quarantined ?? 0}
            <span className={`lg-badge ${(data?.counts?.active_quarantined ?? 0) > 0 ? "warn" : "pass"}`} style={{ fontSize: 11 }}>
              {(data?.counts?.active_quarantined ?? 0) > 0
                ? text(language, "支持一键还原", "Restorable")
                : text(language, "全网干净", "Clean")}
            </span>
          </div>
          <div className="lg-brain-kpi-sub">
            {text(
              language,
              "仅隔离 Web 目录与 /tmp 恶意脚本，永不删除文件、永不碰系统目录",
              "Web/tmp malicious scripts only; never deletes or touches OS dirs",
            )}
          </div>
        </div>
      </div>

      {/* Engine Policy Controls + Fleet Sync Strip */}
      <div className="lg-card">
        <div className="lg-card-body lg-brain-control-bar">
          <div className="lg-brain-control-left">
            <label
              className="lg-brain-switch-label"
              title={
                isAdmin
                  ? undefined
                  : text(language, "全局自动隔离开关仅限管理员修改", "Admin only")
              }
            >
              <input
                type="checkbox"
                checked={data?.auto_quarantine_enabled ?? true}
                disabled={!isAdmin || Boolean(busyMsg)}
                onChange={(e) =>
                  void handleToggleAutoQuarantine(
                    e.target.checked,
                    data?.auto_quarantine_threshold ?? 95,
                  )
                }
              />
              <span>
                <strong>{text(language, "离线杀毒隔离模式：", "Offline Auto-Quarantine:")}</strong>{" "}
                {text(
                  language,
                  "脱离大模型仍独立运行，命中高确定性恶意脚本时自动无损移入隔离区（0600 锁定 + SHA-256 校验，随时一键还原）",
                  "Independently quarantines high-confidence malware scripts offline (lossless, one-click restore)",
                )}
              </span>
            </label>
          </div>
          <div className="lg-brain-control-right">
            <select
              className="lg-select"
              style={{ width: "auto", minWidth: 138 }}
              disabled={!isAdmin || Boolean(busyMsg)}
              title={isAdmin ? undefined : text(language, "全局阈值仅限管理员修改", "Admin only")}
              value={data?.auto_quarantine_threshold ?? 95}
              onChange={(e) =>
                void handleToggleAutoQuarantine(
                  data?.auto_quarantine_enabled ?? true,
                  Number(e.target.value),
                )
              }
            >
              <option value={90}>{text(language, "隔离阈值 ≥ 90%", "Threshold ≥ 90%")}</option>
              <option value={95}>{text(language, "隔离阈值 ≥ 95% (推荐)", "Threshold ≥ 95% (Rec)")}</option>
              <option value={98}>{text(language, "隔离阈值 ≥ 98% (保守)", "Threshold ≥ 98% (Strict)")}</option>
            </select>
            {canOperate && (
              <button
                type="button"
                className="lg-btn sm primary"
                disabled={Boolean(busyMsg)}
                onClick={() => void handleOfflineSweep()}
              >
                <Sparkles size={13} />
                {text(language, "立即离线自检", "Run Offline Sweep")}
              </button>
            )}
            <button
              type="button"
              className="lg-btn sm"
              disabled={loading}
              onClick={() => void loadOverview()}
            >
              <RefreshCw size={13} className={loading ? "lg-spin" : undefined} />
              {text(language, "刷新", "Refresh")}
            </button>
          </div>
        </div>

        {/* Per-Node Sync Pill Strip */}
        {(data?.nodes_sync?.length ?? 0) > 0 && (
          <div className="lg-brain-sync-strip">
            {data!.nodes_sync.map((n) => (
              <div key={n.node_id} className={`lg-brain-node-pill${n.up_to_date ? " synced" : ""}`}>
                <span className={`lg-dot ${n.status === "online" ? "online" : "offline"}`} />
                <strong>{n.node_name}</strong>
                <span className="mono" style={{ fontSize: 11.5 }}>
                  v{n.agent_version}
                </span>
                <span className={`lg-badge ${n.up_to_date ? "pass" : "warn"}`} style={{ fontSize: 10.5 }}>
                  {n.pack_version > 0 ? `KB v${n.pack_version}` : text(language, "内置库", "Built-in")}
                </span>
                {(n.stats?.dna_analyzed_files ?? 0) > 0 && (
                  <span style={{ fontSize: 11, color: "var(--lg-muted)" }}>
                    DNA {n.stats?.dna_analyzed_files}
                  </span>
                )}
                {n.last_error && (
                  <span
                    className="lg-badge critical"
                    style={{ fontSize: 10.5 }}
                    title={n.last_error}
                  >
                    {text(language, "同步异常", "Sync Error")}
                  </span>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Quarantine Vault Section */}
      <div className="lg-card">
        <div className="lg-card-head">
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <ArchiveRestore size={16} style={{ color: "var(--lg-accent)" }} />
            <h3>{text(language, "全网安全隔离区（无损保险箱）", "Fleet Lossless Quarantine Vault")}</h3>
            <span className="lg-badge unknown">{visibleQuarantine.length}</span>
          </div>
          <small style={{ color: "var(--lg-muted)" }}>
            {text(
              language,
              "人工权责绝对优先：任意误隔离文件可一键原位无损恢复，并自动写入最高优先级信任锁定",
              "Human authority overrides engine: one-click lossless restore & SHA-256 trust lock",
            )}
          </small>
        </div>
        <div className="lg-card-body">
          {visibleQuarantine.length === 0 ? (
            <div className="lg-notice" style={{ fontSize: 13 }}>
              {text(
                language,
                "当前全网安全隔离区干净，尚无被隔离的可疑/恶意脚本。一旦本地 Script DNA 引擎在 Web 目录或 /tmp 捕获 ≥95% 确定性的 WebShell / 反弹 Shell / 挖矿脚本，将自动无损移入此处。",
                "Quarantine vault is clean across all active nodes.",
              )}
            </div>
          ) : (
            <div className="lg-stack" style={{ gap: 8 }}>
              {visibleQuarantine.map((item) => (
                <div key={`${item.node_id}-${item.id}`} className="lg-brain-quarantine-row">
                  <div style={{ display: "grid", gap: 4, minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      <span className="lg-badge info">{item.node_name}</span>
                      <span
                        className={`lg-badge ${
                          item.status === "quarantined"
                            ? "critical"
                            : item.status === "purged"
                              ? "unknown"
                              : "pass"
                        }`}
                      >
                        {item.status === "quarantined"
                          ? text(language, "已无损隔离", "Quarantined")
                          : item.status === "purged"
                            ? text(language, "已永久清除", "Purged")
                            : text(language, "已原位还原", "Restored")}
                      </span>
                      <span className="mono" style={{ fontSize: 12.5, fontWeight: 600, wordBreak: "break-all" }}>
                        {item.original_path}
                      </span>
                    </div>
                    <div style={{ fontSize: 12.5, color: "var(--lg-muted)" }}>
                      {item.reason} · {bytes(item.size_bytes)} · SHA-256{" "}
                      <span className="mono">{item.sha256.slice(0, 14)}…</span> ·{" "}
                      {formatTime(item.quarantined_at, language)}
                    </div>
                  </div>
                  {canOperate && item.status === "quarantined" && (
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", flexShrink: 0 }}>
                      <button
                        type="button"
                        className="lg-btn sm primary"
                        disabled={Boolean(busyMsg)}
                        onClick={() => void handleRestoreQuarantine(item, true)}
                      >
                        <ArchiveRestore size={13} />
                        {text(language, "无损还原并教引擎信任", "Restore & Trust SHA-256")}
                      </button>
                      <button
                        type="button"
                        className="lg-btn sm"
                        disabled={Boolean(busyMsg)}
                        onClick={() => void handleRestoreQuarantine(item, false)}
                      >
                        {text(language, "仅还原文件", "Restore Only")}
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Unified Knowledge & DNA Rules Hub */}
      <div className="lg-card">
        <div className="lg-card-head" style={{ flexWrap: "wrap", gap: 8 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <ShieldCheck size={16} style={{ color: "var(--lg-accent)" }} />
            <h3>{text(language, "自学习特征与知识库", "Self-Evolving Knowledge & DNA Signatures")}</h3>
            <span className="lg-badge unknown">{filteredRules.length}</span>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <div style={{ position: "relative" }}>
              <Search
                size={13}
                style={{
                  position: "absolute",
                  left: 9,
                  top: "50%",
                  transform: "translateY(-50%)",
                  color: "var(--lg-muted)",
                }}
              />
              <input
                className="lg-input"
                style={{ paddingLeft: 28, minWidth: 190, height: 30, fontSize: 12.5 }}
                value={searchText}
                onChange={(e) => setSearchText(e.target.value)}
                placeholder={text(language, "搜索特征 / 路径 / 哈希...", "Search rules, paths, SHA-256...")}
              />
            </div>
            {canOperate && (
              <button
                type="button"
                className="lg-btn sm primary"
                disabled={!canCreateInCurrentScope}
                title={
                  canCreateInCurrentScope
                    ? undefined
                    : text(language, "请先在右上角选择您有权限管理的服务器节点", "Select an authorized server first")
                }
                onClick={() => setShowAddRule((v) => !v)}
              >
                <Plus size={13} />
                {text(language, "新增人工锁定规则", "Add Locked Rule")}
              </button>
            )}
          </div>
        </div>

        <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
          <div className="lg-ai-chip-grid">
            {(
              [
                ["all", text(language, `全部 (${data?.counts?.total ?? 0})`, `All (${data?.counts?.total ?? 0})`)],
                ["human_locked", text(language, `人工锁定 (${data?.counts?.human_locked ?? 0})`, `Human Lock (${data?.counts?.human_locked ?? 0})`)],
                ["builtin", text(language, `官方内置 (${data?.counts?.builtin ?? 0})`, `Built-in (${data?.counts?.builtin ?? 0})`)],
                ["ai_distilled", text(language, `AI 蒸馏 (${data?.counts?.ai_distilled ?? 0})`, `AI Distilled (${data?.counts?.ai_distilled ?? 0})`)],
                ["remote_feed", text(language, `远程订阅 (${data?.counts?.remote_feed ?? 0})`, `Remote Feed (${data?.counts?.remote_feed ?? 0})`)],
              ] as Array<[SourceFilter, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className={`lg-ai-preset-chip${sourceFilter === key ? " active" : ""}`}
                onClick={() => setSourceFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>

          {showAddRule && canOperate && (
            <form onSubmit={handleCreateRule} className="lg-brain-inline-form">
              <div className="lg-brain-form-grid">
                <label>
                  <span>{text(language, "规则名称 *", "Title *")}</span>
                  <input
                    className="lg-input"
                    required
                    value={ruleTitle}
                    onChange={(e) => setRuleTitle(e.target.value)}
                    placeholder={text(language, "例如：信任内部导航站自定义 PHP 脚本", "e.g., Trust internal PHP script")}
                  />
                </label>
                <label>
                  <span>{text(language, "判定结论", "Verdict")}</span>
                  <select
                    className="lg-select"
                    value={ruleVerdict}
                    onChange={(e) => {
                      const v = e.target.value as "benign" | "malicious";
                      setRuleVerdict(v);
                      setRuleAction(v === "benign" ? "suppress_noise" : "auto_quarantine");
                    }}
                  >
                    <option value="benign">{text(language, "可信误报（永久放行降噪）", "Benign (Suppress Noise)")}</option>
                    <option value="malicious">{text(language, "确认恶意（全网特征拦截）", "Malicious (Block / Quarantine)")}</option>
                  </select>
                </label>
                {ruleVerdict === "malicious" && (
                  <label>
                    <span>{text(language, "命中动作", "Action")}</span>
                    <select
                      className="lg-select"
                      value={ruleAction}
                      onChange={(e) => setRuleAction(e.target.value as "auto_quarantine" | "escalate_alert")}
                    >
                      <option value="auto_quarantine">{text(language, "自动无损隔离（非系统目录）", "Auto-Quarantine (Lossless)")}</option>
                      <option value="escalate_alert">{text(language, "仅升级高危告警", "Escalate Alert Only")}</option>
                    </select>
                  </label>
                )}
                <label>
                  <span>{text(language, "关联告警规则 ID（可选）", "Alert Rule ID (Optional)")}</span>
                  <input
                    className="lg-input mono"
                    value={ruleIdMatch}
                    onChange={(e) => setRuleIdMatch(e.target.value)}
                    placeholder="WEB-001 / PERSIST-001 / SERVICE-002"
                  />
                </label>
                <label>
                  <span>{text(language, "文件路径或通配符（可选）", "Path / Glob (Optional)")}</span>
                  <input
                    className="lg-input mono"
                    value={rulePathGlob}
                    onChange={(e) => setRulePathGlob(e.target.value)}
                    placeholder="/home/wwwroot/site/api.php"
                  />
                </label>
                <label>
                  <span>{text(language, "精确文件 SHA-256（可选）", "Exact File SHA-256 (Optional)")}</span>
                  <input
                    className="lg-input mono"
                    value={ruleSha256}
                    onChange={(e) => setRuleSha256(e.target.value)}
                    placeholder={text(language, "64 位十六进制哈希", "64-char hex SHA-256")}
                  />
                </label>
                <label>
                  <span>{text(language, "对象关键词（可选）", "Subject Contains (Optional)")}</span>
                  <input
                    className="lg-input mono"
                    value={ruleSubject}
                    onChange={(e) => setRuleSubject(e.target.value)}
                    placeholder="port:10055 / my-service.service"
                  />
                </label>
                <label>
                  <span>{text(language, "脚本内容必须包含的特征词（逗号分隔，可选）", "Required Script Tokens (comma-sep)")}</span>
                  <input
                    className="lg-input mono"
                    value={ruleTokens}
                    onChange={(e) => setRuleTokens(e.target.value)}
                    placeholder="eval($_POST, base64_decode"
                  />
                </label>
              </div>
              <label style={{ display: "grid", gap: 4, fontSize: 12 }}>
                <span>{text(language, "大白话说明", "Plain Explanation")}</span>
                <input
                  className="lg-input"
                  value={ruleExplain}
                  onChange={(e) => setRuleExplain(e.target.value)}
                  placeholder={text(language, "简述为何信任或拦截该特征，便于日后审计", "Why this rule is trusted or blocked")}
                />
              </label>
              <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                <button type="button" className="lg-btn sm" onClick={() => setShowAddRule(false)}>
                  {text(language, "取消", "Cancel")}
                </button>
                <button type="submit" className="lg-btn sm primary" disabled={Boolean(busyMsg) || !canCreateInCurrentScope}>
                  <Lock size={13} />
                  {selectedNodeId
                    ? text(language, "保存并下发当前节点（P100 锁定）", "Save for Selected Node (P100)")
                    : text(language, "保存并下发全网（P100 锁定）", "Save & Push Fleet-Wide (P100)")}
                </button>
              </div>
            </form>
          )}

          <div className="lg-brain-rules-list">
            {filteredRules.map((rule) => {
              const srcMeta = sourceBadgeMeta(rule.source, language);
              const vMeta = verdictMeta(rule.verdict, rule.action, language);
              const specBits: string[] = [];
              if (rule.match_spec.rule_id) specBits.push(`rule:${rule.match_spec.rule_id}`);
              if (rule.match_spec.sha256) specBits.push(`sha256:${rule.match_spec.sha256.slice(0, 12)}…`);
              if (rule.match_spec.simhash) specBits.push(`simhash:${rule.match_spec.simhash}`);
              if (rule.match_spec.path_glob) specBits.push(`path:${rule.match_spec.path_glob}`);
              if (rule.match_spec.subject_contains) specBits.push(`subject:${rule.match_spec.subject_contains}`);
              if (rule.match_spec.content_tokens_all?.length) {
                specBits.push(`ALL[${rule.match_spec.content_tokens_all.slice(0, 3).join(", ")}]`);
              }
              if (rule.match_spec.content_tokens_any?.length) {
                specBits.push(`ANY[${rule.match_spec.content_tokens_any.slice(0, 3).join(", ")}]`);
              }
              return (
                <div key={rule.id} className={`lg-brain-rule-row${rule.enabled ? "" : " disabled"}`}>
                  <div style={{ display: "grid", gap: 4, minWidth: 0, flex: 1 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      {rule.override_lock && <Lock size={13} style={{ color: "var(--lg-ok, #16a34a)" }} />}
                      <span className={`lg-badge ${srcMeta.cls}`} style={{ fontSize: 11 }}>{srcMeta.label}</span>
                      <span className={`lg-badge ${vMeta.cls}`} style={{ fontSize: 11 }}>{vMeta.label}</span>
                      <strong style={{ fontSize: 13.5 }}>{rule.title}</strong>
                      <span className="mono" style={{ fontSize: 11, color: "var(--lg-muted)" }}>
                        {rule.confidence}% · {text(language, `命中 ${rule.hit_count}`, `Hits ${rule.hit_count}`)}
                      </span>
                    </div>
                    {rule.explanation_zh && (
                      <div style={{ fontSize: 12.5, color: "var(--lg-muted)", lineHeight: 1.5 }}>
                        {rule.explanation_zh}
                      </div>
                    )}
                    {specBits.length > 0 && (
                      <div className="mono" style={{ fontSize: 11.5, color: "var(--lg-muted)", wordBreak: "break-all" }}>
                        {specBits.join("  |  ")}
                      </div>
                    )}
                  </div>
                  {canOperate && (canManageGlobalRules || Boolean(rule.scope_node_id)) && (
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                      <button
                        type="button"
                        className={`lg-btn sm${rule.enabled ? "" : " primary"}`}
                        onClick={() => void handleToggleRule(rule)}
                      >
                        {rule.enabled ? text(language, "停用", "Disable") : text(language, "启用", "Enable")}
                      </button>
                      {rule.source !== "builtin" && (
                        <button
                          type="button"
                          className="lg-bot-icon-btn"
                          title={text(language, "删除规则", "Delete rule")}
                          onClick={() => void handleDeleteRule(rule)}
                        >
                          <Trash2 size={13} />
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
            {filteredRules.length === 0 && (
              <div className="lg-notice" style={{ fontSize: 13 }}>
                {text(language, "当前筛选条件下没有匹配的特征规则。", "No knowledge rules match the current filter.")}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Bottom Split: Remote Signed Feeds + Human Correction Audit Trail */}
      <div className="lg-ai-wide-split-equal">
        <div className="lg-card">
          <div className="lg-card-head">
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Globe size={15} style={{ color: "var(--lg-accent)" }} />
              <h3>{text(language, "远程签名特征库订阅", "Remote Signed Knowledge Feeds")}</h3>
            </div>
            {isAdmin && (
              <button
                type="button"
                className="lg-btn sm"
                onClick={() => setShowAddFeed((v) => !v)}
              >
                <Plus size={13} />
                {text(language, "添加订阅源", "Add Feed")}
              </button>
            )}
          </div>
          <div className="lg-card-body" style={{ display: "grid", gap: 10 }}>
            {showAddFeed && isAdmin && (
              <form onSubmit={handleCreateFeed} className="lg-brain-inline-form">
                <label style={{ display: "grid", gap: 4, fontSize: 12 }}>
                  <span>{text(language, "订阅源名称 *", "Feed Name *")}</span>
                  <input
                    className="lg-input"
                    required
                    value={feedName}
                    onChange={(e) => setFeedName(e.target.value)}
                    placeholder={text(language, "例如：官方 WebShell 特征包 / 企业内网规则库", "e.g., Official Signature Pack")}
                  />
                </label>
                <label style={{ display: "grid", gap: 4, fontSize: 12 }}>
                  <span>{text(language, "HTTPS 特征包 URL *", "HTTPS Pack URL *")}</span>
                  <input
                    className="lg-input mono"
                    required
                    value={feedUrl}
                    onChange={(e) => setFeedUrl(e.target.value)}
                    placeholder="https://example.com/liteguard/knowledge-pack.json"
                  />
                </label>
                <label style={{ display: "grid", gap: 4, fontSize: 12 }}>
                  <span>{text(language, "发布方 Ed25519 公钥（64 位十六进制，填写后强制验签）", "Publisher Ed25519 Public Key (64 hex, optional)")}</span>
                  <input
                    className="lg-input mono"
                    value={feedPubKey}
                    onChange={(e) => setFeedPubKey(e.target.value)}
                    placeholder={text(language, "留空则按防投毒护栏校验导入；填写后拒绝任何未验签载荷", "Optional 64-char hex Ed25519 public key")}
                  />
                </label>
                <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={feedAllowPrivate}
                    onChange={(e) => setFeedAllowPrivate(e.target.checked)}
                  />
                  <span>{text(language, "允许从内网地址拉取（仍硬禁止云元数据 SSRF）", "Allow private LAN URL (cloud metadata still blocked)")}</span>
                </label>
                <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                  <button type="button" className="lg-btn sm" onClick={() => setShowAddFeed(false)}>
                    {text(language, "取消", "Cancel")}
                  </button>
                  <button type="submit" className="lg-btn sm primary" disabled={Boolean(busyMsg)}>
                    {text(language, "保存订阅源", "Save Feed")}
                  </button>
                </div>
              </form>
            )}

            {(data?.feeds?.length ?? 0) === 0 ? (
              <div className="lg-notice" style={{ fontSize: 12.5 }}>
                {text(
                  language,
                  "尚未配置远程特征库订阅。当前已内置官方 WebShell/反弹 Shell/挖矿特征包，后续您可随时添加官方或自建 HTTPS 签名特征包 URL 实现独立热更新。",
                  "No remote signed feeds configured yet. Official built-in pack is active.",
                )}
              </div>
            ) : (
              <div className="lg-stack" style={{ gap: 8 }}>
                {data!.feeds.map((f) => (
                  <div key={f.id} className="lg-brain-feed-row">
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <strong style={{ fontSize: 13 }}>{f.name}</strong>
                        <span className={`lg-badge ${f.last_status === "ok" ? "pass" : f.last_status === "error" ? "critical" : "unknown"}`}>
                          {f.last_status === "ok"
                            ? text(language, `已同步 (${f.rules_imported} 条)`, `Synced (${f.rules_imported})`)
                            : f.last_status === "error"
                              ? text(language, "同步失败", "Error")
                              : text(language, "未同步", "Pending")}
                        </span>
                        {f.public_key_hex && (
                          <span className="lg-badge info" style={{ fontSize: 10.5 }}>Ed25519</span>
                        )}
                      </div>
                      <div className="mono" style={{ fontSize: 11.5, color: "var(--lg-muted)", wordBreak: "break-all" }}>
                        {f.url}
                      </div>
                      {f.last_error && (
                        <div style={{ fontSize: 11.5, color: "var(--lg-danger)" }}>{f.last_error}</div>
                      )}
                    </div>
                    {isAdmin && (
                      <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                        <button
                          type="button"
                          className="lg-btn sm"
                          disabled={Boolean(busyMsg)}
                          onClick={() => void handleSyncFeed(f.id, f.name)}
                        >
                          <RefreshCw size={12} />
                          {text(language, "同步", "Sync")}
                        </button>
                        <button
                          type="button"
                          className="lg-bot-icon-btn"
                          onClick={() => void handleDeleteFeed(f.id, f.name)}
                          aria-label="delete feed"
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="lg-card">
          <div className="lg-card-head">
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Lock size={15} style={{ color: "var(--lg-ok, #16a34a)" }} />
              <h3>{text(language, "人工纠偏与权威覆盖记录", "Human Correction & Override Audit")}</h3>
            </div>
            <span className="lg-badge unknown">{visibleCorrections.length}</span>
          </div>
          <div className="lg-card-body">
            {visibleCorrections.length === 0 ? (
              <div className="lg-notice" style={{ fontSize: 12.5 }}>
                {text(
                  language,
                  "暂无人工纠偏记录。在任意「安全事件详情」或「隔离区」点击「纠偏并教引擎记住」，系统会立刻写入最高优先级（P100）锁定规则并覆盖冲突的 AI/自动判定。",
                  "No human corrections yet. Correct any event to override and train the engine.",
                )}
              </div>
            ) : (
              <div className="lg-stack" style={{ gap: 8 }}>
                {visibleCorrections.map((c) => (
                  <div key={c.id} className="lg-brain-feed-row">
                    <div style={{ display: "grid", gap: 3, minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span className={`lg-badge ${c.human_verdict === "benign" ? "pass" : "critical"}`}>
                          {c.human_verdict === "benign"
                            ? text(language, "人工纠偏为误报", "Corrected: Benign")
                            : text(language, "人工确认为恶意", "Corrected: Malicious")}
                        </span>
                        <span className="mono" style={{ fontSize: 12 }}>
                          {c.rule_id || "-"} · {c.subject || c.event_id}
                        </span>
                      </div>
                      <div style={{ fontSize: 12, color: "var(--lg-muted)" }}>
                        {c.note}
                        {c.superseded_rule_ids?.length > 0 && (
                          <span>
                            {" "}· {text(language, `已自动停用冲突规则 ${c.superseded_rule_ids.length} 条`, `Superseded ${c.superseded_rule_ids.length} rules`)}
                          </span>
                        )}
                      </div>
                      <div style={{ fontSize: 11.5, color: "var(--lg-muted)" }}>
                        {c.actor} · {formatTime(c.created_at, language)}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
