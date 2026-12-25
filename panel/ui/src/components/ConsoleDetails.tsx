"use client";

import {
  Activity,
  ArchiveRestore,
  ArrowLeft,
  ArrowUpCircle,
  Bot,
  Check,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Database,
  HardDrive,
  Info,
  Lock,
  MemoryStick,
  Network,
  PowerOff,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { Fragment, useCallback, useEffect, useState } from "react";
import { useAgentUpgradeDispatcher } from "@/components/AgentDistributionCard";
import {
  CheckStatusBadge,
  EventStatusBadge,
  NodeStatusBadge,
  SeverityBadge,
  StatePanel,
  categoryLabel,
  copyTextToClipboard,
  eventStatusLabel,
  text,
} from "@/components/ConsoleCommon";
import { NodeProcessesPanel } from "@/components/NodeProcessesPanel";
import { LiveNetworkPanel, RecommendedActionsCard } from "@/components/SecurityActions";
import { SshFirewallControlPanel } from "@/components/SshFirewallControlPanel";
import {
  PanelApiError,
  analyzeEventAiV2,
  createCommandV2,
  decommissionNodeV2,
  deleteNodeV2,
  fetchAiAnalysesV2,
  fetchEventDetailV2,
  fetchNodeDetailV2,
  fetchNodeProcessesV2,
  humanCorrectKnowledgeV2,
  reauthSession,
  refreshNodeProcessesV2,
  requestZeroGateApprovalV2,
  restoreQuarantineFileV2,
  revokeNodeV2,
  rotateNodeKeyV2,
  submitEventReviewV2,
  updateNodeMetaV2,
  waitZeroGateApprovalV2,
} from "@/lib/api";
import { bytes, formatTime, number } from "@/lib/format";
import {
  localizeConfidence,
  localizeDisclaimer,
  localizeEventSubject,
  localizeEvidenceKey,
  localizeEvidenceValue,
  localizeRuleTitle,
  localizeSecurityAdvice,
  localizeTargetType,
  translate,
} from "@/lib/i18n";
import { getPlainRuleQuickSummary } from "@/lib/securityAdviceZh";
import type {
  AuthUser,
  Language,
  V2AiAnalysis,
  V2EventDetail,
  V2EventState,
  V2NodeDetail,
  V2NodeGroup,
  V2NodeProcessesResponse,
  V2RotatedKeyResult,
} from "@/types";

function formatEvidenceItem(item: unknown, language: Language): { label: string; value: string } {
  if (typeof item === "string") {
    return {
      label: text(language, "证据", "Evidence"),
      value: localizeSecurityAdvice(item, language),
    };
  }
  if (item && typeof item === "object") {
    const rec = item as Record<string, unknown>;
    if ("key" in rec && "value" in rec) {
      const k = String(rec.key ?? "");
      const v = String(rec.value ?? "");
      return {
        label: localizeEvidenceKey(k, language),
        value: localizeEvidenceValue(k, v, language),
      };
    }
    if ("summary" in rec || "title" in rec) {
      const ruleId = String(rec.rule_id || "");
      const rawTitle = String(rec.title || rec.summary || "");
      const localized = rawTitle
        ? localizeRuleTitle(ruleId, localizeEventSubject(rawTitle, language), language)
        : JSON.stringify(rec);
      const subj = rec.subject ? ` · ${localizeEventSubject(String(rec.subject), language)}` : "";
      return {
        label: String(ruleId || rec.kind || text(language, "关联节点事件", "Timeline Event")),
        value: `${localized}${subj}`,
      };
    }
    return { label: text(language, "结构化细节", "Detail"), value: JSON.stringify(rec) };
  }
  return { label: text(language, "证据", "Evidence"), value: String(item ?? "") };
}

export function EventDetailDrawer({
  target,
  language,
  canReview,
  currentUser,
  onClose,
  onReviewed,
}: {
  target: { id: string; target_type: string } | null;
  language: Language;
  canReview: boolean;
  currentUser?: AuthUser | null;
  onClose: () => void;
  onReviewed: () => void | Promise<void>;
}) {
  const [detail, setDetail] = useState<V2EventDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [nextState, setNextState] = useState<V2EventState>("investigating");
  const [reason, setReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState("");
  const [actionError, setActionError] = useState("");
  const [restoreDispatched, setRestoreDispatched] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState("");
  const [aiResult, setAiResult] = useState<V2AiAnalysis | null>(null);

  const load = useCallback(async () => {
    if (!target) return;
    setLoading(true);
    setError("");
    setAiError("");
    try {
      const [data, prevAi] = await Promise.all([
        fetchEventDetailV2(target.id, target.target_type),
        fetchAiAnalysesV2({ scope: "event", target_id: target.id, limit: 1 }).catch(() => ({ items: [] as V2AiAnalysis[] })),
      ]);
      setDetail(data);
      setAiResult(prevAi.items?.[0] ?? null);
      const curr = (data.status || "needs_review") as V2EventState;
      setNextState(curr === "needs_review" ? "investigating" : curr);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [target]);

  useEffect(() => {
    if (target) {
      setSaveMessage("");
      setActionError("");
      setRestoreDispatched(false);
      setReason("");
      setAiResult(null);
      setAiError("");
      void load();
    } else {
      setDetail(null);
    }
  }, [target, load]);

  if (!target) return null;

  async function runAiExplain() {
    if (!target) return;
    setAiLoading(true);
    setAiError("");
    try {
      const res = await analyzeEventAiV2({
        target_id: target.id,
        target_type: detail?.target_type || target.target_type,
      });
      setAiResult(res.analysis);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : String(err));
    } finally {
      setAiLoading(false);
    }
  }

  async function submitReview(event: React.FormEvent) {
    event.preventDefault();
    if (!target || !canReview) return;
    setSaving(true);
    setSaveMessage("");
    setActionError("");
    setError("");
    try {
      await submitEventReviewV2(target.id, {
        target_type: detail?.target_type || target.target_type,
        state: nextState,
        reason,
      });
      setReason("");
      setSaveMessage(translate(language, "saved"));
      await load();
      await onReviewed();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  const evidenceList = Array.isArray(detail?.evidence) ? detail.evidence : [];
  const findEvidenceValue = (key: string): string => {
    for (const item of evidenceList) {
      if (item && typeof item === "object" && "key" in item && "value" in item) {
        const rec = item as { key?: unknown; value?: unknown };
        if (String(rec.key || "") === key) return String(rec.value || "");
      }
    }
    return "";
  };
  const killchainStages = findEvidenceValue("killchain_stages");
  const correlatedRules = findEvidenceValue("correlated_rules");
  const associatedIps = findEvidenceValue("associated_ips");
  const localBrainVerdict = findEvidenceValue("local_brain_verdict");
  const localBrainConfidence = findEvidenceValue("local_brain_confidence");
  const localBrainRuleId = findEvidenceValue("local_brain_rule_id");
  const localBrainReason = findEvidenceValue("local_brain_reason");
  const localBrainAction = findEvidenceValue("local_brain_action");
  const dnaSha256 = findEvidenceValue("script_dna_sha256") || findEvidenceValue("quarantine_sha256");
  const dnaSimhash = findEvidenceValue("script_dna_simhash");
  const dnaScore = findEvidenceValue("script_dna_score");
  const dnaEntropy = findEvidenceValue("script_dna_entropy");
  const quarantineEntryId = findEvidenceValue("quarantine_entry_id");
  const quarantineOrigPath = findEvidenceValue("quarantine_original_path");
  const hasLocalBrainInfo = Boolean(
    localBrainVerdict || dnaSha256 || dnaSimhash || quarantineEntryId,
  );
  const isKillChain = detail?.rule_id === "CHAIN-001" || Boolean(killchainStages);
  const quickSummary = detail ? getPlainRuleQuickSummary(detail.rule_id, language) : null;

  const isAllNodesActor = currentUser?.role === "admin" || Boolean(currentUser?.all_nodes);

  async function submitHumanCorrection(verdict: "benign" | "malicious") {
    if (!target || !detail || !canReview) return;
    setSaving(true);
    setSaveMessage("");
    setActionError("");
    setError("");
    try {
      // Malicious confirmation from an admin/all-nodes operator locks fleet-wide; benign defaults to current node.
      const wantFleetWide = verdict === "malicious" && isAllNodesActor;
      const res = await humanCorrectKnowledgeV2({
        event_id: target.id,
        target_type: detail.target_type || target.target_type,
        node_id: detail.node_id,
        rule_id: detail.rule_id,
        subject: detail.subject,
        sha256: dnaSha256 || undefined,
        simhash: dnaSimhash || undefined,
        verdict,
        scope_all_nodes: wantFleetWide,
        note: reason.trim() || undefined,
        restore_quarantine_entry_id: verdict === "benign" && quarantineEntryId ? quarantineEntryId : undefined,
      });
      setReason("");
      if (res.restore_command) setRestoreDispatched(true);
      const scopeLabel = res.scope_all_nodes
        ? text(language, "全网节点", "all fleet nodes")
        : text(language, `节点 ${detail.node_name}`, `node ${detail.node_name}`);
      const msg = res.created_kb_rule_id
        ? text(
            language,
            `已人工纠偏并写入最高优先级规则 ${res.created_kb_rule_id}（知识库 v${res.pack_version}），将同步至${scopeLabel}${res.restore_command ? "，并已下发隔离文件无损还原" : ""}。`,
            `Human correction locked (${res.created_kb_rule_id}, KB v${res.pack_version}) for ${scopeLabel}.`,
          )
        : res.rule_skipped_reason || text(language, "已记录人工纠偏结论。", "Correction saved.");
      setSaveMessage(msg);
      if (res.restore_error) {
        setActionError(
          text(
            language,
            `信任规则已生效，但自动下发还原指令失败：${res.restore_error}`,
            `Trust rule saved, but automatic file restore dispatch failed: ${res.restore_error}`,
          ),
        );
      }
      await load();
      await onReviewed();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  async function handleQuickRestoreQuarantine() {
    if (!detail || !quarantineEntryId || !canReview) return;
    setSaving(true);
    setSaveMessage("");
    setActionError("");
    setError("");
    try {
      const res = await restoreQuarantineFileV2({
        node_id: detail.node_id,
        entry_id: quarantineEntryId,
        sha256: dnaSha256 || undefined,
        original_path: quarantineOrigPath || detail.subject,
        trust_as_benign: true,
        overwrite: false,
      });
      setRestoreDispatched(true);
      setSaveMessage(
        text(
          language,
          `已向节点下发无损还原指令，并写入最高优先级 SHA-256 信任锁定（${res.trusted_rule_id || "已锁定"}）。`,
          "Lossless restore dispatched and SHA-256 trust locked.",
        ),
      );
      await load();
      await onReviewed();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="lg-drawer-backdrop" onClick={onClose}>
      <aside className="lg-drawer" onClick={(e) => e.stopPropagation()}>
        <header className="lg-drawer-head">
          <div>
            <small className="mono">
              {localizeTargetType(target.target_type, language)} · {target.id}
            </small>
            <h2 style={{ margin: "4px 0 0", fontSize: 16 }}>
              {detail ? localizeRuleTitle(detail.rule_id, detail.title, language) : translate(language, "details")}
            </h2>
          </div>
          <button className="lg-btn sm" type="button" onClick={onClose} aria-label={translate(language, "close")}>
            <X size={16} />
          </button>
        </header>

        <div className="lg-drawer-body">
          <StatePanel loading={loading} error={error} language={language} />

          {detail && (
            <>
              <div className="lg-notice warn">
                <Info size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
                {localizeDisclaimer(detail.disclaimer, language)}
              </div>

              <div className="lg-card">
                <div className="lg-card-body">
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                    <SeverityBadge severity={detail.severity} language={language} />
                    <EventStatusBadge status={detail.status} language={language} />
                    <span className="lg-badge unknown">{categoryLabel(detail.category, language)}</span>
                    <span className="mono" style={{ fontSize: 12 }}>
                      {detail.rule_id} (v{detail.rule_version})
                    </span>
                  </div>
                  <div style={{ display: "grid", gap: 6, fontSize: 13 }}>
                    <div>
                      <strong>{text(language, "所属节点：", "Node: ")}</strong>
                      <span className="mono">{detail.node_name}</span>
                    </div>
                    <div>
                      <strong>{text(language, "发生时间：", "Observed: ")}</strong>
                      <span className="mono">{formatTime(detail.timestamp, language)}</span>
                    </div>
                    <div>
                      <strong>{text(language, "置信度：", "Confidence: ")}</strong>
                      <span className="mono">{localizeConfidence(detail.confidence, language)}</span>
                    </div>
                    <div>
                      <strong>{text(language, "触发对象 / 原因：", "Subject: ")}</strong>
                      <span className="mono">{localizeEventSubject(String(detail.subject || "-"), language)}</span>
                    </div>
                  </div>
                </div>
              </div>

              {hasLocalBrainInfo && (
                <div className="lg-card" style={{ borderColor: quarantineEntryId ? "var(--lg-danger, #dc2626)" : "var(--lg-accent, #2563eb)" }}>
                  <div className="lg-card-head">
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <Cpu size={15} style={{ color: "var(--lg-accent)" }} />
                      <h3>{text(language, "本地自学习引擎与脚本 DNA", "Local Engine & Script DNA")}</h3>
                    </div>
                    {localBrainVerdict && (
                      <span className={`lg-badge ${localBrainVerdict === "malicious" ? "critical" : localBrainVerdict === "benign" ? "pass" : "warn"}`}>
                        {localBrainVerdict === "malicious"
                          ? text(language, `恶意 (${localBrainConfidence || dnaScore || "-"}%)`, `Malicious`)
                          : localBrainVerdict === "benign"
                            ? text(language, `可信 (${localBrainConfidence || "-"}%)`, `Benign`)
                            : text(language, `可疑 (${localBrainConfidence || dnaScore || "-"}%)`, `Suspicious`)}
                      </span>
                    )}
                  </div>
                  <div className="lg-card-body" style={{ display: "grid", gap: 6, fontSize: 12.5 }}>
                    {localBrainReason && <div>{localBrainReason}</div>}
                    <div className="mono" style={{ fontSize: 11.5, color: "var(--lg-muted)", display: "flex", gap: 10, flexWrap: "wrap" }}>
                      {localBrainRuleId && <span>{text(language, "规则", "Rule")}: {localBrainRuleId}</span>}
                      {localBrainAction && <span>{text(language, "动作", "Action")}: {localBrainAction}</span>}
                      {dnaScore && <span>{text(language, "DNA 风险分", "DNA Score")}: {dnaScore}/100</span>}
                      {dnaEntropy && <span>{text(language, "熵值", "Entropy")}: {dnaEntropy}</span>}
                      {dnaSimhash && <span>SimHash: {dnaSimhash}</span>}
                    </div>
                    {dnaSha256 && (
                      <div className="mono" style={{ fontSize: 11.5, color: "var(--lg-muted)", wordBreak: "break-all" }}>
                        SHA-256: {dnaSha256}
                      </div>
                    )}
                    {quarantineEntryId && canReview && (
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", marginTop: 4 }}>
                        <span className={`lg-badge ${restoreDispatched ? "pass" : "critical"}`}>
                          {restoreDispatched
                            ? text(language, `已下发还原 · ${quarantineEntryId}`, `Restore Sent · ${quarantineEntryId}`)
                            : text(language, `已无损隔离 · ${quarantineEntryId}`, `Quarantined · ${quarantineEntryId}`)}
                        </span>
                        <button
                          type="button"
                          className="lg-btn sm primary"
                          disabled={saving || restoreDispatched}
                          onClick={() => void handleQuickRestoreQuarantine()}
                        >
                          <ArchiveRestore size={13} />
                          {restoreDispatched
                            ? text(language, "已下发还原", "Restore Dispatched")
                            : text(language, "一键无损还原并教引擎信任", "Restore & Trust File")}
                        </button>
                      </div>
                    )}
                    {actionError && <div className="lg-notice danger" style={{ marginTop: 4 }}>{actionError}</div>}
                  </div>
                </div>
              )}

              {quickSummary && (
                <div className="lg-card" style={{ borderColor: "var(--lg-accent, #2563eb)" }}>
                  <div className="lg-card-head">
                    <h3>{text(language, "事件摘要", "Event Summary")}</h3>
                  </div>
                  <div className="lg-card-body" style={{ display: "grid", gap: 4, fontSize: 13, lineHeight: 1.55 }}>
                    <div><strong>原因：</strong>{quickSummary.what}</div>
                    <div><strong>建议：</strong>{quickSummary.nextStep}</div>
                  </div>
                </div>
              )}

              {isKillChain && (
                <div className="lg-card" style={{ borderColor: "var(--lg-danger, #dc2626)" }}>
                  <div className="lg-card-head">
                    <h3 style={{ color: "var(--lg-danger, #dc2626)" }}>
                      {text(language, "多阶段主机入侵攻击链 (CHAIN-001)", "Host Multi-Stage Attack Kill-Chain (CHAIN-001)")}
                    </h3>
                  </div>
                  <div className="lg-card-body" style={{ display: "grid", gap: 8, fontSize: 13 }}>
                    {killchainStages && (
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                        <strong>{text(language, "攻击阶段链：", "Attack Stages: ")}</strong>
                        {killchainStages
                          .split(/\s*->\s*|,/)
                          .map((s) => s.trim())
                          .filter(Boolean)
                          .map((stage, idx, arr) => (
                            <span key={`${stage}-${idx}`} style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                              <span className="lg-badge critical">
                                {localizeEvidenceValue("timeline_chain", stage, language)}
                              </span>
                              {idx < arr.length - 1 && <span>→</span>}
                            </span>
                          ))}
                      </div>
                    )}
                    {correlatedRules && (
                      <div>
                        <strong>{text(language, "关联触发规则：", "Correlated Rules: ")}</strong>
                        <span className="mono">{correlatedRules}</span>
                      </div>
                    )}
                    {associatedIps && (
                      <div>
                        <strong>{text(language, "关联风险 IP：", "Associated IPs: ")}</strong>
                        <span className="mono">{associatedIps}</span>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {detail.intel_hits && detail.intel_hits.length > 0 && (
                <div className="lg-card">
                  <div className="lg-card-head">
                    <h3><Database size={15} style={{ verticalAlign: "middle", marginRight: 6 }} />{text(language, "CrowdSec / 威胁情报匹配结果", "CrowdSec & Threat Intel Matches")}</h3>
                  </div>
                  <div className="lg-card-body" style={{ display: "grid", gap: 8 }}>
                    {detail.intel_hits.map((hit, idx) => (
                      <div className="lg-notice danger" key={idx} style={{ fontSize: 12.5 }}>
                        <strong>{hit.feed_name}</strong> · {hit.reason} ({hit.scenario || hit.provider_kind})
                        {hit.network_cidr ? ` [${hit.network_cidr}]` : ""}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="lg-card">
                <div className="lg-card-head">
                  <h3><Bot size={15} style={{ verticalAlign: "middle", marginRight: 6 }} />{text(language, "智能诊断（支持离线）", "Smart Diagnosis (Offline Ready)")}</h3>
                  {canReview && (
                    <button
                      type="button"
                      className="lg-btn sm primary"
                      disabled={aiLoading}
                      onClick={() => void runAiExplain()}
                    >
                      <Sparkles size={13} />
                      {aiLoading
                        ? text(language, "分析中…", "Analyzing…")
                        : aiResult
                          ? text(language, "重新诊断", "Re-analyze")
                          : text(language, "生成诊断建议", "Analyze Event")}
                    </button>
                  )}
                </div>
                <div className="lg-card-body" style={{ display: "grid", gap: 8 }}>
                  {aiError && <div className="lg-notice danger">{aiError}</div>}
                  {aiResult ? (
                    <div style={{ display: "grid", gap: 8, fontSize: 13 }}>
                      <div className="lg-notice">
                        <strong>{aiResult.title}</strong>
                        <div style={{ marginTop: 4, whiteSpace: "pre-wrap", lineHeight: 1.6 }}>{aiResult.summary_plain}</div>
                      </div>
                      {aiResult.recommendations?.length > 0 && (
                        <div>
                          <strong>{text(language, "处理建议：", "Recommendations:")}</strong>
                          <ul style={{ margin: "4px 0 0 18px" }}>
                            {aiResult.recommendations.map((r, i) => (
                              <li key={i}>
                                <strong>{r.title || ""}</strong>{r.detail ? `：${r.detail}` : ""}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {aiResult.recommended_actions && aiResult.recommended_actions.length > 0 && (
                        <RecommendedActionsCard
                          language={language}
                          actions={aiResult.recommended_actions}
                          currentUser={currentUser}
                          analysisId={aiResult.id}
                          defaultNodeId={detail.node_id}
                          title={text(language, "快捷安全动作：", "Safe Actions:")}
                          onExecuted={onReviewed}
                        />
                      )}
                    </div>
                  ) : !aiError ? (
                    <div className="lg-notice" style={{ fontSize: 12.5 }}>
                      {text(
                        language,
                        "点击右上角「生成诊断建议」，离线即可结合证据链输出处置方案。",
                        "Click Analyze Event to generate offline or LLM-assisted remediation steps.",
                      )}
                    </div>
                  ) : null}
                </div>
              </div>

              <div className="lg-card">
                <div className="lg-card-head">
                  <h3>{text(language, "关键证据清单（已通俗翻译与脱敏）", "Evidence Summary (Redacted)")}</h3>
                </div>
                <div className="lg-card-body">
                  {evidenceList.length ? (
                    <ul className="lg-evidence-list">
                      {evidenceList.map((item, idx) => {
                        const fmt = formatEvidenceItem(item, language);
                        return (
                          <li className="lg-evidence-item" key={idx} style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                            <strong style={{ fontFamily: "inherit" }}>{fmt.label}</strong>
                            <span className="mono">{fmt.value}</span>
                          </li>
                        );
                      })}
                    </ul>
                  ) : (
                    <div className="lg-notice">
                      {text(
                        language,
                        "当前记录无附加原始证据（为遵循最小化与隐私约束，私钥、密码与原始日志不会上传）。",
                        "No detailed evidence payload attached; raw logs and credentials are never uploaded.",
                      )}
                    </div>
                  )}
                </div>
              </div>

              {(detail.impact?.length || detail.recommendations?.length) ? (
                <div className="lg-card">
                  <div className="lg-card-head">
                    <h3>{text(language, "风险影响与处置建议", "Impact & Recommendations")}</h3>
                  </div>
                  <div className="lg-card-body" style={{ fontSize: 13 }}>
                    {detail.impact?.length > 0 && (
                      <div>
                        <strong>{text(language, "可能影响：", "Impact:")}</strong>
                        <ul>
                          {detail.impact.map((line, i) => (
                            <li key={i}>{localizeSecurityAdvice(line, language)}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {detail.recommendations?.length > 0 && (
                      <div>
                        <strong>{text(language, "建议操作：", "Recommendations:")}</strong>
                        <ul>
                          {detail.recommendations.map((line, i) => (
                            <li key={i}>{localizeSecurityAdvice(line, language)}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                </div>
              ) : null}

              <div className="lg-card">
                <div className="lg-card-head">
                  <h3>{text(language, "复核与状态流转", "Triage & Review Lifecycle")}</h3>
                </div>
                <div className="lg-card-body">
                  {canReview ? (
                    <form onSubmit={submitReview} style={{ display: "grid", gap: 10 }}>
                      <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                        <span>{text(language, "目标状态（支持重新打开）", "Target State (reopen supported)")}</span>
                        <select
                          className="lg-select"
                          value={nextState}
                          onChange={(e) => setNextState(e.target.value as V2EventState)}
                        >
                          {(
                            [
                              "needs_review",
                              "investigating",
                              "confirmed",
                              "false_positive",
                              "accepted",
                              "closed",
                            ] as V2EventState[]
                          ).map((st) => (
                            <option key={st} value={st}>
                              {eventStatusLabel(st, language)}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                        <span>{text(language, "处理理由 / 备注", "Reason / Note")}</span>
                        <textarea
                          className="lg-input"
                          rows={2}
                          value={reason}
                          placeholder={text(language, "填写排查结论或接受风险原因", "Enter investigation note or rationale")}
                          onChange={(e) => setReason(e.target.value)}
                        />
                      </label>
                      {actionError && <div className="lg-notice danger">{actionError}</div>}
                      {saveMessage && <div className="status-banner-ok">{saveMessage}</div>}
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        <button className="lg-btn primary" type="submit" disabled={saving}>
                          {saving ? translate(language, "loading") : text(language, "保存状态变更", "Save State Change")}
                        </button>
                        <button
                          type="button"
                          className="lg-btn"
                          disabled={saving}
                          onClick={() => void submitHumanCorrection("benign")}
                          title={text(language, "写入当前节点 P100 人工锁定信任规则，并覆盖冲突的 AI 判定", "Lock P100 human benign rule for this node")}
                        >
                          <ShieldCheck size={14} />
                          {text(language, "纠偏为误报 · 教本节点记住", "Correct Benign & Teach Node")}
                        </button>
                        <button
                          type="button"
                          className="lg-btn"
                          disabled={saving}
                          onClick={() => void submitHumanCorrection("malicious")}
                          title={
                            isAllNodesActor
                              ? text(language, "写入 P100 人工锁定恶意特征，全网节点自动学习", "Lock P100 human malicious rule fleet-wide")
                              : text(language, "写入当前节点 P100 人工锁定恶意特征", "Lock P100 human malicious rule for this node")
                          }
                        >
                          <Lock size={14} />
                          {isAllNodesActor
                            ? text(language, "确认恶意 · 锁定全网特征", "Confirm Malicious · Fleet Lock")
                            : text(language, "确认恶意 · 锁定本节点特征", "Confirm Malicious · Node Lock")}
                        </button>
                      </div>
                    </form>
                  ) : (
                    <div className="lg-notice">{translate(language, "viewerReadonlyHint")}</div>
                  )}

                  <div style={{ display: "grid", gap: 6, marginTop: 6 }}>
                    <strong style={{ fontSize: 12.5 }}>{text(language, "复核记录历史", "Review History")}</strong>
                    {detail.review_history?.length ? (
                      detail.review_history.map((h) => (
                        <div className="lg-evidence-item" key={h.id}>
                          <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                            <EventStatusBadge status={h.state} language={language} />
                            <span className="mono" style={{ fontSize: 11.5 }}>{formatTime(h.created_at, language)}</span>
                          </div>
                          <div style={{ marginTop: 4, fontSize: 12.5 }}>
                            <strong>{h.reviewer}</strong>: {h.reason || "-"}
                          </div>
                        </div>
                      ))
                    ) : (
                      <small style={{ color: "var(--lg-muted)" }}>
                        {text(language, "暂无人工复核变更记录。", "No review history recorded yet.")}
                      </small>
                    )}
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      </aside>
    </div>
  );
}

type NodeTabId =
  | "summary"
  | "processes"
  | "network_defense"
  | "events"
  | "checks_policy";

type NodeEventCat = "all" | "ssh" | "accounts" | "files" | "persistence" | "network";
type NodeNetSubTab = "connections" | "controls" | "bans";

export function NodeDetailPanel({
  nodeId,
  groups,
  currentUser,
  language,
  refreshTick = 0,
  onBack,
  onSelectEvent,
  onUpdated,
}: {
  nodeId: string;
  groups: V2NodeGroup[];
  currentUser: AuthUser | null;
  language: Language;
  refreshTick?: number;
  onBack: () => void;
  onSelectEvent: (target: { id: string; target_type: string }) => void;
  onUpdated: () => void | Promise<void>;
}) {
  const [tab, setTab] = useState<NodeTabId>("summary");
  const [eventCat, setEventCat] = useState<NodeEventCat>("all");
  const [netSubTab, setNetSubTab] = useState<NodeNetSubTab>("connections");
  const [expandedCheckId, setExpandedCheckId] = useState<string | null>(null);
  const [onlyFailedChecks, setOnlyFailedChecks] = useState(false);
  const [detail, setDetail] = useState<V2NodeDetail | null>(null);
  const [procSnap, setProcSnap] = useState<V2NodeProcessesResponse | null>(null);
  const [probingLive, setProbingLive] = useState(false);
  const [liveNotice, setLiveNotice] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [groupId, setGroupId] = useState("");
  const [savingMeta, setSavingMeta] = useState(false);
  const [keyBusy, setKeyBusy] = useState(false);
  const [rotatedKey, setRotatedKey] = useState<V2RotatedKeyResult | null>(null);
  const [keyNotice, setKeyNotice] = useState("");
  const [copiedUninstall, setCopiedUninstall] = useState(false);
  const [needUninstallReauth, setNeedUninstallReauth] = useState(false);
  const [uninstallPwd, setUninstallPwd] = useState("");
  const [uninstallMfa, setUninstallMfa] = useState("");
  const [uninstallReauthBusy, setUninstallReauthBusy] = useState(false);
  const [zgApprovalChallenge, setZgApprovalChallenge] = useState<{
    code: string;
    url: string;
  } | null>(null);

  useEffect(() => {
    setDetail(null);
    setProcSnap(null);
    setRotatedKey(null);
    setKeyNotice("");
    setLiveNotice("");
    setError("");
    setTab("summary");
  }, [nodeId]);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setError("");
    try {
      const [data, procs] = await Promise.all([
        fetchNodeDetailV2(nodeId),
        fetchNodeProcessesV2(nodeId, { limit: 150 }).catch(() => null),
      ]);
      setDetail(data);
      if (procs) setProcSnap(procs);
      if (!silent) {
        setDisplayName(data.node.node_name || "");
        setGroupId(data.node.group_id || "");
      }
    } catch (err) {
      if (!silent) setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [nodeId]);

  useEffect(() => {
    void load(false);
  }, [load, refreshTick]);

  // Silent partial refresh of host resources every 15 seconds while viewing overview
  useEffect(() => {
    if (tab !== "summary") return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void load(true);
      }
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [tab, load]);

  async function triggerLiveResourceProbe() {
    if (probingLive) return;
    setProbingLive(true);
    setError("");
    setLiveNotice("");
    try {
      const fresh = await refreshNodeProcessesV2(nodeId);
      setProcSnap(fresh);
      setLiveNotice(
        text(
          language,
          `已完成实机实时采样（当前进程 ${fresh.summary?.total_count ?? fresh.items.length} 个）。`,
          `Live host telemetry sampled (${fresh.summary?.total_count ?? fresh.items.length} processes).`,
        ),
      );
      await load(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setProbingLive(false);
    }
  }

  async function saveMeta(event: React.FormEvent) {
    event.preventDefault();
    setSavingMeta(true);
    setError("");
    try {
      await updateNodeMetaV2(nodeId, {
        display_name: displayName,
        group_id: groupId ? groupId : null,
      });
      await load();
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingMeta(false);
    }
  }

  async function toggleArchive() {
    if (!detail) return;
    setSavingMeta(true);
    try {
      await updateNodeMetaV2(nodeId, { archived: detail.node.meta_status !== "archived" });
      await load();
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingMeta(false);
    }
  }

  async function handleRotateKey() {
    setKeyBusy(true);
    setError("");
    setKeyNotice("");
    try {
      const res = await rotateNodeKeyV2(nodeId);
      setRotatedKey(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setKeyBusy(false);
    }
  }

  async function handleDecommissionNode() {
    if (!detail) return;
    if (
      typeof window !== "undefined" &&
      !window.confirm(
        text(
          language,
          `确定将「${detail.node.node_name}」设为下线吗？\n\n下线后会立即吊销该节点凭据、取消待执行指令，并从活跃服务器列表与离线告警中移除（可在「已下线」中随时彻底删除）。`,
          `Decommission "${detail.node.node_name}"? Credentials will be revoked and it will be removed from active fleet & offline alerts.`,
        ),
      )
    ) {
      return;
    }
    setKeyBusy(true);
    setError("");
    setKeyNotice("");
    try {
      await decommissionNodeV2(nodeId, { revoke_credentials: true, reason: "manual decommission" });
      await onUpdated();
      onBack();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setKeyBusy(false);
    }
  }

  async function handleDeleteNode() {
    if (!detail) return;
    if (
      typeof window !== "undefined" &&
      !window.confirm(
        text(
          language,
          `确定彻底删除节点「${detail.node.node_name}」及其全部历史告警、体检和心跳数据吗？此操作不可撤销。`,
          `Permanently delete "${detail.node.node_name}" and all associated history? This cannot be undone.`,
        ),
      )
    ) {
      return;
    }
    setKeyBusy(true);
    setError("");
    try {
      await deleteNodeV2(nodeId);
      await onUpdated();
      onBack();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setKeyBusy(false);
    }
  }

  async function executeRemoteUninstall(skipConfirm = false) {
    if (!detail) return;
    if (
      !skipConfirm &&
      typeof window !== "undefined" &&
      !window.confirm(
        text(
          language,
          `确定向「${detail.node.node_name}」下发远程卸载指令吗？\n\n节点将在收到指令 3 秒后自动停止服务、清理 LiteGuard 防火墙链与程序文件（不影响 SSH 登录与中心面板）。`,
          `Remotely uninstall LiteGuard agent on "${detail.node.node_name}"? SSH access is unaffected.`,
        ),
      )
    ) {
      return;
    }
    setKeyBusy(true);
    setError("");
    setKeyNotice("");
    try {
      await createCommandV2({
        node_id: nodeId,
        command_type: "remediate_risk",
        args: { action: "uninstall_agent" },
        expires_in_seconds: 300,
      });
      setNeedUninstallReauth(false);
      setKeyNotice(
        text(
          language,
          "已下发签名远程卸载指令！客户端将在下个心跳（约 4 秒内）完成自卸载；随后可点击右上角「一键下线」或「彻底删除」从面板移除记录。",
          "Signed remote uninstall command queued. The agent will self-uninstall within ~4 seconds.",
        ),
      );
      await load(true);
    } catch (err) {
      if (err instanceof PanelApiError && err.code === "reauth_required") {
        setNeedUninstallReauth(true);
      } else if (err instanceof PanelApiError && err.code === "totp_required") {
        setError(
          text(
            language,
            "远程卸载需要管理员先在「系统设置 -> 账号与权限」开启 TOTP；或者直接点击「复制终端卸载命令」到目标主机终端运行。",
            "Enable Admin TOTP under Settings -> Account for remote uninstall, or copy the terminal uninstall command.",
          ),
        );
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setKeyBusy(false);
    }
  }

  async function submitUninstallReauth(e: React.FormEvent) {
    e.preventDefault();
    setUninstallReauthBusy(true);
    setError("");
    try {
      await reauthSession({
        current_password: uninstallPwd,
        mfa_code: uninstallMfa.trim() || undefined,
      });
      setUninstallPwd("");
      setUninstallMfa("");
      await executeRemoteUninstall(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setUninstallReauthBusy(false);
    }
  }

  async function submitUninstallZeroGateApproval() {
    setUninstallReauthBusy(true);
    setError("");
    setZgApprovalChallenge(null);
    try {
      const nodeLabel = detail?.node?.node_name || nodeId;
      const ticket = await requestZeroGateApprovalV2({
        action_title: `远程卸载 LiteGuard 客户端 (${nodeLabel})`,
        action_detail: `目标节点：${nodeLabel} (${nodeId})\n动作：uninstall_agent（停止服务并清理客户端文件，不影响 SSH 与面板）`,
        risk_level: "critical",
        target_resource: nodeLabel,
        ttl_seconds: 180,
      });
      setZgApprovalChallenge({
        code: ticket.challenge_code || "",
        url: ticket.approve_page_url || "",
      });
      for (let i = 0; i < 6; i++) {
        const res = await waitZeroGateApprovalV2(ticket.ticket_id, {
          timeout: 20,
          action_title: `远程卸载客户端 ${nodeLabel}`,
        });
        if (res.status === "approved") {
          setZgApprovalChallenge(null);
          await executeRemoteUninstall(true);
          return;
        }
        if (res.status !== "pending") {
          setZgApprovalChallenge(null);
          setError(text(language, `ZeroGate 手机审批未通过：${res.status}`, `ZeroGate approval ended: ${res.status}`));
          return;
        }
      }
      setZgApprovalChallenge(null);
      setError(text(language, "ZeroGate 手机审批超时，请重试。", "ZeroGate approval timed out."));
    } catch (err) {
      setZgApprovalChallenge(null);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setUninstallReauthBusy(false);
    }
  }

  async function handleRevokeNode() {
    if (
      typeof window !== "undefined" &&
      !window.confirm(
        text(
          language,
          "确定吊销该节点的所有凭据？吊销后该节点将立即被拒绝接入并需重新注册。",
          "Revoke all credentials for this node? Further telemetry will be rejected until re-enrolled.",
        ),
      )
    ) {
      return;
    }
    setKeyBusy(true);
    setError("");
    setKeyNotice("");
    try {
      await revokeNodeV2(nodeId);
      setRotatedKey(null);
      setKeyNotice(text(language, "节点认证凭据已吊销", "Node credentials revoked"));
      await load();
      await onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setKeyBusy(false);
    }
  }

  const procCount = procSnap?.summary?.total_count ?? procSnap?.items?.length ?? 0;
  const totalNodeEvents = detail
    ? detail.ssh_events.length +
      detail.account_events.length +
      detail.integrity_events.length +
      detail.persistence_events.length +
      (detail.network_events ?? detail.process_network_events).length +
      detail.baseline_drifts.length
    : 0;
  const tabs: Array<{ id: NodeTabId; icon: React.ReactNode; label: string; count?: number }> = [
    { id: "summary", icon: <Cpu size={14} />, label: text(language, "概览与资源", "Overview") },
    { id: "processes", icon: <Terminal size={14} />, label: text(language, "实时进程", "Processes"), count: procCount || undefined },
    { id: "network_defense", icon: <Network size={14} />, label: text(language, "网络与防护", "Network & Controls") },
    { id: "events", icon: <ShieldAlert size={14} />, label: text(language, "安全事件", "Events"), count: totalNodeEvents || undefined },
    { id: "checks_policy", icon: <CheckSquare size={14} />, label: text(language, "体检与配置", "Checks & Policy") },
  ];

  const isAdmin = currentUser?.role === "admin";
  const canProbeLive = currentUser?.role === "admin" || currentUser?.role === "operator";
  const upgrade = useAgentUpgradeDispatcher(language, async () => {
    await load();
    await onUpdated();
  });

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
        <button className="lg-btn" type="button" onClick={onBack}>
          <ArrowLeft size={15} /> {text(language, "返回服务器列表", "Back to Servers")}
        </button>
        {detail && (
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <NodeStatusBadge status={detail.node.status} language={language} />
            <span className={`lg-badge ${detail.node.remote_control_enabled ? "pass" : "unknown"}`}>
              {detail.node.remote_control_enabled
                ? text(language, "可控模式已开启", "Remote Control ON")
                : text(language, "仅监控模式", "Monitor Only")}
            </span>
            <span className="mono" style={{ fontSize: 12, color: "var(--lg-muted)" }}>
              v{detail.node.agent_version}
              {detail.node.arch ? ` (${detail.node.arch})` : ""} · {formatTime(detail.node.last_seen_at, language)}
            </span>
            {detail.node.upgrade_available && detail.node.latest_agent_version && isAdmin && (
              <button
                className="lg-btn sm primary"
                type="button"
                disabled={upgrade.busyNodeId === detail.node.node_id}
                onClick={() => void upgrade.triggerUpgrade(detail.node)}
              >
                <ArrowUpCircle size={13} />
                {upgrade.busyNodeId === detail.node.node_id
                  ? text(language, "下发升级中…", "Sending…")
                  : text(language, `一键升级至 v${detail.node.latest_agent_version}`, `Upgrade to v${detail.node.latest_agent_version}`)}
              </button>
            )}
          </div>
        )}
      </div>

      {upgrade.renderUpgradeBanner()}

      <StatePanel loading={loading} error={error} language={language} />

      {detail && (
        <>
          <div className="lg-tabs" role="tablist">
            {tabs.map((t) => (
              <button
                key={t.id}
                type="button"
                className={`lg-tab-btn ${tab === t.id ? "active" : ""}`}
                onClick={() => setTab(t.id)}
              >
                {t.icon}
                <span>{t.label}</span>
                {typeof t.count === "number" && t.count > 0 && (
                  <span className="lg-tab-pill">{t.count > 999 ? "999+" : t.count}</span>
                )}
              </button>
            ))}
          </div>

          {tab === "summary" && (() => {
            const m = { ...(detail.node.metrics || {}), ...(procSnap?.metrics || {}) };
            const cpuPct = typeof m.cpu_percent === "number" ? m.cpu_percent : null;
            const memPct = typeof m.memory_used_percent === "number" ? m.memory_used_percent : null;
            const swapTotal = typeof m.swap_total_bytes === "number" ? m.swap_total_bytes : 0;
            const swapUsed = typeof m.swap_used_bytes === "number" ? m.swap_used_bytes : 0;
            const swapPct = swapTotal > 0 ? Math.round((swapUsed / swapTotal) * 1000) / 10 : 0;
            const diskPct = typeof m.disk_used_percent === "number" ? m.disk_used_percent : null;
            const rxRate = m.network_rx_rate_bps ?? m.network_rx_bytes_per_second ?? m.rx_bytes_per_second;
            const txRate = m.network_tx_rate_bps ?? m.network_tx_bytes_per_second ?? m.tx_bytes_per_second;
            const rxTotal = m.network_rx_bytes ?? m.rx_bytes;
            const txTotal = m.network_tx_bytes ?? m.tx_bytes;
            const agentRssBytes =
              typeof m.agent_rss_bytes === "number" && m.agent_rss_bytes > 0
                ? m.agent_rss_bytes
                : typeof m.agent_rss_kb === "number" && m.agent_rss_kb > 0
                  ? m.agent_rss_kb * 1024
                  : undefined;
            const uptimeSec = typeof m.uptime_seconds === "number" ? m.uptime_seconds : 0;
            const uptimeLabel = uptimeSec > 0
              ? `${Math.floor(uptimeSec / 86400)}${text(language, "天", "d")} ${Math.floor((uptimeSec % 86400) / 3600)}${text(language, "时", "h")}`
              : "-";
            const osLabel =
              m.os_pretty_name ||
              (typeof detail.node.os_info?.os_pretty_name === "string" && detail.node.os_info.os_pretty_name) ||
              `${String(detail.node.os_info?.os || "Linux")} ${detail.node.arch || ""}`.trim();
            const meterColor = (p: number | null) =>
              p === null ? "#64748b" : p >= 85 ? "#ef4444" : p >= 70 ? "#f59e0b" : "#2563eb";
            const fmtRate = (v?: number) =>
              typeof v === "number" && Number.isFinite(v) ? `${bytes(v)}/s` : "-";
            const topCpuProcs = [...(procSnap?.items ?? [])]
              .sort((a, b) => b.cpu_percent - a.cpu_percent || b.rss_bytes - a.rss_bytes)
              .slice(0, 5);
            const topMemProcs = [...(procSnap?.items ?? [])]
              .sort((a, b) => b.rss_bytes - a.rss_bytes || b.cpu_percent - a.cpu_percent)
              .slice(0, 5);

            return (
              <div style={{ display: "grid", gap: 14 }}>
                {liveNotice && (
                  <div className="lg-ai-status-bar success">
                    <ShieldCheck size={14} />
                    <span style={{ flex: 1 }}>{liveNotice}</span>
                    <button type="button" className="lg-bot-icon-btn" onClick={() => setLiveNotice("")} aria-label="dismiss">
                      <X size={13} />
                    </button>
                  </div>
                )}

                {/* Real-time Resource Monitor Card */}
                <div className="lg-card">
                  <div className="lg-card-head" style={{ flexWrap: "wrap", gap: 8 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <Cpu size={16} style={{ color: "var(--lg-accent)" }} />
                      <h3>{text(language, "服务器实时资源态势", "Live Host Resources")}</h3>
                      <span className="mono" style={{ fontSize: 12, color: "var(--lg-muted)" }}>{osLabel}</span>
                    </div>
                    <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      {canProbeLive && detail.node.remote_control_enabled && (
                        <button
                          type="button"
                          className="lg-btn sm primary"
                          disabled={probingLive || detail.node.status === "offline"}
                          onClick={() => void triggerLiveResourceProbe()}
                        >
                          <Activity size={13} className={probingLive ? "lg-spin" : undefined} />
                          {probingLive
                            ? text(language, "实时采集中…", "Sampling…")
                            : text(language, "立即实时采集", "Live Sample")}
                        </button>
                      )}
                      <button
                        type="button"
                        className="lg-btn sm"
                        onClick={() => setTab("processes")}
                      >
                        <Terminal size={13} />
                        {text(language, "进程管理与结束", "Manage Processes")}
                      </button>
                    </div>
                  </div>
                  <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
                    <div className="lg-node-res-grid">
                      <div className="lg-node-res-card">
                        <div className="lg-node-res-head">
                          <span><Cpu size={13} style={{ verticalAlign: "middle", marginRight: 4 }} />CPU</span>
                          <span className="mono">{m.cpu_cores ? `${m.cpu_cores} ${text(language, "核", "cores")}` : "-"}</span>
                        </div>
                        <div className="lg-node-res-val mono">
                          <span>{cpuPct === null ? "-" : `${cpuPct.toFixed(1)}%`}</span>
                          <small style={{ fontSize: 11.5, fontWeight: 500, color: "var(--lg-muted)" }}>
                            {typeof m.load1 === "number"
                              ? `${text(language, "负载", "Load")} ${m.load1.toFixed(2)} / ${Number(m.load5 ?? 0).toFixed(2)} / ${Number(m.load15 ?? 0).toFixed(2)}`
                              : ""}
                          </small>
                        </div>
                        <div className="lg-node-res-track">
                          <div
                            className="lg-node-res-fill"
                            style={{ width: `${Math.min(100, Math.max(0, cpuPct ?? 0))}%`, background: meterColor(cpuPct) }}
                          />
                        </div>
                      </div>

                      <div className="lg-node-res-card">
                        <div className="lg-node-res-head">
                          <span><MemoryStick size={13} style={{ verticalAlign: "middle", marginRight: 4 }} />{text(language, "内存 (RAM)", "Memory (RAM)")}</span>
                          <span className="mono">{m.memory_total_bytes ? bytes(m.memory_total_bytes) : "-"}</span>
                        </div>
                        <div className="lg-node-res-val mono">
                          <span>{memPct === null ? "-" : `${memPct.toFixed(1)}%`}</span>
                          <small style={{ fontSize: 11.5, fontWeight: 500, color: "var(--lg-muted)" }}>
                            {m.memory_total_bytes ? `${bytes(m.memory_used_bytes)} / ${bytes(m.memory_total_bytes)}` : "-"}
                          </small>
                        </div>
                        <div className="lg-node-res-track">
                          <div
                            className="lg-node-res-fill"
                            style={{ width: `${Math.min(100, Math.max(0, memPct ?? 0))}%`, background: meterColor(memPct) }}
                          />
                        </div>
                      </div>

                      <div className="lg-node-res-card">
                        <div className="lg-node-res-head">
                          <span><HardDrive size={13} style={{ verticalAlign: "middle", marginRight: 4 }} />{text(language, "磁盘 (根目录)", "Disk (Root)")}</span>
                          <span className="mono">{m.disk_total_bytes ? bytes(m.disk_total_bytes) : "-"}</span>
                        </div>
                        <div className="lg-node-res-val mono">
                          <span>{diskPct === null ? "-" : `${diskPct.toFixed(1)}%`}</span>
                          <small style={{ fontSize: 11.5, fontWeight: 500, color: "var(--lg-muted)" }}>
                            {m.disk_total_bytes ? `${bytes(m.disk_used_bytes)} / ${bytes(m.disk_total_bytes)}` : "-"}
                          </small>
                        </div>
                        <div className="lg-node-res-track">
                          <div
                            className="lg-node-res-fill"
                            style={{ width: `${Math.min(100, Math.max(0, diskPct ?? 0))}%`, background: meterColor(diskPct) }}
                          />
                        </div>
                      </div>

                      <div className="lg-node-res-card">
                        <div className="lg-node-res-head">
                          <span>Swap</span>
                          <span className="mono">{swapTotal > 0 ? bytes(swapTotal) : text(language, "未启用", "Off")}</span>
                        </div>
                        <div className="lg-node-res-val mono">
                          <span>{swapTotal > 0 ? `${swapPct.toFixed(1)}%` : text(language, "未启用", "Off")}</span>
                          <small style={{ fontSize: 11.5, fontWeight: 500, color: "var(--lg-muted)" }}>
                            {swapTotal > 0 ? `${bytes(swapUsed)} / ${bytes(swapTotal)}` : "-"}
                          </small>
                        </div>
                        <div className="lg-node-res-track">
                          <div
                            className="lg-node-res-fill"
                            style={{ width: `${swapTotal > 0 ? Math.min(100, swapPct) : 0}%`, background: meterColor(swapTotal > 0 ? swapPct : 0) }}
                          />
                        </div>
                      </div>
                    </div>

                    <div className="lg-node-telemetry-strip mono">
                      <span>
                        <strong style={{ color: "#2563eb" }}>↓ {fmtRate(rxRate)}</strong>
                        {"  "}
                        <strong style={{ color: "#10b981" }}>↑ {fmtRate(txRate)}</strong>
                      </span>
                      <span style={{ color: "var(--lg-muted)" }}>
                        {text(language, "累计流量", "Traffic")}: ↓{bytes(rxTotal)} ↑{bytes(txTotal)}
                      </span>
                      <span>
                        {text(language, "运行时间", "Uptime")}: <strong>{uptimeLabel}</strong>
                      </span>
                      {typeof m.docker_total === "number" && (
                        <span>
                          Docker: <strong>{m.docker_running ?? 0}/{m.docker_total}</strong>
                        </span>
                      )}
                      <span>
                        Agent RSS: <strong>{agentRssBytes ? bytes(agentRssBytes) : "-"}</strong>
                      </span>
                      {procCount > 0 && (
                        <span>
                          {text(language, "进程", "Procs")}:{" "}
                          <strong>{procSnap?.summary?.running_count ?? 0}</strong> {text(language, "运行", "run")} /{" "}
                          <strong>{procCount}</strong>
                        </span>
                      )}
                    </div>

                    {/* Top 5 CPU & Memory Processes Quick Preview */}
                    {(topCpuProcs.length > 0 || topMemProcs.length > 0) && (
                      <div className="lg-grid-equal">
                        <div className="lg-node-res-card">
                          <div className="lg-node-res-head">
                            <strong>{text(language, "Top 5 CPU 占用进程", "Top 5 CPU Processes")}</strong>
                            <button
                              type="button"
                              className="lg-btn sm"
                              style={{ height: 24, padding: "0 8px", fontSize: 11.5 }}
                              onClick={() => setTab("processes")}
                            >
                              {text(language, "全部 / 结束 →", "All / Kill →")}
                            </button>
                          </div>
                          <div style={{ display: "grid", gap: 6, fontSize: 12 }}>
                            {topCpuProcs.map((p) => (
                              <div key={`cpu-${p.pid}`} style={{ display: "flex", justifyContent: "space-between", gap: 8, alignItems: "center" }}>
                                <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={p.cmdline || p.exe}>
                                  <strong>{p.name}</strong> <small style={{ color: "var(--lg-muted)" }}>#{p.pid} ({p.user})</small>
                                </span>
                                <span className="mono" style={{ flexShrink: 0, fontWeight: 600 }}>
                                  {p.cpu_percent.toFixed(1)}% · {bytes(p.rss_bytes)}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>

                        <div className="lg-node-res-card">
                          <div className="lg-node-res-head">
                            <strong>{text(language, "Top 5 内存占用进程", "Top 5 Memory Processes")}</strong>
                            <button
                              type="button"
                              className="lg-btn sm"
                              style={{ height: 24, padding: "0 8px", fontSize: 11.5 }}
                              onClick={() => setTab("processes")}
                            >
                              {text(language, "全部 / 结束 →", "All / Kill →")}
                            </button>
                          </div>
                          <div style={{ display: "grid", gap: 6, fontSize: 12 }}>
                            {topMemProcs.map((p) => (
                              <div key={`mem-${p.pid}`} style={{ display: "flex", justifyContent: "space-between", gap: 8, alignItems: "center" }}>
                                <span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={p.cmdline || p.exe}>
                                  <strong>{p.name}</strong> <small style={{ color: "var(--lg-muted)" }}>#{p.pid} ({p.user})</small>
                                </span>
                                <span className="mono" style={{ flexShrink: 0, fontWeight: 600 }}>
                                  {bytes(p.rss_bytes)} ({p.mem_percent.toFixed(1)}%)
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                {/* Node Identity, Security Profile & Admin Metadata */}
                <div className="lg-grid-equal">
                  <div className="lg-card">
                    <div className="lg-card-head">
                      <h3>{detail.node.node_name}</h3>
                      <span className="mono" style={{ fontSize: 12 }}>{detail.node.privacy_mode}</span>
                    </div>
                    <div className="lg-card-body" style={{ fontSize: 13 }}>
                      <div><strong>Agent RSS：</strong>{agentRssBytes ? bytes(agentRssBytes) : "-"}</div>
                      <div><strong>{text(language, "时钟偏差：", "Clock Skew: ")}</strong><span className="mono">{detail.node.clock_skew_seconds}s</span></div>
                      <div><strong>{text(language, "运行架构：", "Arch: ")}</strong><span className="mono">{detail.node.arch || "-"}</span></div>
                      <div><strong>{text(language, "二进制校验和：", "Binary SHA-256: ")}</strong><span className="mono">{detail.node.binary_sha256 ? `${detail.node.binary_sha256.slice(0, 16)}…` : "-"}</span></div>
                      <div>
                        <strong>{text(language, "主动防御等级：", "Defense Level: ")}</strong>
                        <span className="lg-badge unknown" style={{ marginRight: 6 }}>
                          {String(detail.node.capabilities?.defense_level || "L2")}
                        </span>
                        <span style={{ color: "var(--lg-muted)", fontSize: 12 }}>
                          {text(language, "资源档位：", "Profile: ")}
                          <span className="mono">{String(detail.node.capabilities?.resource_profile || "standard")}</span>
                          {detail.node.capabilities?.host_killchain_enabled !== undefined && (
                            <>
                              {" · "}
                              {detail.node.capabilities.host_killchain_enabled
                                ? text(language, "攻击链关联已开启", "Kill-Chain ON")
                                : text(language, "攻击链关联已关闭", "Kill-Chain OFF")}
                            </>
                          )}
                        </span>
                      </div>
                      {Boolean(detail.node.capabilities?.agent_binary_blake3) && (
                        <div>
                          <strong>{text(language, "Agent 自校验 BLAKE3：", "Agent Self-Check BLAKE3: ")}</strong>
                          <span className="mono">{`${String(detail.node.capabilities.agent_binary_blake3).slice(0, 20)}…`}</span>
                        </div>
                      )}
                      <div><strong>{text(language, "远程自升级状态：", "Remote Upgrade Ready: ")}</strong>{detail.node.self_upgrade_writable ? text(language, "目录可写（支持面板一键升级）", "Writable (one-click supported)") : text(language, "受系统只读保护（终端可执行 sudo vps-sentinel upgrade）", "Read-only sandbox (run sudo vps-sentinel upgrade once)")}</div>
                      <div><strong>{text(language, "已启用检测模块：", "Enabled Modules: ")}</strong>{detail.node.enabled_features.join(", ") || "-"}</div>
                    </div>
                  </div>

                  {isAdmin && (
                    <form className="lg-card" onSubmit={saveMeta}>
                      <div className="lg-card-head">
                        <h3>{text(language, "节点管理 · 下线与卸载", "Node Lifecycle & Uninstall")}</h3>
                        {detail.node.status === "archived" ? (
                          <button className="lg-btn sm" type="button" disabled={savingMeta} onClick={() => void toggleArchive()}>
                            {text(language, "恢复上线", "Restore")}
                          </button>
                        ) : (
                          <button className="lg-btn sm" type="button" disabled={keyBusy} onClick={() => void handleDecommissionNode()}>
                            <PowerOff size={13} /> {text(language, "一键下线", "Decommission")}
                          </button>
                        )}
                      </div>
                      <div className="lg-card-body">
                        <input
                          className="lg-input"
                          value={displayName}
                          onChange={(e) => setDisplayName(e.target.value)}
                          placeholder={text(language, "显示名称", "Display name")}
                        />
                        <select className="lg-select" value={groupId} onChange={(e) => setGroupId(e.target.value)}>
                          <option value="">{text(language, "默认未分组", "No group")}</option>
                          {groups.map((g) => (
                            <option key={g.id} value={g.id}>{g.name}</option>
                          ))}
                        </select>
                        <button className="lg-btn primary" type="submit" disabled={savingMeta}>
                          {translate(language, "saveBtn")}
                        </button>
                        <div style={{ borderTop: "1px solid var(--lg-line)", paddingTop: 10, display: "flex", gap: 8, flexWrap: "wrap" }}>
                          {detail.node.status === "fresh" && detail.node.remote_control_enabled && (
                            <button
                              className="lg-btn sm danger"
                              type="button"
                              disabled={keyBusy}
                              onClick={() => void executeRemoteUninstall(false)}
                            >
                              <Trash2 size={12} /> {text(language, "远程卸载客户端", "Remote Uninstall")}
                            </button>
                          )}
                          <button
                            className="lg-btn sm"
                            type="button"
                            onClick={() => {
                              const origin = typeof window !== "undefined" ? window.location.origin : "";
                              const cmd = `curl -fsSL "${origin}/api/v2/agent/uninstall.sh" | sh -c 'if [ "$(id -u)" -eq 0 ]; then sh; else sudo sh; fi'`;
                              void copyTextToClipboard(cmd).then((ok) => {
                                if (ok) {
                                  setCopiedUninstall(true);
                                  window.setTimeout(() => setCopiedUninstall(false), 2000);
                                }
                              });
                            }}
                          >
                            {copiedUninstall ? <Check size={12} /> : <Copy size={12} />}
                            {copiedUninstall
                              ? text(language, "已复制卸载命令", "Copied")
                              : text(language, "复制终端卸载命令", "Copy Uninstall Cmd")}
                          </button>
                          <button className="lg-btn sm" type="button" disabled={keyBusy} onClick={() => void handleRotateKey()}>
                            {text(language, "轮换密钥", "Rotate Key")}
                          </button>
                          <button className="lg-btn sm" type="button" disabled={keyBusy} onClick={() => void handleRevokeNode()}>
                            {text(language, "吊销凭据", "Revoke")}
                          </button>
                          <button className="lg-btn sm danger" type="button" disabled={keyBusy} onClick={() => void handleDeleteNode()}>
                            <Trash2 size={12} /> {text(language, "彻底删除", "Delete Node")}
                          </button>
                        </div>
                        {needUninstallReauth && (
                          <div className="lg-notice warn" style={{ display: "grid", gap: 8 }}>
                            <strong>
                              <Lock size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
                              {text(language, "远程卸载二次身份验证", "Re-authenticate to Remote Uninstall")}
                            </strong>
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              <input
                                className="lg-input"
                                type="password"
                                value={uninstallPwd}
                                onChange={(e) => setUninstallPwd(e.target.value)}
                                placeholder={text(language, "管理员密码", "Password")}
                              />
                              <input
                                className="lg-input mono"
                                value={uninstallMfa}
                                onChange={(e) => setUninstallMfa(e.target.value)}
                                placeholder={text(language, "TOTP 验证码", "TOTP code")}
                              />
                              <button
                                className="lg-btn sm danger"
                                type="button"
                                disabled={uninstallReauthBusy || !uninstallPwd}
                                onClick={(e) => void submitUninstallReauth(e)}
                              >
                                {uninstallReauthBusy ? text(language, "验证中…", "Verifying…") : text(language, "确认下发卸载", "Confirm Uninstall")}
                              </button>
                              <button
                                className="lg-btn sm primary"
                                type="button"
                                disabled={uninstallReauthBusy}
                                onClick={() => void submitUninstallZeroGateApproval()}
                              >
                                <ShieldCheck size={12} />{" "}
                                {text(language, "ZeroGate 手机审批", "ZeroGate Mobile Approval")}
                              </button>
                              <button
                                className="lg-btn sm"
                                type="button"
                                onClick={() => {
                                  setNeedUninstallReauth(false);
                                  setZgApprovalChallenge(null);
                                }}
                              >
                                {text(language, "取消", "Cancel")}
                              </button>
                            </div>
                            {zgApprovalChallenge && (
                              <div style={{ fontSize: 12.5, display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                                <span>
                                  {text(language, "等待手机批准，安全核对码：", "Waiting for phone approval, code: ")}
                                  <strong className="mono" style={{ fontSize: 15 }}>{zgApprovalChallenge.code || "-"}</strong>
                                </span>
                                {zgApprovalChallenge.url && (
                                  <a className="lg-btn sm" href={zgApprovalChallenge.url} target="_blank" rel="noreferrer">
                                    {text(language, "打开审批页", "Open Approval Page")}
                                  </a>
                                )}
                              </div>
                            )}
                          </div>
                        )}
                        {keyNotice && <div className="lg-notice success">{keyNotice}</div>}
                        {rotatedKey && (
                          <div className="lg-notice warn" style={{ display: "grid", gap: 4 }}>
                            <strong>{text(language, "新密钥仅显示一次，请妥善更新节点凭据：", "New secret (shown once):")}</strong>
                            <div className="mono" style={{ fontSize: 12 }}>key_id: {rotatedKey.key_id}</div>
                            <div className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>node_secret: {rotatedKey.node_secret}</div>
                            <small>{text(language, "旧密钥过渡期截止：", "Previous key valid until: ")}<span className="mono">{formatTime(rotatedKey.previous_valid_until, language)}</span></small>
                          </div>
                        )}
                      </div>
                    </form>
                  )}
                </div>
              </div>
            );
          })()}

          {tab === "processes" && (
            <NodeProcessesPanel
              nodeId={nodeId}
              nodeName={detail.node.node_name}
              language={language}
              currentUser={currentUser}
              refreshTick={refreshTick}
              processEvents={detail.process_events ?? detail.process_network_events ?? []}
              onSelectEvent={onSelectEvent}
              onMetricsRefreshed={() => load(true)}
            />
          )}

          {tab === "network_defense" && (
            <div style={{ display: "grid", gap: 14 }}>
              <div className="lg-probe-pill-bar">
                <button
                  type="button"
                  className={`lg-probe-pill ${netSubTab === "connections" ? "active" : ""}`}
                  onClick={() => setNetSubTab("connections")}
                >
                  {text(language, "实时连接与端口", "Live Connections")}
                </button>
                <button
                  type="button"
                  className={`lg-probe-pill ${netSubTab === "controls" ? "active" : ""}`}
                  onClick={() => setNetSubTab("controls")}
                >
                  {text(language, "SSH 与防火墙控制", "SSH & Firewall")}
                </button>
                <button
                  type="button"
                  className={`lg-probe-pill ${netSubTab === "bans" ? "active" : ""}`}
                  onClick={() => setNetSubTab("bans")}
                >
                  <span>{text(language, "本机封禁记录", "Node Bans")}</span>
                  <span className="lg-probe-pill-count">{detail.blocks.length}</span>
                </button>
              </div>

              {netSubTab === "connections" && (
                <LiveNetworkPanel
                  language={language}
                  selectedNodeId={nodeId}
                  refreshTick={refreshTick}
                  currentUser={currentUser}
                />
              )}

              {netSubTab === "controls" && (
                <SshFirewallControlPanel
                  language={language}
                  selectedNodeId={nodeId}
                  refreshTick={refreshTick}
                  currentUser={currentUser}
                />
              )}

              {netSubTab === "bans" && (
                <div className="lg-card">
                  <div className="lg-card-head"><h3>{text(language, "本机封禁记录", "Node Active & Historical Bans")}</h3></div>
                  <div className="lg-card-body">
                    {detail.blocks.length ? (
                      <div className="lg-table-wrap">
                        <table className="lg-table">
                          <thead>
                            <tr>
                              <th className="lg-nowrap">IP</th>
                              <th className="lg-nowrap">{translate(language, "rule_id")}</th>
                              <th>{translate(language, "reason")}</th>
                              <th className="lg-nowrap">{text(language, "防火墙", "Firewall")}</th>
                              <th className="lg-nowrap">{translate(language, "blocked_at")}</th>
                              <th className="lg-nowrap">{translate(language, "expires_at")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {detail.blocks.map((b) => (
                              <tr key={b.id}>
                                <td className="mono lg-nowrap">{b.ip}</td>
                                <td className="mono lg-nowrap">{b.rule_id}</td>
                                <td className="lg-col-title">{b.reason}</td>
                                <td className="lg-nowrap">
                                  <span className={`lg-badge ${b.expired ? "closed" : b.firewall_present ? "pass" : "unknown"}`}>
                                    {b.expired
                                      ? text(language, "已过期", "Expired")
                                      : b.firewall_present === false
                                        ? text(language, "待核验", "Unverified")
                                        : b.backend}
                                  </span>
                                </td>
                                <td className="mono lg-nowrap">{formatTime(b.blocked_at, language)}</td>
                                <td className="mono lg-nowrap">{b.expires_at ? formatTime(b.expires_at, language) : text(language, "永久", "Permanent")}</td>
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
              )}
            </div>
          )}

          {tab === "events" && (() => {
            const catMap: Record<Exclude<NodeEventCat, "all">, Array<{ id: string; target_type: string; timestamp: string; severity: string; rule_id: string; subject: string; status: string; title?: string }>> = {
              ssh: detail.ssh_events,
              accounts: detail.account_events,
              files: [...detail.integrity_events, ...detail.baseline_drifts.filter((d) => d.category !== "persistence")],
              persistence: [...detail.persistence_events, ...detail.baseline_drifts.filter((d) => d.category === "persistence")],
              network: detail.network_events ?? detail.process_network_events,
            };
            const allRows = [
              ...catMap.ssh,
              ...catMap.accounts,
              ...catMap.files,
              ...catMap.persistence,
              ...catMap.network,
            ].sort((a, b) => (b.timestamp || "").localeCompare(a.timestamp || ""));
            const rows = eventCat === "all" ? allRows : catMap[eventCat];
            const catPills: Array<{ id: NodeEventCat; label: string; count: number }> = [
              { id: "all", label: text(language, "全部", "All"), count: allRows.length },
              { id: "ssh", label: "SSH", count: catMap.ssh.length },
              { id: "accounts", label: text(language, "账号", "Accounts"), count: catMap.accounts.length },
              { id: "files", label: text(language, "文件", "Files"), count: catMap.files.length },
              { id: "persistence", label: text(language, "持久化", "Persistence"), count: catMap.persistence.length },
              { id: "network", label: text(language, "网络", "Network"), count: catMap.network.length },
            ];
            return (
              <div style={{ display: "grid", gap: 12 }}>
                <div className="lg-probe-pill-bar">
                  {catPills.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      className={`lg-probe-pill ${eventCat === p.id ? "active" : ""}`}
                      onClick={() => setEventCat(p.id)}
                    >
                      <span>{p.label}</span>
                      <span className="lg-probe-pill-count">{p.count}</span>
                    </button>
                  ))}
                </div>
                <div className="lg-card">
                  <div className="lg-card-body">
                    {!rows.length ? (
                      <div className="lg-empty">{translate(language, "noData")}</div>
                    ) : (
                      <div className="lg-table-wrap">
                        <table className="lg-table">
                          <thead>
                            <tr>
                              <th className="lg-nowrap">{translate(language, "timestamp")}</th>
                              <th className="lg-nowrap">{translate(language, "severity")}</th>
                              <th className="lg-nowrap">{translate(language, "rule_id")}</th>
                              <th>{text(language, "风险说明 / 对象", "Summary / Subject")}</th>
                              <th className="lg-nowrap">{translate(language, "status")}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {rows.map((item) => (
                              <tr
                                className="clickable"
                                key={`${item.target_type}-${item.id}`}
                                onClick={() => onSelectEvent({ id: item.id, target_type: item.target_type })}
                              >
                                <td className="mono lg-nowrap">{formatTime(item.timestamp, language)}</td>
                                <td className="lg-nowrap"><SeverityBadge severity={item.severity} language={language} /></td>
                                <td className="mono lg-nowrap">{item.rule_id}</td>
                                <td className="lg-col-title">
                                  <div>{localizeRuleTitle(item.rule_id, item.title || item.subject, language)}</div>
                                  <small className="mono" style={{ color: "var(--lg-muted)", overflowWrap: "anywhere" }}>{item.subject}</small>
                                </td>
                                <td className="lg-nowrap"><EventStatusBadge status={item.status} language={language} /></td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            );
          })()}

          {tab === "checks_policy" && (() => {
            const failCount = detail.checks.filter((c) => c.status === "fail").length;
            const visibleChecks = onlyFailedChecks
              ? detail.checks.filter((c) => c.status === "fail")
              : detail.checks;
            return (
            <div style={{ display: "grid", gap: 14 }}>
              <div className="lg-card">
                <div className="lg-card-head">
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <h3>{text(language, "安全基线体检结果", "Security Checks")}</h3>
                    <span className="lg-badge muted">{detail.checks.length} {text(language, "项", "items")}</span>
                    {failCount > 0 && (
                      <span className="lg-badge high">{failCount} {text(language, "项待加固", "failed")}</span>
                    )}
                  </div>
                  <div className="lg-probe-pill-bar">
                    <button
                      type="button"
                      className={`lg-probe-pill ${!onlyFailedChecks ? "active" : ""}`}
                      onClick={() => setOnlyFailedChecks(false)}
                    >
                      {text(language, "全部", "All")}
                    </button>
                    <button
                      type="button"
                      className={`lg-probe-pill ${onlyFailedChecks ? "active" : ""}`}
                      onClick={() => setOnlyFailedChecks(true)}
                    >
                      {text(language, `仅看失败 (${failCount})`, `Failed (${failCount})`)}
                    </button>
                  </div>
                </div>
                <div className="lg-card-body">
                  {visibleChecks.length ? (
                    <div className="lg-table-wrap">
                      <table className="lg-table">
                        <thead>
                          <tr>
                            <th className="lg-nowrap">ID</th>
                            <th>{text(language, "检查项", "Check")}</th>
                            <th className="lg-nowrap">{translate(language, "severity")}</th>
                            <th className="lg-nowrap">{translate(language, "status")}</th>
                            <th>{text(language, "证据摘要", "Evidence")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {visibleChecks.map((c) => {
                            const isOpen = expandedCheckId === c.check_id;
                            return (
                              <Fragment key={c.check_id}>
                                <tr
                                  className="clickable"
                                  onClick={() => setExpandedCheckId(isOpen ? null : c.check_id)}
                                >
                                  <td className="mono lg-nowrap">
                                    <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                                      {isOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                                      {c.check_id}
                                    </span>
                                  </td>
                                  <td className="lg-col-title">{c.title}</td>
                                  <td className="lg-nowrap"><SeverityBadge severity={c.severity} language={language} /></td>
                                  <td className="lg-nowrap"><CheckStatusBadge status={c.status} language={language} /></td>
                                  <td className="mono lg-col-evidence" style={{ fontSize: 12.5 }}>{c.evidence_summary || "-"}</td>
                                </tr>
                                {isOpen && (
                                  <tr>
                                    <td colSpan={5} style={{ background: "var(--lg-surface-muted)" }}>
                                      <div style={{ display: "grid", gap: 6, fontSize: 12.5 }}>
                                        <div><strong>{text(language, "检查证据：", "Evidence: ")}</strong><span className="mono">{c.evidence_summary || "-"}</span></div>
                                        {c.rationale && <div><strong>{text(language, "风险原因：", "Rationale: ")}</strong>{c.rationale}</div>}
                                        {c.remediation && <div><strong>{text(language, "加固建议：", "Remediation: ")}</strong>{c.remediation}</div>}
                                        {c.business_impact && <div><strong>{text(language, "业务影响：", "Impact: ")}</strong>{c.business_impact}</div>}
                                        {c.verification && <div><strong>{text(language, "验证方式：", "Verification: ")}</strong><span className="mono">{c.verification}</span></div>}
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
                  ) : (
                    <div className="lg-empty">{text(language, "当前筛选下暂无基线检查项。", "No check results match this filter.")}</div>
                  )}
                </div>
              </div>

              <div className="lg-grid-equal">
                <div className="lg-card">
                  <div className="lg-card-head"><h3>{text(language, "当前生效策略", "Applied Policy")}</h3></div>
                  <div className="lg-card-body">
                    {detail.policy_state ? (
                      <div className="lg-evidence-item mono">{JSON.stringify(detail.policy_state, null, 2)}</div>
                    ) : (
                      <div className="lg-empty" style={{ padding: "14px 8px" }}>
                        {text(language, "使用本地默认安全基线策略（revision 0）。", "Using local default baseline policy (revision 0).")}
                      </div>
                    )}
                  </div>
                </div>

                <div className="lg-card">
                  <div className="lg-card-head"><h3>{text(language, "最近扫描健康摘要", "Latest Scan Health")}</h3></div>
                  <div className="lg-card-body">
                    {detail.latest_scan ? (
                      <div style={{ display: "grid", gap: 8, fontSize: 13 }}>
                        <div><strong>{text(language, "最近扫描：", "Last Scan: ")}</strong><span className="mono">{formatTime(detail.latest_scan.finished_at, language)}</span></div>
                        <div><strong>{text(language, "事件 / 差分 / 告警：", "Raw / Diff / Findings: ")}</strong><span className="mono">{number(detail.latest_scan.raw_events)} / {number(detail.latest_scan.diff_events)} / {number(detail.latest_scan.findings)}</span></div>
                        <div><strong>{text(language, "采集器错误：", "Collector Errors: ")}</strong><span className="mono">{number(detail.latest_scan.collector_errors)}</span></div>
                      </div>
                    ) : (
                      <div className="lg-empty" style={{ padding: "14px 8px" }}>{translate(language, "noData")}</div>
                    )}
                  </div>
                </div>
              </div>
            </div>
            );
          })()}
        </>
      )}
    </div>
  );
}
