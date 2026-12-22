"use client";

import {
  ArchiveRestore,
  ArrowLeft,
  ArrowUpCircle,
  Bot,
  Cpu,
  Database,
  Info,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useAgentUpgradeDispatcher } from "@/components/AgentDistributionCard";
import {
  CheckStatusBadge,
  EventStatusBadge,
  NodeStatusBadge,
  SeverityBadge,
  StatePanel,
  categoryLabel,
  eventStatusLabel,
  text,
} from "@/components/ConsoleCommon";
import { LiveNetworkPanel, RecommendedActionsCard } from "@/components/SecurityActions";
import {
  analyzeEventAiV2,
  fetchAiAnalysesV2,
  fetchEventDetailV2,
  fetchNodeDetailV2,
  humanCorrectKnowledgeV2,
  restoreQuarantineFileV2,
  revokeNodeV2,
  rotateNodeKeyV2,
  submitEventReviewV2,
  updateNodeMetaV2,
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
  | "live_network"
  | "ssh"
  | "accounts"
  | "files"
  | "persistence"
  | "processes"
  | "network"
  | "bans"
  | "checks"
  | "policy"
  | "logs";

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
  const [detail, setDetail] = useState<V2NodeDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [groupId, setGroupId] = useState("");
  const [savingMeta, setSavingMeta] = useState(false);
  const [keyBusy, setKeyBusy] = useState(false);
  const [rotatedKey, setRotatedKey] = useState<V2RotatedKeyResult | null>(null);
  const [keyNotice, setKeyNotice] = useState("");

  useEffect(() => {
    setDetail(null);
    setRotatedKey(null);
    setKeyNotice("");
    setError("");
    setTab("summary");
  }, [nodeId]);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchNodeDetailV2(nodeId);
      setDetail(data);
      setDisplayName(data.node.node_name || "");
      setGroupId(data.node.group_id || "");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [nodeId]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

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

  const tabs: Array<{ id: NodeTabId; label: string }> = [
    { id: "summary", label: text(language, "总览", "Overview") },
    { id: "live_network", label: text(language, "实时连接", "Live Network") },
    { id: "ssh", label: "SSH" },
    { id: "accounts", label: text(language, "账号", "Accounts") },
    { id: "files", label: text(language, "文件", "Files") },
    { id: "persistence", label: text(language, "持久化", "Persistence") },
    { id: "processes", label: text(language, "进程", "Processes") },
    { id: "network", label: text(language, "网络", "Network") },
    { id: "bans", label: text(language, "封禁", "Bans") },
    { id: "checks", label: text(language, "安全检查", "Checks") },
    { id: "policy", label: text(language, "策略", "Policy") },
    { id: "logs", label: text(language, "日志摘要", "Logs Summary") },
  ];

  const isAdmin = currentUser?.role === "admin";
  const upgrade = useAgentUpgradeDispatcher(language, async () => {
    await load();
    await onUpdated();
  });

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
        <button className="lg-btn" type="button" onClick={onBack}>
          <ArrowLeft size={15} /> {text(language, "返回节点列表", "Back to Nodes")}
        </button>
        {detail && (
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <NodeStatusBadge status={detail.node.status} language={language} />
            <span className="mono" style={{ fontSize: 12.5 }}>
              Agent v{detail.node.agent_version}
              {detail.node.arch ? ` (${detail.node.arch})` : ""} · {text(language, "最后上报：", "Last Seen: ")}
              {formatTime(detail.node.last_seen_at, language)}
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
          <div className="lg-notice">
            {detail.node.remote_control_enabled
              ? text(
                  language,
                  `当前节点已开启受限远程控制（最长封禁 ${detail.node.max_ban_seconds}s）。`,
                  `Constrained remote control is enabled on this node (max ban ${detail.node.max_ban_seconds}s).`,
                )
              : text(
                  language,
                  "当前节点处于只读监控与本地自治防御模式，未授权中心端远程写操作；策略/封禁管理仅本地 CLI 生效。",
                  "Node runs in read-only monitoring + local autonomous defense mode; remote write actions require explicit local CLI authorization.",
                )}
          </div>

          <div className="lg-tabs">
            {tabs.map((t) => (
              <button
                key={t.id}
                type="button"
                className={`lg-tab-btn ${tab === t.id ? "active" : ""}`}
                onClick={() => setTab(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>

          {tab === "summary" && (
            <div className="lg-grid-equal">
              <div className="lg-card">
                <div className="lg-card-head">
                  <h3>{detail.node.node_name}</h3>
                  <span className="mono" style={{ fontSize: 12 }}>{detail.node.privacy_mode}</span>
                </div>
                <div className="lg-card-body" style={{ fontSize: 13 }}>
                  <div><strong>CPU：</strong>{detail.node.metrics?.cpu_percent ?? "-"}% ({detail.node.metrics?.cpu_cores ?? "-"} cores)</div>
                  <div><strong>{text(language, "内存：", "Memory: ")}</strong>{detail.node.metrics?.memory_used_percent ?? "-"}% ({bytes(detail.node.metrics?.memory_used_bytes)} / {bytes(detail.node.metrics?.memory_total_bytes)})</div>
                  <div><strong>Agent RSS：</strong>{bytes(detail.node.metrics?.agent_rss_bytes)}</div>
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
                    <h3>{text(language, "节点分组与显示名称", "Node Group & Label")}</h3>
                    <button className="lg-btn sm" type="button" disabled={savingMeta} onClick={() => void toggleArchive()}>
                      {detail.node.meta_status === "archived"
                        ? text(language, "取消归档", "Unarchive")
                        : text(language, "归档节点", "Archive Node")}
                    </button>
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
                      <button className="lg-btn sm" type="button" disabled={keyBusy} onClick={() => void handleRotateKey()}>
                        {text(language, "轮换节点密钥", "Rotate Node Key")}
                      </button>
                      <button className="lg-btn sm danger" type="button" disabled={keyBusy} onClick={() => void handleRevokeNode()}>
                        {text(language, "撤销节点认证", "Revoke Node")}
                      </button>
                    </div>
                    {keyNotice && <div className="lg-notice">{keyNotice}</div>}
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
          )}

          {tab === "live_network" && (
            <LiveNetworkPanel
              language={language}
              selectedNodeId={nodeId}
              refreshTick={refreshTick}
              currentUser={currentUser}
            />
          )}

          {(tab === "ssh" || tab === "accounts" || tab === "files" || tab === "persistence" || tab === "processes" || tab === "network") && (
            <div className="lg-card">
              <div className="lg-card-head">
                <h3>{tabs.find((t) => t.id === tab)?.label}</h3>
                <small style={{ color: "var(--lg-muted)" }}>
                  {text(language, "最近同步：", "Collected at: ")}
                  <span className="mono">{formatTime(detail.node.last_seen_at, language)}</span>
                </small>
              </div>
              <div className="lg-card-body">
                {(() => {
                  const rows = tab === "ssh"
                    ? detail.ssh_events
                    : tab === "accounts"
                      ? detail.account_events
                      : tab === "files"
                        ? [...detail.integrity_events, ...detail.baseline_drifts.filter((d) => d.category !== "persistence")]
                        : tab === "persistence"
                          ? [...detail.persistence_events, ...detail.baseline_drifts.filter((d) => d.category === "persistence")]
                          : tab === "processes"
                            ? (detail.process_events ?? detail.process_network_events)
                            : (detail.network_events ?? detail.process_network_events);
                  if (!rows.length) {
                    return <div className="lg-empty">{translate(language, "noData")}</div>;
                  }
                  return (
                    <div className="lg-table-wrap">
                      <table className="lg-table">
                        <thead>
                          <tr>
                            <th>{translate(language, "timestamp")}</th>
                            <th>{translate(language, "severity")}</th>
                            <th>{translate(language, "rule_id")}</th>
                            <th>{text(language, "风险说明 / 对象", "Summary / Subject")}</th>
                            <th>{translate(language, "status")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {rows.map((item) => (
                            <tr
                              className="clickable"
                              key={item.id}
                              onClick={() => onSelectEvent({ id: item.id, target_type: item.target_type })}
                            >
                              <td className="mono">{formatTime(item.timestamp, language)}</td>
                              <td><SeverityBadge severity={item.severity} language={language} /></td>
                              <td className="mono">{item.rule_id}</td>
                              <td>
                                <div>{localizeRuleTitle(item.rule_id, "title" in item ? item.title : item.subject, language)}</div>
                                <small className="mono" style={{ color: "var(--lg-muted)" }}>{item.subject}</small>
                              </td>
                              <td><EventStatusBadge status={item.status} language={language} /></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  );
                })()}
              </div>
            </div>
          )}

          {tab === "bans" && (
            <div className="lg-card">
              <div className="lg-card-head"><h3>{text(language, "节点封禁记录", "Node Active & Historical Bans")}</h3></div>
              <div className="lg-card-body">
                {detail.blocks.length ? (
                  <div className="lg-table-wrap">
                    <table className="lg-table">
                      <thead>
                        <tr>
                          <th>IP</th>
                          <th>{translate(language, "rule_id")}</th>
                          <th>{translate(language, "reason")}</th>
                          <th>{text(language, "执行状态", "Firewall")}</th>
                          <th>{translate(language, "blocked_at")}</th>
                          <th>{translate(language, "expires_at")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.blocks.map((b) => (
                          <tr key={b.id}>
                            <td className="mono">{b.ip}</td>
                            <td className="mono">{b.rule_id}</td>
                            <td>{b.reason}</td>
                            <td>
                              <span className={`lg-badge ${b.expired ? "closed" : b.firewall_present ? "pass" : "unknown"}`}>
                                {b.expired
                                  ? text(language, "已过期", "Expired")
                                  : b.firewall_present === false
                                    ? text(language, "未确认规则", "Unverified")
                                    : b.backend}
                              </span>
                            </td>
                            <td className="mono">{formatTime(b.blocked_at, language)}</td>
                            <td className="mono">{b.expires_at ? formatTime(b.expires_at, language) : text(language, "永久/本地", "Permanent")}</td>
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

          {tab === "checks" && (
            <div className="lg-card">
              <div className="lg-card-head"><h3>{text(language, "节点基线检查结果", "Node Security Checks")}</h3></div>
              <div className="lg-card-body">
                {detail.checks.length ? (
                  <div className="lg-table-wrap">
                    <table className="lg-table">
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>{text(language, "检查项", "Check")}</th>
                          <th>{translate(language, "severity")}</th>
                          <th>{translate(language, "status")}</th>
                          <th>{text(language, "证据摘要", "Evidence")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.checks.map((c) => (
                          <tr key={c.check_id}>
                            <td className="mono">{c.check_id}</td>
                            <td>{c.title}</td>
                            <td><SeverityBadge severity={c.severity} language={language} /></td>
                            <td><CheckStatusBadge status={c.status} language={language} /></td>
                            <td className="mono">{c.evidence_summary || "-"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="lg-empty">{text(language, "该节点尚未上报基线配置检查结果（未知不等同通过）。", "No check results reported yet (unknown is never treated as pass).")}</div>
                )}
              </div>
            </div>
          )}

          {tab === "policy" && (
            <div className="lg-card">
              <div className="lg-card-head"><h3>{text(language, "节点生效策略状态", "Node Policy State")}</h3></div>
              <div className="lg-card-body">
                {detail.policy_state ? (
                  <div className="lg-evidence-item mono">{JSON.stringify(detail.policy_state, null, 2)}</div>
                ) : (
                  <div className="lg-notice">{text(language, "当前使用节点本地默认配置（revision 0）。", "Node is currently using local baseline defaults (revision 0).")}</div>
                )}
              </div>
            </div>
          )}

          {tab === "logs" && (
            <div className="lg-card">
              <div className="lg-card-head"><h3>{text(language, "采集健康与最近扫描摘要", "Collector Health & Latest Scan")}</h3></div>
              <div className="lg-card-body">
                {detail.latest_scan ? (
                  <div style={{ display: "grid", gap: 8, fontSize: 13 }}>
                    <div><strong>{text(language, "最近扫描完成：", "Last Scan Finished: ")}</strong><span className="mono">{formatTime(detail.latest_scan.finished_at, language)}</span></div>
                    <div><strong>{text(language, "原始事件 / 差分 / 告警：", "Raw / Diff / Findings: ")}</strong><span className="mono">{number(detail.latest_scan.raw_events)} / {number(detail.latest_scan.diff_events)} / {number(detail.latest_scan.findings)}</span></div>
                    <div><strong>{text(language, "采集器错误数：", "Collector Errors: ")}</strong><span className="mono">{number(detail.latest_scan.collector_errors)}</span></div>
                    <div className="lg-evidence-item mono">{JSON.stringify(detail.latest_scan.stage_durations_ms || {}, null, 2)}</div>
                  </div>
                ) : (
                  <div className="lg-empty">{translate(language, "noData")}</div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
