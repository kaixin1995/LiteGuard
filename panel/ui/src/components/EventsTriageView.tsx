"use client";

import {
  Ban,
  BellOff,
  Bot,
  Check,
  CheckCheck,
  CheckCircle2,
  Eye,
  Filter,
  Layers,
  List,
  Loader2,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { SeverityBadge, StatePanel, text } from "@/components/ConsoleCommon";
import { emitToast } from "@/components/EmergencyAlertsCenter";
import {
  deleteEventSuppressionV2,
  fetchEventGroupsV2,
  fetchEventSuppressionsV2,
  runBotPatrolV2,
  triageEventGroupV2,
  triageEventGroupsBulkV2,
} from "@/lib/api";
import { formatTime } from "@/lib/format";
import { localizeEventSubject, localizeRuleTitle } from "@/lib/i18n";
import type {
  AuthUser,
  Language,
  V2EventGroupItem,
  V2EventGroupsResponse,
  V2EventState,
  V2ReviewSuppression,
} from "@/types";

export function EventsGroupedTriageSection({
  language,
  currentUser,
  selectedNodeId,
  refreshTick,
  onSelectEvent,
  onMutated,
}: {
  language: Language;
  currentUser: AuthUser | null;
  selectedNodeId: string;
  refreshTick: number;
  onSelectEvent: (target: { id: string; target_type: string }) => void;
  onMutated?: () => void;
}) {
  const [hintFilter, setHintFilter] = useState<"all" | "verify_risk" | "config_choice" | "likely_noise">("all");
  const [severity, setSeverity] = useState("all");
  const [q, setQ] = useState("");
  const [mergeAcrossNodes, setMergeAcrossNodes] = useState(false);
  const [data, setData] = useState<V2EventGroupsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [aiTriaging, setAiTriaging] = useState(false);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());

  const canReview = Boolean(!currentUser || currentUser.role === "admin" || currentUser.role === "operator");
  const canGlobalSuppress = Boolean(!currentUser || currentUser.all_nodes || currentUser.role === "admin");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetchEventGroupsV2({
        node_id: selectedNodeId || undefined,
        severity,
        hint: hintFilter,
        group_by: mergeAcrossNodes ? "rule" : "node_rule_subject",
        q,
      });
      setData(res);
      setSelectedKeys((prev) => {
        const valid = new Set((res.items || []).map((i) => i.group_key));
        const next = new Set<string>();
        for (const k of prev) {
          if (valid.has(k)) next.add(k);
        }
        return next;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [selectedNodeId, severity, hintFilter, mergeAcrossNodes, q]);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  const items = useMemo(() => data?.items || [], [data]);
  const summary = data?.summary;

  const selectedItems = useMemo(
    () => items.filter((item) => selectedKeys.has(item.group_key)),
    [items, selectedKeys],
  );
  const selectedEventTotal = useMemo(
    () => selectedItems.reduce((acc, item) => acc + item.count, 0),
    [selectedItems],
  );

  function toggleKey(key: string) {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function selectRecommendedNoise() {
    const targets = items.filter((item) => item.hint_kind === "config_choice" || item.hint_kind === "likely_noise");
    if (targets.length === 0) {
      emitToast(text(language, "当前筛选下没有可勾选的配置项或疑似误报", "No config/noise items in current view"), "info");
      return;
    }
    setSelectedKeys(new Set(targets.map((i) => i.group_key)));
    emitToast(
      text(language, `已勾选 ${targets.length} 项配置与常规噪音，可直接一键批量静默`, `Selected ${targets.length} config/noise group(s)`),
      "info",
    );
  }

  function selectAllVisible() {
    if (selectedKeys.size === items.length && items.length > 0) {
      setSelectedKeys(new Set());
    } else {
      setSelectedKeys(new Set(items.map((i) => i.group_key)));
    }
  }

  async function handleSingleGroupAction(
    item: V2EventGroupItem,
    state: V2EventState,
    rememberRule: boolean,
  ) {
    if (!canReview) return;
    setBusyKey(item.group_key);
    try {
      const useGlobal = (item.node_id === "*" || mergeAcrossNodes) && canGlobalSuppress;
      const res = await triageEventGroupV2({
        node_id: useGlobal ? "*" : item.node_id,
        rule_id: item.rule_id,
        subject: item.match_all_subjects ? "*" : item.subject,
        state,
        remember_rule: rememberRule,
        all_nodes: useGlobal,
        match_all_subjects: item.match_all_subjects,
      });
      const count = res.result?.updated_count ?? item.count;
      emitToast(
        rememberRule
          ? text(language, `已处理 ${count} 条事件，并记住静默规则（后续不再重复提醒）`, `Resolved ${count} event(s) & saved silence rule`)
          : text(language, `已一次性关闭 ${count} 条同类事件`, `Resolved ${count} event(s)`),
        "ok",
      );
      await load();
      onMutated?.();
    } catch (err) {
      emitToast(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setBusyKey(null);
    }
  }

  async function handleBulkAction(state: V2EventState, rememberRule: boolean) {
    if (!canReview || selectedItems.length === 0) return;
    setBusyKey("__bulk__");
    try {
      const payloadItems = selectedItems.map((item) => {
        const useGlobal = (item.node_id === "*" || mergeAcrossNodes) && canGlobalSuppress;
        return {
          node_id: useGlobal ? "*" : item.node_id,
          rule_id: item.rule_id,
          subject: item.match_all_subjects ? "*" : item.subject,
          all_nodes: useGlobal,
          match_all_subjects: item.match_all_subjects,
        };
      });
      const res = await triageEventGroupsBulkV2({
        items: payloadItems,
        state,
        remember_rule: rememberRule,
      });
      setSelectedKeys(new Set());
      emitToast(
        rememberRule
          ? text(
              language,
              `批量完成：已清理 ${res.updated_count} 条事件，新增 ${res.rules_created} 条长期静默规则`,
              `Resolved ${res.updated_count} event(s) and saved ${res.rules_created} silence rule(s)`,
            )
          : text(language, `批量完成：已关闭 ${res.updated_count} 条事件`, `Closed ${res.updated_count} event(s)`),
        "ok",
      );
      await load();
      onMutated?.();
    } catch (err) {
      emitToast(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setBusyKey(null);
    }
  }

  async function handleAiAutoTriage() {
    if (!canReview || aiTriaging) return;
    setAiTriaging(true);
    try {
      const res = await runBotPatrolV2({
        node_id: selectedNodeId || undefined,
      });
      const autoCount = (res.tool_trace || []).filter(
        (t) => t.ok && (t.tool === "auto_triage_verified_events" || t.tool === "auto_execute_l1_remediation"),
      ).length;
      emitToast(
        text(
          language,
          autoCount > 0
            ? `AI 管家已完成实机查证：自动闭环 ${autoCount} 项，新提案 ${res.new_proposals_count ?? 0} 项`
            : `AI 管家已完成实机查证，新提案 ${res.new_proposals_count ?? 0} 项（可在「AI 安全管家」查看完整过程）`,
          `AI Butler finished verification: ${autoCount} auto-resolved, ${res.new_proposals_count ?? 0} proposal(s)`,
        ),
        "ok",
      );
      await load();
      onMutated?.();
    } catch (err) {
      emitToast(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setAiTriaging(false);
    }
  }

  return (
    <div style={{ display: "grid", gap: 12 }}>
      {/* Concise Triage Overview & Quick Filter Pills */}
      <div className="lg-card">
        <div className="lg-card-body" style={{ gap: 10 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <Sparkles size={16} style={{ color: "var(--lg-accent)" }} />
              <strong>
                {summary
                  ? text(
                      language,
                      `待处理 ${summary.total_pending_events} 条 → 已归并为 ${summary.total_groups} 项`,
                      `${summary.total_pending_events} pending → grouped into ${summary.total_groups} item(s)`,
                    )
                  : text(language, "智能归类快速处置", "Smart Grouped Triage")}
              </strong>
              <small style={{ color: "var(--lg-muted)" }}>
                {text(
                  language,
                  "L1 自主模式下，新增事件会由 AI 管家自动实机查证、归档误报并修复安全隐患；也可随时手动一键触发或批量处理。",
                  "In L1 autonomous mode, AI Butler auto-verifies & resolves new events; trigger manually or bulk-triage anytime.",
                )}
              </small>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              {canReview && (
                <button
                  type="button"
                  className="lg-btn primary sm"
                  disabled={aiTriaging}
                  onClick={() => void handleAiAutoTriage()}
                >
                  {aiTriaging ? <Loader2 size={13} className="spin" /> : <Bot size={13} />}
                  <span>
                    {aiTriaging
                      ? text(language, "AI 实机查证处置中…", "AI verifying…")
                      : text(language, "AI 立即查证并自动处理", "AI Auto-Verify & Resolve")}
                  </span>
                </button>
              )}
              <label className="node-scope-check" style={{ margin: 0 }}>
                <input
                  type="checkbox"
                  checked={mergeAcrossNodes}
                  onChange={(e) => {
                    setSelectedKeys(new Set());
                    setMergeAcrossNodes(e.target.checked);
                  }}
                />
                <Layers size={13} />
                <span>{text(language, "按规则跨服合并同类", "Merge same rule across servers")}</span>
              </label>
            </div>
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <div className="lg-probe-pill-bar">
              {(
                [
                  { id: "all", zh: "全部待处理", en: "All", count: summary?.total_groups },
                  { id: "verify_risk", zh: "建议核查", en: "Verify", count: summary?.verify_risk_groups },
                  { id: "config_choice", zh: "配置/自用容器", en: "Config", count: summary?.config_choice_groups },
                  { id: "likely_noise", zh: "高概率误报", en: "Likely Noise", count: summary?.likely_noise_groups },
                ] as const
              ).map((pill) => (
                <button
                  key={pill.id}
                  type="button"
                  className={`lg-probe-pill ${hintFilter === pill.id ? "active" : ""}`}
                  onClick={() => setHintFilter(pill.id)}
                >
                  <span>{language === "zh" ? pill.zh : pill.en}</span>
                  {pill.count !== undefined && <span className="lg-probe-pill-count">{pill.count}</span>}
                </button>
              ))}
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <select className="lg-select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="all">{text(language, "全部级别", "All Severities")}</option>
                <option value="critical">{text(language, "严重", "Critical")}</option>
                <option value="high">{text(language, "高危", "High")}</option>
                <option value="medium">{text(language, "中危", "Medium")}</option>
                <option value="low">{text(language, "低危", "Low")}</option>
              </select>
              <input
                className="lg-input"
                style={{ width: 190 }}
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder={text(language, "搜索规则/主机/路径...", "Filter rule, host, path...")}
              />
              {canReview && items.length > 0 && (
                <>
                  <button type="button" className="lg-btn sm" onClick={selectRecommendedNoise}>
                    <Filter size={13} />
                    {text(language, "勾选配置与噪音项", "Select Config/Noise")}
                  </button>
                  <button type="button" className="lg-btn sm" onClick={selectAllVisible}>
                    <CheckCheck size={13} />
                    {selectedKeys.size === items.length
                      ? text(language, "取消全选", "Clear")
                      : text(language, "全选本页", "Select All")}
                  </button>
                </>
              )}
            </div>
          </div>

          {/* Batch Action Bar */}
          {canReview && selectedItems.length > 0 && (
            <div className="lg-triage-bulk-bar">
              <span>
                {text(
                  language,
                  `已选中 ${selectedItems.length} 组（共 ${selectedEventTotal} 条待处理告警）`,
                  `Selected ${selectedItems.length} group(s) (${selectedEventTotal} events)`,
                )}
              </span>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="lg-btn sm primary"
                  disabled={busyKey !== null}
                  onClick={() => void handleBulkAction("accepted", true)}
                >
                  <ShieldCheck size={13} />
                  {text(language, "批量信任并以后不再提醒", "Trust & Silence Selected")}
                </button>
                <button
                  type="button"
                  className="lg-btn sm"
                  disabled={busyKey !== null}
                  onClick={() => void handleBulkAction("false_positive", true)}
                >
                  <Ban size={13} />
                  {text(language, "批量标为误报并静默", "Mark Noise & Silence")}
                </button>
                <button
                  type="button"
                  className="lg-btn sm"
                  disabled={busyKey !== null}
                  onClick={() => void handleBulkAction("closed", false)}
                >
                  <Check size={13} />
                  {text(language, "仅关闭本次", "Close Once")}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      <StatePanel loading={loading && !data} error={error} empty={false} language={language} />

      {!loading && items.length === 0 && !error && (
        <div className="lg-card">
          <div className="lg-empty" style={{ display: "grid", justifyItems: "center", gap: 8, padding: "40px 16px" }}>
            <CheckCircle2 size={32} style={{ color: "var(--lg-ok)" }} />
            <strong>{text(language, "全部待处理安全事件已清零！", "All pending security events are cleared!")}</strong>
            <small style={{ color: "var(--lg-muted)" }}>
              {text(
                language,
                "您可在「全部明细列表」查看历史记录，或在「已静默规则」管理长期信任项。",
                "Browse history in Full List or manage silence rules in Silence Rules.",
              )}
            </small>
          </div>
        </div>
      )}

      {items.length > 0 && (
        <div className="lg-triage-list">
          {items.map((item) => {
            const checked = selectedKeys.has(item.group_key);
            const busy = busyKey === item.group_key || busyKey === "__bulk__";
            const hintTone =
              item.hint_kind === "likely_noise"
                ? "pass"
                : item.hint_kind === "config_choice"
                  ? "info"
                  : "warn";
            const hintLabel =
              item.hint_kind === "likely_noise"
                ? text(language, "高概率误报", "Likely Noise")
                : item.hint_kind === "config_choice"
                  ? text(language, "配置/自用容器", "Config Choice")
                  : text(language, "建议核查", "Verify Risk");

            return (
              <div key={item.group_key} className={`lg-triage-card ${checked ? "selected" : ""}`}>
                <div className="lg-triage-card-main">
                  {canReview && (
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleKey(item.group_key)}
                      aria-label={`select ${item.rule_id}`}
                      style={{ marginTop: 3, width: 16, height: 16, flexShrink: 0 }}
                    />
                  )}
                  <div style={{ flex: 1, minWidth: 0, display: "grid", gap: 5 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      <SeverityBadge severity={item.severity} language={language} />
                      <span className="lg-badge unknown mono">{item.rule_id}</span>
                      <span className={`lg-badge ${hintTone}`}>{hintLabel}</span>
                      {item.count > 1 && (
                        <span className="lg-badge high mono">
                          {text(language, `合并 ${item.count} 条`, `×${item.count}`)}
                        </span>
                      )}
                      <span className="mono" style={{ fontSize: 12, fontWeight: 650, color: "var(--lg-text)" }}>
                        {item.node_name}
                      </span>
                      <small className="mono" style={{ color: "var(--lg-muted)", marginLeft: "auto" }}>
                        {formatTime(item.latest_timestamp, language)}
                      </small>
                    </div>

                    <div style={{ fontWeight: 700, fontSize: 14, color: "var(--lg-text)" }}>
                      {localizeRuleTitle(item.rule_id, item.title, language)}
                    </div>

                    <div className="mono" style={{ fontSize: 12, color: "var(--lg-muted)", wordBreak: "break-all" }}>
                      {localizeEventSubject(item.display_subject || item.subject, language)}
                    </div>

                    <div className="lg-triage-hint-line">
                      {language === "zh" ? item.hint_zh : item.hint_en}
                    </div>
                  </div>
                </div>

                <div className="lg-triage-card-actions">
                  {canReview && (
                    <>
                      <button
                        type="button"
                        className="lg-btn sm primary"
                        disabled={busy}
                        onClick={() => void handleSingleGroupAction(item, "accepted", true)}
                        title={text(language, "接受并记住规则，以后同类不再提醒", "Accept & silence future matches")}
                      >
                        <ShieldCheck size={13} />
                        {text(language, "信任并静默", "Trust & Silence")}
                      </button>
                      <button
                        type="button"
                        className="lg-btn sm"
                        disabled={busy}
                        onClick={() => void handleSingleGroupAction(item, "false_positive", true)}
                        title={text(language, "标记为误报并永久静默同类", "Mark false positive & silence")}
                      >
                        <BellOff size={13} />
                        {text(language, "误报静默", "False Positive")}
                      </button>
                      <button
                        type="button"
                        className="lg-btn sm"
                        disabled={busy}
                        onClick={() => void handleSingleGroupAction(item, "closed", false)}
                        title={text(language, "只关闭当前这批积压，下次再出现仍会提醒", "Close current batch only")}
                      >
                        <Check size={13} />
                        {text(language, "仅关闭本次", "Close Once")}
                      </button>
                    </>
                  )}
                  <button
                    type="button"
                    className="lg-btn sm"
                    onClick={() =>
                      onSelectEvent({ id: item.sample_target_id, target_type: item.sample_target_type })
                    }
                  >
                    <Eye size={13} />
                    {text(language, "详情", "Detail")}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function EventSuppressionsPanel({
  language,
  currentUser,
  refreshTick,
  onMutated,
}: {
  language: Language;
  currentUser: AuthUser | null;
  refreshTick: number;
  onMutated?: () => void;
}) {
  const [items, setItems] = useState<V2ReviewSuppression[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const canReview = Boolean(!currentUser || currentUser.role === "admin" || currentUser.role === "operator");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetchEventSuppressionsV2();
      setItems(res.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  async function removeRule(id: string) {
    setDeletingId(id);
    try {
      await deleteEventSuppressionV2(id);
      emitToast(text(language, "已删除静默规则，后续命中将重新提醒", "Silence rule removed"), "ok");
      await load();
      onMutated?.();
    } catch (err) {
      emitToast(err instanceof Error ? err.message : String(err), "danger");
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <div className="lg-card">
      <div className="lg-card-head">
        <div>
          <h3>{text(language, "已生效的长期静默 / 信任规则", "Active Silence / Trust Rules")}</h3>
          <small style={{ color: "var(--lg-muted)" }}>
            {text(
              language,
              "命中以下规则的新告警会自动归档，不会再进入待处理队列或弹窗打扰；删除规则即可随时恢复提醒。",
              "Matching alerts are auto-archived without popping up; delete a rule anytime to resume alerts.",
            )}
          </small>
        </div>
      </div>
      <div className="lg-card-body">
        <StatePanel loading={loading && items.length === 0} error={error} empty={!loading && items.length === 0} language={language} />
        {items.length > 0 && (
          <div className="lg-table-wrap">
            <table className="lg-table">
              <thead>
                <tr>
                  <th>{text(language, "适用主机", "Scope")}</th>
                  <th>{text(language, "规则编号", "Rule")}</th>
                  <th>{text(language, "匹配对象", "Subject Pattern")}</th>
                  <th>{text(language, "自动处置", "Auto Action")}</th>
                  <th>{text(language, "已静默次数", "Hits")}</th>
                  <th>{text(language, "创建人 / 时间", "Created")}</th>
                  {canReview && <th>{text(language, "操作", "Action")}</th>}
                </tr>
              </thead>
              <tbody>
                {items.map((rule) => (
                  <tr key={rule.id}>
                    <td className="mono">{rule.node_name}</td>
                    <td className="mono">{rule.rule_id}</td>
                    <td className="mono" style={{ maxWidth: 320, wordBreak: "break-all" }}>
                      {rule.subject_pattern === "*"
                        ? text(language, "全部对象 (*)", "All subjects (*)")
                        : rule.subject_pattern}
                    </td>
                    <td>
                      <span className={`lg-badge ${rule.action_state === "false_positive" ? "muted" : "pass"}`}>
                        {rule.action_state === "false_positive"
                          ? text(language, "自动标为误报", "Auto False Positive")
                          : rule.action_state === "accepted"
                            ? text(language, "自动信任接受", "Auto Accepted")
                            : text(language, "自动关闭", "Auto Closed")}
                      </span>
                    </td>
                    <td className="mono">{rule.hit_count}</td>
                    <td>
                      <div>{rule.created_by || "-"}</div>
                      <small className="mono" style={{ color: "var(--lg-muted)" }}>
                        {formatTime(rule.created_at, language)}
                      </small>
                    </td>
                    {canReview && (
                      <td>
                        <button
                          type="button"
                          className="lg-btn sm danger"
                          disabled={deletingId === rule.id}
                          onClick={() => void removeRule(rule.id)}
                        >
                          <Trash2 size={12} />
                          {text(language, "恢复提醒", "Resume")}
                        </button>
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
  );
}

export function EventsModeTabs({
  language,
  mode,
  onChange,
  suppressionCount,
}: {
  language: Language;
  mode: "triage" | "list" | "suppressions";
  onChange: (next: "triage" | "list" | "suppressions") => void;
  suppressionCount?: number;
}) {
  return (
    <div className="lg-tabs" style={{ borderBottom: "none", paddingBottom: 0 }}>
      <button
        type="button"
        className={`lg-tab-btn ${mode === "triage" ? "active" : ""}`}
        onClick={() => onChange("triage")}
      >
        <Sparkles size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
        {text(language, "智能归类处理（推荐）", "Smart Grouped Triage")}
      </button>
      <button
        type="button"
        className={`lg-tab-btn ${mode === "list" ? "active" : ""}`}
        onClick={() => onChange("list")}
      >
        <List size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
        {text(language, "全部明细列表", "Full Event List")}
      </button>
      <button
        type="button"
        className={`lg-tab-btn ${mode === "suppressions" ? "active" : ""}`}
        onClick={() => onChange("suppressions")}
      >
        <BellOff size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
        {text(language, "已静默规则", "Silence Rules")}
        {typeof suppressionCount === "number" && suppressionCount > 0 ? ` (${suppressionCount})` : ""}
      </button>
    </div>
  );
}
