"use client";

import {
  AlertOctagon,
  AlertTriangle,
  Bell,
  BellOff,
  BellRing,
  CheckCheck,
  CheckCircle2,
  ExternalLink,
  Info,
  ServerOff,
  ShieldAlert,
  Volume2,
  VolumeX,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { SeverityBadge, text } from "@/components/ConsoleCommon";
import { fetchOverviewV2 } from "@/lib/api";
import { formatTime } from "@/lib/format";
import { localizeRuleTitle } from "@/lib/i18n";
import type { Language, OverviewV2 } from "@/types";

export interface ActiveEmergencyAlert {
  uid: string;
  kind: "node_offline" | "finding" | "incident" | "drift";
  severity: "critical" | "high" | "medium";
  node_id: string;
  node_name: string;
  title: string;
  rule_id?: string;
  timestamp: string;
  target_type?: string;
  target_id?: string;
  detail?: string;
}

export interface ToastItem {
  id: string;
  message: string;
  tone: "ok" | "warn" | "danger" | "info";
}

const SEEN_STORAGE_KEY = "lg_alert_seen_ids_v1";
const READ_STORAGE_KEY = "lg_alert_read_ids_v1";
const SOUND_STORAGE_KEY = "lg_alert_sound_enabled_v1";

export function emitToast(message: string, tone: ToastItem["tone"] = "info") {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent("lg-toast", { detail: { message, tone } }));
}

function loadIdSet(key: string): Set<string> {
  if (typeof window === "undefined") return new Set();
  try {
    const raw = window.sessionStorage.getItem(key);
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? new Set(parsed.map(String)) : new Set();
  } catch {
    return new Set();
  }
}

function saveIdSet(key: string, set: Set<string>) {
  if (typeof window === "undefined") return;
  try {
    const arr = Array.from(set).slice(-300);
    window.sessionStorage.setItem(key, JSON.stringify(arr));
  } catch {
    // ignore storage quota errors
  }
}

function playEmergencyChime() {
  if (typeof window === "undefined") return;
  try {
    const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const now = ctx.currentTime;
    const tones = [
      { freq: 880, start: 0, dur: 0.14 },
      { freq: 660, start: 0.16, dur: 0.14 },
      { freq: 987.77, start: 0.32, dur: 0.22 },
    ];
    for (const t of tones) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(t.freq, now + t.start);
      gain.gain.setValueAtTime(0.0001, now + t.start);
      gain.gain.exponentialRampToValueAtTime(0.08, now + t.start + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + t.start + t.dur);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + t.start);
      osc.stop(now + t.start + t.dur + 0.02);
    }
    window.setTimeout(() => {
      void ctx.close().catch(() => undefined);
    }, 800);
  } catch {
    // autoplay policy or unsupported audio context
  }
}

function buildAlertsFromOverview(ov: OverviewV2, language: Language): ActiveEmergencyAlert[] {
  const list: ActiveEmergencyAlert[] = [];

  for (const node of ov.node_rankings || []) {
    if (node.status === "offline") {
      list.push({
        uid: `offline:${node.node_id}:${node.last_seen_at || ""}`,
        kind: "node_offline",
        severity: "critical",
        node_id: node.node_id,
        node_name: node.node_name || node.node_id,
        title: text(
          language,
          `服务器离线失联：${node.node_name || node.node_id}`,
          `Server offline: ${node.node_name || node.node_id}`,
        ),
        timestamp: node.last_seen_at || new Date().toISOString(),
        detail: text(
          language,
          "采集端心跳已超时，请排查主机网络、电源状态或 liteguard-agent 服务运行情况。",
          "Agent heartbeat timed out. Verify host network, power, or agent service status.",
        ),
      });
    }
  }

  for (const item of ov.urgent_items || []) {
    const sevRaw = String(item.severity || "high").toLowerCase();
    const severity: "critical" | "high" | "medium" =
      sevRaw === "critical" ? "critical" : sevRaw === "medium" ? "medium" : "high";
    const localized = localizeRuleTitle(item.rule_id || "", item.title || "", language);
    list.push({
      uid: `evt:${item.target_type}:${item.target_id}`,
      kind: item.target_type === "incident" ? "incident" : item.target_type === "baseline_drift" ? "drift" : "finding",
      severity,
      node_id: item.node_id,
      node_name: item.node_name || item.node_id,
      title: localized,
      rule_id: item.rule_id,
      timestamp: item.timestamp,
      target_type: item.target_type,
      target_id: item.target_id,
    });
  }

  return list;
}

export function useEmergencyMonitor({
  enabled,
  language,
  refreshTick,
  selectedNodeId,
}: {
  enabled: boolean;
  language: Language;
  refreshTick: number;
  selectedNodeId?: string;
}) {
  const [alerts, setAlerts] = useState<ActiveEmergencyAlert[]>([]);
  const [urgentCount, setUrgentCount] = useState(0);
  const [pendingTotalCount, setPendingTotalCount] = useState(0);
  const [pendingGroupsCount, setPendingGroupsCount] = useState(0);
  const [offlineCount, setOfflineCount] = useState(0);
  const [readIds, setReadIds] = useState<Set<string>>(() => loadIdSet(READ_STORAGE_KEY));
  const [activePopup, setActivePopup] = useState<ActiveEmergencyAlert | null>(null);
  const [bannerDismissedSig, setBannerDismissedSig] = useState("");
  const [soundEnabled, setSoundEnabled] = useState<boolean>(() => {
    if (typeof window === "undefined") return true;
    return window.localStorage.getItem(SOUND_STORAGE_KEY) !== "false";
  });

  const seenRef = useRef<Set<string>>(loadIdSet(SEEN_STORAGE_KEY));
  const initializedRef = useRef(false);
  const soundEnabledRef = useRef(soundEnabled);
  soundEnabledRef.current = soundEnabled;

  const toggleSound = useCallback(() => {
    setSoundEnabled((prev) => {
      const next = !prev;
      if (typeof window !== "undefined") {
        window.localStorage.setItem(SOUND_STORAGE_KEY, next ? "true" : "false");
      }
      if (next) {
        playEmergencyChime();
        emitToast(text(language, "已开启高危告警声音提醒", "Emergency alert sound enabled"), "ok");
      } else {
        emitToast(text(language, "已静音告警提示音", "Alert chime muted"), "info");
      }
      return next;
    });
  }, [language]);

  const poll = useCallback(async () => {
    if (!enabled) return;
    try {
      const ov = await fetchOverviewV2({
        range: "24h",
        node_id: selectedNodeId || undefined,
      });
      const nextAlerts = buildAlertsFromOverview(ov, language);
      setAlerts(nextAlerts);
      const nextHigh = ov.cards?.pending_high ?? 0;
      const nextTotal = ov.cards?.pending_total ?? nextHigh;
      const nextGroups = ov.cards?.pending_groups ?? nextTotal;
      setUrgentCount(nextHigh);
      setPendingTotalCount(nextTotal);
      setPendingGroupsCount(nextGroups);
      setOfflineCount(ov.cards?.offline_nodes ?? 0);

      if (!initializedRef.current) {
        initializedRef.current = true;
        // Baseline existing historical items so login/reload never spams old popups
        if (seenRef.current.size === 0) {
          for (const a of nextAlerts) seenRef.current.add(a.uid);
          saveIdSet(SEEN_STORAGE_KEY, seenRef.current);
          return;
        }
      }

      const freshCritical = nextAlerts.find(
        (a) => !seenRef.current.has(a.uid) && (a.severity === "critical" || a.kind === "node_offline"),
      );
      let addedAny = false;
      for (const a of nextAlerts) {
        if (!seenRef.current.has(a.uid)) {
          seenRef.current.add(a.uid);
          addedAny = true;
        }
      }
      if (addedAny) {
        saveIdSet(SEEN_STORAGE_KEY, seenRef.current);
      }
      if (freshCritical) {
        setActivePopup(freshCritical);
        if (soundEnabledRef.current) {
          playEmergencyChime();
        }
      }
    } catch {
      // keep silent during background polling
    }
  }, [enabled, language, selectedNodeId]);

  useEffect(() => {
    if (!enabled) {
      setAlerts([]);
      setUrgentCount(0);
      setPendingTotalCount(0);
      setPendingGroupsCount(0);
      setOfflineCount(0);
      setActivePopup(null);
      return;
    }
    void poll();
    const timer = window.setInterval(() => {
      if (!document.hidden) void poll();
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [enabled, poll, refreshTick]);

  const markRead = useCallback((uid: string) => {
    setReadIds((prev) => {
      const next = new Set(prev);
      next.add(uid);
      saveIdSet(READ_STORAGE_KEY, next);
      return next;
    });
  }, []);

  const markAllRead = useCallback(() => {
    setReadIds((prev) => {
      const next = new Set(prev);
      for (const a of alerts) next.add(a.uid);
      saveIdSet(READ_STORAGE_KEY, next);
      return next;
    });
    emitToast(text(language, "已将当前提醒全部标记为已读", "All notifications marked as read"), "ok");
  }, [alerts, language]);

  const unreadAlerts = useMemo(
    () => alerts.filter((a) => !readIds.has(a.uid)),
    [alerts, readIds],
  );

  const criticalAlerts = useMemo(
    () => alerts.filter((a) => a.severity === "critical" || a.kind === "node_offline"),
    [alerts],
  );

  const bannerSig = useMemo(
    () => `${offlineCount}:${criticalAlerts.map((a) => a.uid).slice(0, 5).join(",")}`,
    [offlineCount, criticalAlerts],
  );

  return {
    alerts,
    unreadAlerts,
    criticalAlerts,
    urgentCount,
    pendingTotalCount,
    pendingGroupsCount,
    offlineCount,
    soundEnabled,
    toggleSound,
    activePopup,
    dismissPopup: () => setActivePopup(null),
    showBanner: criticalAlerts.length > 0 && bannerDismissedSig !== bannerSig,
    dismissBanner: () => setBannerDismissedSig(bannerSig),
    markRead,
    markAllRead,
  };
}

export function AlertBellMenu({
  language,
  alerts,
  unreadCount,
  pendingGroupsCount = 0,
  pendingTotalCount = 0,
  soundEnabled,
  onToggleSound,
  onMarkAllRead,
  onOpenNotifications,
  onInspectAlert,
  onOpenEvents,
}: {
  language: Language;
  alerts: ActiveEmergencyAlert[];
  unreadCount: number;
  pendingGroupsCount?: number;
  pendingTotalCount?: number;
  soundEnabled: boolean;
  onToggleSound: () => void;
  onMarkAllRead: () => void;
  onOpenNotifications: () => void;
  onInspectAlert: (alert: ActiveEmergencyAlert) => void;
  onOpenEvents: () => void;
}) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return undefined;
    function onPointer(e: PointerEvent) {
      if (!wrapRef.current?.contains(e.target as Node)) setOpen(false);
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    document.addEventListener("pointerdown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <div className="lg-bell-wrap" ref={wrapRef}>
      <button
        type="button"
        className={`lg-btn sm lg-bell-btn ${unreadCount > 0 ? "has-unread" : ""}`}
        aria-label={text(language, "紧急提醒中心", "Alert Center")}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        title={text(language, "实时安全提醒与弹窗设置", "Real-time Security Alerts")}
      >
        {soundEnabled ? <Bell size={14} /> : <BellOff size={14} />}
        {unreadCount > 0 && (
          <span className="lg-bell-count">{unreadCount > 99 ? "99+" : unreadCount}</span>
        )}
      </button>

      {open && (
        <div className="lg-bell-popover" role="dialog" aria-label={text(language, "紧急提醒中心", "Alert Center")}>
          <div className="lg-bell-head">
            <div>
              <strong>{text(language, "高危与离线紧急提醒", "Urgent & Offline Alerts")}</strong>
              <small>
                {alerts.length > 0
                  ? text(
                      language,
                      `高危/离线 ${alerts.length} 条（未读 ${unreadCount}）${pendingGroupsCount > 0 ? ` · 全部待处理 ${pendingGroupsCount} 项 (${pendingTotalCount} 条)` : ""}`,
                      `${alerts.length} urgent (${unreadCount} unread)${pendingGroupsCount > 0 ? ` · ${pendingGroupsCount} pending group(s)` : ""}`,
                    )
                  : pendingGroupsCount > 0
                    ? text(
                        language,
                        `无紧急高危 · 另有中低危待处理 ${pendingGroupsCount} 项 (${pendingTotalCount} 条)`,
                        `No urgent alerts · ${pendingGroupsCount} lower-priority item(s) pending`,
                      )
                    : text(language, "当前全部主机状态平稳", "All hosts operating normally")}
              </small>
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                type="button"
                className="lg-btn sm"
                onClick={onToggleSound}
                title={soundEnabled ? text(language, "关闭告警提示音", "Mute chime") : text(language, "开启告警提示音", "Enable chime")}
              >
                {soundEnabled ? <Volume2 size={13} /> : <VolumeX size={13} />}
              </button>
              {unreadCount > 0 && (
                <button
                  type="button"
                  className="lg-btn sm"
                  onClick={onMarkAllRead}
                  title={text(language, "全部标为已读", "Mark all read")}
                >
                  <CheckCheck size={13} />
                </button>
              )}
            </div>
          </div>

          <div className="lg-bell-list">
            {alerts.length === 0 ? (
              <div className="lg-bell-empty">
                <CheckCircle2 size={24} style={{ color: "var(--lg-ok)" }} />
                <span>{text(language, "暂无紧急或高危待处理事件", "No urgent or critical alerts")}</span>
              </div>
            ) : (
              alerts.slice(0, 8).map((item) => (
                <button
                  key={item.uid}
                  type="button"
                  className={`lg-bell-item ${item.severity}`}
                  onClick={() => {
                    setOpen(false);
                    onInspectAlert(item);
                  }}
                >
                  <div className="lg-bell-item-top">
                    <span className="lg-bell-item-node">
                      {item.kind === "node_offline" ? <ServerOff size={13} /> : <ShieldAlert size={13} />}
                      <strong>{item.node_name}</strong>
                    </span>
                    <SeverityBadge severity={item.severity} language={language} />
                  </div>
                  <div className="lg-bell-item-title">{item.title}</div>
                  <div className="lg-bell-item-meta mono">
                    <span>{item.rule_id || (item.kind === "node_offline" ? "OFFLINE" : "ALERT")}</span>
                    <span>{formatTime(item.timestamp, language)}</span>
                  </div>
                </button>
              ))
            )}
          </div>

          <div className="lg-bell-foot">
            <button
              type="button"
              className="lg-btn sm"
              onClick={() => {
                setOpen(false);
                onOpenNotifications();
              }}
            >
              <BellRing size={13} />
              {text(language, "通知通道", "Channels")}
            </button>
            <button
              type="button"
              className="lg-btn sm primary"
              onClick={() => {
                setOpen(false);
                onOpenEvents();
              }}
            >
              {text(language, "全部安全事件", "All Events")}
              <ExternalLink size={12} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export function EmergencyBanner({
  language,
  criticalAlerts,
  offlineCount,
  onInspect,
  onOpenEvents,
  onDismiss,
}: {
  language: Language;
  criticalAlerts: ActiveEmergencyAlert[];
  offlineCount: number;
  onInspect: (alert: ActiveEmergencyAlert) => void;
  onOpenEvents: () => void;
  onDismiss: () => void;
}) {
  const lead = criticalAlerts[0];
  if (!lead) return null;

  return (
    <div className="lg-emergency-banner" role="alert">
      <div className="lg-emergency-banner-left">
        <span className="lg-emergency-pulse" aria-hidden="true" />
        <AlertOctagon size={16} />
        <div className="lg-emergency-banner-copy">
          <strong>
            {offlineCount > 0
              ? text(language, `紧急告警：${offlineCount} 台主机离线`, `URGENT: ${offlineCount} host(s) offline`)
              : text(language, `发现 ${criticalAlerts.length} 条严重级别安全告警`, `${criticalAlerts.length} critical alert(s) active`)}
          </strong>
          <span>
            {lead.node_name} · {lead.title}
          </span>
        </div>
      </div>
      <div className="lg-emergency-banner-actions">
        <button type="button" className="lg-btn sm danger" onClick={() => onInspect(lead)}>
          {text(language, "立即查看处置", "Inspect Now")}
        </button>
        <button type="button" className="lg-btn sm" onClick={onOpenEvents}>
          {text(language, "事件列表", "Events")}
        </button>
        <button
          type="button"
          className="lg-emergency-close"
          onClick={onDismiss}
          aria-label={text(language, "收起横幅", "Dismiss banner")}
        >
          <X size={14} />
        </button>
      </div>
    </div>
  );
}

export function EmergencyPopupModal({
  language,
  alert,
  soundEnabled,
  onToggleSound,
  onInspect,
  onOpenEvents,
  onDismiss,
}: {
  language: Language;
  alert: ActiveEmergencyAlert;
  soundEnabled: boolean;
  onToggleSound: () => void;
  onInspect: (alert: ActiveEmergencyAlert) => void;
  onOpenEvents: () => void;
  onDismiss: () => void;
}) {
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") onDismiss();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onDismiss]);

  return (
    <div className="modal-backdrop lg-emergency-backdrop" role="alertdialog" aria-modal="true">
      <div className="lg-emergency-modal">
        <div className="lg-emergency-modal-head">
          <div className="lg-emergency-modal-badge">
            <AlertOctagon size={20} />
            <div>
              <strong>
                {alert.kind === "node_offline"
                  ? text(language, "紧急主机失联告警", "Critical Host Offline Alert")
                  : text(language, "严重安全威胁即时预警", "Critical Security Threat Alert")}
              </strong>
              <small>
                {alert.node_name} · {formatTime(alert.timestamp, language)}
              </small>
            </div>
          </div>
          <button
            type="button"
            className="icon-button"
            onClick={onDismiss}
            aria-label={text(language, "关闭弹窗", "Close alert")}
          >
            <X size={16} />
          </button>
        </div>

        <div className="lg-emergency-modal-body">
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <SeverityBadge severity={alert.severity} language={language} />
            {alert.rule_id && <span className="lg-badge unknown mono">{alert.rule_id}</span>}
            <span className="lg-badge muted">{alert.node_name}</span>
          </div>

          <h3 className="lg-emergency-modal-title">{alert.title}</h3>

          <p className="lg-emergency-modal-desc">
            {alert.detail ||
              text(
                language,
                "系统检测到需要立即关注的高优先级风险，建议立刻点开查看完整证据链与安全处置建议。",
                "A high-priority security event requires immediate attention. Inspect the full evidence chain and safe remediation steps.",
              )}
          </p>
        </div>

        <div className="lg-emergency-modal-foot">
          <button type="button" className="lg-btn sm" onClick={onToggleSound}>
            {soundEnabled ? <Volume2 size={14} /> : <VolumeX size={14} />}
            {soundEnabled ? text(language, "提示音：开", "Sound: On") : text(language, "提示音：关", "Sound: Off")}
          </button>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button type="button" className="lg-btn" onClick={onDismiss}>
              {text(language, "已了解，暂缓", "Dismiss")}
            </button>
            <button
              type="button"
              className="lg-btn"
              onClick={() => {
                onDismiss();
                onOpenEvents();
              }}
            >
              {text(language, "全部事件", "All Events")}
            </button>
            <button
              type="button"
              className="lg-btn primary"
              onClick={() => {
                onDismiss();
                onInspect(alert);
              }}
            >
              <ShieldAlert size={14} />
              {text(language, "立即定位处置", "Inspect & Respond")}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ToastStack() {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  useEffect(() => {
    function onToast(e: Event) {
      const detail = (e as CustomEvent<{ message?: string; tone?: ToastItem["tone"] }>).detail;
      if (!detail?.message) return;
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      const item: ToastItem = { id, message: detail.message, tone: detail.tone || "info" };
      setToasts((prev) => [...prev.slice(-3), item]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 3600);
    }
    window.addEventListener("lg-toast", onToast);
    return () => window.removeEventListener("lg-toast", onToast);
  }, []);

  if (toasts.length === 0) return null;

  return (
    <div className="lg-toast-stack" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`lg-toast ${t.tone}`}>
          {t.tone === "ok" ? (
            <CheckCircle2 size={15} />
          ) : t.tone === "danger" ? (
            <AlertOctagon size={15} />
          ) : t.tone === "warn" ? (
            <AlertTriangle size={15} />
          ) : (
            <Info size={15} />
          )}
          <span>{t.message}</span>
          <button
            type="button"
            className="lg-toast-close"
            onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
            aria-label="close"
          >
            <X size={13} />
          </button>
        </div>
      ))}
    </div>
  );
}
