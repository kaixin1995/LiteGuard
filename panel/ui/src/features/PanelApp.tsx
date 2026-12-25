"use client";

import {
  Activity,
  BellRing,
  Bot,
  CheckSquare,
  ChevronDown,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  RefreshCw,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Sun,
  UserRound,
  Users,
  Wrench,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { AiButlerFloatingDrawer, AiButlerFloatingLauncher } from "@/components/AiButlerBot";
import { AiIntelView } from "@/components/AiIntelView";
import { AccountSecurityModal, InitWizard, LoginGate, UserAdminModal, VaultSealedGate } from "@/components/AuthModals";
import { text } from "@/components/ConsoleCommon";
import { EventDetailDrawer } from "@/components/ConsoleDetails";
import { ShieldOrbit } from "@/components/ConsoleIdentity";
import {
  type ActiveEmergencyAlert,
  AlertBellMenu,
  EmergencyBanner,
  EmergencyPopupModal,
  ToastStack,
  emitToast,
  useEmergencyMonitor,
} from "@/components/EmergencyAlertsCenter";
import {
  ChecksConsoleView,
  DefenseConsoleView,
  EventsConsoleView,
  NodesConsoleView,
  NotificationsConsoleView,
  OverviewConsoleView,
  SettingsConsoleView,
} from "@/components/ConsoleViews";
import {
  clearPanelToken,
  fetchBotProposalsV2,
  fetchCurrentUser,
  fetchJson,
  fetchMaintenanceModeV2,
  fetchNodesV2,
  fetchSettings,
  logoutSession,
  panelToken,
  setCsrfToken,
  updateMaintenanceModeV2,
} from "@/lib/api";
import { API_BASE, STREAM_RECONNECT_MS } from "@/lib/datasets";
import { DEFAULT_PANEL_TIMEZONE, setPanelTimeZone } from "@/lib/format";
import { selectedLanguage, translate } from "@/lib/i18n";
import { selectedRole } from "@/lib/rbac";
import type {
  AuthUser,
  Language,
  PanelRole,
  PanelSettings,
  StreamState,
  V2DefenseTab,
  V2MenuId,
  V2NodeRow,
  V2SettingsTab,
} from "@/types";

interface MenuItem {
  id: V2MenuId;
  group: "monitor" | "security" | "system";
  path: string;
  zh: string;
  en: string;
  descZh: string;
  descEn: string;
  icon: React.ReactNode;
}

const MENU_GROUPS: Array<{ id: MenuItem["group"]; zh: string; en: string }> = [
  { id: "monitor", zh: "监控概览", en: "MONITOR" },
  { id: "security", zh: "安全运营", en: "SECURITY" },
  { id: "system", zh: "智能与系统", en: "SYSTEM" },
];

const CONSOLE_MENUS: MenuItem[] = [
  {
    id: "overview",
    group: "monitor",
    path: "/overview",
    zh: "安全总览",
    en: "Overview",
    descZh: "一屏掌握全网安全态势、待处理重点与服务器健康",
    descEn: "Fleet posture, priority risks, and server health at a glance",
    icon: <LayoutDashboard size={17} />,
  },
  {
    id: "nodes",
    group: "monitor",
    path: "/nodes",
    zh: "服务器",
    en: "Servers",
    descZh: "实时监控资源负载与进程，支持分组接入与一键升级",
    descEn: "Live host resources, processes, enrollment, and remote upgrades",
    icon: <Server size={17} />,
  },
  {
    id: "events",
    group: "security",
    path: "/events",
    zh: "安全事件",
    en: "Events",
    descZh: "所有告警统一归类处置，支持批量降噪与静默规则",
    descEn: "Unified alert triage, full event log, and silence rules",
    icon: <ShieldAlert size={17} />,
  },
  {
    id: "defense",
    group: "security",
    path: "/defense",
    zh: "安全防护",
    en: "Protection",
    descZh: "SSH 与防火墙控制、IP 封禁白名单、实时连接与防御策略",
    descEn: "SSH & firewall controls, bans, live connections, and defense policies",
    icon: <Shield size={17} />,
  },
  {
    id: "checks",
    group: "security",
    path: "/checks",
    zh: "安全体检",
    en: "Security Checks",
    descZh: "24 项主机/容器/组网安全基线评分与一键加固修复",
    descEn: "24 host, container & mesh baseline checks with one-click remediation",
    icon: <CheckSquare size={17} />,
  },
  {
    id: "ai",
    group: "system",
    path: "/ai",
    zh: "AI 安全管家",
    en: "Aegis AI",
    descZh: "灵盾守护 · 自主巡检排障、离线查杀、威胁情报与组网防失联",
    descEn: "Aegis Guard · Autonomous patrol, local AV engine, threat intel, and mesh defense",
    icon: <Bot size={17} />,
  },
  {
    id: "notifications",
    group: "system",
    path: "/notifications",
    zh: "通知推送",
    en: "Notifications",
    descZh: "绑定 Telegram / Webhook / 邮箱，高危告警即时推送",
    descEn: "Configure Telegram, Webhook, and SMTP alert channels & delivery logs",
    icon: <BellRing size={17} />,
  },
  {
    id: "settings",
    group: "system",
    path: "/settings",
    zh: "系统设置",
    en: "Settings",
    descZh: "显示时区、系统健康、AI 大模型接入、账号安全与操作审计",
    descEn: "Timezone, system health, AI models, account 2FA, and audit log",
    icon: <Settings size={17} />,
  },
];

function initialRouteState(): {
  menu: V2MenuId;
  nodeId: string | null;
  defenseTab?: V2DefenseTab;
  settingsTab?: V2SettingsTab;
} {
  if (typeof window === "undefined") return { menu: "overview", nodeId: null };
  const path = window.location.pathname;
  const search = new URLSearchParams(window.location.search);
  const legacyPage = search.get("page");
  if (legacyPage) {
    if (["findings", "incidents", "baseline_drifts"].includes(legacyPage)) return { menu: "events", nodeId: null };
    if (["active_blocks", "attack_fingerprints", "probe_sources"].includes(legacyPage)) {
      return { menu: "defense", nodeId: null, defenseTab: "bans" };
    }
    if (legacyPage === "audit_logs") return { menu: "settings", nodeId: null, settingsTab: "audit" };
    if (legacyPage === "nodes") return { menu: "nodes", nodeId: null };
  }
  if (path.startsWith("/nodes/")) {
    const id = decodeURIComponent(path.slice("/nodes/".length).split("/")[0] || "");
    return { menu: "nodes", nodeId: id || null };
  }
  if (path.startsWith("/nodes")) return { menu: "nodes", nodeId: null };
  if (path.startsWith("/events")) return { menu: "events", nodeId: null };
  if (path.startsWith("/checks") || path.startsWith("/defense/checks")) return { menu: "checks", nodeId: null };
  if (path.startsWith("/defense/bans")) return { menu: "defense", nodeId: null, defenseTab: "bans" };
  if (path.startsWith("/defense/network")) return { menu: "defense", nodeId: null, defenseTab: "network" };
  if (path.startsWith("/defense/policy") || path.startsWith("/policies")) {
    return { menu: "defense", nodeId: null, defenseTab: "policy" };
  }
  if (path.startsWith("/defense") || path.startsWith("/host")) {
    return { menu: "defense", nodeId: null, defenseTab: "protection" };
  }
  if (path.startsWith("/ai")) return { menu: "ai", nodeId: null };
  if (path.startsWith("/notifications") || path.startsWith("/settings/notifications")) {
    return { menu: "notifications", nodeId: null };
  }
  if (path.startsWith("/settings/models")) return { menu: "settings", nodeId: null, settingsTab: "models" };
  if (path.startsWith("/settings/zerogate")) return { menu: "settings", nodeId: null, settingsTab: "zerogate" };
  if (path.startsWith("/settings/account")) return { menu: "settings", nodeId: null, settingsTab: "account" };
  if (path.startsWith("/settings/audit")) return { menu: "settings", nodeId: null, settingsTab: "audit" };
  if (path.startsWith("/settings")) return { menu: "settings", nodeId: null, settingsTab: "general" };
  return { menu: "overview", nodeId: null };
}

export function PanelApp() {
  const [language, setLanguage] = useState<Language>("zh");
  const [theme, setTheme] = useState<"default" | "dark">("default");
  const [role, setRole] = useState<PanelRole>("public");
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [settings, setSettings] = useState<PanelSettings>({});
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [accessMessage, setAccessMessage] = useState("");
  const [menu, setMenu] = useState<V2MenuId>("overview");
  const [activeNodeDetailId, setActiveNodeDetailId] = useState<string | null>(null);
  const [globalNodeId, setGlobalNodeId] = useState("");
  const [range, setRange] = useState("24h");
  const [eventStatusFilter, setEventStatusFilter] = useState<string | undefined>(undefined);
  const [nodeOptions, setNodeOptions] = useState<V2NodeRow[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<{ id: string; target_type: string } | null>(null);
  const [streamState, setStreamState] = useState<StreamState>("idle");
  const [refreshTick, setRefreshTick] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [showSecurityModal, setShowSecurityModal] = useState(false);
  const [showAdminModal, setShowAdminModal] = useState(false);
  const [userPopoverOpen, setUserPopoverOpen] = useState(false);
  const [displayTimezone, setDisplayTimezone] = useState(DEFAULT_PANEL_TIMEZONE);
  const [defenseTab, setDefenseTab] = useState<V2DefenseTab>("protection");
  const [settingsTab, setSettingsTab] = useState<V2SettingsTab>("general");

  const socketRef = useRef<WebSocket | null>(null);
  const socketConnectingRef = useRef(false);
  const streamActiveRef = useRef(false);
  const reconnectRef = useRef<number | null>(null);
  const userMenuRef = useRef<HTMLDivElement>(null);
  const [botDrawerOpen, setBotDrawerOpen] = useState(false);
  const [botPendingCount, setBotPendingCount] = useState(0);
  const [maintEnabled, setMaintEnabled] = useState(false);
  const [maintRemaining, setMaintRemaining] = useState(0);

  const isAuthenticated = role === "private" || Boolean(authUser);
  const canReview = Boolean(
    isAuthenticated && (!authUser || authUser.role === "admin" || authUser.role === "operator"),
  );
  const emergency = useEmergencyMonitor({
    enabled: settingsLoaded && isAuthenticated,
    language,
    refreshTick,
    selectedNodeId: globalNodeId,
  });

  const refreshBotBadge = useCallback(async () => {
    if (!settingsLoaded || !isAuthenticated) return;
    try {
      const [res, maint] = await Promise.all([
        fetchBotProposalsV2({ status: "pending", limit: 1 }),
        fetchMaintenanceModeV2(),
      ]);
      setBotPendingCount(res.pending_count || 0);
      setMaintEnabled(Boolean(maint.enabled));
      setMaintRemaining(maint.remaining_minutes || 0);
    } catch {
      /* ignore */
    }
  }, [settingsLoaded, isAuthenticated]);

  useEffect(() => {
    void refreshBotBadge();
  }, [refreshBotBadge, refreshTick]);

  useEffect(() => {
    if (!selectedEvent || showSecurityModal || showAdminModal || emergency.activePopup) return undefined;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") setSelectedEvent(null);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedEvent, showSecurityModal, showAdminModal, emergency.activePopup]);

  useEffect(() => {
    setLanguage(selectedLanguage());
    const storedTheme = window.localStorage.getItem("liteguard-theme") || window.localStorage.getItem("vps-sentinel-theme");
    if (storedTheme === "dark") setTheme("dark");
    const initRoute = initialRouteState();
    setMenu(initRoute.menu);
    setActiveNodeDetailId(initRoute.nodeId);
    if (initRoute.defenseTab) setDefenseTab(initRoute.defenseTab);
    if (initRoute.settingsTab) setSettingsTab(initRoute.settingsTab);
  }, []);

  useEffect(() => {
    document.documentElement.lang = language === "zh" ? "zh-CN" : "en";
    document.documentElement.dataset.theme = theme;
    document.body.dataset.theme = theme;
    window.localStorage.setItem("liteguard-language", language);
    window.localStorage.setItem("liteguard-theme", theme);
  }, [language, theme]);

  useEffect(() => {
    function onPopState() {
      const next = initialRouteState();
      setMenu(next.menu);
      setActiveNodeDetailId(next.nodeId);
      if (next.defenseTab) setDefenseTab(next.defenseTab);
      if (next.settingsTab) setSettingsTab(next.settingsTab);
    }
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    if (!userPopoverOpen) return undefined;
    function onPointer(e: PointerEvent) {
      if (!userMenuRef.current?.contains(e.target as Node)) setUserPopoverOpen(false);
    }
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
  }, [userPopoverOpen]);

  const navigate = useCallback(
    (
      nextMenu: V2MenuId,
      options?: {
        nodeId?: string | null;
        presetStatus?: string;
        defenseTab?: V2DefenseTab;
        settingsTab?: V2SettingsTab;
      },
    ) => {
      setMenu(nextMenu);
      setMobileMenuOpen(false);
      if (nextMenu === "ai") setBotDrawerOpen(false);
      setEventStatusFilter(options?.presetStatus);
      if (options?.defenseTab) setDefenseTab(options.defenseTab);
      if (options?.settingsTab) setSettingsTab(options.settingsTab);
      const nextNodeId = options?.nodeId === undefined ? null : options.nodeId;
      setActiveNodeDetailId(nextNodeId);
      const targetPath =
        nextMenu === "nodes" && nextNodeId
          ? `/nodes/${encodeURIComponent(nextNodeId)}`
          : nextMenu === "defense" && options?.defenseTab && options.defenseTab !== "protection"
            ? `/defense/${options.defenseTab}`
            : nextMenu === "settings" && options?.settingsTab && options.settingsTab !== "general"
              ? `/settings/${options.settingsTab}`
              : CONSOLE_MENUS.find((m) => m.id === nextMenu)?.path || "/overview";
      if (typeof window !== "undefined" && window.location.pathname !== targetPath) {
        window.history.pushState(null, "", targetPath);
      }
    },
    [],
  );

  const loadNodeSelector = useCallback(async () => {
    try {
      const res = await fetchNodesV2({ limit: 200, offset: 0 });
      setNodeOptions(res.items || []);
    } catch {
      // keep existing selector list cleanly
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const initialRole = selectedRole(undefined, Boolean(panelToken()));
        const nextSettings = await fetchSettings(initialRole);
        if (cancelled) return;
        setSettings(nextSettings);
        const tz = nextSettings.display_timezone || nextSettings.default_timezone || DEFAULT_PANEL_TIMEZONE;
        setPanelTimeZone(tz);
        setDisplayTimezone(tz);
        setCsrfToken(nextSettings.csrf_token);
        setAuthUser(nextSettings.user ?? null);
        const nextRole = selectedRole(nextSettings.role, false);
        if (panelToken() && nextRole !== "private") clearPanelToken();
        setRole(nextRole);
        setSettingsLoaded(true);
      } catch (err) {
        if (cancelled) return;
        setAccessMessage(err instanceof Error ? err.message : String(err));
        setSettingsLoaded(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onVaultSealed = () => {
      setAuthUser(null);
      setRole("public");
      void fetchSettings("public")
        .then((nextSettings) => {
          setSettings(nextSettings);
        })
        .catch(() => {
          setSettings((prev) => ({
            ...prev,
            zerogate: {
              oidc_enabled: prev.zerogate?.oidc_enabled ?? false,
              oidc_only: prev.zerogate?.oidc_only ?? false,
              approval_enabled: prev.zerogate?.approval_enabled ?? false,
              approval_required_for_l2: prev.zerogate?.approval_required_for_l2 ?? false,
              kms_enabled: true,
              kms_sealed: true,
              sealed_reason: prev.zerogate?.sealed_reason || "面板主密钥已被 ZeroGate 远程冻结或密封锁定",
              has_recovery_wrap: prev.zerogate?.has_recovery_wrap ?? true,
              pending_unseal: prev.zerogate?.pending_unseal ?? null,
            },
          }));
        });
    };
    window.addEventListener("liteguard:vault-sealed", onVaultSealed);
    return () => window.removeEventListener("liteguard:vault-sealed", onVaultSealed);
  }, []);

  const connectStream = useCallback(() => {
    if (
      !streamActiveRef.current ||
      socketConnectingRef.current ||
      (socketRef.current &&
        (socketRef.current.readyState === WebSocket.CONNECTING || socketRef.current.readyState === WebSocket.OPEN))
    ) {
      return;
    }
    if (settings.stream_supported === false || typeof window === "undefined" || !("WebSocket" in window)) {
      setStreamState("fallback");
      return;
    }
    socketConnectingRef.current = true;
    setStreamState("connecting");
    fetchJson<{ ticket: string }>("/stream-ticket", "private")
      .then(({ ticket }) => {
        if (!streamActiveRef.current || !socketConnectingRef.current) return;
        const scheme = window.location.protocol === "https:" ? "wss" : "ws";
        const socket = new WebSocket(`${scheme}://${window.location.host}${API_BASE}/stream?ticket=${encodeURIComponent(ticket)}`);
        socketRef.current = socket;
        socket.addEventListener("open", () => {
          socketConnectingRef.current = false;
          setStreamState("live");
        });
        socket.addEventListener("message", (event) => {
          try {
            const payload = JSON.parse(String(event.data || "{}")) as { type?: string };
            if (payload.type === "refresh" && !document.hidden) {
              setRefreshTick((n) => n + 1);
            }
          } catch {
            // ignore malformed heartbeat frame
          }
        });
        socket.addEventListener("close", () => {
          socketConnectingRef.current = false;
          if (socketRef.current === socket) {
            socketRef.current = null;
          }
          if (!streamActiveRef.current) {
            setStreamState("idle");
            return;
          }
          setStreamState("reconnecting");
          if (!reconnectRef.current) {
            reconnectRef.current = window.setTimeout(() => {
              reconnectRef.current = null;
              connectStream();
            }, STREAM_RECONNECT_MS);
          }
        });
        socket.addEventListener("error", () => {
          socketConnectingRef.current = false;
          socket.close();
        });
      })
      .catch(() => {
        socketConnectingRef.current = false;
        setStreamState("fallback");
      });
  }, [settings.stream_supported]);

  useEffect(() => {
    const isVaultSealed = Boolean(settings.zerogate?.kms_sealed);

  if (!settingsLoaded || isVaultSealed || !isAuthenticated) {
      streamActiveRef.current = false;
      return;
    }
    streamActiveRef.current = true;
    void loadNodeSelector();
    connectStream();
    return () => {
      streamActiveRef.current = false;
      socketConnectingRef.current = false;
      socketRef.current?.close();
      socketRef.current = null;
      if (reconnectRef.current) {
        window.clearTimeout(reconnectRef.current);
        reconnectRef.current = null;
      }
    };
  }, [settingsLoaded, isAuthenticated, loadNodeSelector, connectStream]);

  async function applyAuthenticatedSession(user: AuthUser) {
    const nextSettings = await fetchSettings("private");
    setSettings(nextSettings);
    const tz = nextSettings.display_timezone || nextSettings.default_timezone || DEFAULT_PANEL_TIMEZONE;
    setPanelTimeZone(tz);
    setDisplayTimezone(tz);
    setCsrfToken(nextSettings.csrf_token);
    setAuthUser(nextSettings.user ?? user);
    setRole("private");
    setAccessMessage("");
    setSettingsLoaded(true);
    setRefreshTick((n) => n + 1);
  }

  async function logout() {
    streamActiveRef.current = false;
    socketConnectingRef.current = false;
    socketRef.current?.close();
    socketRef.current = null;
    if (reconnectRef.current) {
      window.clearTimeout(reconnectRef.current);
      reconnectRef.current = null;
    }
    if (authUser) {
      await logoutSession().catch(() => undefined);
    }
    clearPanelToken();
    setCsrfToken("");
    setAuthUser(null);
    setRole("public");
    setShowSecurityModal(false);
    setShowAdminModal(false);
    setUserPopoverOpen(false);
    setNodeOptions([]);
    setSelectedEvent(null);
    setStreamState("idle");
    try {
      const nextSettings = await fetchSettings("public");
      setSettings(nextSettings);
      const tz = nextSettings.display_timezone || nextSettings.default_timezone || DEFAULT_PANEL_TIMEZONE;
      setPanelTimeZone(tz);
      setDisplayTimezone(tz);
    } catch {
      // keep clean logged-out state
    }
  }

  const activeMenuObj = CONSOLE_MENUS.find((m) => m.id === menu) || CONSOLE_MENUS[0];
  const activeGroup = MENU_GROUPS.find((group) => group.id === activeMenuObj.group);

  function handleInspectAlert(alert: ActiveEmergencyAlert) {
    emergency.markRead(alert.uid);
    if (alert.kind === "node_offline") {
      navigate("nodes", { nodeId: alert.node_id });
      return;
    }
    if (alert.target_id && alert.target_type) {
      setSelectedEvent({ id: alert.target_id, target_type: alert.target_type });
      return;
    }
    navigate("events");
  }

  const isVaultSealed = Boolean(settings.zerogate?.kms_sealed);

  if (!settingsLoaded || isVaultSealed || !isAuthenticated) {
    return (
      <main className="lg-auth-shell">
        <header className="lg-topbar">
          <div className="lg-topbar-left">
            <span className="lg-brand-icon"><ShieldCheck size={18} /></span>
            <strong>LiteGuard</strong>
          </div>
          <div className="lg-topbar-right">
            <button
              className="lg-btn sm"
              type="button"
              onClick={() => setTheme((t) => (t === "dark" ? "default" : "dark"))}
            >
              {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
              {theme === "dark" ? text(language, "浅色", "Light") : text(language, "深色", "Dark")}
            </button>
            <button
              className="lg-btn sm"
              type="button"
              onClick={() => setLanguage((l) => (l === "zh" ? "en" : "zh"))}
            >
              {language === "zh" ? "EN" : "中文"}
            </button>
          </div>
        </header>
        <section className="lg-auth-body">
          <div className="lg-auth-layout">
            <div className="lg-auth-story">
              <ShieldOrbit className="lg-auth-orbit" />
              <div className="lg-auth-story-copy">
                <div className="lg-eyebrow"><span />{text(language, "主机安全运营", "HOST SECURITY OPERATIONS")}</div>
                <h1>{text(language, "看清风险。", "See the risk.")}<br />{text(language, "守住每一台主机。", "Protect every host.")}</h1>
                <p>{text(language, "在一个控制台里查看服务器状态、研判安全事件并跟踪处置进度。", "Monitor server health, investigate security events, and track response in one console.")}</p>
              </div>
              <div className="lg-auth-story-foot"><ShieldCheck size={15} />{text(language, "LiteGuard · 安全控制台", "LiteGuard · Security Console")}</div>
            </div>
            <div className="lg-auth-form-slot">
              {!settingsLoaded ? (
                <div className="lg-empty" role="status">{translate(language, "loading")}</div>
              ) : isVaultSealed ? (
                <VaultSealedGate
                  language={language}
                  settings={settings}
                  onUnsealed={async () => {
                    const nextSettings = await fetchSettings("public");
                    setSettings(nextSettings);
                  }}
                />
              ) : settings.initialized === false ? (
                <InitWizard
                  language={language}
                  settings={settings}
                  onInitialized={applyAuthenticatedSession}
                />
              ) : (
                <LoginGate
                  language={language}
                  settings={settings}
                  externalMessage={accessMessage}
                  onAuthenticated={applyAuthenticatedSession}
                />
              )}
            </div>
          </div>
        </section>
      </main>
    );
  }

  const displayName = authUser ? authUser.username : text(language, "令牌会话", "Token");
  const displayRole = authUser ? authUser.role : role;

  return (
    <main className="lg-shell">
      {mobileMenuOpen && (
        <div
          className="lg-mobile-backdrop"
          aria-hidden="true"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}
      <aside id="lg-navigation" className={`lg-sidebar ${mobileMenuOpen ? "mobile-open" : ""}`}>
        <div className="lg-brand">
          <span className="lg-brand-icon"><ShieldCheck size={18} /></span>
          <div>
            <strong>LiteGuard</strong>
            <small>{text(language, "轻量主机安全控制台", "Host Security Console")}</small>
          </div>
        </div>
        <nav className="lg-nav" aria-label={text(language, "主导航", "Main Navigation")}>
          {MENU_GROUPS.map((grp) => {
            const items = CONSOLE_MENUS.filter((m) => m.group === grp.id);
            return (
              <div key={grp.id} className="lg-nav-group">
                <div className="lg-nav-group-label">{language === "zh" ? grp.zh : grp.en}</div>
                {items.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    className={`lg-nav-item ${menu === item.id ? "active" : ""}`}
                    aria-current={menu === item.id ? "page" : undefined}
                    onClick={() => navigate(item.id)}
                  >
                    {item.icon}
                    <span>{language === "zh" ? item.zh : item.en}</span>
                    {item.id === "events" && emergency.pendingGroupsCount > 0 && (
                      <span
                        className={`lg-nav-pill ${emergency.urgentCount > 0 ? "danger" : "warn"}`}
                        title={text(
                          language,
                          `待处理 ${emergency.pendingGroupsCount} 项（共 ${emergency.pendingTotalCount} 条原始事件，含 ${emergency.urgentCount} 条高危/严重）`,
                          `${emergency.pendingGroupsCount} pending group(s) (${emergency.pendingTotalCount} events, ${emergency.urgentCount} high/critical)`,
                        )}
                      >
                        {emergency.pendingGroupsCount > 99 ? "99+" : emergency.pendingGroupsCount}
                      </span>
                    )}
                    {item.id === "nodes" && emergency.offlineCount > 0 && (
                      <span className="lg-nav-pill danger">{emergency.offlineCount}</span>
                    )}
                    {item.id === "ai" && botPendingCount > 0 && (
                      <span
                        className="lg-nav-pill warn"
                        title={text(language, `${botPendingCount} 项 AI 方案待审批`, `${botPendingCount} AI approval(s) pending`)}
                      >
                        {botPendingCount > 99 ? "99+" : botPendingCount}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            );
          })}
        </nav>
        <div className="lg-sidebar-foot">
          <div className="mono" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span>{text(language, "服务端版本", "Server")}</span>
            <strong>v{String((settings as unknown as { version?: string })?.version || "0.10.0")}</strong>
          </div>
        </div>
      </aside>

      <section className="lg-main">
        <header className="lg-topbar">
          <div className="lg-topbar-left">
            <button
              className="lg-mobile-menu-btn"
              type="button"
              aria-label={text(language, "主导航", "Main navigation")}
              aria-expanded={mobileMenuOpen}
              aria-controls="lg-navigation"
              onClick={() => setMobileMenuOpen((v) => !v)}
            >
              <Menu size={18} />
            </button>
            <div className="lg-page-heading">
              {activeGroup && <div className="lg-page-kicker">{language === "zh" ? activeGroup.zh : activeGroup.en}</div>}
              <h1>{language === "zh" ? activeMenuObj.zh : activeMenuObj.en}</h1>
              <div className="lg-topbar-desc">{language === "zh" ? activeMenuObj.descZh : activeMenuObj.descEn}</div>
            </div>
          </div>

          <div className="lg-topbar-right">
            {menu !== "ai" &&
              menu !== "notifications" &&
              menu !== "settings" &&
              !(menu === "nodes" && Boolean(activeNodeDetailId)) && (
              <select
                className="lg-select"
                aria-label={text(language, "筛选服务器", "Select Server")}
                value={globalNodeId}
                onChange={(e) => setGlobalNodeId(e.target.value)}
              >
                <option value="">{text(language, "全部服务器", "All Servers")}</option>
                {nodeOptions.map((n) => (
                  <option key={n.node_id} value={n.node_id}>{n.node_name}</option>
                ))}
              </select>
            )}

            {menu === "overview" && (
              <select
                className="lg-select"
                aria-label={text(language, "时间范围", "Time Window")}
                value={range}
                onChange={(e) => setRange(e.target.value)}
              >
                <option value="24h">{text(language, "最近 24 小时", "Last 24h")}</option>
                <option value="7d">{text(language, "最近 7 天", "Last 7d")}</option>
                <option value="30d">{text(language, "最近 30 天", "Last 30d")}</option>
              </select>
            )}

            <span className={`lg-connection lg-badge ${streamState === "live" ? "pass" : "unknown"}`} role="status">
              <Activity size={12} />
              {streamState === "live"
                ? translate(language, "live")
                : streamState === "reconnecting"
                  ? translate(language, "reconnecting")
                  : translate(language, "waiting")}
            </span>

            {canReview && (
              <button
                className={`lg-btn sm lg-maint-trigger${maintEnabled ? " warn" : ""}`}
                aria-label={text(language, "运维模式", "Maintenance mode")}
                aria-pressed={maintEnabled}
                type="button"
                style={
                  maintEnabled
                    ? {
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 5,
                        background: "rgba(245, 158, 11, 0.16)",
                        borderColor: "rgba(245, 158, 11, 0.55)",
                        color: "var(--lg-warn)",
                        fontWeight: 600,
                      }
                    : { display: "inline-flex", alignItems: "center", gap: 5 }
                }
                title={
                  maintEnabled
                    ? text(language, "运维防误报模式已开启（点击关闭）", "Maintenance quiet mode active (click to disable)")
                    : text(language, "开启 60 分钟运维防误报模式：本人 SSH/部署/升级自动识别不误报", "Enable 60-min maintenance mode to avoid self-op false alarms")
                }
                onClick={async () => {
                  try {
                    const next = await updateMaintenanceModeV2({
                      enabled: !maintEnabled,
                      duration_minutes: 60,
                    });
                    setMaintEnabled(next.enabled);
                    setMaintRemaining(next.remaining_minutes);
                    emitToast(
                      next.enabled
                        ? text(language, "已开启 60 分钟运维防误报模式（本人操作自动识别，高危攻击仍保持监控）", "Maintenance quiet mode enabled (60m)")
                        : text(language, "已关闭运维防误报模式", "Maintenance quiet mode disabled"),
                      "ok",
                    );
                  } catch (err) {
                    emitToast(err instanceof Error ? err.message : String(err), "danger");
                  }
                }}
              >
                <Wrench size={13} />
                <span>
                  {maintEnabled
                    ? text(language, `运维中 ${maintRemaining}m`, `Maint ${maintRemaining}m`)
                    : text(language, "运维模式", "Maint")}
                </span>
              </button>
            )}

            {menu !== "ai" && (
              <button
                className="lg-btn sm lg-butler-trigger"
                type="button"
                aria-label={text(language, "灵盾管家", "Aegis")}
                aria-expanded={botDrawerOpen}
                onClick={() => setBotDrawerOpen((v) => !v)}
                title={text(language, "随时呼出灵盾安全管家", "Open Aegis Security Butler")}
                style={{ display: "inline-flex", alignItems: "center", gap: 5 }}
              >
                <Bot size={14} />
                <span>{text(language, "灵盾管家", "Aegis")}</span>
                {botPendingCount > 0 && (
                  <span
                    style={{
                      background: "#ef4444",
                      color: "#fff",
                      borderRadius: 999,
                      padding: "0 6px",
                      fontSize: 11,
                      fontWeight: 700,
                      lineHeight: "17px",
                    }}
                  >
                    {botPendingCount}
                  </span>
                )}
              </button>
            )}

            <AlertBellMenu
              language={language}
              alerts={emergency.alerts}
              unreadCount={emergency.unreadAlerts.length}
              pendingGroupsCount={emergency.pendingGroupsCount}
              pendingTotalCount={emergency.pendingTotalCount}
              soundEnabled={emergency.soundEnabled}
              onToggleSound={emergency.toggleSound}
              onMarkAllRead={emergency.markAllRead}
              onOpenNotifications={() => navigate("notifications")}
              onInspectAlert={handleInspectAlert}
              onOpenEvents={() => navigate("events")}
            />

            <div className="lg-topbar-util-group">
              <button
                className="lg-btn sm"
                type="button"
                onClick={() => {
                  setRefreshTick((n) => n + 1);
                  void loadNodeSelector();
                  emitToast(text(language, "已刷新实时安全数据", "Security data refreshed"), "info");
                }}
                aria-label={translate(language, "refresh")}
                title={translate(language, "refresh")}
              >
                <RefreshCw size={14} />
              </button>

              <button
                className="lg-btn sm"
                type="button"
                onClick={() => setTheme((t) => (t === "dark" ? "default" : "dark"))}
                aria-label={theme === "dark" ? text(language, "切换浅色模式", "Light mode") : text(language, "切换深色模式", "Dark mode")}
                title={theme === "dark" ? text(language, "切换浅色模式", "Light mode") : text(language, "切换深色模式", "Dark mode")}
              >
                {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
              </button>

              <button
                className="lg-btn sm"
                type="button"
                onClick={() => setLanguage((l) => (l === "zh" ? "en" : "zh"))}
                title={text(language, "切换界面语言", "Switch language")}
              >
                {language === "zh" ? "EN" : "中文"}
              </button>
            </div>

            <div className="user-menu-wrap" ref={userMenuRef}>
              <button
                className="lg-btn sm lg-user-trigger"
                type="button"
                aria-label={`${text(language, "账户", "Account")}: ${displayName}`}
                onClick={() => setUserPopoverOpen((v) => !v)}
                aria-expanded={userPopoverOpen}
              >
                <span
                  className={`lg-totp-dot ${authUser?.totp_enabled ? "protected" : "unprotected"}`}
                  title={
                    authUser?.totp_enabled
                      ? text(language, "已开启 TOTP 双因素认证", "TOTP 2FA enabled")
                      : text(language, "未绑定 TOTP 双因素认证", "TOTP 2FA not enabled")
                  }
                />
                <UserRound size={14} />
                <span>{displayName}</span>
                <ChevronDown size={13} />
              </button>
              {userPopoverOpen && (
                <div className="user-popover">
                  <div className="user-popover-head">
                    <span className="user-avatar"><UserRound size={15} /></span>
                    <div>
                      <strong>{displayName}</strong>
                      <small>{displayRole}</small>
                    </div>
                  </div>
                  {authUser && (
                    <div className={`lg-user-mfa-pill ${authUser.totp_enabled ? "ok" : "warn"}`}>
                      {authUser.totp_enabled ? <ShieldCheck size={14} /> : <ShieldOff size={14} />}
                      <span>
                        {authUser.totp_enabled
                          ? text(language, "TOTP 双因素认证已启用", "TOTP 2FA Active")
                          : text(language, "尚未绑定 TOTP 双因素认证", "TOTP 2FA Not Configured")}
                      </span>
                    </div>
                  )}
                  {authUser && (
                    <div className="user-popover-actions">
                      <button
                        className="user-popover-action"
                        type="button"
                        onClick={() => {
                          setUserPopoverOpen(false);
                          setShowSecurityModal(true);
                        }}
                      >
                        <ShieldCheck size={14} />
                        {authUser.totp_enabled
                          ? translate(language, "accountSecurity")
                          : text(language, "绑定 TOTP / 账号安全", "Bind TOTP / Security")}
                      </button>
                      {authUser.role === "admin" && (
                        <button
                          className="user-popover-action"
                          type="button"
                          onClick={() => {
                            setUserPopoverOpen(false);
                            setShowAdminModal(true);
                          }}
                        >
                          <Users size={14} /> {translate(language, "usersAndAudit")}
                        </button>
                      )}
                    </div>
                  )}
                  <button className="logout-button" type="button" onClick={() => void logout()}>
                    <LogOut size={14} /> {translate(language, "logout")}
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <div className={`lg-content-scroll${menu === "ai" ? " lg-viewport-locked" : ""}`}>
          <section className="lg-content" aria-label={language === "zh" ? activeMenuObj.zh : activeMenuObj.en}>
            {emergency.showBanner && (
              <EmergencyBanner
                language={language}
                criticalAlerts={emergency.criticalAlerts}
                offlineCount={emergency.offlineCount}
                onInspect={handleInspectAlert}
                onOpenEvents={() => navigate("events")}
                onDismiss={emergency.dismissBanner}
              />
            )}
            {menu === "overview" ? (
              <OverviewConsoleView
                language={language}
                currentUser={authUser}
                selectedNodeId={globalNodeId}
                range={range}
                refreshTick={refreshTick}
                onNavigate={(m, opts) => navigate(m, opts)}
                onSelectEvent={setSelectedEvent}
                onSelectNode={(nodeId) => navigate("nodes", { nodeId })}
                onOpenButler={() => setBotDrawerOpen(true)}
                onRefreshUser={async () => {
                  const me = await fetchCurrentUser();
                  setAuthUser(me.user);
                  setCsrfToken(me.csrf_token);
                }}
              />
            ) : menu === "nodes" ? (
              <NodesConsoleView
                language={language}
                currentUser={authUser}
                activeNodeId={activeNodeDetailId}
                refreshTick={refreshTick}
                onSelectNode={(nodeId) => navigate("nodes", { nodeId })}
                onSelectEvent={setSelectedEvent}
                onOpenSshFirewall={(nodeId) => {
                  setGlobalNodeId(nodeId);
                  navigate("defense", { defenseTab: "protection" });
                }}
              />
            ) : menu === "events" ? (
              <EventsConsoleView
                language={language}
                currentUser={authUser}
                selectedNodeId={globalNodeId}
                initialStatusFilter={eventStatusFilter}
                refreshTick={refreshTick}
                onSelectEvent={setSelectedEvent}
                onMutated={() => setRefreshTick((n) => n + 1)}
              />
            ) : menu === "defense" ? (
              <DefenseConsoleView
                language={language}
                currentUser={authUser}
                selectedNodeId={globalNodeId}
                initialTab={defenseTab}
                onTabChange={setDefenseTab}
                refreshTick={refreshTick}
                onRefreshUser={async () => {
                  const me = await fetchCurrentUser();
                  setAuthUser(me.user);
                  setCsrfToken(me.csrf_token);
                }}
              />
            ) : menu === "checks" ? (
              <ChecksConsoleView
                language={language}
                currentUser={authUser}
                selectedNodeId={globalNodeId}
                refreshTick={refreshTick}
                onRefreshUser={async () => {
                  const me = await fetchCurrentUser();
                  setAuthUser(me.user);
                  setCsrfToken(me.csrf_token);
                }}
              />
            ) : menu === "ai" ? (
              <AiIntelView
                language={language}
                currentUser={authUser}
                selectedNodeId={globalNodeId}
                onSelectNodeId={setGlobalNodeId}
                pendingProposalsCount={botPendingCount}
                refreshTick={refreshTick}
                onDataChanged={() => void refreshBotBadge()}
                onOpenModelSettings={() => navigate("settings", { settingsTab: "models" })}
                onRefreshUser={async () => {
                  const me = await fetchCurrentUser();
                  setAuthUser(me.user);
                  setCsrfToken(me.csrf_token);
                }}
              />
            ) : menu === "notifications" ? (
              <NotificationsConsoleView
                language={language}
                currentUser={authUser}
                refreshTick={refreshTick}
              />
            ) : (
              <SettingsConsoleView
                language={language}
                currentUser={authUser}
                initialTab={settingsTab}
                onTabChange={setSettingsTab}
                refreshTick={refreshTick}
                displayTimezone={displayTimezone}
                onTimezoneChanged={(tz) => {
                  setPanelTimeZone(tz);
                  setDisplayTimezone(tz);
                  setRefreshTick((n) => n + 1);
                }}
                onOpenSecurityModal={() => setShowSecurityModal(true)}
                onOpenAdminModal={() => setShowAdminModal(true)}
              />
            )}
          </section>
        </div>
      </section>

      <EventDetailDrawer
        target={selectedEvent}
        language={language}
        canReview={canReview}
        currentUser={authUser}
        onClose={() => setSelectedEvent(null)}
        onReviewed={() => setRefreshTick((n) => n + 1)}
      />

      {showSecurityModal && authUser && (
        <AccountSecurityModal
          language={language}
          user={authUser}
          onClose={() => setShowSecurityModal(false)}
          onUserUpdated={(u) => setAuthUser(u)}
        />
      )}

      {showAdminModal && authUser && authUser.role === "admin" && (
        <UserAdminModal
          language={language}
          currentUser={authUser}
          onClose={() => setShowAdminModal(false)}
        />
      )}

      {emergency.activePopup && (
        <EmergencyPopupModal
          language={language}
          alert={emergency.activePopup}
          soundEnabled={emergency.soundEnabled}
          onToggleSound={emergency.toggleSound}
          onInspect={handleInspectAlert}
          onOpenEvents={() => navigate("events")}
          onDismiss={emergency.dismissPopup}
        />
      )}

      {!botDrawerOpen && menu !== "ai" && (
        <AiButlerFloatingLauncher
          language={language}
          pendingCount={botPendingCount}
          onOpen={() => setBotDrawerOpen(true)}
        />
      )}

      <AiButlerFloatingDrawer
        open={botDrawerOpen}
        onClose={() => setBotDrawerOpen(false)}
        language={language}
        currentUser={authUser}
        nodes={nodeOptions}
        selectedNodeId={globalNodeId}
        pendingCount={botPendingCount}
        onDataChanged={() => {
          setRefreshTick((n) => n + 1);
          void refreshBotBadge();
        }}
      />

      <ToastStack />
    </main>
  );
}
