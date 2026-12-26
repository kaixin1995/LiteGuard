"use client";

import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { translate } from "@/lib/i18n";
import type { Language } from "@/types";

export function text(language: Language, zh: string, en: string): string {
  return language === "zh" ? zh : en;
}

export async function copyTextToClipboard(value: string): Promise<boolean> {
  if (!value) return false;
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // Fallback below for non-HTTPS LAN origins
  }
  if (typeof document === "undefined") return false;
  try {
    const area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-9999px";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

export function severityLabel(severity: string, language: Language): string {
  const norm = String(severity || "unknown").toLowerCase();
  if (norm === "critical") return text(language, "严重", "Critical");
  if (norm === "high") return text(language, "高危", "High");
  if (norm === "medium") return text(language, "中危", "Medium");
  if (norm === "low") return text(language, "低危", "Low");
  if (norm === "info") return text(language, "提示", "Info");
  return norm;
}

export function SeverityBadge({ severity, language }: { severity: string; language: Language }) {
  const norm = String(severity || "low").toLowerCase();
  const icon = norm === "critical" || norm === "high"
    ? <ShieldAlert size={12} />
    : norm === "medium"
      ? <AlertTriangle size={12} />
      : <ShieldCheck size={12} />;
  return (
    <span className={`lg-badge ${norm}`}>
      {icon}
      {severityLabel(norm, language)}
    </span>
  );
}

export function eventStatusLabel(status: string, language: Language): string {
  switch (String(status || "needs_review").toLowerCase()) {
    case "needs_review":
      return text(language, "待处理", "Needs Review");
    case "investigating":
      return text(language, "处理中", "Investigating");
    case "confirmed":
      return text(language, "已确认风险", "Confirmed");
    case "false_positive":
      return text(language, "误报", "False Positive");
    case "accepted":
      return text(language, "已接受风险", "Accepted Risk");
    case "closed":
      return text(language, "已关闭", "Closed");
    default:
      return status;
  }
}

export function EventStatusBadge({ status, language }: { status: string; language: Language }) {
  const norm = String(status || "needs_review").toLowerCase();
  return <span className={`lg-badge ${norm}`}>{eventStatusLabel(norm, language)}</span>;
}

export function NodeStatusBadge({ status, language }: { status: string; language: Language }) {
  const norm = String(status || "offline").toLowerCase();
  const label = norm === "fresh"
    ? text(language, "在线", "Online")
    : norm === "stale"
      ? text(language, "波动观察", "Suspect")
      : norm === "archived"
        ? text(language, "已下线", "Decommissioned")
        : text(language, "确认离线", "Offline");
  return <span className={`lg-badge ${norm}`}>{label}</span>;
}

export function CheckStatusBadge({
  status,
  language,
}: {
  status: "pass" | "fail" | "unknown" | "not_applicable";
  language: Language;
}) {
  if (status === "pass") {
    return (
      <span className="lg-badge pass">
        <CheckCircle2 size={12} /> {text(language, "通过", "Pass")}
      </span>
    );
  }
  if (status === "fail") {
    return (
      <span className="lg-badge critical">
        <XCircle size={12} /> {text(language, "失败", "Fail")}
      </span>
    );
  }
  if (status === "unknown") {
    return (
      <span className="lg-badge unknown">
        <HelpCircle size={12} /> {text(language, "未知", "Unknown")}
      </span>
    );
  }
  return <span className="lg-badge not_applicable">{text(language, "不适用", "N/A")}</span>;
}

export function StatePanel({
  loading,
  error,
  empty,
  language,
  emptyMessage,
}: {
  loading?: boolean;
  error?: string;
  empty?: boolean;
  language: Language;
  emptyMessage?: string;
}) {
  if (error) {
    return <div className="status-banner-error">{error}</div>;
  }
  if (loading) {
    return <div className="lg-empty">{translate(language, "loading")}</div>;
  }
  if (empty) {
    return <div className="lg-empty">{emptyMessage || translate(language, "noData")}</div>;
  }
  return null;
}

const CATEGORY_LABELS: Record<string, { zh: string; en: string }> = {
  ssh: { zh: "SSH 安全", en: "SSH" },
  user: { zh: "系统用户", en: "User" },
  account: { zh: "账号权限", en: "Accounts" },
  accounts: { zh: "账号权限", en: "Accounts" },
  privilege: { zh: "权限变更", en: "Privilege" },
  persistence: { zh: "持久化项", en: "Persistence" },
  process: { zh: "进程行为", en: "Process" },
  processes: { zh: "进程行为", en: "Process" },
  network: { zh: "网络安全", en: "Network" },
  web: { zh: "Web 安全", en: "Web" },
  file: { zh: "文件完整性", en: "Integrity" },
  integrity: { zh: "文件完整性", en: "Integrity" },
  file_integrity: { zh: "文件完整性", en: "File Integrity" },
  docker: { zh: "Docker 容器", en: "Docker" },
  rootkit: { zh: "Rootkit", en: "Rootkit" },
  config_risk: { zh: "配置风险", en: "Config Risk" },
  system: { zh: "系统运行", en: "System" },
  incident: { zh: "关联事件", en: "Incident" },
  baseline: { zh: "基线漂移", en: "Baseline" },
  baseline_drift: { zh: "基线漂移", en: "Baseline Drift" },
};

export function categoryLabel(category: string, language: Language): string {
  const norm = String(category || "").trim().toLowerCase();
  if (!norm) return "-";
  const entry = CATEGORY_LABELS[norm];
  if (entry) return text(language, entry.zh, entry.en);
  return category || "-";
}
