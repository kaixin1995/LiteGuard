"use client";

import { Lock, QrCode, RefreshCw, ShieldCheck, Smartphone, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { OfflineEmergencyQrBox } from "@/components/AuthModals";
import { text } from "@/components/ConsoleCommon";
import {
  cancelZeroGateApprovalV2,
  fetchAuthStatus,
  reauthSession,
  requestZeroGateApprovalV2,
  waitZeroGateApprovalV2,
} from "@/lib/api";
import type { Language, ZeroGatePublicStatus } from "@/types";

let cachedZgStatus: { fetchedAt: number; value: ZeroGatePublicStatus | null } | null = null;

async function loadZeroGatePublicStatus(): Promise<ZeroGatePublicStatus | null> {
  const now = Date.now();
  if (cachedZgStatus && now - cachedZgStatus.fetchedAt < 30_000) {
    return cachedZgStatus.value;
  }
  try {
    const res = await fetchAuthStatus();
    const zg = res.zerogate ?? null;
    cachedZgStatus = { fetchedAt: now, value: zg };
    return zg;
  } catch {
    return cachedZgStatus?.value ?? null;
  }
}

export function invalidateZeroGateStatusCache() {
  cachedZgStatus = null;
}

/**
 * Unified L2 high-risk verification bar supporting ZeroGate mobile Passkey approval
 * and optional local password + TOTP fallback (automatically hidden when
 * `approval_required_for_l2` is enforced by the backend).
 */
export function L2ReauthPanel({
  language,
  title,
  actionTitle,
  actionDetail,
  targetResource,
  riskLevel = "high",
  submitLabel,
  dangerSubmit = false,
  compact = false,
  onVerified,
  onCancel,
}: {
  language: Language;
  title?: string;
  actionTitle: string;
  actionDetail?: string;
  targetResource?: string;
  riskLevel?: "normal" | "high" | "critical";
  submitLabel?: string;
  dangerSubmit?: boolean;
  compact?: boolean;
  onVerified: () => Promise<void> | void;
  onCancel?: () => void;
}) {
  const [zg, setZg] = useState<ZeroGatePublicStatus | null>(cachedZgStatus?.value ?? null);
  const [zgLoaded, setZgLoaded] = useState(Boolean(cachedZgStatus));
  const [password, setPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [showOfflineQr, setShowOfflineQr] = useState(false);
  const [pendingTicket, setPendingTicket] = useState<{
    ticketId: string;
    code: string;
    url: string;
  } | null>(null);
  const cancelledRef = useRef(false);

  useEffect(() => {
    cancelledRef.current = false;
    void loadZeroGatePublicStatus().then((val) => {
      if (!cancelledRef.current) {
        setZg(val);
        setZgLoaded(true);
      }
    });
    return () => {
      cancelledRef.current = true;
    };
  }, []);

  const approvalEnabled = Boolean(zg?.approval_enabled);
  const approvalForced = Boolean(zg?.approval_enabled && zg?.approval_required_for_l2);

  async function startZeroGateApproval() {
    setBusy(true);
    setErr("");
    setPendingTicket(null);
    try {
      const req = await requestZeroGateApprovalV2({
        action_title: actionTitle,
        action_detail: actionDetail || actionTitle,
        risk_level: riskLevel,
        target_resource: targetResource || "liteguard-panel",
        ttl_seconds: 180,
      });
      if (cancelledRef.current) return;
      setPendingTicket({
        ticketId: req.ticket_id,
        code: req.challenge_code || "",
        url: req.approve_page_url || "",
      });
      for (let i = 0; i < 6; i++) {
        if (cancelledRef.current) return;
        const res = await waitZeroGateApprovalV2(req.ticket_id, {
          timeout: 20,
          action_title: actionTitle,
        });
        if (cancelledRef.current) return;
        if (res.status === "approved") {
          setPendingTicket(null);
          await onVerified();
          return;
        }
        if (res.status !== "pending") {
          setPendingTicket(null);
          setErr(
            text(
              language,
              `ZeroGate 手机审批未通过（状态：${res.status}）`,
              `ZeroGate approval ended (${res.status})`,
            ),
          );
          return;
        }
      }
      setPendingTicket(null);
      setErr(text(language, "ZeroGate 手机审批超时，请重试。", "ZeroGate approval timed out."));
    } catch (e) {
      if (!cancelledRef.current) {
        setPendingTicket(null);
        setErr(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (!cancelledRef.current) {
        setBusy(false);
      }
    }
  }

  async function cancelPendingTicket() {
    const tid = pendingTicket?.ticketId;
    setPendingTicket(null);
    setBusy(false);
    if (tid) {
      void cancelZeroGateApprovalV2(tid);
    }
  }

  async function submitLocalReauth(e: React.FormEvent) {
    e.preventDefault();
    if (!password.trim()) return;
    setBusy(true);
    setErr("");
    try {
      await reauthSession({
        current_password: password,
        mfa_code: mfaCode.trim() || undefined,
      });
      setPassword("");
      setMfaCode("");
      await onVerified();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="lg-card"
      style={{
        borderColor: "var(--lg-warn)",
        padding: compact ? "10px 12px" : undefined,
        display: "grid",
        gap: 8,
      }}
    >
      {!compact && (
        <div className="lg-card-head" style={{ padding: "8px 12px" }}>
          <h3 style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13.5, margin: 0 }}>
            <Lock size={14} />
            {title || text(language, "L2 高危操作二次身份确认（5 分钟内有效）", "L2 Security Verification (Valid 5 min)")}
          </h3>
          {onCancel && (
            <button type="button" className="lg-btn sm" onClick={onCancel} disabled={busy && !pendingTicket}>
              <X size={12} /> {text(language, "取消", "Cancel")}
            </button>
          )}
        </div>
      )}

      <div style={{ padding: compact ? 0 : "0 12px 12px", display: "grid", gap: 8 }}>
        {err && (
          <div className="lg-notice danger" style={{ fontSize: 12, padding: "6px 10px" }}>
            {err}
          </div>
        )}

        {approvalEnabled && (
          <div style={{ display: "grid", gap: 8 }}>
            {pendingTicket ? (
              <div
                className="lg-notice warn"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  flexWrap: "wrap",
                  fontSize: 12.5,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <RefreshCw size={13} className="spin" />
                  <span>{text(language, "等待 ZeroGate 手机端确认…", "Waiting for ZeroGate mobile approval…")}</span>
                  {pendingTicket.code && (
                    <span>
                      {text(language, "安全核对码：", "Code: ")}
                      <strong className="mono" style={{ fontSize: 16 }}>
                        {pendingTicket.code}
                      </strong>
                    </span>
                  )}
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  {pendingTicket.url && (
                    <a
                      className="lg-btn sm primary"
                      href={pendingTicket.url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {text(language, "打开手机审批页", "Open Approval Page")}
                    </a>
                  )}
                  <button
                    type="button"
                    className="lg-btn sm"
                    onClick={() => void cancelPendingTicket()}
                  >
                    {text(language, "取消", "Cancel")}
                  </button>
                </div>
              </div>
            ) : (
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className={`lg-btn sm ${dangerSubmit ? "danger" : "primary"}`}
                  disabled={busy}
                  onClick={() => void startZeroGateApproval()}
                >
                  <Smartphone size={13} />
                  {busy
                    ? text(language, "正在推送手机审批…", "Sending Approval…")
                    : text(language, "推送 ZeroGate 手机审批 (Passkey)", "Approve via ZeroGate Mobile")}
                </button>
                {zg?.offline_emergency_ready && (
                  <button
                    type="button"
                    className="lg-btn sm"
                    disabled={busy}
                    onClick={() => setShowOfflineQr((v) => !v)}
                  >
                    <QrCode size={13} />
                    {text(language, "失联离线扫码", "Offline QR")}
                  </button>
                )}
                {approvalForced && (
                  <span style={{ fontSize: 12, color: "var(--lg-muted)", display: "inline-flex", alignItems: "center", gap: 4 }}>
                    <ShieldCheck size={13} style={{ color: "var(--lg-ok)" }} />
                    {text(language, "已强制手机审批（本地密码旁路已关闭）", "Mobile approval enforced (password bypass disabled)")}
                  </span>
                )}
                {compact && onCancel && (
                  <button type="button" className="lg-btn sm" onClick={onCancel}>
                    {text(language, "取消", "Cancel")}
                  </button>
                )}
              </div>
            )}
            {showOfflineQr && (
              <OfflineEmergencyQrBox
                language={language}
                action="approve"
                title={actionTitle}
                onClose={() => setShowOfflineQr(false)}
                onCompleted={async () => {
                  setShowOfflineQr(false);
                  await onVerified();
                }}
              />
            )}
          </div>
        )}

        {zgLoaded && !approvalForced && (
          <form onSubmit={(e) => void submitLocalReauth(e)} className="lg-filter-bar" style={{ flexWrap: "wrap" }}>
            <input
              className="lg-input"
              style={{ minHeight: compact ? 30 : undefined, fontSize: compact ? 12 : undefined, maxWidth: 180 }}
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={text(language, "当前登录密码", "Current password")}
              required
            />
            <input
              className="lg-input mono"
              style={{ minHeight: compact ? 30 : undefined, fontSize: compact ? 12 : undefined, maxWidth: 160 }}
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              placeholder={text(language, "6 位 TOTP 验证码（如开启）", "6-digit TOTP (if enabled)")}
            />
            <button
              className={`lg-btn sm ${dangerSubmit ? "danger" : "primary"}`}
              type="submit"
              disabled={busy}
            >
              {busy
                ? text(language, "验证中…", "Verifying…")
                : submitLabel || text(language, "验证并执行", "Verify & Execute")}
            </button>
            {compact && onCancel && !approvalEnabled && (
              <button type="button" className="lg-btn sm" onClick={onCancel}>
                {text(language, "取消", "Cancel")}
              </button>
            )}
          </form>
        )}
      </div>
    </div>
  );
}
