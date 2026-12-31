"use client";

import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  HelpCircle,
  KeyRound,
  Lock,
  LogOut,
  QrCode,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  UserPlus,
  Users,
  X,
} from "lucide-react";
import QRCode from "qrcode";
import { useCallback, useEffect, useState } from "react";
import { copyTextToClipboard, text } from "@/components/ConsoleCommon";
import { SelectMenu, TextField } from "@/components/Controls";
import {
  adminResetUserTotp,
  changePassword,
  createUser,
  createZeroGateOfflineChallengeV2,
  disableTotp,
  enableTotp,
  fetchAuditLog,
  fetchAuthSessions,
  fetchCurrentUser,
  fetchUsers,
  initializeAdmin,
  loginWithPassword,
  pollZeroGateOfflineStatusV2,
  recoverZeroGateKmsV2,
  regenerateRecoveryCodes,
  revokeAuthSession,
  revokeOtherAuthSessions,
  setupTotp,
  unsealZeroGateKmsV2,
  updateUser,
  verifyLoginTotp,
  verifyZeroGateOfflineTokenV2,
  type ZeroGateOfflineChallengeResponse,
  type ZeroGateOfflineStatusResponse,
} from "@/lib/api";
import { formatTime } from "@/lib/format";
import { translate } from "@/lib/i18n";
import type {
  AuditLogEntryRecord,
  AuthSessionSummary,
  AuthUser,
  AuthUserRole,
  AvailableNodeOption,
  Language,
  PanelSettings,
  TotpSetupResponse,
} from "@/types";

function formatError(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

function formatBase32Secret(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

function HttpsWarningBanner({ settings, language }: { settings: PanelSettings; language: Language }) {
  const showWarning = Boolean(
    settings.https_required &&
      typeof window !== "undefined" &&
      window.location.protocol !== "https:",
  );
  if (!showWarning) return null;
  return <div className="access-warning-box">{translate(language, "httpsWarningNotice")}</div>;
}

export function OfflineEmergencyQrBox({
  language,
  action,
  title,
  onCompleted,
  onClose,
}: {
  language: Language;
  action: "login" | "kms_unseal" | "approve";
  title?: string;
  onCompleted: (res: ZeroGateOfflineStatusResponse) => void | Promise<void>;
  onClose?: () => void;
}) {
  const [challenge, setChallenge] = useState<ZeroGateOfflineChallengeResponse | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [remaining, setRemaining] = useState(0);
  const [manualToken, setManualToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const startChallenge = useCallback(async () => {
    setBusy(true);
    setError("");
    setChallenge(null);
    setQrDataUrl("");
    setManualToken("");
    try {
      const ch = await createZeroGateOfflineChallengeV2({ action, title });
      setChallenge(ch);
      setRemaining(ch.expires_in || 120);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  }, [action, title]);

  useEffect(() => {
    void startChallenge();
  }, [startChallenge]);

  useEffect(() => {
    if (!challenge?.qr_uri) {
      setQrDataUrl("");
      return;
    }
    let cancelled = false;
    QRCode.toDataURL(challenge.qr_uri, {
      width: 224,
      margin: 2,
      errorCorrectionLevel: "M",
      color: { dark: "#0f172a", light: "#ffffff" },
    })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl("");
      });
    return () => {
      cancelled = true;
    };
  }, [challenge?.qr_uri]);

  useEffect(() => {
    if (!challenge?.challenge_id || !challenge?.poll_token) return;
    let cancelled = false;
    const pollTimer = window.setInterval(async () => {
      if (cancelled) return;
      try {
        const res = await pollZeroGateOfflineStatusV2(challenge.challenge_id, challenge.poll_token);
        if (cancelled) return;
        if (
          res.status === "authenticated" ||
          res.status === "unsealed" ||
          res.status === "reauth_elevated"
        ) {
          window.clearInterval(pollTimer);
          await onCompleted(res);
        } else if (res.status === "expired") {
          window.clearInterval(pollTimer);
          setRemaining(0);
          setError(text(language, "二维码已过期，请点击刷新重新生成", "QR code expired, please refresh."));
        }
      } catch {
        // transient poll error ignored until expiry
      }
    }, 1500);
    const tickTimer = window.setInterval(() => {
      setRemaining((sec) => (sec > 0 ? sec - 1 : 0));
    }, 1000);
    return () => {
      cancelled = true;
      window.clearInterval(pollTimer);
      window.clearInterval(tickTimer);
    };
  }, [challenge?.challenge_id, challenge?.poll_token, language, onCompleted]);

  async function submitManualToken(e: React.FormEvent) {
    e.preventDefault();
    if (!challenge || !manualToken.trim()) return;
    setBusy(true);
    setError("");
    try {
      const res = await verifyZeroGateOfflineTokenV2({
        cid: challenge.challenge_id,
        poll_token: challenge.poll_token,
        token: manualToken.trim(),
      });
      await onCompleted(res);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="access-hint-box" style={{ display: "grid", gap: 10 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
        <strong style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <QrCode size={15} />
          {action === "kms_unseal"
            ? text(language, "手机硬件指纹离线解封 KMS", "Phone Offline KMS Unseal")
            : action === "approve"
              ? text(language, "手机硬件指纹离线高危确认", "Phone Offline L2 Approval")
              : text(language, "手机硬件指纹离线应急登录（30 分钟有效）", "Phone Offline Emergency Login (30m)")}
        </strong>
        <div style={{ display: "flex", gap: 6 }}>
          <button
            type="button"
            className="ghost-button compact"
            disabled={busy}
            onClick={() => void startChallenge()}
          >
            <RefreshCw size={12} />
            {text(language, "刷新", "Refresh")}
          </button>
          {onClose && (
            <button type="button" className="ghost-button compact" onClick={onClose}>
              <X size={12} />
            </button>
          )}
        </div>
      </div>

      {challenge && (
        <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 8 }}>
          {qrDataUrl ? (
            <div style={{ background: "#fff", padding: 8, borderRadius: 10, border: "1px solid var(--lg-border)" }}>
              <img src={qrDataUrl} alt="ZeroGate Offline QR" width={200} height={200} style={{ display: "block" }} />
            </div>
          ) : (
            <div style={{ fontSize: 12 }}>{text(language, "正在生成应急二维码…", "Generating QR…")}</div>
          )}
          <span style={{ fontSize: 12, color: "var(--lg-muted)", textAlign: "center" }}>
            {text(
              language,
              `请打开 ZeroGate 安卓客户端「扫一扫」按指纹确认（剩余 ${remaining} 秒，信任设备 ${challenge.trusted_device_count} 台）。`,
              `Scan with ZeroGate Android and verify with fingerprint (${remaining}s left).`,
            )}
          </span>
        </div>
      )}

      {challenge && (
        <form onSubmit={submitManualToken} style={{ display: "grid", gap: 6 }}>
          <TextField
            label={text(language, "隔离网络兜底：粘贴手机生成的离线回填码 (zgoff1...)", "Air-gapped fallback: Paste zgoff1... token")}
            value={manualToken}
            placeholder="zgoff1...."
            onChange={setManualToken}
          />
          <button
            className="primary-button"
            type="submit"
            disabled={busy || !manualToken.trim()}
          >
            {busy ? translate(language, "loading") : text(language, "校验离线回填码", "Verify Offline Token")}
          </button>
        </form>
      )}

      {error && <span className="access-error">{error}</span>}
    </div>
  );
}

export function InitWizard({
  language,
  settings,
  onInitialized,
  onLegacyUnlock,
}: {
  language: Language;
  settings: PanelSettings;
  onInitialized: (user: AuthUser) => void | Promise<void>;
  onLegacyUnlock?: (token: string) => void | Promise<void>;
}) {
  const [initToken, setInitToken] = useState("");
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [legacyMode, setLegacyMode] = useState(false);
  const [legacyToken, setLegacyToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [oidcUrlError] = useState(() => {
    if (typeof window === "undefined") return "";
    return new URLSearchParams(window.location.search).get("oidc_error") || "";
  });

  const zg = settings.zerogate;
  const oidcEnabled = Boolean(zg?.oidc_enabled);
  const oidcOnly = Boolean(zg?.oidc_only);

  async function submitInit(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    if (password.length < 12) {
      setError(translate(language, "passwordTooShortClient"));
      return;
    }
    if (password !== confirmPassword) {
      setError(translate(language, "passwordMismatch"));
      return;
    }
    setBusy(true);
    try {
      const res = await initializeAdmin({
        init_token: initToken.trim(),
        username: username.trim(),
        password,
      });
      await onInitialized(res.user);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitLegacy(event: React.FormEvent) {
    event.preventDefault();
    if (!onLegacyUnlock || !legacyToken.trim()) return;
    setBusy(true);
    setError("");
    try {
      await onLegacyUnlock(legacyToken.trim());
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  if (legacyMode && settings.legacy_token_enabled && onLegacyUnlock) {
    return (
      <form className="access-card access-card-wide" onSubmit={submitLegacy}>
        <div className="access-card-head">
          <Shield size={34} />
          <h2>{translate(language, "protectedAccess")}</h2>
          <p>{translate(language, "accessDescription")}</p>
        </div>
        <HttpsWarningBanner settings={settings} language={language} />
        <div className="access-form-stack">
          <TextField
            label={translate(language, "accessToken")}
            className="access-token-field"
            type="password"
            value={legacyToken}
            placeholder={translate(language, "accessToken")}
            onChange={setLegacyToken}
          />
          {error && <span className="access-error">{error}</span>}
          <div className="access-actions-row">
            <button className="primary-button" type="submit" disabled={busy || !legacyToken.trim()}>
              {busy ? translate(language, "loading") : translate(language, "unlock")}
            </button>
            <button
              className="access-mode-toggle"
              type="button"
              onClick={() => {
                setError("");
                setLegacyMode(false);
              }}
            >
              {translate(language, "initTitle")}
            </button>
          </div>
        </div>
      </form>
    );
  }

  return (
    <form className="access-card access-card-wide" onSubmit={submitInit}>
      <div className="access-card-head">
        <ShieldCheck size={34} />
        <h2>{translate(language, "initTitle")}</h2>
        <p>{translate(language, "initDescription")}</p>
      </div>
      <div className="access-hint-box">
        <span>{translate(language, "initCommandHint")}</span>
        <code>vps-sentinel-panel init-token --database-url sqlite://panel.db</code>
      </div>
      <HttpsWarningBanner settings={settings} language={language} />
      <div className="access-form-stack">
        <TextField
          label={translate(language, "initTokenLabel")}
          value={initToken}
          placeholder={translate(language, "initTokenPlaceholder")}
          onChange={setInitToken}
        />
        <TextField
          label={translate(language, "usernameLabel")}
          value={username}
          placeholder={translate(language, "usernamePlaceholder")}
          onChange={setUsername}
        />
        <TextField
          label={translate(language, "passwordLabel")}
          type="password"
          value={password}
          placeholder={translate(language, "passwordPlaceholder")}
          onChange={setPassword}
        />
        <TextField
          label={translate(language, "confirmPasswordLabel")}
          type="password"
          value={confirmPassword}
          placeholder={translate(language, "confirmPasswordPlaceholder")}
          onChange={setConfirmPassword}
        />
        {error && <span className="access-error">{error}</span>}
        <div className="access-actions-row">
          <button
            className="primary-button"
            type="submit"
            disabled={busy || !initToken.trim() || !username.trim() || !password}
          >
            {busy ? translate(language, "loading") : translate(language, "initSubmit")}
          </button>
          {settings.legacy_token_enabled && onLegacyUnlock && (
            <button
              className="access-mode-toggle"
              type="button"
              onClick={() => {
                setError("");
                setLegacyMode(true);
              }}
            >
              {translate(language, "useLegacyToken")}
            </button>
          )}
        </div>
      </div>
    </form>
  );
}

export function LoginGate({
  language,
  settings,
  externalMessage,
  onAuthenticated,
  onLegacyUnlock,
}: {
  language: Language;
  settings: PanelSettings;
  externalMessage: string;
  onAuthenticated: (user: AuthUser) => void | Promise<void>;
  onLegacyUnlock?: (token: string) => void | Promise<void>;
}) {
  const [mode, setMode] = useState<"password" | "totp" | "legacy">("password");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [challengeToken, setChallengeToken] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [showLostHelp, setShowLostHelp] = useState(false);
  const [copiedResetCmd, setCopiedResetCmd] = useState(false);
  const [legacyToken, setLegacyToken] = useState("");
  const [showOfflineEmergency, setShowOfflineEmergency] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [oidcUrlError] = useState(() => {
    if (typeof window === "undefined") return "";
    return new URLSearchParams(window.location.search).get("oidc_error") || "";
  });

  const zg = settings.zerogate;
  const oidcEnabled = Boolean(zg?.oidc_enabled);
  const oidcOnly = Boolean(zg?.oidc_only);
  const offlineReady = Boolean(zg?.offline_emergency_ready);

  async function submitPassword(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const res = await loginWithPassword({ username: username.trim(), password });
      if (res.status === "totp_required") {
        setChallengeToken(res.challenge_token);
        setTotpCode("");
        setMode("totp");
      } else {
        await onAuthenticated(res.user);
      }
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitTotp(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const res = await verifyLoginTotp({
        challenge_token: challengeToken,
        code: totpCode.trim(),
      });
      await onAuthenticated(res.user);
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitLegacy(event: React.FormEvent) {
    event.preventDefault();
    if (!onLegacyUnlock || !legacyToken.trim()) return;
    setBusy(true);
    setError("");
    try {
      await onLegacyUnlock(legacyToken.trim());
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  const displayedError = error || oidcUrlError || externalMessage;

  if (mode === "totp") {
    const cliResetCmd = `sudo -u liteguard-panel /opt/liteguard-panel/vps-sentinel-panel reset-totp --database-url sqlite:///opt/liteguard-panel/data/panel.db --username ${username.trim() || "admin"}`;
    return (
      <form className="access-card access-card-wide" onSubmit={submitTotp}>
        <div className="access-card-head">
          <div className="lg-auth-icon-ring">
            <KeyRound size={26} />
          </div>
          <h2>{translate(language, "totpStepTitle")}</h2>
          <p>
            {text(
              language,
              "请输入验证器中的 6 位动态验证码；如手机不可用，可直接输入 1 个未使用的 12 位一次性恢复码（XXXX-XXXX-XXXX）。",
              "Enter the 6-digit authenticator code, or any unused 12-character recovery code (XXXX-XXXX-XXXX).",
            )}
          </p>
        </div>
        <HttpsWarningBanner settings={settings} language={language} />
        <div className="access-form-stack">
          <TextField
            label={text(language, "6 位动态码或一次性恢复码", "6-digit TOTP or Recovery Code")}
            value={totpCode}
            placeholder={text(language, "例如 123456 或 ABCD-EFGH-JKLM", "e.g. 123456 or ABCD-EFGH-JKLM")}
            onChange={setTotpCode}
          />
          {displayedError && <span className="access-error">{displayedError}</span>}
          <div className="access-actions-row">
            <button className="primary-button" type="submit" disabled={busy || !totpCode.trim()}>
              {busy ? translate(language, "loading") : translate(language, "verifySubmit")}
            </button>
            <div style={{ display: "flex", gap: 12, alignItems: "center" }}>
              <button
                className="access-mode-toggle"
                type="button"
                onClick={() => setShowLostHelp((v) => !v)}
              >
                {text(language, "验证器丢失？", "Lost authenticator?")}
              </button>
              <button
                className="access-mode-toggle"
                type="button"
                onClick={() => {
                  setError("");
                  setChallengeToken("");
                  setShowLostHelp(false);
                  setMode("password");
                }}
              >
                {translate(language, "backToLogin")}
              </button>
            </div>
          </div>
          {showLostHelp && (
            <div className="access-hint-box" style={{ display: "grid", gap: 8 }}>
              <strong>
                <HelpCircle size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
                {text(language, "双因素验证器丢失找回方式（不会永久锁死）：", "How to recover if you lost your authenticator:")}
              </strong>
              <div>
                {text(
                  language,
                  "1. 优先使用绑定时保存的「一次性恢复码」（XXXX-XXXX-XXXX）直接填入上方输入框登录，随后即可重新绑定新设备。",
                  "1. Enter any unused 12-character Recovery Code above to sign in, then rebind your new device.",
                )}
              </div>
              <div>
                {text(
                  language,
                  "2. 若手机与恢复码全部丢失：SSH 登录面板所在服务器，执行以下本机紧急重置命令即可立即解绑 TOTP：",
                  "2. If both phone and recovery codes are lost, SSH into the panel host and run:",
                )}
                <code>{cliResetCmd}</code>
              </div>
              <div>
                <button
                  type="button"
                  className="ghost-button compact"
                  onClick={() => {
                    void copyTextToClipboard(cliResetCmd).then((ok) => {
                      if (ok) {
                        setCopiedResetCmd(true);
                        window.setTimeout(() => setCopiedResetCmd(false), 2000);
                      }
                    });
                  }}
                >
                  {copiedResetCmd ? <Check size={12} /> : <Copy size={12} />}
                  {copiedResetCmd ? text(language, "已复制命令", "Copied") : text(language, "复制服务端紧急解绑命令", "Copy CLI Reset Command")}
                </button>
              </div>
            </div>
          )}
        </div>
      </form>
    );
  }

  if (mode === "legacy" && settings.legacy_token_enabled && onLegacyUnlock) {
    return (
      <form className="access-card access-card-wide" onSubmit={submitLegacy}>
        <div className="access-card-head">
          <Shield size={34} />
          <h2>{translate(language, "protectedAccess")}</h2>
          <p>{translate(language, "accessDescription")}</p>
        </div>
        <div className="access-form-stack">
          <TextField
            label={translate(language, "accessToken")}
            className="access-token-field"
            type="password"
            value={legacyToken}
            placeholder={translate(language, "accessToken")}
            onChange={setLegacyToken}
          />
          {displayedError && <span className="access-error">{displayedError}</span>}
          <div className="access-actions-row">
            <button className="primary-button" type="submit" disabled={busy || !legacyToken.trim()}>
              {busy ? translate(language, "loading") : translate(language, "unlock")}
            </button>
            <button
              className="access-mode-toggle"
              type="button"
              onClick={() => {
                setError("");
                setMode("password");
              }}
            >
              {translate(language, "useAccountLogin")}
            </button>
          </div>
        </div>
      </form>
    );
  }

  return (
    <form className="access-card access-card-wide" onSubmit={submitPassword}>
      <div className="access-card-head">
        <Lock size={34} />
        <h2>{translate(language, "loginTitle")}</h2>
        <p>{translate(language, "loginDescription")}</p>
      </div>
      <HttpsWarningBanner settings={settings} language={language} />
      <div className="access-form-stack">
        {oidcEnabled && (
          <div style={{ display: "grid", gap: 8 }}>
            <a
              className="primary-button"
              href="/api/v2/auth/oidc/login"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                gap: 8,
                textDecoration: "none",
              }}
            >
              <ShieldCheck size={16} />
              {text(language, "通过 ZeroGate 安全登录 (OIDC / Passkey)", "Sign in with ZeroGate (OIDC / Passkey)")}
            </a>
            {oidcOnly && (
              <div className="access-hint-box" style={{ fontSize: 12.5 }}>
                {text(
                  language,
                  "管理员已开启「仅允许 ZeroGate 零信任登录」，本地密码登录已关闭。",
                  "OIDC-only login is enforced by the administrator. Local password login is disabled.",
                )}
              </div>
            )}
            {offlineReady && (
              <button
                className="access-mode-toggle"
                type="button"
                onClick={() => setShowOfflineEmergency((v) => !v)}
              >
                {showOfflineEmergency
                  ? text(language, "收起手机离线应急登录", "Hide Offline Emergency Login")
                  : text(language, "ZeroGate 失联？手机扫码应急登录（30 天有效）", "ZeroGate unreachable? Phone Offline Emergency Login")}
              </button>
            )}
            {showOfflineEmergency && (
              <OfflineEmergencyQrBox
                language={language}
                action="login"
                onClose={() => setShowOfflineEmergency(false)}
                onCompleted={async (res) => {
                  if (res.user) {
                    setShowOfflineEmergency(false);
                    await onAuthenticated(res.user);
                  }
                }}
              />
            )}
          </div>
        )}
        {!oidcOnly && (
          <>
            <TextField
              label={translate(language, "usernameLabel")}
              value={username}
              placeholder={translate(language, "usernameLabel")}
              onChange={setUsername}
            />
            <TextField
              label={translate(language, "passwordLabel")}
              type="password"
              value={password}
              placeholder={translate(language, "passwordPlaceholder")}
              onChange={setPassword}
            />
          </>
        )}
        {displayedError && <span className="access-error">{displayedError}</span>}
        <div className="access-actions-row">
          {!oidcOnly && (
            <button
              className="primary-button"
              type="submit"
              disabled={busy || !username.trim() || !password}
            >
              {busy ? translate(language, "loading") : translate(language, "loginSubmit")}
            </button>
          )}
          {settings.legacy_token_enabled && onLegacyUnlock && (
            <button
              className="access-mode-toggle"
              type="button"
              onClick={() => {
                setError("");
                setMode("legacy");
              }}
            >
              {translate(language, "useLegacyToken")}
            </button>
          )}
        </div>
      </div>
    </form>
  );
}

export function VaultSealedGate({
  language,
  settings,
  onUnsealed,
}: {
  language: Language;
  settings: PanelSettings;
  onUnsealed: () => void | Promise<void>;
}) {
  const zg = settings.zerogate;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(zg?.pending_unseal || null);
  const [showPhoneOfflineUnseal, setShowPhoneOfflineUnseal] = useState(false);
  const [showRecovery, setShowRecovery] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState("");

  useEffect(() => {
    if (!pending?.ticket_id) return;
    let cancelled = false;
    const timer = window.setInterval(async () => {
      if (cancelled) return;
      try {
        const res = await unsealZeroGateKmsV2({ ticket_id: pending.ticket_id });
        if (cancelled) return;
        if (res.status === "unsealed") {
          setPending(null);
          await onUnsealed();
        }
      } catch (err) {
        if (cancelled) return;
        setPending(null);
        setError(formatError(err));
      }
    }, 2000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [pending?.ticket_id, onUnsealed]);

  async function requestRemoteUnseal() {
    setBusy(true);
    setError("");
    try {
      const res = await unsealZeroGateKmsV2({
        reason: text(language, "管理员在控制台发起远程 KMS 解封", "Admin requested KMS unseal"),
      });
      if (res.status === "unsealed") {
        await onUnsealed();
      } else if (res.ticket_id) {
        setPending({
          ticket_id: res.ticket_id,
          challenge_code: res.challenge_code || "",
          approve_page_url: res.approve_page_url || "",
          requested_at: new Date().toISOString(),
        });
      }
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitOfflineRecovery(e: React.FormEvent) {
    e.preventDefault();
    if (!recoveryKey.trim()) return;
    setBusy(true);
    setError("");
    try {
      await recoverZeroGateKmsV2(recoveryKey.trim());
      setRecoveryKey("");
      await onUnsealed();
    } catch (err) {
      setError(formatError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="access-card access-card-wide">
      <div className="access-card-head">
        <div className="lg-auth-icon-ring">
          <ShieldAlert size={28} />
        </div>
        <h2>{text(language, "面板主密钥已密封锁定 (423 Locked)", "Panel Vault Sealed (423 Locked)")}</h2>
        <p>
          {zg?.sealed_reason ||
            text(
              language,
              "本机磁盘不存明文主密钥。请通过 ZeroGate 远程解封，或在 ZeroGate 维护期间使用离线恢复密钥破窗解封。",
              "Master key is not stored in plaintext on disk. Unseal via ZeroGate KMS or offline break-glass recovery key.",
            )}
        </p>
      </div>
      <div className="access-form-stack">
        {pending ? (
          <div className="access-hint-box" style={{ display: "grid", gap: 10 }}>
            <strong>{text(language, "等待手机端 ZeroGate 批准解封...", "Waiting for ZeroGate mobile approval...")}</strong>
            {pending.challenge_code && (
              <div>
                {text(language, "安全核对码：", "Challenge Code: ")}
                <code style={{ fontSize: 18, fontWeight: 700, padding: "2px 8px" }}>
                  {pending.challenge_code}
                </code>
              </div>
            )}
            {pending.approve_page_url && (
              <a
                className="primary-button"
                href={pending.approve_page_url}
                target="_blank"
                rel="noreferrer"
                style={{ textAlign: "center", textDecoration: "none" }}
              >
                {text(language, "打开 ZeroGate 审批页", "Open ZeroGate Approval Page")}
              </a>
            )}
            <span style={{ fontSize: 12, color: "var(--lg-muted)" }}>
              {text(language, "页面每 2 秒自动检测审批结果，通过后将自动解封进入登录页。", "Auto-polling every 2s...")}
            </span>
          </div>
        ) : (
          <button
            className="primary-button"
            type="button"
            disabled={busy}
            onClick={() => void requestRemoteUnseal()}
          >
            {busy
              ? translate(language, "loading")
              : text(language, "向 ZeroGate 请求远程解封", "Request ZeroGate Remote Unseal")}
          </button>
        )}

        {zg?.offline_emergency_has_kms && (
          <div style={{ display: "grid", gap: 8 }}>
            <button
              className="access-mode-toggle"
              type="button"
              onClick={() => setShowPhoneOfflineUnseal((v) => !v)}
            >
              {showPhoneOfflineUnseal
                ? text(language, "收起手机扫码离线解封", "Hide Phone Offline Unseal")
                : text(language, "ZeroGate 失联？用绑定手机指纹扫码直接解封 KMS", "ZeroGate unreachable? Unseal KMS with Phone Fingerprint QR")}
            </button>
            {showPhoneOfflineUnseal && (
              <OfflineEmergencyQrBox
                language={language}
                action="kms_unseal"
                onClose={() => setShowPhoneOfflineUnseal(false)}
                onCompleted={async () => {
                  setShowPhoneOfflineUnseal(false);
                  await onUnsealed();
                }}
              />
            )}
          </div>
        )}

        {zg?.has_recovery_wrap && (
          <div style={{ display: "grid", gap: 8 }}>
            <button
              className="access-mode-toggle"
              type="button"
              onClick={() => setShowRecovery((v) => !v)}
            >
              {showRecovery
                ? text(language, "收起离线破窗恢复", "Hide Break-Glass Recovery")
                : text(language, "ZeroGate 不可达？使用离线恢复密钥破窗解封", "ZeroGate unreachable? Use Offline Recovery Key")}
            </button>
            {showRecovery && (
              <form onSubmit={submitOfflineRecovery} style={{ display: "grid", gap: 8 }}>
                <TextField
                  label={text(language, "离线恢复密钥 (LGRK-...)", "Offline Recovery Key (LGRK-...)")}
                  type="password"
                  value={recoveryKey}
                  placeholder="LGRK-..."
                  onChange={setRecoveryKey}
                />
                <button
                  className="primary-button"
                  type="submit"
                  disabled={busy || !recoveryKey.trim()}
                >
                  {busy ? translate(language, "loading") : text(language, "验证并破窗解封", "Verify & Unseal Offline")}
                </button>
              </form>
            )}
          </div>
        )}
        {error && <span className="access-error">{error}</span>}
      </div>
    </div>
  );
}

export function AccountSecurityModal({
  language,
  user,
  onClose,
  onUserUpdated,
}: {
  language: Language;
  user: AuthUser;
  onClose: () => void;
  onUserUpdated: (user: AuthUser) => void;
}) {
  const [tab, setTab] = useState<"totp" | "password" | "sessions">("totp");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [totpPassword, setTotpPassword] = useState("");
  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [totpQrDataUrl, setTotpQrDataUrl] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [remainingRecoveryCodes, setRemainingRecoveryCodes] = useState<number | null>(null);
  const [showRecoveryGuide, setShowRecoveryGuide] = useState(false);
  const [sessions, setSessions] = useState<AuthSessionSummary[]>([]);
  const [copiedKey, setCopiedKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ kind: "ok" | "error"; text: string } | null>(null);

  const loadSessions = useCallback(async () => {
    try {
      const res = await fetchAuthSessions();
      setSessions(res.items || []);
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    }
  }, []);

  const refreshMe = useCallback(async () => {
    try {
      const me = await fetchCurrentUser();
      onUserUpdated(me.user);
      if (typeof me.remaining_recovery_codes === "number") {
        setRemainingRecoveryCodes(me.remaining_recovery_codes);
      }
    } catch {
      // keep existing state cleanly
    }
  }, [onUserUpdated]);

  useEffect(() => {
    void refreshMe();
  }, [refreshMe]);

  useEffect(() => {
    if (tab === "sessions") {
      void loadSessions();
    }
  }, [loadSessions, tab]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  useEffect(() => {
    if (!totpSetup?.otpauth_uri) {
      setTotpQrDataUrl("");
      return;
    }
    let cancelled = false;
    QRCode.toDataURL(totpSetup.otpauth_uri, {
      width: 212,
      margin: 2,
      errorCorrectionLevel: "M",
      color: { dark: "#0f172a", light: "#ffffff" },
    })
      .then((url) => {
        if (!cancelled) setTotpQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setTotpQrDataUrl("");
      });
    return () => {
      cancelled = true;
    };
  }, [totpSetup?.otpauth_uri]);

  async function handleCopy(label: string, content: string) {
    if (await copyTextToClipboard(content)) {
      setCopiedKey(label);
      window.setTimeout(() => setCopiedKey(""), 2000);
    } else {
      setCopiedKey("");
    }
  }

  function downloadRecoveryCodesFile(codes: string[]) {
    const lines = [
      "LiteGuard 双因素认证 (TOTP) 一次性恢复码备份",
      `账户: ${user.username}`,
      `生成时间: ${new Date().toISOString()}`,
      "说明: 每个恢复码仅可使用一次。如验证器手机丢失，可在登录验证码输入框直接输入任一恢复码登录并重新绑定。",
      "----------------------------------------",
      ...codes,
      "----------------------------------------",
      "若手机与恢复码全部丢失，请在面板服务器执行:",
      `sudo -u liteguard-panel /opt/liteguard-panel/vps-sentinel-panel reset-totp --database-url sqlite:///opt/liteguard-panel/data/panel.db --username ${user.username}`,
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `liteguard-recovery-codes-${user.username}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function submitPasswordChange(event: React.FormEvent) {
    event.preventDefault();
    setBanner(null);
    if (!currentPassword) {
      setBanner({ kind: "error", text: text(language, "请输入当前登录密码", "Enter your current password") });
      return;
    }
    if (newPassword.length < 12) {
      setBanner({ kind: "error", text: translate(language, "passwordTooShortClient") });
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setBanner({ kind: "error", text: translate(language, "passwordMismatch") });
      return;
    }
    setBusy(true);
    try {
      await changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmNewPassword("");
      setBanner({ kind: "ok", text: translate(language, "passwordUpdatedMsg") });
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function startTotpSetup(event?: React.FormEvent) {
    event?.preventDefault();
    setBanner(null);
    if (!totpPassword) {
      setBanner({
        kind: "error",
        text: text(
          language,
          "请先在上方输入框填写当前登录密码，验证身份后即可生成绑定二维码。",
          "Please enter your current login password above to generate the TOTP QR code.",
        ),
      });
      return;
    }
    setBusy(true);
    try {
      const setup = await setupTotp(totpPassword);
      setTotpSetup(setup);
      setTotpCode("");
      setRecoveryCodes([]);
      setBanner({
        kind: "ok",
        text: text(
          language,
          "绑定密钥与二维码已生成！请使用验证器 App 扫描二维码，然后输入生成的 6 位动态码完成激活。",
          "TOTP QR code generated! Scan with your authenticator app and enter the 6-digit code to activate.",
        ),
      });
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function confirmTotpEnable(event: React.FormEvent) {
    event.preventDefault();
    setBanner(null);
    const cleanCode = totpCode.replace(/[\s-]+/g, "");
    if (!/^\d{6}$/.test(cleanCode)) {
      setBanner({
        kind: "error",
        text: text(language, "请输入验证器显示的 6 位纯数字动态码", "Please enter a 6-digit numeric code"),
      });
      return;
    }
    setBusy(true);
    try {
      const res = await enableTotp(cleanCode);
      setRecoveryCodes(res.recovery_codes || []);
      setRemainingRecoveryCodes((res.recovery_codes || []).length);
      setTotpSetup(null);
      setTotpCode("");
      setTotpPassword("");
      await refreshMe();
      setBanner({
        kind: "ok",
        text: text(
          language,
          "TOTP 双因素认证已成功启用！请务必立即复制或下载下方 8 个一次性恢复码妥善保存。",
          "TOTP 2FA enabled! Save your 8 one-time recovery codes below immediately.",
        ),
      });
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleRegenerateCodes() {
    setBanner(null);
    if (!totpPassword) {
      setBanner({
        kind: "error",
        text: text(language, "请先输入当前登录密码后再重置恢复码。", "Enter your current password first."),
      });
      return;
    }
    setBusy(true);
    try {
      const res = await regenerateRecoveryCodes(totpPassword);
      setRecoveryCodes(res.recovery_codes || []);
      setRemainingRecoveryCodes((res.recovery_codes || []).length);
      setTotpPassword("");
      setBanner({
        kind: "ok",
        text: text(
          language,
          "已生成全新的 8 个一次性恢复码（旧恢复码已全部作废），请立即保存。",
          "Generated 8 fresh recovery codes (previous codes invalidated). Save them now.",
        ),
      });
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleDisableTotp(event: React.FormEvent) {
    event.preventDefault();
    setBanner(null);
    if (!totpPassword || !totpCode.trim()) {
      setBanner({
        kind: "error",
        text: text(language, "关闭 TOTP 需要同时填写当前登录密码与 6 位动态码（或恢复码）。", "Password and TOTP/recovery code are required."),
      });
      return;
    }
    setBusy(true);
    try {
      await disableTotp({
        current_password: totpPassword,
        code: totpCode.trim(),
      });
      setTotpPassword("");
      setTotpCode("");
      setRecoveryCodes([]);
      setRemainingRecoveryCodes(0);
      await refreshMe();
      setBanner({ kind: "ok", text: translate(language, "totpDisabledMsg") });
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeSession(sessionId: string) {
    setBanner(null);
    setBusy(true);
    try {
      await revokeAuthSession(sessionId);
      await loadSessions();
      setBanner({ kind: "ok", text: text(language, "已强制注销选定会话。", "Session revoked.") });
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeOtherSessions() {
    setBanner(null);
    setBusy(true);
    try {
      const res = await revokeOtherAuthSessions();
      await loadSessions();
      setBanner({
        kind: "ok",
        text: text(
          language,
          `已强制下线其他 ${res.revoked_count} 台登录设备，仅保留当前会话。`,
          `Signed out ${res.revoked_count} other active session(s).`,
        ),
      });
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  const cliResetCmd = `sudo -u liteguard-panel /opt/liteguard-panel/vps-sentinel-panel reset-totp --database-url sqlite:///opt/liteguard-panel/data/panel.db --username ${user.username}`;
  const otherSessionsCount = sessions.filter((s) => !s.is_current).length;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <section className="modal-card compact" onClick={(event) => event.stopPropagation()}>
        <header className="modal-header">
          <div>
            <h2>{translate(language, "accountSecurity")}</h2>
            <small style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap", marginTop: 4 }}>
              <span className="mono">{user.username}</span>
              <span className="role-pill-badge">{user.role}</span>
              <span className={`lg-badge ${user.totp_enabled ? "pass" : "warn"}`}>
                {user.totp_enabled
                  ? text(language, "TOTP 已保护", "TOTP Enabled")
                  : text(language, "TOTP 未开启", "TOTP Disabled")}
              </span>
            </small>
          </div>
          <button className="icon-button" type="button" onClick={onClose} aria-label={translate(language, "close")}>
            <X size={18} />
          </button>
        </header>

        <nav className="modal-tabs">
          <button
            className={tab === "totp" ? "active" : ""}
            type="button"
            onClick={() => {
              setBanner(null);
              setTab("totp");
            }}
          >
            <QrCode size={14} style={{ verticalAlign: "middle", marginRight: 5 }} />
            {text(language, "双因素认证 (TOTP)", "2FA / TOTP")}
          </button>
          <button
            className={tab === "password" ? "active" : ""}
            type="button"
            onClick={() => {
              setBanner(null);
              setTab("password");
            }}
          >
            <Lock size={14} style={{ verticalAlign: "middle", marginRight: 5 }} />
            {text(language, "修改登录密码", "Password")}
          </button>
          <button
            className={tab === "sessions" ? "active" : ""}
            type="button"
            onClick={() => {
              setBanner(null);
              setTab("sessions");
            }}
          >
            <Shield size={14} style={{ verticalAlign: "middle", marginRight: 5 }} />
            {translate(language, "tabSessions")}
          </button>
        </nav>

        <div className="modal-body">
          {banner && (
            <div className={banner.kind === "ok" ? "status-banner-ok" : "status-banner-error"}>
              {banner.text}
            </div>
          )}

          {tab === "totp" && (
            <div className="modal-section">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <h3>{translate(language, "totpManageTitle")}</h3>
                {user.totp_enabled && remainingRecoveryCodes !== null && (
                  <span className={`lg-badge ${remainingRecoveryCodes <= 2 ? "warn" : "pass"}`}>
                    {text(language, `剩余恢复码：${remainingRecoveryCodes} 个`, `${remainingRecoveryCodes} recovery codes left`)}
                  </span>
                )}
              </div>

              {!user.totp_enabled && !totpSetup && (
                <form className="access-form-stack" onSubmit={(e) => void startTotpSetup(e)}>
                  <p className="modal-section-desc">
                    {text(
                      language,
                      "开启 TOTP 后，登录及高危远控将受动态验证码保护，同时自动生成 8 个离线一次性恢复码。请先验证当前密码以生成专属二维码：",
                      "Protect logins and remote actions with TOTP 2FA and 8 one-time recovery codes. Verify your password to generate your QR code:",
                    )}
                  </p>
                  <TextField
                    label={text(language, "第一步：输入当前登录密码", "Step 1: Current Login Password")}
                    type="password"
                    value={totpPassword}
                    placeholder={text(language, "请输入当前账号的登录密码", "Enter current password")}
                    onChange={setTotpPassword}
                  />
                  <div className="access-actions-row">
                    <button className="primary-button" type="submit" disabled={busy}>
                      <QrCode size={15} />
                      {busy
                        ? text(language, "生成中...", "Generating...")
                        : text(language, "生成绑定二维码与密钥", "Generate QR Code & Secret")}
                    </button>
                  </div>
                </form>
              )}

              {totpSetup && (
                <form className="totp-secret-box" onSubmit={confirmTotpEnable}>
                  <div className="totp-setup-layout">
                    <div className="totp-qr-frame">
                      {totpQrDataUrl ? (
                        <img
                          src={totpQrDataUrl}
                          alt="TOTP QR Code"
                          width={188}
                          height={188}
                          style={{ display: "block", borderRadius: 6 }}
                        />
                      ) : (
                        <div className="lg-empty" style={{ width: 188, height: 188, display: "grid", placeItems: "center" }}>
                          {text(language, "生成二维码中...", "Rendering QR...")}
                        </div>
                      )}
                      <small style={{ color: "#475569", fontSize: 11, textAlign: "center", marginTop: 4 }}>
                        {text(language, "使用验证器 App 扫码", "Scan with Authenticator App")}
                      </small>
                    </div>

                    <div className="access-form-stack" style={{ flex: 1, minWidth: 220 }}>
                      <div>
                        <small style={{ color: "var(--lg-muted)" }}>
                          {text(language, "无法扫码？请手动添加以下 Base32 密钥（SHA1 · 6位 · 30秒）：", "Or enter this Base32 key manually:")}
                        </small>
                        <div className="totp-secret-code">{formatBase32Secret(totpSetup.secret_base32)}</div>
                      </div>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        <button
                          className="ghost-button compact"
                          type="button"
                          onClick={() => void handleCopy("secret", totpSetup.secret_base32)}
                        >
                          {copiedKey === "secret" ? <Check size={12} /> : <Copy size={12} />}
                          {copiedKey === "secret" ? translate(language, "copiedMsg") : text(language, "复制 Base32 密钥", "Copy Base32")}
                        </button>
                        <button
                          className="ghost-button compact"
                          type="button"
                          onClick={() => void handleCopy("uri", totpSetup.otpauth_uri)}
                        >
                          {copiedKey === "uri" ? <Check size={12} /> : <Copy size={12} />}
                          {copiedKey === "uri" ? translate(language, "copiedMsg") : text(language, "复制 otpauth 链接", "Copy URI")}
                        </button>
                      </div>
                      <TextField
                        label={text(language, "第二步：输入验证器显示的 6 位动态码", "Step 2: Enter 6-digit Code from App")}
                        value={totpCode}
                        placeholder="123456"
                        onChange={setTotpCode}
                      />
                      <div className="access-actions-row">
                        <button className="primary-button" type="submit" disabled={busy}>
                          <ShieldCheck size={15} />
                          {busy ? text(language, "校验中...", "Verifying...") : text(language, "验证并启用 TOTP", "Verify & Enable TOTP")}
                        </button>
                        <button
                          className="ghost-button compact"
                          type="button"
                          disabled={busy}
                          onClick={() => {
                            setTotpSetup(null);
                            setTotpCode("");
                            setBanner(null);
                          }}
                        >
                          {text(language, "取消重来", "Cancel")}
                        </button>
                      </div>
                    </div>
                  </div>
                </form>
              )}

              {user.totp_enabled && (
                <div className="access-form-stack">
                  <TextField
                    label={translate(language, "currentPasswordLabel")}
                    type="password"
                    value={totpPassword}
                    placeholder={text(language, "操作恢复码或关闭 TOTP 前需验证密码", "Current login password")}
                    onChange={setTotpPassword}
                  />
                  <div className="access-actions-row" style={{ paddingTop: 2 }}>
                    <span className="modal-section-desc" style={{ flex: 1 }}>
                      {translate(language, "recoveryRegenDesc")}
                    </span>
                    <button
                      className="ghost-button compact"
                      type="button"
                      disabled={busy}
                      onClick={() => void handleRegenerateCodes()}
                    >
                      <RefreshCw size={13} /> {translate(language, "recoveryRegenBtn")}
                    </button>
                  </div>
                  <form className="access-form-stack" onSubmit={handleDisableTotp} style={{ borderTop: "1px solid var(--lg-border)", paddingTop: 12 }}>
                    <TextField
                      label={text(language, "关闭 TOTP 校验码（6 位动态码或恢复码）", "Code to disable TOTP (6-digit or recovery code)")}
                      value={totpCode}
                      placeholder={text(language, "例如 123456 或 ABCD-EFGH-JKLM", "123456 or recovery code")}
                      onChange={setTotpCode}
                    />
                    <div className="access-actions-row">
                      <button className="logout-button" type="submit" disabled={busy}>
                        <ShieldAlert size={14} /> {translate(language, "totpDisableBtn")}
                      </button>
                    </div>
                  </form>
                </div>
              )}

              {recoveryCodes.length > 0 && (
                <div className="totp-secret-box" style={{ borderColor: "var(--lg-warn)" }}>
                  <div className="access-actions-row">
                    <strong style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                      <AlertTriangle size={15} style={{ color: "var(--lg-warn)" }} />
                      {text(language, "一次性应急恢复码（仅显示一次，请立即备份）", "One-Time Recovery Codes (Shown Once — Save Now)")}
                    </strong>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      <button
                        className="ghost-button compact"
                        type="button"
                        onClick={() => void handleCopy("codes", recoveryCodes.join("\n"))}
                      >
                        {copiedKey === "codes" ? <Check size={12} /> : <Copy size={12} />}
                        {copiedKey === "codes" ? translate(language, "copiedMsg") : text(language, "复制全部", "Copy All")}
                      </button>
                      <button
                        className="primary-button compact"
                        type="button"
                        onClick={() => downloadRecoveryCodesFile(recoveryCodes)}
                      >
                        <Download size={12} /> {text(language, "下载备份 (.txt)", "Download .txt")}
                      </button>
                    </div>
                  </div>
                  <div className="recovery-codes-grid">
                    {recoveryCodes.map((code) => (
                      <span className="recovery-code-item mono" key={code}>
                        {code}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Built-in Loss Recovery Safety Net */}
              <div style={{ borderTop: "1px solid var(--lg-border)", paddingTop: 10 }}>
                <button
                  type="button"
                  className="access-mode-toggle"
                  style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
                  onClick={() => setShowRecoveryGuide((v) => !v)}
                >
                  <HelpCircle size={14} />
                  {text(
                    language,
                    showRecoveryGuide ? "收起丢失找回说明" : "担心验证器与恢复码全部丢失被锁死？查看 3 层找回保障",
                    showRecoveryGuide ? "Hide recovery guide" : "Lost authenticator & recovery codes? View 3-layer recovery options",
                  )}
                </button>
                {showRecoveryGuide && (
                  <div className="access-hint-box" style={{ marginTop: 8, display: "grid", gap: 6 }}>
                    <div>
                      <strong>{text(language, "第 1 层（手机丢失）：", "Layer 1 (Lost Phone): ")}</strong>
                      {text(language, "登录时直接在验证码栏填入任意 1 个一次性恢复码即可登录并重新绑定。", "Enter any unused recovery code during login, then rebind.")}
                    </div>
                    <div>
                      <strong>{text(language, "第 2 层（团队成员）：", "Layer 2 (Team Users): ")}</strong>
                      {text(language, "管理员可在「用户管理」中一键为受影响成员重置 TOTP。", "An admin can reset any member's TOTP from Users & Audit.")}
                    </div>
                    <div>
                      <strong>{text(language, "第 3 层（彻底丢失 — 服务端本机兜底）：", "Layer 3 (Total Loss — Host CLI): ")}</strong>
                      {text(language, "通过 SSH 登录面板所在服务器执行以下命令即可立即解绑 TOTP 并安全放行密码登录：", "SSH to the panel server and run:")}
                      <code>{cliResetCmd}</code>
                    </div>
                    <div>
                      <button
                        type="button"
                        className="ghost-button compact"
                        onClick={() => void handleCopy("cli-reset", cliResetCmd)}
                      >
                        <Terminal size={12} />
                        {copiedKey === "cli-reset"
                          ? translate(language, "copiedMsg")
                          : text(language, "复制本机紧急解绑命令", "Copy CLI Command")}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === "password" && (
            <form className="modal-section" onSubmit={submitPasswordChange}>
              <h3>{translate(language, "changePasswordTitle")}</h3>
              <p className="modal-section-desc">
                {text(
                  language,
                  "密码长度至少 12 位，建议混合大小写字母、数字与符号。修改后将自动轮换当前会话令牌。",
                  "Minimum 12 characters. Session & CSRF tokens automatically rotate on password change.",
                )}
              </p>
              <TextField
                label={translate(language, "currentPasswordLabel")}
                type="password"
                value={currentPassword}
                placeholder={text(language, "请输入当前密码", "Current password")}
                onChange={setCurrentPassword}
              />
              <div className="modal-grid-2">
                <TextField
                  label={translate(language, "newPasswordLabel")}
                  type="password"
                  value={newPassword}
                  placeholder={translate(language, "passwordPlaceholder")}
                  onChange={setNewPassword}
                />
                <TextField
                  label={translate(language, "confirmPasswordLabel")}
                  type="password"
                  value={confirmNewPassword}
                  placeholder={translate(language, "confirmPasswordPlaceholder")}
                  onChange={setConfirmNewPassword}
                />
              </div>
              <div className="access-actions-row">
                <button className="primary-button" type="submit" disabled={busy}>
                  {translate(language, "updatePasswordBtn")}
                </button>
              </div>
            </form>
          )}

          {tab === "sessions" && (
            <div className="modal-section">
              <div className="access-actions-row">
                <h3>{translate(language, "activeSessionsTitle")}</h3>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {otherSessionsCount > 0 && (
                    <button
                      className="logout-button"
                      type="button"
                      disabled={busy}
                      style={{ minHeight: 30, padding: "0 10px", fontSize: 12 }}
                      onClick={() => void handleRevokeOtherSessions()}
                    >
                      <LogOut size={13} /> {text(language, `下线其他 ${otherSessionsCount} 台设备`, `Sign out ${otherSessionsCount} other`)}
                    </button>
                  )}
                  <button className="ghost-button compact" type="button" onClick={() => void loadSessions()}>
                    <RefreshCw size={14} /> {translate(language, "refresh")}
                  </button>
                </div>
              </div>
              <div className="modal-table-wrap">
                <table className="modal-table">
                  <thead>
                    <tr>
                      <th>{translate(language, "sessionIp")}</th>
                      <th>{translate(language, "sessionAgent")}</th>
                      <th>{translate(language, "sessionLastSeen")}</th>
                      <th>{translate(language, "sessionExpires")}</th>
                      <th>{translate(language, "actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessions.map((item) => (
                      <tr key={item.id}>
                        <td>
                          {item.source_ip || "-"}{" "}
                          {item.is_current && (
                            <span className="role-pill-badge">
                              {translate(language, "sessionCurrentBadge")}
                            </span>
                          )}
                        </td>
                        <td>{item.user_agent || "-"}</td>
                        <td>{formatTime(item.last_seen_at, language)}</td>
                        <td>{formatTime(item.expires_at, language)}</td>
                        <td>
                          {!item.is_current && (
                            <button
                              className="ghost-button compact"
                              type="button"
                              disabled={busy}
                              onClick={() => void handleRevokeSession(item.id)}
                            >
                              <Trash2 size={13} /> {translate(language, "revokeSessionBtn")}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                    {!sessions.length && (
                      <tr>
                        <td colSpan={5}>{translate(language, "noData")}</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

export function UserAdminModal({
  language,
  currentUser,
  onClose,
}: {
  language: Language;
  currentUser: AuthUser;
  onClose: () => void;
}) {
  const [tab, setTab] = useState<"users" | "audit">("users");
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [availableNodes, setAvailableNodes] = useState<AvailableNodeOption[]>([]);
  const [auditItems, setAuditItems] = useState<AuditLogEntryRecord[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditOffset, setAuditOffset] = useState(0);
  const [auditActionFilter, setAuditActionFilter] = useState("");
  const [newUsername, setNewUsername] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<AuthUserRole>("viewer");
  const [newAllNodes, setNewAllNodes] = useState(false);
  const [newCanExport, setNewCanExport] = useState(false);
  const [newCanBlock, setNewCanBlock] = useState(false);
  const [selectedNodes, setSelectedNodes] = useState<string[]>([]);
  const [extraNodesText, setExtraNodesText] = useState("");
  const [editingUser, setEditingUser] = useState<AuthUser | null>(null);
  const [editAllNodes, setEditAllNodes] = useState(false);
  const [editCanExport, setEditCanExport] = useState(false);
  const [editCanBlock, setEditCanBlock] = useState(false);
  const [editNodeIds, setEditNodeIds] = useState<string[]>([]);
  const [editExtraNodesText, setEditExtraNodesText] = useState("");
  const [resetTotpUser, setResetTotpUser] = useState<AuthUser | null>(null);
  const [resetAdminPassword, setResetAdminPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ kind: "ok" | "error"; text: string } | null>(null);

  const loadUsers = useCallback(async () => {
    try {
      const res = await fetchUsers();
      setUsers(res.items || []);
      setAvailableNodes(res.available_nodes || []);
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    }
  }, []);

  const loadAudit = useCallback(async (offset = 0, action = "") => {
    try {
      const res = await fetchAuditLog({ limit: 25, offset, action });
      setAuditItems(res.items || []);
      setAuditTotal(res.total || 0);
      setAuditOffset(res.offset || 0);
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    }
  }, []);

  useEffect(() => {
    if (tab === "users") {
      void loadUsers();
    } else {
      void loadAudit(0, auditActionFilter);
    }
  }, [tab, loadUsers, loadAudit]);

  function toggleNodeSelection(nodeId: string) {
    setSelectedNodes((current) =>
      current.includes(nodeId) ? current.filter((item) => item !== nodeId) : [...current, nodeId],
    );
  }

  async function handleCreateUser(event: React.FormEvent) {
    event.preventDefault();
    setBanner(null);
    if (newPassword.length < 12) {
      setBanner({ kind: "error", text: translate(language, "passwordTooShortClient") });
      return;
    }
    const extra = extraNodesText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const nodeIds = Array.from(new Set([...selectedNodes, ...extra]));
    setBusy(true);
    try {
      await createUser({
        username: newUsername.trim(),
        password: newPassword,
        role: newRole,
        all_nodes: newRole === "admin" ? true : newAllNodes,
        can_export: newRole === "admin" ? true : newCanExport,
        can_block: newRole === "admin" ? true : newCanBlock,
        node_ids: newRole === "admin" || newAllNodes ? [] : nodeIds,
      });
      setNewUsername("");
      setNewPassword("");
      setSelectedNodes([]);
      setExtraNodesText("");
      await loadUsers();
      setBanner({ kind: "ok", text: translate(language, "userCreatedMsg") });
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleUpdateUserRole(user: AuthUser, role: AuthUserRole) {
    setBanner(null);
    setBusy(true);
    try {
      await updateUser(user.id, { role });
      await loadUsers();
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleDisabled(user: AuthUser) {
    setBanner(null);
    setBusy(true);
    try {
      await updateUser(user.id, { disabled: !user.disabled_at });
      await loadUsers();
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  function startEditScope(user: AuthUser) {
    setEditingUser(user);
    setEditAllNodes(user.all_nodes);
    setEditCanExport(user.can_export);
    setEditCanBlock(user.can_block);
    const known = new Set(availableNodes.map((n) => n.node_id));
    setEditNodeIds(user.node_ids.filter((id) => known.has(id)));
    setEditExtraNodesText(user.node_ids.filter((id) => !known.has(id)).join(", "));
  }

  function toggleEditNode(nodeId: string) {
    setEditNodeIds((current) =>
      current.includes(nodeId) ? current.filter((item) => item !== nodeId) : [...current, nodeId],
    );
  }

  async function saveEditScope(event: React.FormEvent) {
    event.preventDefault();
    if (!editingUser) return;
    setBanner(null);
    setBusy(true);
    const extra = editExtraNodesText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const nodeIds = Array.from(new Set([...editNodeIds, ...extra]));
    try {
      await updateUser(editingUser.id, {
        all_nodes: editingUser.role === "admin" ? true : editAllNodes,
        can_export: editingUser.role === "admin" ? true : editCanExport,
        can_block: editingUser.role === "admin" ? true : editCanBlock,
        node_ids: editingUser.role === "admin" || editAllNodes ? [] : nodeIds,
      });
      setEditingUser(null);
      await loadUsers();
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function confirmAdminResetTotp(event: React.FormEvent) {
    event.preventDefault();
    if (!resetTotpUser) return;
    if (!resetAdminPassword) {
      setBanner({ kind: "error", text: text(language, "请输入管理员当前密码确认操作", "Enter admin password to confirm") });
      return;
    }
    setBanner(null);
    setBusy(true);
    try {
      await adminResetUserTotp(resetTotpUser.id, resetAdminPassword);
      setBanner({
        kind: "ok",
        text: text(
          language,
          `已重置用户 ${resetTotpUser.username} 的 TOTP 与恢复码并注销其活跃会话。`,
          `Reset TOTP & recovery codes for ${resetTotpUser.username}.`,
        ),
      });
      setResetTotpUser(null);
      setResetAdminPassword("");
      await loadUsers();
    } catch (err) {
      setBanner({ kind: "error", text: formatError(err) });
    } finally {
      setBusy(false);
    }
  }

  const roleOptions: Array<{ value: AuthUserRole; label: string }> = [
    { value: "admin", label: translate(language, "roleAdmin") },
    { value: "operator", label: translate(language, "roleOperator") },
    { value: "viewer", label: translate(language, "roleViewer") },
  ];

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <section className="modal-card" onClick={(event) => event.stopPropagation()}>
        <header className="modal-header">
          <div>
            <h2>{translate(language, "usersAndAudit")}</h2>
            <small>{currentUser.username}</small>
          </div>
          <button className="icon-button" type="button" onClick={onClose} aria-label={translate(language, "close")}>
            <X size={18} />
          </button>
        </header>

        <nav className="modal-tabs">
          <button className={tab === "users" ? "active" : ""} type="button" onClick={() => setTab("users")}>
            <Users size={14} /> {translate(language, "tabUsersList")}
          </button>
          <button className={tab === "audit" ? "active" : ""} type="button" onClick={() => setTab("audit")}>
            {translate(language, "tabAuditLog")}
          </button>
        </nav>

        <div className="modal-body">
          {banner && (
            <div className={banner.kind === "ok" ? "status-banner-ok" : "status-banner-error"}>
              {banner.text}
            </div>
          )}

          {tab === "users" && (
            <>
              <form className="modal-section" onSubmit={handleCreateUser}>
                <h3>
                  <UserPlus size={15} /> {translate(language, "createUserTitle")}
                </h3>
                <div className="modal-grid-2">
                  <TextField
                    label={translate(language, "usernameLabel")}
                    value={newUsername}
                    placeholder={translate(language, "usernamePlaceholder")}
                    onChange={setNewUsername}
                  />
                  <TextField
                    label={translate(language, "passwordLabel")}
                    type="password"
                    value={newPassword}
                    placeholder={translate(language, "passwordPlaceholder")}
                    onChange={setNewPassword}
                  />
                </div>
                <div className="access-actions-row">
                  <SelectMenu
                    value={newRole}
                    ariaLabel={translate(language, "roleLabel")}
                    options={roleOptions}
                    onChange={setNewRole}
                  />
                  {newRole !== "admin" && (
                    <>
                      <label className="node-scope-check">
                        <input
                          type="checkbox"
                          checked={newAllNodes}
                          onChange={(e) => setNewAllNodes(e.target.checked)}
                        />
                        {translate(language, "allNodesLabel")}
                      </label>
                      <label className="node-scope-check">
                        <input
                          type="checkbox"
                          checked={newCanExport}
                          onChange={(e) => setNewCanExport(e.target.checked)}
                        />
                        {translate(language, "canExportLabel")}
                      </label>
                      <label className="node-scope-check">
                        <input
                          type="checkbox"
                          checked={newCanBlock}
                          onChange={(e) => setNewCanBlock(e.target.checked)}
                        />
                        {translate(language, "canBlockLabel")}
                      </label>
                    </>
                  )}
                </div>

                {newRole !== "admin" && !newAllNodes && (
                  <div className="access-form-stack">
                    <small>{translate(language, "nodeScopesLabel")}</small>
                    {availableNodes.length > 0 && (
                      <div className="node-scope-pills">
                        {availableNodes.map((node) => (
                          <label className="node-scope-check" key={node.node_id}>
                            <input
                              type="checkbox"
                              checked={selectedNodes.includes(node.node_id)}
                              onChange={() => toggleNodeSelection(node.node_id)}
                            />
                            {node.node_name} ({node.node_id})
                          </label>
                        ))}
                      </div>
                    )}
                    <TextField
                      value={extraNodesText}
                      placeholder={translate(language, "extraNodeIdsPlaceholder")}
                      onChange={setExtraNodesText}
                    />
                  </div>
                )}

                <div className="access-actions-row">
                  <button
                    className="primary-button"
                    type="submit"
                    disabled={busy || !newUsername.trim() || !newPassword}
                  >
                    {translate(language, "createUserBtn")}
                  </button>
                </div>
              </form>

              <div className="modal-section">
                <div className="access-actions-row">
                  <h3>{translate(language, "tabUsersList")}</h3>
                  <button className="ghost-button compact" type="button" onClick={() => void loadUsers()}>
                    <RefreshCw size={14} /> {translate(language, "refresh")}
                  </button>
                </div>
                <div className="modal-table-wrap">
                  <table className="modal-table">
                    <thead>
                      <tr>
                        <th>{translate(language, "usernameLabel")}</th>
                        <th>{translate(language, "roleLabel")}</th>
                        <th>{translate(language, "nodeScopesLabel")}</th>
                        <th>TOTP</th>
                        <th>{translate(language, "status")}</th>
                        <th>{translate(language, "actions")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {users.map((user) => {
                        const isSelf = user.id === currentUser.id;
                        const isDisabled = Boolean(user.disabled_at);
                        return (
                          <tr key={user.id}>
                            <td>{user.username}</td>
                            <td>
                              {isSelf ? (
                                <span className="role-pill-badge">{user.role}</span>
                              ) : (
                                <SelectMenu
                                  value={user.role}
                                  ariaLabel={`${user.username} role`}
                                  options={roleOptions}
                                  onChange={(next) => void handleUpdateUserRole(user, next)}
                                />
                              )}
                            </td>
                            <td>
                              {user.role === "admin" || user.all_nodes
                                ? translate(language, "scopeAllNodes")
                                : user.node_ids.join(", ") || "-"}
                            </td>
                            <td>{user.totp_enabled ? translate(language, "totpEnabledBadge") : "-"}</td>
                            <td>
                              {isDisabled
                                ? translate(language, "statusDisabled")
                                : translate(language, "statusActive")}
                            </td>
                            <td>
                              {!isSelf && (
                                <div className="access-actions-row">
                                  {user.role !== "admin" && (
                                    <button
                                      className="ghost-button compact"
                                      type="button"
                                      disabled={busy}
                                      onClick={() => startEditScope(user)}
                                    >
                                      {translate(language, "editScopeBtn")}
                                    </button>
                                  )}
                                  {user.totp_enabled && (
                                    <button
                                      className="ghost-button compact"
                                      type="button"
                                      disabled={busy}
                                      onClick={() => {
                                        setResetTotpUser(user);
                                        setResetAdminPassword("");
                                      }}
                                    >
                                      {text(language, "重置 TOTP", "Reset TOTP")}
                                    </button>
                                  )}
                                  <button
                                    className="ghost-button compact"
                                    type="button"
                                    disabled={busy}
                                    onClick={() => void handleToggleDisabled(user)}
                                  >
                                    {isDisabled
                                      ? translate(language, "enableUserBtn")
                                      : translate(language, "disableUserBtn")}
                                  </button>
                                </div>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {resetTotpUser && (
                  <form className="totp-secret-box" onSubmit={confirmAdminResetTotp} style={{ borderColor: "var(--lg-warn)" }}>
                    <strong>
                      <AlertTriangle size={14} style={{ verticalAlign: "middle", marginRight: 5, color: "var(--lg-warn)" }} />
                      {text(
                        language,
                        `协助用户 ${resetTotpUser.username} 紧急重置 TOTP（将清除其验证器与恢复码并强制下线）`,
                        `Reset TOTP for ${resetTotpUser.username} (clears MFA and revokes sessions)`,
                      )}
                    </strong>
                    <TextField
                      label={text(language, "管理员当前登录密码", "Your Admin Password")}
                      type="password"
                      value={resetAdminPassword}
                      placeholder={text(language, "输入您自己的管理员密码以授权重置", "Confirm with admin password")}
                      onChange={setResetAdminPassword}
                    />
                    <div className="access-actions-row">
                      <button className="primary-button compact" type="submit" disabled={busy}>
                        {text(language, "确认重置 TOTP", "Confirm Reset")}
                      </button>
                      <button
                        className="ghost-button compact"
                        type="button"
                        onClick={() => {
                          setResetTotpUser(null);
                          setResetAdminPassword("");
                        }}
                      >
                        {text(language, "取消", "Cancel")}
                      </button>
                    </div>
                  </form>
                )}

                {editingUser && (
                  <form className="totp-secret-box" onSubmit={saveEditScope}>
                    <strong>
                      {translate(language, "editScopeBtn")}: {editingUser.username}
                    </strong>
                    <div className="access-actions-row">
                      <label className="node-scope-check">
                        <input
                          type="checkbox"
                          checked={editAllNodes}
                          onChange={(e) => setEditAllNodes(e.target.checked)}
                        />
                        {translate(language, "allNodesLabel")}
                      </label>
                      <label className="node-scope-check">
                        <input
                          type="checkbox"
                          checked={editCanExport}
                          onChange={(e) => setEditCanExport(e.target.checked)}
                        />
                        {translate(language, "canExportLabel")}
                      </label>
                      <label className="node-scope-check">
                        <input
                          type="checkbox"
                          checked={editCanBlock}
                          onChange={(e) => setEditCanBlock(e.target.checked)}
                        />
                        {translate(language, "canBlockLabel")}
                      </label>
                    </div>
                    {!editAllNodes && (
                      <div className="access-form-stack">
                        {availableNodes.length > 0 && (
                          <div className="node-scope-pills">
                            {availableNodes.map((node) => (
                              <label className="node-scope-check" key={node.node_id}>
                                <input
                                  type="checkbox"
                                  checked={editNodeIds.includes(node.node_id)}
                                  onChange={() => toggleEditNode(node.node_id)}
                                />
                                {node.node_name} ({node.node_id})
                              </label>
                            ))}
                          </div>
                        )}
                        <TextField
                          value={editExtraNodesText}
                          placeholder={translate(language, "extraNodeIdsPlaceholder")}
                          onChange={setEditExtraNodesText}
                        />
                      </div>
                    )}
                    <div className="access-actions-row">
                      <button className="primary-button" type="submit" disabled={busy}>
                        {translate(language, "saveBtn")}
                      </button>
                      <button
                        className="ghost-button compact"
                        type="button"
                        onClick={() => setEditingUser(null)}
                      >
                        {translate(language, "cancelBtn")}
                      </button>
                    </div>
                  </form>
                )}
              </div>
            </>
          )}

          {tab === "audit" && (
            <div className="modal-section">
              <div className="access-actions-row">
                <TextField
                  value={auditActionFilter}
                  placeholder={translate(language, "auditActionFilterPlaceholder")}
                  onChange={setAuditActionFilter}
                />
                <button
                  className="ghost-button compact"
                  type="button"
                  onClick={() => void loadAudit(0, auditActionFilter)}
                >
                  <RefreshCw size={14} /> {translate(language, "refresh")}
                </button>
              </div>
              <div className="modal-table-wrap">
                <table className="modal-table">
                  <thead>
                    <tr>
                      <th>{translate(language, "timestamp")}</th>
                      <th>{translate(language, "actor")}</th>
                      <th>{translate(language, "action")}</th>
                      <th>{translate(language, "target_type")}</th>
                      <th>{translate(language, "target_id")}</th>
                      <th>{translate(language, "status")}</th>
                      <th>{translate(language, "sessionIp")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditItems.map((entry) => (
                      <tr key={entry.id}>
                        <td>{formatTime(entry.created_at, language)}</td>
                        <td>{entry.actor}</td>
                        <td>{entry.action}</td>
                        <td>{entry.target_type}</td>
                        <td>{entry.target_id}</td>
                        <td>{entry.result}</td>
                        <td>{entry.source_ip}</td>
                      </tr>
                    ))}
                    {!auditItems.length && (
                      <tr>
                        <td colSpan={7}>{translate(language, "noData")}</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
              <div className="access-actions-row">
                <small>
                  {auditItems.length ? `${auditOffset + 1}-${auditOffset + auditItems.length}` : 0} / {auditTotal}
                </small>
                <div className="access-actions-row">
                  <button
                    className="ghost-button compact"
                    type="button"
                    disabled={auditOffset === 0}
                    onClick={() => void loadAudit(Math.max(0, auditOffset - 25), auditActionFilter)}
                  >
                    {translate(language, "prevPage")}
                  </button>
                  <button
                    className="ghost-button compact"
                    type="button"
                    disabled={auditOffset + 25 >= auditTotal}
                    onClick={() => void loadAudit(auditOffset + 25, auditActionFilter)}
                  >
                    {translate(language, "nextPage")}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
