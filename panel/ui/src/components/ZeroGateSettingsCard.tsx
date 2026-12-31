"use client";

import {
  Check,
  Copy,
  Database,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Wifi,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { text } from "@/components/ConsoleCommon";
import { invalidateZeroGateStatusCache, L2ReauthPanel } from "@/components/L2ReauthPanel";
import {
  cancelZeroGateApprovalV2,
  enableZeroGateKmsV2,
  fetchZeroGateConfigV2,
  PanelApiError,
  requestZeroGateApprovalV2,
  rotateZeroGateKmsDekV2,
  sealZeroGateKmsV2,
  testZeroGateConnectionV2,
  updateZeroGateConfigV2,
  waitZeroGateApprovalV2,
} from "@/lib/api";
import { formatTime } from "@/lib/format";
import type { Language, ZeroGateConfigResponse } from "@/types";

export function ZeroGateSettingsCard({
  language,
  onVaultSealed,
}: {
  language: Language;
  onVaultSealed?: () => void;
}) {
  const [cfg, setCfg] = useState<ZeroGateConfigResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Form fields
  const [issuerUrl, setIssuerUrl] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [oidcEnabled, setOidcEnabled] = useState(false);
  const [oidcOnly, setOidcOnly] = useState(false);
  const [adminGroupsText, setAdminGroupsText] = useState("admin");
  const [operatorGroupsText, setOperatorGroupsText] = useState("ops, operator");
  const [approvalEnabled, setApprovalEnabled] = useState(false);
  const [approvalChannel, setApprovalChannel] = useState("auto");
  const [approvalRequiredForL2, setApprovalRequiredForL2] = useState(false);
  const [kmsRequireApproval, setKmsRequireApproval] = useState(true);
  const [kmsHostName, setKmsHostName] = useState("");

  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{
    ok: boolean;
    oidc_discovery_ok: boolean;
    jwks_key_count: number;
    kms_http_status: number;
  } | null>(null);

  const [kmsBusy, setKmsBusy] = useState(false);
  const [needRotateReauth, setNeedRotateReauth] = useState(false);
  const [recoveryKeyOnce, setRecoveryKeyOnce] = useState("");
  const [copiedKey, setCopiedKey] = useState<string>("");

  const [approvalTesting, setApprovalTesting] = useState(false);
  const [approvalPending, setApprovalPending] = useState<{
    ticket_id: string;
    challenge_code: string;
    approve_page_url: string;
  } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await fetchZeroGateConfigV2();
      setCfg(res);
      setIssuerUrl(res.issuer_url || "");
      setClientId(res.client_id || "");
      setClientSecret("");
      setOidcEnabled(res.oidc_enabled);
      setOidcOnly(res.oidc_only);
      setAdminGroupsText((res.admin_groups || ["admin"]).join(", "));
      setOperatorGroupsText((res.operator_groups || ["ops", "operator"]).join(", "));
      setApprovalEnabled(res.approval_enabled);
      setApprovalChannel(res.approval_channel || "auto");
      setApprovalRequiredForL2(res.approval_required_for_l2);
      setKmsRequireApproval(res.kms_require_approval);
      setKmsHostName(res.kms_host_name || "");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  function copyValue(key: string, value: string) {
    if (!value) return;
    void navigator.clipboard?.writeText(value).then(() => {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((cur) => (cur === key ? "" : cur)), 2000);
    });
  }

  async function handleSave() {
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const parseGroups = (raw: string) =>
        raw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      await updateZeroGateConfigV2({
        issuer_url: issuerUrl.trim(),
        client_id: clientId.trim(),
        client_secret: clientSecret.trim() || undefined,
        oidc_enabled: oidcEnabled,
        oidc_only: oidcOnly,
        admin_groups: parseGroups(adminGroupsText),
        operator_groups: parseGroups(operatorGroupsText),
        approval_enabled: approvalEnabled,
        approval_channel: approvalChannel,
        approval_required_for_l2: approvalRequiredForL2,
        kms_require_approval: kmsRequireApproval,
        kms_host_name: kmsHostName.trim(),
      });
      setNotice(text(language, "ZeroGate 零信任配置已保存生效。", "ZeroGate configuration saved."));
      invalidateZeroGateStatusCache();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  async function handleTest() {
    setTesting(true);
    setError("");
    setTestResult(null);
    try {
      const res = await testZeroGateConnectionV2();
      setTestResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setTesting(false);
    }
  }

  async function handleEnableKms() {
    if (
      !window.confirm(
        text(
          language,
          "确定启用 ZeroGate KMS 托管吗？\n\n启用后，本机 32 字节主密钥将封装至 ZeroGate，本机磁盘上的明文 panel.db.master.key 将被安全擦除，并生成一次性离线恢复密钥（请务必离线保存）。",
          "Enable ZeroGate KMS wrapping? Local plaintext master key file will be wiped and a one-time offline recovery key will be shown.",
        ),
      )
    ) {
      return;
    }
    setKmsBusy(true);
    setError("");
    setNotice("");
    try {
      const res = await enableZeroGateKmsV2({
        require_approval: kmsRequireApproval,
        host_name: kmsHostName.trim() || undefined,
      });
      setRecoveryKeyOnce(res.offline_recovery_key);
      setNotice(
        text(
          language,
          `ZeroGate KMS 防拖库已启用（Key ID: ${res.key_id}，心跳 ${res.heartbeat_seconds}s${res.plaintext_key_wiped ? "，本机明文密钥已安全擦除" : ""}）。请立即抄录并离线保存下方一次性恢复密钥！`,
          `ZeroGate KMS enabled (Key ID: ${res.key_id}). Save the one-time offline recovery key below immediately!`,
        ),
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setKmsBusy(false);
    }
  }

  async function executeRotateDek() {
    setKmsBusy(true);
    setError("");
    setNotice("");
    try {
      const res = await rotateZeroGateKmsDekV2();
      setNeedRotateReauth(false);
      setRecoveryKeyOnce(res.offline_recovery_key);
      const totalSecrets = Object.values(res.reencrypted_counts || {}).reduce((a, b) => a + b, 0);
      setNotice(
        text(
          language,
          `主密钥 DEK 轮换完成（新 Key ID: ${res.key_id}，重加密 ${totalSecrets} 条密钥记录${res.sqlcipher_rekeyed ? " + SQLCipher 全库重加密完成" : ""}${res.plaintext_key_wiped ? " + 残留明文密钥已彻底擦除" : ""}）。历史旧密钥与旧恢复码已彻底作废，请立即离线保存下方全新恢复密钥！`,
          `DEK rotated (Key ID: ${res.key_id}, ${totalSecrets} secrets re-encrypted${res.sqlcipher_rekeyed ? ", SQLCipher rekeyed" : ""}). Save the new one-time offline recovery key immediately!`,
        ),
      );
      invalidateZeroGateStatusCache();
      await load();
    } catch (err) {
      if (err instanceof PanelApiError && err.code === "reauth_required") {
        setNeedRotateReauth(true);
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setKmsBusy(false);
    }
  }

  async function handleRotateDek() {
    if (
      !window.confirm(
        text(
          language,
          "确定轮换面板主密钥 (DEK) 吗？\n\n系统将生成全新 32 字节随机主密钥、重加密数据库内全部核心密钥与 SQLCipher 整库，并向 ZeroGate 重新封装。轮换后所有旧密钥与旧恢复码将永久失效！",
          "Rotate panel Master Key (DEK)? Generates a brand-new 32-byte key, re-encrypts all DB secrets & SQLCipher DB, and invalidates the previous key and recovery code.",
        ),
      )
    ) {
      return;
    }
    await executeRotateDek();
  }

  async function handleManualSeal() {
    if (
      !window.confirm(
        text(
          language,
          "紧急确认：立即擦除内存主密钥并踢出所有在线会话？\n\n锁定后必须通过 ZeroGate 远程审批或离线恢复密钥才能重新解封面板。",
          "Emergency Seal: zeroize in-memory master key and revoke all sessions immediately?",
        ),
      )
    ) {
      return;
    }
    setKmsBusy(true);
    setError("");
    try {
      await sealZeroGateKmsV2();
      onVaultSealed?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setKmsBusy(false);
    }
  }

  async function handleTestApproval() {
    setApprovalTesting(true);
    setError("");
    setNotice("");
    try {
      const req = await requestZeroGateApprovalV2({
        action_title: text(language, "LiteGuard 高危审批通道连通测试", "LiteGuard Approval Test"),
        action_detail: text(
          language,
          "管理员从 LiteGuard 系统设置发起测试审批，批准后将同步提升当前会话高危操作授权窗口（5 分钟）。",
          "Test approval from LiteGuard Settings.",
        ),
        risk_level: "high",
        target_resource: "liteguard-panel",
        ttl_seconds: 120,
      });
      setApprovalPending({
        ticket_id: req.ticket_id,
        challenge_code: req.challenge_code,
        approve_page_url: req.approve_page_url,
      });
      // Poll up to 4 rounds (20s each)
      for (let i = 0; i < 4; i++) {
        const res = await waitZeroGateApprovalV2(req.ticket_id, {
          timeout: 20,
          action_title: "LiteGuard 高危审批通道连通测试",
        });
        if (res.status === "approved") {
          setApprovalPending(null);
          setNotice(
            text(
              language,
              "手机审批已通过并通过 RS256 验签！当前会话已获得 5 分钟 L2 高危操作授权。",
              "Mobile approval verified (RS256)! Session elevated for 5 minutes.",
            ),
          );
          return;
        }
        if (res.status !== "pending") {
          setApprovalPending(null);
          setError(
            text(
              language,
              `测试审批结束，状态：${res.status}`,
              `Test approval ended with status: ${res.status}`,
            ),
          );
          return;
        }
      }
      setApprovalPending(null);
      setError(text(language, "等待审批超时，请重试。", "Approval timed out."));
    } catch (err) {
      setApprovalPending(null);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setApprovalTesting(false);
    }
  }

  if (loading && !cfg) {
    return <div className="lg-empty">{text(language, "正在加载 ZeroGate 配置...", "Loading ZeroGate...")}</div>;
  }

  return (
    <div style={{ display: "grid", gap: 14 }}>
      {error && <div className="lg-notice danger">{error}</div>}
      {notice && <div className="lg-notice success">{notice}</div>}

      {recoveryKeyOnce && (
        <div
          className="lg-card"
          style={{ borderColor: "var(--lg-warn)", background: "rgba(245, 158, 11, 0.08)" }}
        >
          <div className="lg-card-head">
            <h3 style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <KeyRound size={16} />
              {text(language, "一次性离线破窗恢复密钥（务必立即保存）", "One-Time Offline Break-Glass Recovery Key")}
            </h3>
            <button
              className="lg-btn sm primary"
              type="button"
              onClick={() => copyValue("recovery", recoveryKeyOnce)}
            >
              {copiedKey === "recovery" ? <Check size={13} /> : <Copy size={13} />}
              {copiedKey === "recovery" ? text(language, "已复制", "Copied") : text(language, "复制恢复密钥", "Copy Key")}
            </button>
          </div>
          <div className="lg-card-body" style={{ display: "grid", gap: 8 }}>
            <code
              className="mono"
              style={{
                padding: "10px 12px",
                borderRadius: 8,
                background: "var(--lg-surface)",
                border: "1px dashed var(--lg-warn)",
                fontSize: 14,
                wordBreak: "break-all",
              }}
            >
              {recoveryKeyOnce}
            </code>
            <p style={{ fontSize: 12.5, color: "var(--lg-muted)", margin: 0 }}>
              {text(
                language,
                "此密钥仅显示这一次，刷新页面后无法再次查看。若 ZeroGate 维护或断网导致无法远程解封，可在锁定页面输入此密钥本地解封。",
                "Shown once only. Store offline to unseal this panel if ZeroGate is unreachable.",
              )}
            </p>
          </div>
        </div>
      )}

      {/* 1. Connection & OIDC */}
      <div className="lg-card">
        <div className="lg-card-head">
          <div>
            <h3>{text(language, "1. ZeroGate 连接与 OIDC 1.0 单点登录", "1. ZeroGate Connection & OIDC 1.0 SSO")}</h3>
            <p style={{ margin: "4px 0 0", fontSize: 12.5, color: "var(--lg-muted)" }}>
              {text(
                language,
                "接入公网 ZeroGate 实例，启用 Authorization Code + PKCE S256 零信任统一登录。",
                "Connect to your ZeroGate instance for Authorization Code + PKCE S256 SSO.",
              )}
            </p>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="lg-btn sm" type="button" disabled={testing} onClick={() => void handleTest()}>
              <Wifi size={13} /> {testing ? text(language, "测试中...", "Testing...") : text(language, "测试连通性", "Test")}
            </button>
            <button className="lg-btn sm primary" type="button" disabled={saving} onClick={() => void handleSave()}>
              <Check size={13} /> {saving ? text(language, "保存中...", "Saving...") : text(language, "保存配置", "Save")}
            </button>
          </div>
        </div>
        <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
          {testResult && (
            <div className={`lg-notice ${testResult.ok ? "success" : "warn"}`}>
              {text(
                language,
                `连通检测：OIDC 发现 ${testResult.oidc_discovery_ok ? "正常" : "失败"} · JWKS 公钥数 ${testResult.jwks_key_count} · KMS 接口 HTTP ${testResult.kms_http_status || "未连通"}`,
                `Probe: Discovery ${testResult.oidc_discovery_ok ? "OK" : "FAIL"} · JWKS keys ${testResult.jwks_key_count} · KMS HTTP ${testResult.kms_http_status}`,
              )}
            </div>
          )}

          {cfg?.oidc_callback_url && (
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 10,
                padding: "8px 12px",
                borderRadius: 8,
                background: "var(--lg-bg-subtle)",
                fontSize: 12.5,
              }}
            >
              <div>
                <span style={{ color: "var(--lg-muted)" }}>
                  {text(language, "ZeroGate 回调地址 (Redirect URI)：", "OIDC Redirect URI: ")}
                </span>
                <code className="mono">{cfg.oidc_callback_url}</code>
              </div>
              <button
                className="lg-btn sm"
                type="button"
                onClick={() => copyValue("cb", cfg.oidc_callback_url)}
              >
                {copiedKey === "cb" ? <Check size={12} /> : <Copy size={12} />}
                {copiedKey === "cb" ? text(language, "已复制", "Copied") : text(language, "复制", "Copy")}
              </button>
            </div>
          )}

          <div className="lg-grid-2" style={{ gap: 12 }}>
            <label style={{ display: "grid", gap: 5, fontSize: 13 }}>
              <span>Issuer URL</span>
              <input
                className="lg-input mono"
                value={issuerUrl}
                onChange={(e) => setIssuerUrl(e.target.value)}
                placeholder="https://auth.example.com"
              />
            </label>
            <label style={{ display: "grid", gap: 5, fontSize: 13 }}>
              <span>Client ID</span>
              <input
                className="lg-input mono"
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
                placeholder="zg_app_..."
              />
            </label>
            <label style={{ display: "grid", gap: 5, fontSize: 13 }}>
              <span>
                Client Secret{" "}
                {cfg?.has_client_secret && (
                  <small style={{ color: "var(--lg-ok)" }}>
                    ({text(language, "已配置，留空保持不变", "configured, leave blank to keep")})
                  </small>
                )}
              </span>
              <input
                className="lg-input mono"
                type="password"
                value={clientSecret}
                onChange={(e) => setClientSecret(e.target.value)}
                placeholder={cfg?.has_client_secret ? "••••••••••••••••" : "输入 ZeroGate Client Secret"}
              />
            </label>
            <label style={{ display: "grid", gap: 5, fontSize: 13 }}>
              <span>{text(language, "管理员 / 运维分组映射", "Admin / Operator Groups")}</span>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                <input
                  className="lg-input mono"
                  value={adminGroupsText}
                  onChange={(e) => setAdminGroupsText(e.target.value)}
                  placeholder="admin"
                  title={text(language, "管理员分组（逗号分隔）", "Admin groups (CSV)")}
                />
                <input
                  className="lg-input mono"
                  value={operatorGroupsText}
                  onChange={(e) => setOperatorGroupsText(e.target.value)}
                  placeholder="ops, operator"
                  title={text(language, "运维分组（逗号分隔）", "Operator groups (CSV)")}
                />
              </div>
            </label>
          </div>

          <div style={{ display: "flex", gap: 18, flexWrap: "wrap", paddingTop: 4 }}>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={oidcEnabled}
                onChange={(e) => setOidcEnabled(e.target.checked)}
              />
              {text(language, "启用 ZeroGate OIDC 单点登录", "Enable ZeroGate OIDC SSO")}
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={oidcOnly}
                disabled={!oidcEnabled}
                onChange={(e) => setOidcOnly(e.target.checked)}
              />
              {text(
                language,
                "仅允许 ZeroGate OIDC 登录（禁用本地密码登录，防撞库）",
                "Enforce OIDC-only login (disable local password login)",
              )}
            </label>
          </div>
        </div>
      </div>

      {/* 2. KMS Anti-Dump & Circuit Breaker */}
      <div className="lg-card">
        <div className="lg-card-head">
          <div>
            <h3 style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Lock size={15} />
              {text(language, "2. 远程 KMS 防拖库与手机一键熔断", "2. Remote KMS Anti-Dump & Freeze Circuit Breaker")}
            </h3>
            <p style={{ margin: "4px 0 0", fontSize: 12.5, color: "var(--lg-muted)" }}>
              {text(
                language,
                "磁盘零明文主密钥；每 45 秒与 ZeroGate 保活，手机一键冻结即刻擦除内存密钥并自锁（断网/超时绝不误锁）。",
                "Zero plaintext master key on disk; 45s lease heartbeat; remote freeze immediately zeroizes memory.",
              )}
            </p>
          </div>
          <span className={`lg-badge ${cfg?.kms_enabled ? "ok" : "medium"}`}>
            {cfg?.kms_enabled
              ? text(language, "KMS 托管保护中", "KMS Protected")
              : text(language, "本地密钥模式", "Local Key Mode")}
          </span>
        </div>
        <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
          <div className="lg-grid-2" style={{ gap: 12 }}>
            <label style={{ display: "grid", gap: 5, fontSize: 13 }}>
              <span>{text(language, "本机标识名称 (hostName)", "Host Name")}</span>
              <input
                className="lg-input mono"
                value={kmsHostName}
                onChange={(e) => setKmsHostName(e.target.value)}
                placeholder="aliyun-shanghai-panel"
              />
            </label>
            <div style={{ display: "grid", alignContent: "end" }}>
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={kmsRequireApproval}
                  onChange={(e) => setKmsRequireApproval(e.target.checked)}
                />
                {text(
                  language,
                  "面板重启解封时要求手机审批（最高安全等级）",
                  "Require mobile approval on boot unseal",
                )}
              </label>
            </div>
          </div>

          {cfg?.kms_enabled && (
            <div className="lg-kpi-grid">
              <div className="lg-kpi-card">
                <span className="lg-kpi-label" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <Database size={12} /> {text(language, "数据库加密等级", "DB Encryption")}
                </span>
                <strong style={{ fontSize: 13, color: cfg.db_encryption?.db_encrypted_on_disk ? "var(--lg-ok)" : "var(--lg-warn)" }}>
                  {cfg.db_encryption?.db_encrypted_on_disk
                    ? text(language, "SQLCipher 全库加密", "SQLCipher Full-DB")
                    : text(language, "仅字段级加密", "Field-Level Only")}
                </strong>
                <span className="lg-kpi-sub">
                  {cfg.db_encryption?.db_encrypted_on_disk
                    ? `AES-256-CBC + HMAC-SHA512${cfg.db_encryption?.cipher_version ? ` (v${cfg.db_encryption.cipher_version})` : ""}`
                    : text(language, "需使用带 sqlcipher 特性的服务端编译版本", "Requires sqlcipher-enabled panel build")}
                </span>
              </div>
              <div className="lg-kpi-card">
                <span className="lg-kpi-label">{text(language, "磁盘明文主密钥", "Disk Plaintext Key")}</span>
                <strong style={{ fontSize: 13, color: cfg.plaintext_key_present ? "var(--lg-danger)" : "var(--lg-ok)" }}>
                  {cfg.plaintext_key_present
                    ? text(language, "检测到残留！请立即轮换", "Residual Found!")
                    : text(language, "已彻底擦除（零明文）", "Wiped (Zero Disk Key)")}
                </strong>
                <span className="lg-kpi-sub">KMS Key ID: <code className="mono">{cfg.kms_key_id || "-"}</code></span>
              </div>
              <div className="lg-kpi-card">
                <span className="lg-kpi-label">{text(language, "租约心跳", "Heartbeat")}</span>
                <strong style={{ fontSize: 13 }}>
                  {cfg.vault.last_heartbeat_at
                    ? formatTime(cfg.vault.last_heartbeat_at, language)
                    : text(language, "等待首次心跳", "Pending")}
                </strong>
                <span className="lg-kpi-sub">
                  {cfg.vault.last_heartbeat_error || text(language, `每 ${cfg.vault.heartbeat_seconds}s 正常保活`, `Every ${cfg.vault.heartbeat_seconds}s`)}
                </span>
              </div>
              <div className="lg-kpi-card">
                <span className="lg-kpi-label">{text(language, "离线破窗恢复", "Break-Glass")}</span>
                <strong style={{ fontSize: 13 }}>
                  {cfg.has_recovery_wrap ? text(language, "已配置", "Ready") : text(language, "未配置", "None")}
                </strong>
              </div>
            </div>
          )}

          {needRotateReauth && (
            <L2ReauthPanel
              language={language}
              title={text(language, "轮换主密钥 (DEK) 身份确认", "Verify Identity to Rotate DEK")}
              actionTitle={text(language, "轮换 LiteGuard 面板主密钥 (DEK) 并重加密全库", "Rotate LiteGuard Master Key (DEK)")}
              actionDetail={text(
                language,
                "生成全新 32 字节主密钥，原子重加密所有节点凭据/Ed25519私钥/AI密钥与 SQLCipher 整库，彻底作废旧密钥。",
                "Generate new 32-byte DEK, re-encrypt all secrets and SQLCipher DB, invalidate old key.",
              )}
              riskLevel="critical"
              targetResource="liteguard-panel-kms"
              onVerified={() => executeRotateDek()}
              onCancel={() => setNeedRotateReauth(false)}
            />
          )}

          <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
            <button
              className="lg-btn primary"
              type="button"
              disabled={kmsBusy || !cfg?.has_client_secret || !issuerUrl.trim()}
              onClick={() => void handleEnableKms()}
            >
              <ShieldCheck size={14} />
              {cfg?.kms_enabled
                ? text(language, "重新封装当前 KMS 密钥", "Re-wrap Current KMS Key")
                : text(language, "一键启用 ZeroGate KMS 防拖库", "Enable ZeroGate KMS Protection")}
            </button>
            {cfg?.kms_enabled && (
              <button
                className="lg-btn"
                type="button"
                disabled={kmsBusy}
                onClick={() => void handleRotateDek()}
              >
                <KeyRound size={14} />
                {text(language, "轮换全新主密钥 (DEK) 并重加密全库", "Rotate Brand-New DEK & Re-encrypt DB")}
              </button>
            )}
            {cfg?.kms_enabled && (
              <button
                className="lg-btn danger"
                type="button"
                disabled={kmsBusy}
                onClick={() => void handleManualSeal()}
              >
                <ShieldAlert size={14} />
                {text(language, "立即手动密封自锁", "Emergency Seal Now")}
              </button>
            )}
          </div>
        </div>
      </div>

      {/* 3. Phase 2: High-Risk Approval Center */}
      <div className="lg-card">
        <div className="lg-card-head">
          <div>
            <h3 style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Smartphone size={15} />
              {text(language, "3. 统一高危审批中心（L2 手机 Passkey 确认）", "3. High-Risk Mobile Approval Center")}
            </h3>
            <p style={{ margin: "4px 0 0", fontSize: 12.5, color: "var(--lg-muted)" }}>
              {text(
                language,
                "全出站长轮询，无需暴露公网端口。执行远程卸载、防火墙/SSH 变更等 L2 动作时，可直接推手机刷指纹批准。",
                "Outbound long-polling approval hub for L2 remote commands with RS256 anti-replay verification.",
              )}
            </p>
          </div>
          <button
            className="lg-btn sm"
            type="button"
            disabled={approvalTesting || !cfg?.approval_enabled || !cfg?.has_client_secret}
            onClick={() => void handleTestApproval()}
          >
            <RefreshCw size={13} className={approvalTesting ? "spin" : ""} />
            {approvalTesting ? text(language, "等待手机批准...", "Waiting...") : text(language, "发起测试审批", "Send Test Approval")}
          </button>
        </div>
        <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
          {approvalPending && (
            <div className="lg-notice warn" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
              <div>
                <strong>{text(language, "请在手机端批准本次测试审批", "Approve on your phone")}</strong>
                {approvalPending.challenge_code && (
                  <span style={{ marginLeft: 10 }}>
                    {text(language, "安全核对码：", "Challenge: ")}
                    <strong className="mono" style={{ fontSize: 16 }}>{approvalPending.challenge_code}</strong>
                  </span>
                )}
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                {approvalPending.approve_page_url && (
                  <a
                    className="lg-btn sm primary"
                    href={approvalPending.approve_page_url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {text(language, "打开审批页", "Open Approval Page")}
                  </a>
                )}
                <button
                  className="lg-btn sm"
                  type="button"
                  onClick={() => {
                    void cancelZeroGateApprovalV2(approvalPending.ticket_id);
                    setApprovalPending(null);
                  }}
                >
                  {text(language, "取消", "Cancel")}
                </button>
              </div>
            </div>
          )}

          <div style={{ display: "flex", gap: 18, flexWrap: "wrap", alignItems: "center" }}>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={approvalEnabled}
                onChange={(e) => setApprovalEnabled(e.target.checked)}
              />
              {text(language, "启用 ZeroGate 高危审批中心", "Enable High-Risk Approval Center")}
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={approvalRequiredForL2}
                disabled={!approvalEnabled}
                onChange={(e) => setApprovalRequiredForL2(e.target.checked)}
              />
              {text(
                language,
                "L2 高危操作强制使用 ZeroGate 手机审批（禁用本地密码/TOTP 绕过）",
                "Enforce ZeroGate mobile approval for L2 actions (disable local password/TOTP bypass)",
              )}
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <span>{text(language, "推送通道：", "Channel:")}</span>
              <select
                className="lg-select"
                style={{ width: "auto" }}
                value={approvalChannel}
                onChange={(e) => setApprovalChannel(e.target.value)}
              >
                <option value="auto">auto（自动）</option>
                <option value="feishu">feishu（飞书）</option>
                <option value="telegram">telegram</option>
                <option value="gotify">gotify</option>
                <option value="pwa">pwa</option>
              </select>
            </label>
          </div>
        </div>
      </div>

      {/* 4. 30-Day Offline Emergency & Phone KMS Recovery Status */}
      <div className="lg-card">
        <div className="lg-card-head">
          <div>
            <h3 style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Smartphone size={15} />
              {text(language, "4. 手机离线应急兜底（30 天失联可用）", "4. Phone Offline Emergency Fallback (30-Day Trust)")}
            </h3>
            <p style={{ margin: "4px 0 0", fontSize: 12.5, color: "var(--lg-muted)" }}>
              {text(
                language,
                "ZeroGate 在线时每 15 分钟自动静默刷新 RS256 签名的 30 天可信手机清单，并为 KMS 主密钥同步封装手机离线备份槽。",
                "Silently refreshes the 30-day RS256-signed trusted phone bundle every 15 minutes and seals Phone KMS backup slots.",
              )}
            </p>
          </div>
          <span className={`lg-badge ${cfg?.offline_trust?.ready ? "ok" : "medium"}`}>
            {cfg?.offline_trust?.ready
              ? text(language, "离线应急就绪", "Offline Ready")
              : text(language, "等待同步激活", "Pending Sync")}
          </span>
        </div>
        <div className="lg-card-body" style={{ display: "flex", gap: 16, flexWrap: "wrap", fontSize: 13 }}>
          <span>
            {text(language, "信任手机：", "Trusted Phones: ")}
            <strong>{cfg?.offline_trust?.device_count ?? 0}</strong>
          </span>
          <span>
            {text(language, "手机 KMS 备份槽：", "Phone KMS Slots: ")}
            <strong>{cfg?.offline_trust?.phone_kms_device_count ?? 0}</strong>
          </span>
          {cfg?.offline_trust?.expires_at && (
            <span>
              {text(language, "信任包有效期至：", "Trust Valid Until: ")}
              <strong className="mono">{formatTime(cfg.offline_trust.expires_at, language)}</strong>
            </span>
          )}
          {(cfg?.offline_trust?.pending_audits ?? 0) > 0 && (
            <span>
              {text(language, "待回传离线审计：", "Pending Audits: ")}
              <strong>{cfg?.offline_trust?.pending_audits}</strong>
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
