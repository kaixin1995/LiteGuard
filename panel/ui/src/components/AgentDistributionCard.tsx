"use client";

import { ArrowUpCircle, Check, Copy, Lock, Package, Trash2, Upload } from "lucide-react";
import { useState } from "react";
import { copyTextToClipboard, text } from "@/components/ConsoleCommon";
import {
  PanelApiError,
  createCommandV2,
  deleteAgentReleaseV2,
  reauthSession,
  uploadAgentReleaseV2,
} from "@/lib/api";
import { bytes, formatTime } from "@/lib/format";
import type { Language, V2AgentRelease, V2NodeRow } from "@/types";

export function AgentDistributionCard({
  language,
  releases,
  onChanged,
}: {
  language: Language;
  releases: V2AgentRelease[];
  onChanged: () => Promise<void> | void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const latestActiveVer = releases.find((r) => r.is_active && r.file_present)?.version || "0.10.1";
  const [version, setVersion] = useState(latestActiveVer);
  const [arch, setArch] = useState("auto");
  const [notes, setNotes] = useState("");
  const [uploading, setUploading] = useState(false);
  const [err, setErr] = useState("");
  const [okMsg, setOkMsg] = useState("");
  const [copiedUpgradeCmd, setCopiedUpgradeCmd] = useState(false);
  const [pendingAction, setPendingAction] = useState<null | { kind: "upload" } | { kind: "delete"; id: string }>(null);
  const [reauthPassword, setReauthPassword] = useState("");
  const [reauthMfa, setReauthMfa] = useState("");
  const [reauthBusy, setReauthBusy] = useState(false);

  async function executeUpload() {
    if (!file) {
      setErr(text(language, "请先选择编译好的 Linux vps-sentinel 可执行程序", "Select a compiled Linux vps-sentinel ELF binary first."));
      return;
    }
    setUploading(true);
    setErr("");
    setOkMsg("");
    try {
      const res = await uploadAgentReleaseV2(file, {
        version: version.trim() || "0.10.1",
        arch,
        notes: notes.trim(),
      });
      setFile(null);
      setNotes("");
      setPendingAction(null);
      setOkMsg(
        text(
          language,
          `已发布 Linux ${res.release.arch} v${res.release.version}（SHA-256: ${res.release.sha256.slice(0, 12)}…），各节点可通过 HTTPS/HMAC + Ed25519 验签直接从中心端升级。`,
          `Published Linux ${res.release.arch} v${res.release.version} (${res.release.sha256.slice(0, 12)}…).`,
        ),
      );
      await onChanged();
    } catch (error) {
      if (error instanceof PanelApiError && error.code === "reauth_required") {
        setPendingAction({ kind: "upload" });
        setErr("");
      } else {
        setErr(error instanceof Error ? error.message : String(error));
      }
    } finally {
      setUploading(false);
    }
  }

  async function handleUpload(e: React.FormEvent) {
    e.preventDefault();
    await executeUpload();
  }

  async function handleDelete(id: string) {
    setErr("");
    setOkMsg("");
    try {
      await deleteAgentReleaseV2(id);
      setPendingAction(null);
      await onChanged();
    } catch (error) {
      if (error instanceof PanelApiError && error.code === "reauth_required") {
        setPendingAction({ kind: "delete", id });
        setErr("");
      } else {
        setErr(error instanceof Error ? error.message : String(error));
      }
    }
  }

  async function submitReleaseReauth(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingAction) return;
    setReauthBusy(true);
    setErr("");
    try {
      await reauthSession({
        current_password: reauthPassword,
        mfa_code: reauthMfa.trim() || undefined,
      });
      setReauthPassword("");
      setReauthMfa("");
      const act = pendingAction;
      if (act.kind === "upload") {
        await executeUpload();
      } else {
        await handleDelete(act.id);
      }
    } catch (error) {
      setErr(error instanceof Error ? error.message : String(error));
    } finally {
      setReauthBusy(false);
    }
  }

  const cliUpgradeCmd = "sudo vps-sentinel upgrade";

  return (
    <div className="lg-card">
      <div className="lg-card-head">
        <h3>
          <Package size={15} style={{ verticalAlign: "middle", marginRight: 6 }} />
          {text(language, "采集端安装包分发中心（面板直传，无需访问 GitHub）", "Panel Agent Release Distribution (No GitHub Required)")}
        </h3>
      </div>
      <div className="lg-card-body" style={{ display: "grid", gap: 12 }}>
        <div className="lg-notice">
          {text(
            language,
            "将 Linux x86_64 / aarch64 的 vps-sentinel 二进制上传到这里；传输全程强制禁重定向、HMAC 双向鉴权、Ed25519 清单签名与 SHA-256 + ELF 校验，失败或启动异常自动回滚原版本与配置。",
            "Host Linux x86_64 / aarch64 vps-sentinel binaries with no-redirect HTTPS/HMAC transport, Ed25519 manifest signatures, SHA-256 + ELF verification, anti-downgrade protection, and automatic rollback.",
          )}
        </div>

        {err && <div className="lg-notice danger">{err}</div>}
        {okMsg && <div className="lg-notice success">{okMsg}</div>}
        {pendingAction && (
          <form className="lg-card" onSubmit={submitReleaseReauth} style={{ borderColor: "var(--lg-warning)" }}>
            <div className="lg-card-head">
              <h3>
                <Lock size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
                {text(
                  language,
                  pendingAction.kind === "upload" ? "高危发布二次身份确认：上传采集端安装包" : "高危操作二次身份确认：删除安装包",
                  "Re-authenticate for agent release management",
                )}
              </h3>
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 8 }}>
              <div className="lg-filter-bar">
                <input
                  className="lg-input"
                  type="password"
                  autoComplete="current-password"
                  value={reauthPassword}
                  onChange={(e) => setReauthPassword(e.target.value)}
                  placeholder={text(language, "当前登录密码", "Current password")}
                  required
                />
                <input
                  className="lg-input mono"
                  value={reauthMfa}
                  onChange={(e) => setReauthMfa(e.target.value)}
                  placeholder={text(language, "TOTP 验证码（如已开启）", "TOTP code (if enabled)")}
                />
                <button className="lg-btn primary sm" type="submit" disabled={reauthBusy}>
                  {reauthBusy ? text(language, "验证中…", "Verifying…") : text(language, "确认并继续", "Confirm")}
                </button>
                <button className="lg-btn sm" type="button" onClick={() => setPendingAction(null)}>
                  {text(language, "取消", "Cancel")}
                </button>
              </div>
            </div>
          </form>
        )}

        <form onSubmit={handleUpload} className="lg-filter-bar" style={{ flexWrap: "wrap", alignItems: "center" }}>
          <input
            type="file"
            className="lg-input"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
            style={{ maxWidth: 260 }}
          />
          <input
            className="lg-input mono"
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            placeholder={text(language, "版本号，如 0.10.1", "Version (e.g. 0.10.1)")}
            style={{ maxWidth: 140 }}
            required
          />
          <select className="lg-select" value={arch} onChange={(e) => setArch(e.target.value)}>
            <option value="auto">{text(language, "自动识别 ELF 架构", "Auto-detect ELF Arch")}</option>
            <option value="x86_64">Linux x86_64</option>
            <option value="aarch64">Linux aarch64</option>
          </select>
          <input
            className="lg-input"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder={text(language, "更新说明（可选）", "Release notes (optional)")}
            style={{ minWidth: 180 }}
          />
          <button className="lg-btn primary" type="submit" disabled={uploading}>
            <Upload size={14} /> {uploading ? translateBusy(language) : text(language, "上传并设为最新", "Upload & Activate")}
          </button>
        </form>

        <div className="lg-notice" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
          <span style={{ fontSize: 12.5 }}>
            {text(language, "在目标服务器终端一行从本中心升级：", "Terminal single-command upgrade on enrolled VPS: ")}
            <code className="mono">{cliUpgradeCmd}</code>
          </span>
          <button
            className="lg-btn sm"
            type="button"
            onClick={() => {
              void copyTextToClipboard(cliUpgradeCmd).then((ok) => {
                if (ok) {
                  setCopiedUpgradeCmd(true);
                  window.setTimeout(() => setCopiedUpgradeCmd(false), 2000);
                }
              });
            }}
          >
            {copiedUpgradeCmd ? <Check size={12} /> : <Copy size={12} />}
            {copiedUpgradeCmd ? text(language, "已复制", "Copied") : text(language, "复制命令", "Copy")}
          </button>
        </div>

        {releases.length > 0 ? (
          <div className="lg-table-wrap">
            <table className="lg-table">
              <thead>
                <tr>
                  <th>{text(language, "平台架构", "Platform")}</th>
                  <th>{text(language, "版本号", "Version")}</th>
                  <th>{text(language, "状态", "State")}</th>
                  <th>{text(language, "体积", "Size")}</th>
                  <th>SHA-256</th>
                  <th>{text(language, "更新说明", "Notes")}</th>
                  <th>{text(language, "上传时间", "Uploaded")}</th>
                  <th>{text(language, "操作", "Actions")}</th>
                </tr>
              </thead>
              <tbody>
                {releases.map((rel) => (
                  <tr key={rel.id}>
                    <td className="mono">{rel.os}/{rel.arch}</td>
                    <td className="mono">v{rel.version}</td>
                    <td>
                      {!rel.file_present ? (
                        <span className="lg-badge danger">{text(language, "文件缺失", "File Missing")}</span>
                      ) : rel.is_active ? (
                        <span className="lg-badge pass">{text(language, "当前活跃", "Active")}</span>
                      ) : (
                        <span className="lg-badge muted">{text(language, "历史归档", "Archived")}</span>
                      )}
                    </td>
                    <td className="mono">{bytes(rel.size_bytes)}</td>
                    <td className="mono" title={rel.sha256}>{rel.sha256.slice(0, 12)}…</td>
                    <td>{rel.notes || "-"}</td>
                    <td className="mono">{formatTime(rel.created_at, language)}</td>
                    <td>
                      <button
                        className="lg-btn sm danger"
                        type="button"
                        onClick={() => void handleDelete(rel.id)}
                        title={text(language, "删除该安装包", "Delete release")}
                      >
                        <Trash2 size={12} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="lg-empty">
            {text(
              language,
              "暂未上传任何采集端安装包。上传 vps-sentinel 二进制后，新增节点向导会自动生成免 Git 一步安装命令，现有节点也可一键升级。",
              "No agent binary uploaded yet. Upload a compiled Linux vps-sentinel binary to enable panel-hosted upgrades and zero-Git bootstrapping.",
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function translateBusy(language: Language): string {
  return text(language, "上传中…", "Uploading…");
}

export function useAgentUpgradeDispatcher(
  language: Language,
  onQueued?: () => Promise<void> | void,
) {
  const [busyNodeId, setBusyNodeId] = useState("");
  const [pendingNode, setPendingNode] = useState<V2NodeRow | null>(null);
  const [reauthPassword, setReauthPassword] = useState("");
  const [reauthMfa, setReauthMfa] = useState("");
  const [reauthBusy, setReauthBusy] = useState(false);
  const [okNotice, setOkNotice] = useState("");
  const [errNotice, setErrNotice] = useState("");

  async function triggerUpgrade(node: V2NodeRow) {
    if (!node.latest_agent_version || !node.latest_agent_sha256) {
      setErrNotice(
        text(
          language,
          "当前服务端尚未上传与该节点架构匹配的新版本采集端二进制。",
          "No matching release binary hosted for this node's architecture.",
        ),
      );
      return;
    }
    setBusyNodeId(node.node_id);
    setOkNotice("");
    setErrNotice("");
    try {
      const res = await createCommandV2({
        node_id: node.node_id,
        command_type: "upgrade_agent",
        args: {
          version: node.latest_agent_version,
          sha256: node.latest_agent_sha256,
          arch: node.arch || "x86_64",
        },
        expires_in_seconds: 600,
      });
      setPendingNode(null);
      setOkNotice(
        text(
          language,
          `已向节点 ${node.node_name} 下发签名升级指令 (${String(res.command?.id || "").slice(0, 8)}…)，节点将在下次心跳校验 SHA-256 并自动重启至 v${node.latest_agent_version}。`,
          `Signed upgrade command queued for ${node.node_name} (v${node.latest_agent_version}).`,
        ),
      );
      await onQueued?.();
    } catch (err) {
      if (err instanceof PanelApiError && err.code === "reauth_required") {
        setPendingNode(node);
        setErrNotice("");
      } else if (err instanceof PanelApiError && err.code === "totp_required") {
        setErrNotice(
          text(
            language,
            "发起远程升级前需在系统设置开启 TOTP 双因素认证；或者直接在该主机执行：sudo vps-sentinel upgrade",
            "TOTP MFA required for remote commands. Alternatively run `sudo vps-sentinel upgrade` on the host.",
          ),
        );
      } else if (err instanceof PanelApiError && err.code === "remote_control_disabled") {
        setErrNotice(
          text(
            language,
            `节点 ${node.node_name} 未开启远控（默认仅监控）。请直接在目标机器执行一行升级命令：sudo vps-sentinel upgrade`,
            `Remote control disabled on ${node.node_name}. Run \`sudo vps-sentinel upgrade\` directly on the host.`,
          ),
        );
      } else {
        setErrNotice(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusyNodeId("");
    }
  }

  async function submitReauth(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingNode) return;
    setReauthBusy(true);
    setErrNotice("");
    try {
      await reauthSession({
        current_password: reauthPassword,
        mfa_code: reauthMfa.trim() || undefined,
      });
      setReauthPassword("");
      setReauthMfa("");
      const target = pendingNode;
      await triggerUpgrade(target);
    } catch (err) {
      setErrNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setReauthBusy(false);
    }
  }

  function renderUpgradeBanner() {
    if (!okNotice && !errNotice && !pendingNode) return null;
    return (
      <div style={{ display: "grid", gap: 8 }}>
        {okNotice && <div className="lg-notice success">{okNotice}</div>}
        {errNotice && <div className="lg-notice danger">{errNotice}</div>}
        {pendingNode && (
          <form className="lg-card" onSubmit={submitReauth} style={{ borderColor: "var(--lg-warning)" }}>
            <div className="lg-card-head">
              <h3>
                <Lock size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
                {text(
                  language,
                  `远程升级二次身份确认：${pendingNode.node_name} -> v${pendingNode.latest_agent_version || ""}`,
                  `Re-authenticate to upgrade ${pendingNode.node_name}`,
                )}
              </h3>
            </div>
            <div className="lg-card-body" style={{ display: "grid", gap: 8 }}>
              <div className="lg-filter-bar">
                <input
                  className="lg-input"
                  type="password"
                  autoComplete="current-password"
                  value={reauthPassword}
                  onChange={(e) => setReauthPassword(e.target.value)}
                  placeholder={text(language, "当前登录密码", "Current password")}
                  required
                />
                <input
                  className="lg-input mono"
                  value={reauthMfa}
                  onChange={(e) => setReauthMfa(e.target.value)}
                  placeholder={text(language, "TOTP 验证码", "TOTP code")}
                />
                <button className="lg-btn primary sm" type="submit" disabled={reauthBusy}>
                  <ArrowUpCircle size={13} />
                  {reauthBusy ? text(language, "确认中…", "Confirming…") : text(language, "确认下发升级", "Confirm Upgrade")}
                </button>
                <button className="lg-btn sm" type="button" onClick={() => setPendingNode(null)}>
                  {text(language, "取消", "Cancel")}
                </button>
              </div>
            </div>
          </form>
        )}
      </div>
    );
  }

  return {
    busyNodeId,
    triggerUpgrade,
    renderUpgradeBanner,
  };
}
