"use client";

import { Activity, Check, Pencil, Plus, RefreshCw, Star, Trash2 } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { text } from "@/components/ConsoleCommon";
import {
  createAiProviderV2,
  deleteAiProviderV2,
  fetchAiProvidersV2,
  probeAiProviderModelsV2,
  resetAiProviderHealthV2,
  setDefaultAiProviderV2,
  testAiProviderV2,
  updateAiProviderV2,
} from "@/lib/api";
import type { Language, V2AiProvider } from "@/types";

function previewResolvedAiEndpoint(baseUrl: string, protocol: string, endpointMode: string): string {
  const base = baseUrl.trim().replace(/\/+$/, "");
  if (!base) return "";
  if (endpointMode === "exact") return base;
  if (protocol === "openai-completions") {
    if (base.endsWith("/chat/completions")) return base;
    return base.endsWith("/v1") ? `${base}/chat/completions` : `${base}/v1/chat/completions`;
  }
  if (protocol === "openai-responses") {
    if (base.endsWith("/responses")) return base;
    return base.endsWith("/v1") ? `${base}/responses` : `${base}/v1/responses`;
  }
  if (protocol === "anthropic-messages") {
    if (base.endsWith("/messages")) return base;
    return base.endsWith("/v1") ? `${base}/messages` : `${base}/v1/messages`;
  }
  return base;
}

function formatContextBadge(tokens: number): string {
  if (tokens >= 1_000_000) {
    const m = tokens / 1_000_000;
    return `${Number.isInteger(m) ? m : m.toFixed(1)}M`;
  }
  if (tokens >= 1000) {
    if (tokens % 1024 === 0) return `${tokens / 1024}K`;
    if (tokens % 1000 === 0) return `${tokens / 1000}K`;
    return `${Math.round(tokens / 1000)}K`;
  }
  return `${tokens}`;
}

export function AiModelSettingsPanel({ language }: { language: Language }) {
  const [providers, setProviders] = useState<V2AiProvider[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyMsg, setBusyMsg] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [editingProviderId, setEditingProviderId] = useState<string | null>(null);
  const [editingHasKey, setEditingHasKey] = useState(false);
  const [provName, setProvName] = useState("");
  const [provProtocol, setProvProtocol] = useState("");
  const [provEndpointMode, setProvEndpointMode] = useState<"auto" | "exact">("auto");
  const [provBaseUrl, setProvBaseUrl] = useState("");
  const [provModel, setProvModel] = useState("");
  const [provKey, setProvKey] = useState("");
  const [provClearKey, setProvClearKey] = useState(false);
  const [provAllowPrivate, setProvAllowPrivate] = useState(false);
  const [provEnabled, setProvEnabled] = useState(true);
  const [provIsDefault, setProvIsDefault] = useState(true);
  const [provIsFallback, setProvIsFallback] = useState(true);
  const [provPriority, setProvPriority] = useState(100);
  const [provRpcBin, setProvRpcBin] = useState("");
  const [provContextWindow, setProvContextWindow] = useState(262144);
  const [provMaxTokens, setProvMaxTokens] = useState(2048);
  const [provTemperature, setProvTemperature] = useState(0.2);
  const [provTopP, setProvTopP] = useState(1.0);
  const [provTimeoutSeconds, setProvTimeoutSeconds] = useState(120);
  const [provMaxToolTurns, setProvMaxToolTurns] = useState(2);
  const [provSystemPrompt, setProvSystemPrompt] = useState("");
  const [discoveredModels, setDiscoveredModels] = useState<string[]>([]);
  const [probingModels, setProbingModels] = useState(false);
  const formRef = useRef<HTMLDivElement | null>(null);

  const loadProviders = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchAiProvidersV2();
      setProviders(res.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProviders();
  }, [loadProviders]);

  function resetProviderForm() {
    setEditingProviderId(null);
    setEditingHasKey(false);
    setProvName("");
    setProvProtocol("");
    setProvEndpointMode("auto");
    setProvBaseUrl("");
    setProvModel("");
    setProvKey("");
    setProvClearKey(false);
    setProvAllowPrivate(false);
    setProvEnabled(true);
    setProvIsDefault(providers.length === 0);
    setProvIsFallback(true);
    setProvPriority(providers.length === 0 ? 10 : Math.min(999, (providers.length + 1) * 10));
    setProvRpcBin("");
    setProvContextWindow(262144);
    setProvMaxTokens(2048);
    setProvTemperature(0.2);
    setProvTopP(1.0);
    setProvTimeoutSeconds(120);
    setProvMaxToolTurns(2);
    setProvSystemPrompt("");
    setDiscoveredModels([]);
  }

  function handleStartEditProvider(p: V2AiProvider) {
    setEditingProviderId(p.id);
    setEditingHasKey(Boolean(p.api_key_configured));
    setProvName(p.name);
    setProvProtocol(p.protocol);
    setProvEndpointMode(p.endpoint_mode === "exact" ? "exact" : "auto");
    setProvBaseUrl(p.base_url || "");
    setProvModel(p.model || "");
    setProvKey("");
    setProvClearKey(false);
    setProvAllowPrivate(Boolean(p.allow_private_network));
    setProvEnabled(Boolean(p.enabled));
    setProvIsDefault(Boolean(p.is_default));
    setProvIsFallback(p.is_fallback !== false);
    setProvPriority(typeof p.priority === "number" ? p.priority : 100);
    setProvRpcBin(p.rpc_bin_path || "");
    setProvContextWindow(p.context_window || 262144);
    setProvMaxTokens(p.max_tokens || 2048);
    setProvTemperature(typeof p.temperature === "number" ? p.temperature : 0.2);
    setProvTopP(typeof p.top_p === "number" ? p.top_p : 1.0);
    setProvTimeoutSeconds(p.timeout_seconds || 120);
    setProvMaxToolTurns(typeof p.max_tool_turns === "number" ? p.max_tool_turns : 2);
    setProvSystemPrompt(p.system_prompt || "");
    setDiscoveredModels([]);
    formRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    setNotice(
      text(
        language,
        `正在编辑「${p.name}」：如无需更换 API Key，密钥输入框留空即可保持原加密密钥。`,
        `Editing "${p.name}". Leave API Key empty to keep saved secret.`,
      ),
    );
  }

  async function handleProbeModels() {
    if (!provProtocol || provProtocol === "pi-rpc") return;
    if (!provBaseUrl.trim()) {
      setError(text(language, "请先手动填写接口地址 (Base URL) 再拉取模型。", "Enter Base URL first."));
      return;
    }
    setProbingModels(true);
    setError("");
    setNotice("");
    try {
      const res = await probeAiProviderModelsV2({
        protocol: provProtocol,
        base_url: provBaseUrl,
        api_key: provKey,
        allow_private_network: provAllowPrivate,
        provider_id: editingProviderId || undefined,
      });
      setDiscoveredModels(res.models || []);
      if (res.models?.length) {
        setNotice(
          text(
            language,
            `已从 ${res.endpoint} 查询到 ${res.models.length} 个模型，点击下方标签即可填入或手动修改。`,
            `Fetched ${res.models.length} models from ${res.endpoint}.`,
          ),
        );
      } else {
        setNotice(
          text(
            language,
            `接口 ${res.endpoint} 返回为空，请直接手动填写模型 ID。`,
            `Endpoint returned empty list; enter Model ID manually.`,
          ),
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setProbingModels(false);
    }
  }

  async function handleSaveProvider(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setNotice("");
    if (!provProtocol) {
      setError(text(language, "请先选择接口协议类型。", "Select an API protocol."));
      return;
    }
    if (!provName.trim()) {
      setError(text(language, "请手动填写配置名称。", "Enter a configuration name."));
      return;
    }
    if (provProtocol !== "pi-rpc" && !provBaseUrl.trim()) {
      setError(text(language, "请手动填写 AI 接口地址 (Base URL)。", "Enter an AI endpoint URL."));
      return;
    }
    if (provProtocol === "pi-rpc" && !provRpcBin.trim()) {
      setError(text(language, "请手动填写 Pi 可执行文件路径。", "Enter Pi executable path."));
      return;
    }
    if (!provModel.trim()) {
      setError(text(language, "请手动填写模型名称 (Model ID)。", "Enter a Model ID."));
      return;
    }

    const isEdit = Boolean(editingProviderId);
    setBusyMsg(
      text(
        language,
        isEdit ? "正在保存模型配置修改..." : "正在加密保存模型接入信息...",
        isEdit ? "Updating model configuration..." : "Saving encrypted model provider...",
      ),
    );
    const payload = {
      name: provName.trim(),
      protocol: provProtocol,
      endpoint_mode: provEndpointMode,
      base_url: provProtocol === "pi-rpc" ? "" : provBaseUrl.trim(),
      model: provModel.trim(),
      api_key: provKey,
      clear_api_key: isEdit ? provClearKey : false,
      allow_private_network: provAllowPrivate,
      enabled: provEnabled,
      is_default: provIsDefault,
      is_fallback: provIsFallback,
      priority: Math.max(1, Math.min(999, Number(provPriority) || 100)),
      rpc_bin_path: provProtocol === "pi-rpc" ? provRpcBin.trim() : "",
      context_window: Number(provContextWindow) || 262144,
      max_tokens: Number(provMaxTokens) || 2048,
      temperature: Number.isFinite(provTemperature) ? provTemperature : 0.2,
      top_p: Number.isFinite(provTopP) ? provTopP : 1.0,
      timeout_seconds: Number(provTimeoutSeconds) || 120,
      max_tool_turns: Math.max(0, Math.min(6, Number(provMaxToolTurns) || 0)),
      system_prompt: provSystemPrompt,
    };
    try {
      if (editingProviderId) {
        await updateAiProviderV2(editingProviderId, payload);
      } else {
        await createAiProviderV2(payload);
      }
      resetProviderForm();
      setNotice(
        text(
          language,
          isEdit ? "模型配置已更新保存！可点击「测试连通」验证响应。" : "模型配置已加密保存！点击「测试连通」即可验证响应。",
          isEdit ? "Model configuration updated." : "Model provider saved securely.",
        ),
      );
      await loadProviders();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleSetDefaultProvider(id: string) {
    setError("");
    setNotice("");
    try {
      await setDefaultAiProviderV2(id);
      setNotice(text(language, "已切换默认 AI 模型配置。", "Default AI provider updated."));
      await loadProviders();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleTestProvider(id: string) {
    setBusyMsg(text(language, "正在向大模型发送真实测试请求...", "Testing live model connectivity..."));
    setError("");
    setNotice("");
    try {
      const res = await testAiProviderV2(id);
      setNotice(
        text(
          language,
          `模型测试通过！协议 ${res.protocol} / 模型 ${res.model} 耗时 ${res.latency_ms}ms，回复：${res.reply_preview}`,
          `Connection OK (${res.latency_ms}ms): ${res.reply_preview}`,
        ),
      );
      await loadProviders();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyMsg("");
    }
  }

  async function handleDeleteProvider(id: string) {
    setError("");
    setNotice("");
    try {
      await deleteAiProviderV2(id);
      if (editingProviderId === id) resetProviderForm();
      await loadProviders();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleResetHealth(id: string) {
    setError("");
    setNotice("");
    try {
      await resetAiProviderHealthV2(id);
      setNotice(text(language, "已重置该模型通道的熔断与失败计数。", "Provider health & circuit breaker reset."));
      await loadProviders();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  const enabledProviders = providers.filter((p) => p.enabled);
  const primaryProvider = enabledProviders.find((p) => p.is_default) || enabledProviders[0] || null;
  const backupProviders = enabledProviders.filter(
    (p) => p.id !== primaryProvider?.id && p.is_fallback !== false,
  );

  return (
    <div className="lg-stack">
      <div className={`lg-notice ${backupProviders.length > 0 ? "success" : ""}`}>
        {primaryProvider ? (
          <>
            <strong>{text(language, "多通道容灾状态：", "Failover Status: ")}</strong>
            {text(
              language,
              `主通道「${primaryProvider.name}」 · 备用容灾通道 ${backupProviders.length} 个。${
                backupProviders.length > 0
                  ? "主通道超时或连续异常时，系统将自动秒切备用通道并启用 3 分钟熔断保护。"
                  : "建议再新增 1 个不同网络或厂商的备用模型（取消勾选「设为默认」并保持「作为备用通道」勾选），主通道超时即可自动无缝接管。"
              }`,
              `Primary "${primaryProvider.name}" · ${backupProviders.length} backup channel(s). ${
                backupProviders.length > 0
                  ? "Automatic failover & 3-min circuit breaker active."
                  : "Add 1 more enabled provider with backup enabled for automatic failover."
              }`,
            )}
          </>
        ) : (
          text(
            language,
            "未内置任何默认模型或厂商预设；配置名称、接口协议、访问地址、模型 ID 与 API Key 均需由您手动填写（API Key 通过中心主密钥 AES-GCM 加密落盘），支持配置多个备用通道自动容灾切换。",
            "No built-in models or vendor presets are included. Manually configure primary and optional backup AI channels for automatic failover.",
          )
        )}
      </div>

      {busyMsg && (
        <div className="lg-notice">
          <Activity size={14} style={{ marginRight: 6 }} />
          {busyMsg}
        </div>
      )}
      {error && <div className="lg-notice danger">{error}</div>}
      {notice && <div className="lg-notice success">{notice}</div>}

      <div className="lg-card" ref={formRef}>
        <div className="lg-card-head">
          <h3>
            {editingProviderId
              ? text(language, `编辑模型接入：${provName}`, `Edit AI Provider: ${provName}`)
              : text(language, "新增大模型接入 (全部手动填写)", "Add AI Model Provider (Manual Entry)")}
          </h3>
          {editingProviderId && (
            <button type="button" className="lg-btn sm" onClick={resetProviderForm}>
              {text(language, "取消编辑 / 重置空白表单", "Cancel Edit")}
            </button>
          )}
        </div>
        <form className="lg-card-body" style={{ display: "grid", gap: 14 }} onSubmit={handleSaveProvider}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10 }}>
            <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
              <span>{text(language, "配置名称（必填）", "Configuration Name (Required)")}</span>
              <input
                className="lg-input"
                value={provName}
                onChange={(e) => setProvName(e.target.value)}
                placeholder={text(language, "请手动填写自定义名称", "Enter configuration name")}
                required
              />
            </label>

            <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
              <span>{text(language, "接口协议（必选）", "Protocol (Required)")}</span>
              <select
                className="lg-select"
                value={provProtocol}
                onChange={(e) => setProvProtocol(e.target.value)}
                required
              >
                <option value="">{text(language, "-- 请手动选择协议 --", "-- Select protocol --")}</option>
                <option value="openai-completions">OpenAI Chat Completions (/chat/completions)</option>
                <option value="openai-responses">OpenAI Responses API (/responses)</option>
                <option value="anthropic-messages">Anthropic Messages (/messages)</option>
                <option value="pi-rpc">Pi CLI RPC 子进程 (本地 CLI)</option>
              </select>
            </label>

            {provProtocol !== "pi-rpc" && (
              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "接口地址拼接方式", "Endpoint Path Mode")}</span>
                <select
                  className="lg-select"
                  value={provEndpointMode}
                  onChange={(e) => setProvEndpointMode(e.target.value === "exact" ? "exact" : "auto")}
                >
                  <option value="auto">{text(language, "自动补全协议后缀（推荐）", "Auto-append protocol suffix")}</option>
                  <option value="exact">{text(language, "按填写的完整 URL 原样请求（自定义路径）", "Use exact URL verbatim")}</option>
                </select>
              </label>
            )}
          </div>

          {provProtocol === "pi-rpc" ? (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10 }}>
              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "可执行文件路径（必填）", "Executable Path (Required)")}</span>
                <input
                  className="lg-input mono"
                  value={provRpcBin}
                  onChange={(e) => setProvRpcBin(e.target.value)}
                  placeholder={text(language, "请手动填写可执行文件路径", "Enter executable path")}
                  required
                />
              </label>
              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "模型名称 / Model ID（必填）", "Model ID (Required)")}</span>
                <input
                  className="lg-input mono"
                  value={provModel}
                  onChange={(e) => setProvModel(e.target.value)}
                  placeholder={text(language, "请手动填写模型 ID", "Enter Model ID")}
                  required
                />
              </label>
            </div>
          ) : (
            <div style={{ display: "grid", gap: 10 }}>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 10 }}>
                <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                  <span>{text(language, "AI 接口地址 Base URL（必填）", "Base URL (Required)")}</span>
                  <input
                    className="lg-input mono"
                    value={provBaseUrl}
                    onChange={(e) => setProvBaseUrl(e.target.value)}
                    placeholder={text(language, "请手动填写完整网关地址 (https://... 或 http://...)", "Enter gateway Base URL")}
                    required
                  />
                </label>

                <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                  <span>
                    {text(language, "API Key（AES-GCM 主密钥加密存储）", "API Key (encrypted at rest)")}
                  </span>
                  <input
                    className="lg-input mono"
                    type="password"
                    value={provKey}
                    onChange={(e) => setProvKey(e.target.value)}
                    placeholder={
                      editingProviderId && editingHasKey
                        ? text(language, "已加密保存（留空则保持原密钥不变）", "Saved (leave empty to keep)")
                        : text(language, "请手动填写 API Key（无鉴权内网网关可留空）", "Enter API Key (optional for local gateway)")
                    }
                  />
                </label>
              </div>

              {provBaseUrl.trim() && provProtocol && (
                <div style={{ fontSize: 12, color: "var(--lg-muted)", wordBreak: "break-all" }}>
                  {text(language, "实际请求目标：", "Resolved Endpoint: ")}
                  <code className="mono">{previewResolvedAiEndpoint(provBaseUrl, provProtocol, provEndpointMode)}</code>
                </div>
              )}

              <div style={{ display: "grid", gap: 6 }}>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "flex-end" }}>
                  <label style={{ display: "grid", gap: 4, fontSize: 12.5, flex: "1 1 240px" }}>
                    <span>{text(language, "模型名称 / Model ID（必填）", "Model ID (Required)")}</span>
                    <input
                      className="lg-input mono"
                      value={provModel}
                      onChange={(e) => setProvModel(e.target.value)}
                      placeholder={text(language, "请手动填写模型 ID", "Enter Model ID")}
                      required
                    />
                  </label>
                  <button
                    type="button"
                    className="lg-btn"
                    disabled={probingModels || !provBaseUrl.trim() || !provProtocol}
                    onClick={() => void handleProbeModels()}
                  >
                    <RefreshCw size={13} />
                    {probingModels
                      ? text(language, "查询中...", "Querying...")
                      : text(language, "从已填网关查询可用模型 (/models)", "Fetch /models from URL")}
                  </button>
                </div>
                {discoveredModels.length > 0 && (
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                    <small style={{ color: "var(--lg-muted)" }}>
                      {text(language, "接口返回列表（点击填入）：", "Returned by your gateway:")}
                    </small>
                    {discoveredModels.slice(0, 24).map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`lg-btn sm ${provModel === m ? "primary" : ""}`}
                        onClick={() => setProvModel(m)}
                      >
                        <span className="mono">{m}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          <div
            style={{
              padding: 12,
              borderRadius: 10,
              background: "var(--lg-surface-2)",
              border: "1px solid var(--lg-border)",
              display: "grid",
              gap: 10,
            }}
          >
            <div style={{ fontSize: 13, fontWeight: 600 }}>
              {text(language, "请求与上下文参数设置", "Context & Generation Parameters")}
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))", gap: 10 }}>
              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "上下文长度 (Tokens)", "Context Window (Tokens)")}</span>
                <input
                  type="number"
                  min={2048}
                  max={2097152}
                  step={1}
                  className="lg-input mono"
                  value={provContextWindow}
                  onChange={(e) => setProvContextWindow(Number(e.target.value) || 262144)}
                />
              </label>

              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "最大输出 (Max Tokens)", "Max Output Tokens")}</span>
                <input
                  type="number"
                  min={128}
                  max={32768}
                  step={128}
                  className="lg-input mono"
                  value={provMaxTokens}
                  onChange={(e) => setProvMaxTokens(Number(e.target.value) || 2048)}
                />
              </label>

              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "随机性温度 (Temperature)", "Temperature")}</span>
                <input
                  type="number"
                  min={0}
                  max={2}
                  step={0.05}
                  className="lg-input mono"
                  value={provTemperature}
                  onChange={(e) => setProvTemperature(Number(e.target.value))}
                />
              </label>

              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "Top-P 采样", "Top-P")}</span>
                <input
                  type="number"
                  min={0.05}
                  max={1}
                  step={0.05}
                  className="lg-input mono"
                  value={provTopP}
                  onChange={(e) => setProvTopP(Number(e.target.value))}
                />
              </label>

              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "请求超时 (秒)", "Timeout (s)")}</span>
                <input
                  type="number"
                  min={10}
                  max={600}
                  step={5}
                  className="lg-input mono"
                  value={provTimeoutSeconds}
                  onChange={(e) => setProvTimeoutSeconds(Number(e.target.value) || 120)}
                />
              </label>

              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "只读调查工具轮次", "Read-Only Tool Turns")}</span>
                <input
                  type="number"
                  min={0}
                  max={6}
                  step={1}
                  className="lg-input mono"
                  value={provMaxToolTurns}
                  onChange={(e) => setProvMaxToolTurns(Number(e.target.value))}
                />
              </label>

              <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
                <span>{text(language, "备用优先级 (越小越优先)", "Failover Priority (lower=first)")}</span>
                <input
                  type="number"
                  min={1}
                  max={999}
                  step={1}
                  className="lg-input mono"
                  value={provPriority}
                  onChange={(e) => setProvPriority(Number(e.target.value) || 100)}
                />
              </label>
            </div>

            <label style={{ display: "grid", gap: 4, fontSize: 12.5 }}>
              <span>
                {text(
                  language,
                  "附加自定义系统上下文 / 业务说明（选填，最多 2000 字）",
                  "Custom System Prompt / Context (optional)",
                )}
              </span>
              <textarea
                rows={3}
                maxLength={2000}
                className="lg-input"
                value={provSystemPrompt}
                onChange={(e) => setProvSystemPrompt(e.target.value)}
                placeholder={text(
                  language,
                  "选填：填写服务器业务背景或分析偏好",
                  "Optional business context for AI triage.",
                )}
              />
            </label>
          </div>

          <div style={{ display: "flex", gap: 14, flexWrap: "wrap", alignItems: "center", fontSize: 12.5 }}>
            {provProtocol !== "pi-rpc" && (
              <label style={{ display: "flex", gap: 6, alignItems: "center" }}>
                <input
                  type="checkbox"
                  checked={provAllowPrivate}
                  onChange={(e) => setProvAllowPrivate(e.target.checked)}
                />
                {text(
                  language,
                  "允许本机/局域网大模型地址 (192.168.x.x / 127.0.0.1；云元数据 169.254.169.254 仍永久禁止)",
                  "Allow private LAN / localhost gateway",
                )}
              </label>
            )}

            <label style={{ display: "flex", gap: 6, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={provEnabled}
                onChange={(e) => setProvEnabled(e.target.checked)}
              />
              {text(language, "启用此接入", "Enabled")}
            </label>

            <label style={{ display: "flex", gap: 6, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={provIsDefault}
                onChange={(e) => setProvIsDefault(e.target.checked)}
              />
              {text(language, "设为默认主通道", "Set as primary")}
            </label>

            <label style={{ display: "flex", gap: 6, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={provIsFallback}
                onChange={(e) => setProvIsFallback(e.target.checked)}
              />
              {text(language, "作为备用容灾通道（主通道失败时自动切换）", "Participate in automatic failover")}
            </label>

            {editingProviderId && editingHasKey && (
              <label style={{ display: "flex", gap: 6, alignItems: "center", color: "var(--lg-danger)" }}>
                <input
                  type="checkbox"
                  checked={provClearKey}
                  onChange={(e) => setProvClearKey(e.target.checked)}
                />
                {text(language, "清空已保存的 API Key", "Clear saved API Key")}
              </label>
            )}
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className="lg-btn primary" type="submit" disabled={Boolean(busyMsg)}>
              {editingProviderId ? <Check size={14} /> : <Plus size={14} />}
              {editingProviderId
                ? text(language, "保存修改", "Save Changes")
                : text(language, "加密保存模型配置", "Save Encrypted Provider")}
            </button>
            {editingProviderId && (
              <button type="button" className="lg-btn" onClick={resetProviderForm}>
                {text(language, "取消编辑", "Cancel")}
              </button>
            )}
          </div>
        </form>
      </div>

      <div className="lg-card">
        <div className="lg-card-head">
          <h3>{text(language, "已配置的大模型接口", "Saved AI Providers")}</h3>
          <button type="button" className="lg-btn sm" onClick={() => void loadProviders()} disabled={loading}>
            <RefreshCw size={13} /> {text(language, "刷新", "Refresh")}
          </button>
        </div>
        <div className="lg-card-body">
          {providers.length === 0 ? (
            <div className="lg-notice">
              {text(
                language,
                "当前无任何内置或已存模型。请在上方手动填写接口协议、地址、模型 ID 与密钥后保存。",
                "No AI providers configured. Manually fill in the form above to add one.",
              )}
            </div>
          ) : (
            <div className="lg-table-wrap">
              <table className="lg-table">
                <thead>
                  <tr>
                    <th>{text(language, "名称与协议", "Name & Protocol")}</th>
                    <th>{text(language, "模型与地址", "Model & Endpoint")}</th>
                    <th>{text(language, "上下文与参数", "Context & Params")}</th>
                    <th>{text(language, "最近测试状态", "Connectivity Test")}</th>
                    <th>{text(language, "操作", "Actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {providers.map((p) => {
                    const backupIdx = backupProviders.findIndex((b) => b.id === p.id);
                    return (
                    <tr key={p.id}>
                      <td>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                          <strong>{p.name}</strong>
                          {p.is_default && <span className="lg-badge low">{text(language, "主通道", "Primary")}</span>}
                          {!p.is_default && p.enabled && p.is_fallback !== false && (
                            <span className="lg-badge medium">
                              {text(language, `备用 #${backupIdx + 1} (P${p.priority ?? 100})`, `Backup #${backupIdx + 1} (P${p.priority ?? 100})`)}
                            </span>
                          )}
                          {p.in_cooldown && <span className="lg-badge high">{text(language, "熔断冷却中", "Circuit Open")}</span>}
                          {!p.enabled && <span className="lg-badge unknown">{text(language, "已停用", "Disabled")}</span>}
                        </div>
                        <small className="mono">
                          {p.protocol}
                          {p.endpoint_mode === "exact" ? " · exact" : ""}
                        </small>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        <div>
                          {p.model}{" "}
                          {p.api_key_configured ? (
                            <span className="lg-badge low" style={{ fontSize: 10.5 }}>
                              {text(language, "Key 已加密", "Key saved")}
                            </span>
                          ) : (
                            <span className="lg-badge" style={{ fontSize: 10.5 }}>
                              {text(language, "无 Key", "No Key")}
                            </span>
                          )}
                        </div>
                        <div style={{ color: "var(--lg-muted)", wordBreak: "break-all" }}>
                          {p.base_url || p.rpc_bin_path}
                        </div>
                      </td>
                      <td style={{ fontSize: 12 }}>
                        <div className="mono">
                          {text(language, "上下文", "Ctx")} {formatContextBadge(p.context_window || 262144)} ·{" "}
                          {text(language, "输出", "Out")} {p.max_tokens || 2048} ·{" "}
                          {text(language, "温度", "Temp")} {p.temperature ?? 0.2}
                        </div>
                        <div style={{ color: "var(--lg-muted)", fontSize: 11.5 }}>
                          {text(language, `超时 ${p.timeout_seconds ?? 120}s · 工具 ${p.max_tool_turns ?? 2}轮`, `Timeout ${p.timeout_seconds ?? 120}s · Tools ${p.max_tool_turns ?? 2}`)}
                          {p.system_prompt?.trim() ? ` · ${text(language, "已设自定义上下文", "Custom Context")}` : ""}
                        </div>
                      </td>
                      <td style={{ fontSize: 12 }}>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                          {p.last_test_ok === true ? (
                            <span className="lg-badge low">{text(language, "连通正常", "OK")}</span>
                          ) : p.last_test_ok === false ? (
                            <span className="lg-badge high">{text(language, "测试异常", "Failed")}</span>
                          ) : (
                            <span className="lg-badge medium">{text(language, "未测试", "Untested")}</span>
                          )}
                          {typeof p.success_rate_pct === "number" && (
                            <span className="lg-badge unknown mono">
                              {text(language, `可用率 ${p.success_rate_pct}% (${p.total_successes}/${p.total_requests})`, `${p.success_rate_pct}% (${p.total_successes}/${p.total_requests})`)}
                            </span>
                          )}
                          {(p.last_latency_ms ?? 0) > 0 && (
                            <span className="mono" style={{ color: "var(--lg-muted)", fontSize: 11 }}>
                              {p.last_latency_ms}ms
                            </span>
                          )}
                        </div>
                        {(p.total_failovers_from ?? 0) > 0 && (
                          <div style={{ marginTop: 3, color: "var(--lg-muted)", fontSize: 11.5 }}>
                            {text(language, `已触发故障转移 ${p.total_failovers_from} 次`, `Failed over ${p.total_failovers_from}x`)}
                          </div>
                        )}
                        {(p.last_error || p.last_test_message) && (
                          <div style={{ marginTop: 3, fontSize: 11.5, color: p.last_error ? "var(--lg-danger)" : "var(--lg-muted)" }}>
                            {p.last_error || p.last_test_message}
                          </div>
                        )}
                      </td>
                      <td>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          <button type="button" className="lg-btn sm" onClick={() => handleStartEditProvider(p)}>
                            <Pencil size={12} /> {text(language, "编辑", "Edit")}
                          </button>
                          {!p.is_default && (
                            <button type="button" className="lg-btn sm" onClick={() => void handleSetDefaultProvider(p.id)}>
                              <Star size={12} /> {text(language, "设为主通道", "Primary")}
                            </button>
                          )}
                          {(p.in_cooldown || (p.consecutive_failures ?? 0) > 0) && (
                            <button type="button" className="lg-btn sm" onClick={() => void handleResetHealth(p.id)}>
                              {text(language, "重置熔断", "Reset")}
                            </button>
                          )}
                          <button type="button" className="lg-btn sm primary" onClick={() => void handleTestProvider(p.id)}>
                            {text(language, "测试连通", "Test")}
                          </button>
                          <button type="button" className="lg-btn sm danger" onClick={() => void handleDeleteProvider(p.id)}>
                            <Trash2 size={12} /> {text(language, "删除", "Delete")}
                          </button>
                        </div>
                      </td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
