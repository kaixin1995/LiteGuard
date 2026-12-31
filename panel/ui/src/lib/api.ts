import { API_BASE, API_V2_BASE, LEGACY_TOKEN_STORAGE_KEY, TOKEN_STORAGE_KEY } from "@/lib/datasets";
import { sanitizePanelValue } from "@/lib/security";
import type {
  AuditLogEntryRecord,
  V2NodeProcessesResponse,
  AuthSessionSummary,
  AuthStatus,
  AuthUser,
  AuthUserRole,
  AvailableNodeOption,
  DatasetPage,
  DatasetState,
  OverviewV2,
  PanelRecord,
  PanelReviewInput,
  PanelRole,
  PanelSettings,
  TotpSetupResponse,
  TrendPoint,
  V2BanRow,
  V2ChecksResponse,
  V2CommandRow,
  V2CreatedEnrollment,
  V2EnrollmentRow,
  V2EventDetail,
  V2EventGroupsResponse,
  V2EventItem,
  V2EventState,
  V2ReviewSuppression,
  V2AgentRelease,
  V2NodeDetail,
  V2NodeGroup,
  V2NodeRow,
  V2NotificationChannel,
  V2NotificationJob,
  V2PolicyDiffResponse,
  V2PolicyNodeState,
  V2PolicyVersion,
  V2RotatedKeyResult,
  V2SystemHealth,
  V2RetentionCleanupReport,
  V2RetentionPolicy,
  V2RetentionStatus,
  V2SystemSettings,
  V2WhitelistEntry,
  ControlPolicyBody,
  V2AiAnalysis,
  V2AiProvider,
  V2AiProviderUpsertInput,
  V2CopilotAskResponse,
  V2IntelFeed,
  V2IntelLookup,
  V2IntelSummary,
  V2MeshSummary,
  V2NetworkInventoryResponse,
  V2PostureReportSummary,
  V2BotMemory,
  V2BotMessage,
  V2BotPatrolSettings,
  V2BotProposal,
  V2BotSession,
  V2BotToolTraceStep,
  V2KnowledgeMatchSpec,
  V2KnowledgeOverview,
  V2KnowledgeRule,
} from "@/types";

export class PanelApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly requestId?: string;
  readonly fieldErrors?: Record<string, string>;

  constructor(
    message: string,
    status: number,
    options?: {
      code?: string;
      requestId?: string;
      fieldErrors?: Record<string, string>;
    },
  ) {
    super(message);
    this.name = "PanelApiError";
    this.status = status;
    this.code = options?.code;
    this.requestId = options?.requestId;
    this.fieldErrors = options?.fieldErrors;
  }
}

let currentCsrfToken = "";

export function getCsrfToken(): string {
  return currentCsrfToken;
}

export function setCsrfToken(token: string | null | undefined): void {
  currentCsrfToken = typeof token === "string" ? token : "";
}

export function panelToken(): string {
  if (typeof window === "undefined") return "";
  return window.localStorage.getItem(TOKEN_STORAGE_KEY) || window.localStorage.getItem(LEGACY_TOKEN_STORAGE_KEY) || "";
}

export function setPanelToken(token: string): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
}

export function clearPanelToken(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(TOKEN_STORAGE_KEY);
  window.localStorage.removeItem(LEGACY_TOKEN_STORAGE_KEY);
}

async function parseErrorResponse(response: Response, path: string): Promise<PanelApiError> {
  let payload: Record<string, unknown> | null = null;
  try {
    const text = await response.text();
    if (text) payload = JSON.parse(text) as Record<string, unknown>;
  } catch {
    payload = null;
  }
  const code = typeof payload?.code === "string"
    ? payload.code
    : typeof payload?.error === "string"
      ? payload.error
      : undefined;
  const message = typeof payload?.message === "string"
    ? payload.message
    : code || `${path} returned HTTP ${response.status}`;
  const requestId = typeof payload?.request_id === "string" ? payload.request_id : undefined;
  const fieldErrors = payload?.field_errors && typeof payload.field_errors === "object"
    ? (payload.field_errors as Record<string, string>)
    : undefined;
  return new PanelApiError(message, response.status, { code, requestId, fieldErrors });
}

function buildRequestHeaders(init: RequestInit): Record<string, string> {
  const method = String(init.method || "GET").toUpperCase();
  const mutating = method !== "GET" && method !== "HEAD" && method !== "OPTIONS";
  return {
    accept: "application/json",
    ...(init.body ? { "content-type": "application/json" } : {}),
    ...authHeader(),
    ...(mutating && currentCsrfToken ? { "x-csrf-token": currentCsrfToken } : {}),
    ...((init.headers as Record<string, string> | undefined) || {}),
  };
}

const DEFAULT_API_TIMEOUT_MS = 30_000;
const LONG_AI_TIMEOUT_MS = 180_000;
const LONG_INTEL_TIMEOUT_MS = 60_000;

async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs: number = DEFAULT_API_TIMEOUT_MS,
): Promise<Response> {
  const controller = new AbortController();
  const outerSignal = init.signal;
  const onOuterAbort = () => controller.abort();
  if (outerSignal) {
    if (outerSignal.aborted) {
      controller.abort();
    } else {
      outerSignal.addEventListener("abort", onOuterAbort, { once: true });
    }
  }
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      credentials: "include",
      signal: controller.signal,
    });
  } catch (err) {
    if (controller.signal.aborted && !outerSignal?.aborted) {
      const secs = Math.max(1, Math.round(timeoutMs / 1000));
      throw new PanelApiError(`请求超时（已超过 ${secs} 秒未响应，请检查服务端或模型网关是否可达）`, 504, {
        code: "request_timeout",
      });
    }
    throw err;
  } finally {
    globalThis.clearTimeout(timer);
    outerSignal?.removeEventListener("abort", onOuterAbort);
  }
}

export async function fetchJson<T>(
  path: string,
  role: PanelRole,
  init: RequestInit = {},
  timeoutMs: number = DEFAULT_API_TIMEOUT_MS,
): Promise<T> {
  const response = await fetchWithTimeout(
    path.startsWith("http") ? path : `${API_BASE}${path}`,
    {
      ...init,
      headers: buildRequestHeaders(init),
    },
    timeoutMs,
  );
  if (!response.ok) {
    if (response.status === 401) {
      clearPanelToken();
      setCsrfToken("");
    } else if (response.status === 423 && typeof window !== "undefined") {
      clearPanelToken();
      setCsrfToken("");
      window.dispatchEvent(new CustomEvent("liteguard:vault-sealed"));
    }
    throw await parseErrorResponse(response, path);
  }
  return sanitizePanelValue((await response.json()) as T, role);
}

export async function fetchV2Json<T>(
  path: string,
  init: RequestInit = {},
  timeoutMs: number = DEFAULT_API_TIMEOUT_MS,
): Promise<T> {
  const response = await fetchWithTimeout(
    path.startsWith("http") ? path : `${API_V2_BASE}${path}`,
    {
      ...init,
      headers: buildRequestHeaders(init),
    },
    timeoutMs,
  );
  if (!response.ok) {
    if (response.status === 401) {
      clearPanelToken();
      setCsrfToken("");
    } else if (response.status === 423 && typeof window !== "undefined") {
      clearPanelToken();
      setCsrfToken("");
      window.dispatchEvent(new CustomEvent("liteguard:vault-sealed"));
    }
    throw await parseErrorResponse(response, `${API_V2_BASE}${path}`);
  }
  const data = (await response.json()) as T & { csrf_token?: unknown };
  if (data && typeof data === "object" && typeof data.csrf_token === "string") {
    setCsrfToken(data.csrf_token);
  }
  return data;
}

export async function fetchSettings(role: PanelRole): Promise<PanelSettings> {
  const params = new URLSearchParams();
  if (typeof window !== "undefined") params.set("path", window.location.pathname);
  const query = params.toString();
  const path = `/settings${query ? `?${query}` : ""}`;
  const response = await fetchWithTimeout(
    `${API_BASE}${path}`,
    {
      headers: buildRequestHeaders({}),
    },
    DEFAULT_API_TIMEOUT_MS,
  );
  if (!response.ok) {
    throw await parseErrorResponse(response, path);
  }
  const data = (await response.json()) as PanelSettings;
  const effectiveRole: PanelRole = data.role === "private" ? "private" : role;
  return sanitizePanelValue(data, effectiveRole);
}

export async function fetchDataset<T extends PanelRecord>(
  endpoint: string,
  state: DatasetState,
  role: PanelRole,
): Promise<DatasetPage<T>> {
  const params = new URLSearchParams();
  params.set("limit", String(state.limit));
  params.set("offset", String(state.offset));
  if (state.from) params.set("from", toApiTime(state.from));
  if (state.to) params.set("to", toApiTime(state.to));
  if (state.query.trim()) params.set("q", state.query.trim());
  const payload = await fetchJson<DatasetPage<T> | T[]>(`${endpoint}?${params.toString()}`, role);
  return Array.isArray(payload)
    ? { items: payload, total: payload.length, limit: state.limit, offset: state.offset }
    : payload;
}

export async function fetchTrends(role: PanelRole): Promise<{ items: TrendPoint[] }> {
  const range = rangePreset("24h");
  const params = new URLSearchParams();
  if (range.from) params.set("from", toApiTime(range.from));
  if (range.to) params.set("to", toApiTime(range.to));
  params.set("limit", "200");
  return fetchJson<{ items: TrendPoint[] }>(`/trends?${params.toString()}`, role);
}

export async function postJson<T>(path: string, role: PanelRole, payload: unknown): Promise<T> {
  return fetchJson<T>(path, role, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function submitPanelReview(role: PanelRole, review: PanelReviewInput): Promise<unknown> {
  return postJson("/review", role, { reviewer: "panel", ...review });
}

export type AuthLoginResult =
  | {
      status: "authenticated";
      user: AuthUser;
      csrf_token: string;
      session_id: string;
      expires_at: string;
    }
  | {
      status: "totp_required";
      challenge_token: string;
    };

export async function fetchAuthStatus(): Promise<AuthStatus> {
  return fetchV2Json<AuthStatus>("/auth/status");
}

export async function initializeAdmin(input: {
  init_token: string;
  username: string;
  password: string;
}): Promise<{ user: AuthUser; csrf_token: string; session_id: string; expires_at: string }> {
  return fetchV2Json("/auth/init", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function loginWithPassword(input: {
  username: string;
  password: string;
}): Promise<AuthLoginResult> {
  const res = await fetchV2Json<AuthLoginResult>("/auth/login", {
    method: "POST",
    body: JSON.stringify(input),
  });
  if (res.status === "authenticated" && res.csrf_token) {
    setCsrfToken(res.csrf_token);
  }
  return res;
}

export async function verifyLoginTotp(input: {
  challenge_token: string;
  code: string;
}): Promise<{ status: "authenticated"; user: AuthUser; csrf_token: string; session_id: string; expires_at: string }> {
  const res = await fetchV2Json<{ status: "authenticated"; user: AuthUser; csrf_token: string; session_id: string; expires_at: string }>("/auth/totp/verify", {
    method: "POST",
    body: JSON.stringify(input),
  });
  if (res.csrf_token) setCsrfToken(res.csrf_token);
  return res;
}

export async function logoutSession(): Promise<void> {
  await fetchV2Json("/auth/logout", {
    method: "POST",
    body: JSON.stringify({}),
  });
  setCsrfToken("");
}

export async function fetchCurrentUser(): Promise<{
  user: AuthUser;
  remaining_recovery_codes?: number;
  csrf_token: string;
  session_id: string;
  created_at?: string;
  last_seen_at?: string;
  expires_at: string;
  reauth_valid: boolean;
}> {
  const res = await fetchV2Json<{
    user: AuthUser;
    remaining_recovery_codes?: number;
    csrf_token: string;
    session_id: string;
    created_at?: string;
    last_seen_at?: string;
    expires_at: string;
    reauth_valid: boolean;
  }>("/auth/me");
  if (res.csrf_token) setCsrfToken(res.csrf_token);
  return res;
}

export async function reauthSession(input: {
  current_password: string;
  mfa_code?: string;
}): Promise<{ ok: boolean; reauth_valid: boolean; reauth_at: string }> {
  return fetchV2Json("/auth/reauth", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function changePassword(input: {
  current_password: string;
  new_password: string;
}): Promise<{ ok: boolean; csrf_token: string }> {
  const res = await fetchV2Json<{ ok: boolean; csrf_token: string }>("/auth/password", {
    method: "POST",
    body: JSON.stringify(input),
  });
  if (res.csrf_token) setCsrfToken(res.csrf_token);
  return res;
}

export async function setupTotp(current_password: string): Promise<TotpSetupResponse> {
  return fetchV2Json<TotpSetupResponse>("/auth/totp/setup", {
    method: "POST",
    body: JSON.stringify({ current_password }),
  });
}

export async function enableTotp(code: string): Promise<{ ok: boolean; recovery_codes: string[]; csrf_token: string }> {
  const res = await fetchV2Json<{ ok: boolean; recovery_codes: string[]; csrf_token: string }>("/auth/totp/enable", {
    method: "POST",
    body: JSON.stringify({ code }),
  });
  if (res.csrf_token) setCsrfToken(res.csrf_token);
  return res;
}

export async function disableTotp(input: {
  current_password: string;
  code: string;
}): Promise<{ ok: boolean; csrf_token: string }> {
  const res = await fetchV2Json<{ ok: boolean; csrf_token: string }>("/auth/totp/disable", {
    method: "POST",
    body: JSON.stringify(input),
  });
  if (res.csrf_token) setCsrfToken(res.csrf_token);
  return res;
}

export async function regenerateRecoveryCodes(current_password: string): Promise<{ ok: boolean; recovery_codes: string[] }> {
  return fetchV2Json("/auth/totp/recovery-codes", {
    method: "POST",
    body: JSON.stringify({ current_password }),
  });
}

export async function fetchAuthSessions(): Promise<{ items: AuthSessionSummary[] }> {
  return fetchV2Json("/auth/sessions");
}

export async function revokeAuthSession(sessionId: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/auth/sessions/${encodeURIComponent(sessionId)}`, {
    method: "DELETE",
  });
}

export async function revokeOtherAuthSessions(): Promise<{ ok: boolean; revoked_count: number }> {
  return fetchV2Json("/auth/sessions/revoke-others", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function adminResetUserTotp(
  userId: string,
  current_password: string,
): Promise<{ ok: boolean; username: string }> {
  return fetchV2Json(`/users/${encodeURIComponent(userId)}/reset-totp`, {
    method: "POST",
    body: JSON.stringify({ current_password }),
  });
}

export async function fetchUsers(): Promise<{ items: AuthUser[]; available_nodes: AvailableNodeOption[] }> {
  return fetchV2Json("/users");
}

export async function createUser(input: {
  username: string;
  password: string;
  role: AuthUserRole;
  all_nodes: boolean;
  can_export: boolean;
  can_block: boolean;
  node_ids: string[];
}): Promise<{ user: AuthUser }> {
  return fetchV2Json("/users", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function updateUser(
  userId: string,
  input: {
    role?: AuthUserRole;
    all_nodes?: boolean;
    can_export?: boolean;
    can_block?: boolean;
    disabled?: boolean;
    node_ids?: string[];
  },
): Promise<{ user: AuthUser }> {
  return fetchV2Json(`/users/${encodeURIComponent(userId)}`, {
    method: "PATCH",
    body: JSON.stringify(input),
  });
}

export async function fetchAuditLog(params: {
  limit?: number;
  offset?: number;
  action?: string;
} = {}): Promise<{ items: AuditLogEntryRecord[]; total: number; limit: number; offset: number }> {
  const qs = new URLSearchParams();
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.offset) qs.set("offset", String(params.offset));
  if (params.action?.trim()) qs.set("action", params.action.trim());
  const suffix = qs.toString();
  return fetchV2Json(`/audit${suffix ? `?${suffix}` : ""}`);
}

export async function fetchOverviewV2(params: {
  range?: string;
  node_id?: string;
  group_id?: string;
} = {}): Promise<OverviewV2> {
  const qs = new URLSearchParams();
  if (params.range) qs.set("range", params.range);
  if (params.node_id) qs.set("node_id", params.node_id);
  if (params.group_id) qs.set("group_id", params.group_id);
  const suffix = qs.toString();
  return fetchV2Json<OverviewV2>(`/overview${suffix ? `?${suffix}` : ""}`);
}

export async function fetchNodesV2(params: {
  q?: string;
  status?: string;
  group_id?: string;
  limit?: number;
  offset?: number;
} = {}): Promise<{ items: V2NodeRow[]; total: number; limit: number; offset: number }> {
  const qs = new URLSearchParams();
  if (params.q) qs.set("q", params.q);
  if (params.status) qs.set("status", params.status);
  if (params.group_id) qs.set("group_id", params.group_id);
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.offset !== undefined) qs.set("offset", String(params.offset));
  const suffix = qs.toString();
  return fetchV2Json(`/nodes${suffix ? `?${suffix}` : ""}`);
}

export async function fetchNodeDetailV2(id: string): Promise<V2NodeDetail> {
  return fetchV2Json<V2NodeDetail>(`/nodes/${encodeURIComponent(id)}`);
}

export async function fetchNodeProcessesV2(
  id: string,
  params?: { q?: string; sort?: string; order?: string; limit?: number },
): Promise<V2NodeProcessesResponse> {
  const sp = new URLSearchParams();
  if (params?.q) sp.set("q", params.q);
  if (params?.sort) sp.set("sort", params.sort);
  if (params?.order) sp.set("order", params.order);
  if (params?.limit) sp.set("limit", String(params.limit));
  const qs = sp.toString();
  return fetchV2Json<V2NodeProcessesResponse>(
    `/nodes/${encodeURIComponent(id)}/processes${qs ? `?${qs}` : ""}`,
  );
}

export async function refreshNodeProcessesV2(
  id: string,
): Promise<V2NodeProcessesResponse> {
  return fetchV2Json<V2NodeProcessesResponse>(
    `/nodes/${encodeURIComponent(id)}/processes/refresh`,
    { method: "POST", body: JSON.stringify({}) },
  );
}

export async function killNodeProcessV2(
  id: string,
  body: {
    pid: number;
    signal?: "TERM" | "KILL";
    expected_name?: string;
    expected_start_ticks?: number;
  },
): Promise<{
  ok: boolean;
  command: Record<string, unknown>;
  state: string;
  detail: string;
}> {
  return fetchV2Json(`/nodes/${encodeURIComponent(id)}/processes/kill`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function rescueAddSshKeyV2(
  nodeId: string,
  body: {
    public_key: string;
    username?: string;
    ttl_minutes?: number;
    disable_cloud_init_overwrite?: boolean;
  },
): Promise<{
  ok: boolean;
  username: string;
  fingerprint: string;
  ttl_minutes: number;
  command: Record<string, unknown>;
  state: string;
  detail: string;
}> {
  return fetchV2Json(`/nodes/${encodeURIComponent(nodeId)}/ssh-rescue/add-key`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function rescueTempSshPasswordV2(
  nodeId: string,
  body: {
    username?: string;
    ttl_minutes?: number;
  },
): Promise<{
  ok: boolean;
  username: string;
  ttl_minutes: number;
  one_time_password?: string;
  command: Record<string, unknown>;
  state: string;
  detail: string;
}> {
  return fetchV2Json(`/nodes/${encodeURIComponent(nodeId)}/ssh-rescue/temp-password`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function rescueRevokeSshV2(
  nodeId: string,
  body: {
    mode: "temp_password" | "keys" | "disable_cloud_init";
    username?: string;
    rescue_id?: string;
  },
): Promise<{
  ok: boolean;
  mode: string;
  command: Record<string, unknown>;
  state: string;
  detail: string;
}> {
  return fetchV2Json(`/nodes/${encodeURIComponent(nodeId)}/ssh-rescue/revoke`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function updateNodeMetaV2(
  id: string,
  patch: {
    display_name?: string;
    group_id?: string | null;
    tags?: string[];
    archived?: boolean;
  },
): Promise<{ ok: boolean; node_id: string }> {
  return fetchV2Json(`/nodes/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
}

export async function fetchGroupsV2(): Promise<{ items: V2NodeGroup[] }> {
  return fetchV2Json("/groups");
}

export async function createGroupV2(input: { name: string; description?: string }): Promise<{ group: V2NodeGroup }> {
  return fetchV2Json("/groups", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function buildEventsQueryV2(params: {
  target_type?: string;
  node_id?: string;
  severity?: string;
  category?: string;
  status?: string;
  q?: string;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
}): string {
  const qs = new URLSearchParams();
  if (params.target_type && params.target_type !== "all") qs.set("target_type", params.target_type);
  if (params.node_id) qs.set("node_id", params.node_id);
  if (params.severity && params.severity !== "all") qs.set("severity", params.severity);
  if (params.category && params.category !== "all") qs.set("category", params.category);
  if (params.status && params.status !== "all") qs.set("status", params.status);
  if (params.q?.trim()) qs.set("q", params.q.trim());
  if (params.from) qs.set("from", toApiTime(params.from));
  if (params.to) qs.set("to", toApiTime(params.to));
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.offset !== undefined) qs.set("offset", String(params.offset));
  const suffix = qs.toString();
  return suffix ? `?${suffix}` : "";
}

export async function fetchEventsV2(params: {
  target_type?: string;
  node_id?: string;
  severity?: string;
  category?: string;
  status?: string;
  q?: string;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
} = {}): Promise<{ items: V2EventItem[]; total: number; limit: number; offset: number }> {
  return fetchV2Json(`/events${buildEventsQueryV2(params)}`);
}

export function eventsExportUrlV2(params: Parameters<typeof buildEventsQueryV2>[0]): string {
  return `${API_V2_BASE}/events/export${buildEventsQueryV2(params)}`;
}

export async function fetchEventDetailV2(id: string, targetType?: string): Promise<V2EventDetail> {
  const qs = targetType ? `?target_type=${encodeURIComponent(targetType)}` : "";
  return fetchV2Json<V2EventDetail>(`/events/${encodeURIComponent(id)}${qs}`);
}

export async function submitEventReviewV2(
  id: string,
  payload: { target_type: string; state: V2EventState; reason?: string },
): Promise<{ ok: boolean }> {
  return fetchV2Json(`/events/${encodeURIComponent(id)}/review`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function fetchEventGroupsV2(params: {
  node_id?: string;
  severity?: string;
  category?: string;
  hint?: string;
  group_by?: "node_rule_subject" | "rule";
  q?: string;
} = {}): Promise<V2EventGroupsResponse> {
  const qs = new URLSearchParams();
  if (params.node_id) qs.set("node_id", params.node_id);
  if (params.severity && params.severity !== "all") qs.set("severity", params.severity);
  if (params.category && params.category !== "all") qs.set("category", params.category);
  if (params.hint && params.hint !== "all") qs.set("hint", params.hint);
  if (params.group_by) qs.set("group_by", params.group_by);
  if (params.q?.trim()) qs.set("q", params.q.trim());
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return fetchV2Json(`/events/groups${suffix}`);
}

export async function triageEventGroupV2(payload: {
  node_id?: string;
  rule_id: string;
  subject?: string;
  state: V2EventState;
  reason?: string;
  remember_rule?: boolean;
  all_nodes?: boolean;
  match_all_subjects?: boolean;
}): Promise<{ ok: boolean; result: { updated_count: number; suppression_id?: string | null } }> {
  return fetchV2Json("/events/triage-group", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function triageEventGroupsBulkV2(payload: {
  items: Array<{
    node_id?: string;
    rule_id: string;
    subject?: string;
    all_nodes?: boolean;
    match_all_subjects?: boolean;
  }>;
  state: V2EventState;
  reason?: string;
  remember_rule?: boolean;
}): Promise<{ ok: boolean; group_count: number; updated_count: number; rules_created: number }> {
  return fetchV2Json("/events/triage-bulk", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function fetchEventSuppressionsV2(): Promise<{ items: V2ReviewSuppression[]; total: number }> {
  return fetchV2Json("/events/suppressions");
}

export async function deleteEventSuppressionV2(id: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/events/suppressions/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function fetchBansV2(params: {
  node_id?: string;
  status?: string;
  q?: string;
  limit?: number;
  offset?: number;
} = {}): Promise<{ items: V2BanRow[]; total: number; limit: number; offset: number }> {
  const qs = new URLSearchParams();
  if (params.node_id) qs.set("node_id", params.node_id);
  if (params.status && params.status !== "all") qs.set("status", params.status);
  if (params.q?.trim()) qs.set("q", params.q.trim());
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.offset !== undefined) qs.set("offset", String(params.offset));
  const suffix = qs.toString();
  return fetchV2Json(`/bans${suffix ? `?${suffix}` : ""}`);
}

export async function fetchWhitelistV2(): Promise<{ items: V2WhitelistEntry[] }> {
  return fetchV2Json("/whitelist");
}

export async function createWhitelistV2(input: {
  cidr: string;
  scope: "global" | "group" | "node";
  target_id?: string;
  reason?: string;
  expires_at?: string;
}): Promise<{ entry: V2WhitelistEntry; conflicting_active_bans: number }> {
  return fetchV2Json("/whitelist", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteWhitelistV2(id: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/whitelist/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function fetchHostSummaryV2(params: {
  section: string;
  node_id?: string;
  limit?: number;
  offset?: number;
}): Promise<{ section: string; items: V2EventItem[]; total: number; limit: number; offset: number }> {
  const qs = new URLSearchParams();
  qs.set("section", params.section);
  if (params.node_id) qs.set("node_id", params.node_id);
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.offset !== undefined) qs.set("offset", String(params.offset));
  return fetchV2Json(`/host/summary?${qs.toString()}`);
}

export async function fetchChecksV2(params: {
  node_id?: string;
  status?: string;
  severity?: string;
  limit?: number;
  offset?: number;
} = {}): Promise<V2ChecksResponse> {
  const qs = new URLSearchParams();
  if (params.node_id) qs.set("node_id", params.node_id);
  if (params.status && params.status !== "all") qs.set("status", params.status);
  if (params.severity && params.severity !== "all") qs.set("severity", params.severity);
  if (params.limit) qs.set("limit", String(params.limit));
  if (params.offset !== undefined) qs.set("offset", String(params.offset));
  const suffix = qs.toString();
  return fetchV2Json<V2ChecksResponse>(`/checks${suffix ? `?${suffix}` : ""}`);
}

export async function fetchSystemHealthV2(): Promise<V2SystemHealth> {
  return fetchV2Json<V2SystemHealth>("/system/health");
}

export async function fetchEnrollmentsV2(): Promise<{ items: V2EnrollmentRow[] }> {
  return fetchV2Json("/enrollments");
}

export async function createEnrollmentV2(input: {
  group_id?: string | null;
  label?: string;
}): Promise<V2CreatedEnrollment> {
  return fetchV2Json<V2CreatedEnrollment>("/enrollments", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteEnrollmentV2(id: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/enrollments/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function fetchAgentReleasesV2(): Promise<{
  items: V2AgentRelease[];
  latest_by_arch: Record<string, V2AgentRelease>;
}> {
  return fetchV2Json("/releases/agents");
}

export async function uploadAgentReleaseV2(
  file: File,
  params: { version: string; arch?: string; notes?: string },
): Promise<{ ok: boolean; release: V2AgentRelease }> {
  const qs = new URLSearchParams();
  qs.set("version", params.version);
  if (params.arch) qs.set("arch", params.arch);
  if (params.notes) qs.set("notes", params.notes);
  return fetchV2Json<{ ok: boolean; release: V2AgentRelease }>(
    `/releases/agents?${qs.toString()}`,
    {
      method: "POST",
      headers: { "content-type": "application/octet-stream" },
      body: file,
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function deleteAgentReleaseV2(id: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/releases/agents/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function rotateNodeKeyV2(nodeId: string): Promise<V2RotatedKeyResult> {
  return fetchV2Json<V2RotatedKeyResult>(`/nodes/${encodeURIComponent(nodeId)}/rotate-key`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function revokeNodeV2(nodeId: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/nodes/${encodeURIComponent(nodeId)}/revoke`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function decommissionNodeV2(
  nodeId: string,
  options?: { revoke_credentials?: boolean; reason?: string },
): Promise<{
  ok: boolean;
  node_id: string;
  node_name: string;
  status: string;
  credentials_revoked: boolean;
  canceled_commands_count: number;
}> {
  return fetchV2Json(`/nodes/${encodeURIComponent(nodeId)}/decommission`, {
    method: "POST",
    body: JSON.stringify({
      revoke_credentials: options?.revoke_credentials ?? true,
      reason: options?.reason ?? "",
    }),
  });
}

export async function deleteNodeV2(nodeId: string): Promise<{
  ok: boolean;
  node_id: string;
  node_name: string;
  deleted: boolean;
}> {
  return fetchV2Json(`/nodes/${encodeURIComponent(nodeId)}`, {
    method: "DELETE",
  });
}

export async function fetchNotificationChannelsV2(): Promise<{ items: V2NotificationChannel[] }> {
  return fetchV2Json("/notification-channels");
}

export async function createNotificationChannelV2(input: {
  name: string;
  kind: "smtp" | "telegram" | "webhook";
  config: Record<string, unknown>;
  min_severity?: string;
  group_id?: string | null;
  categories?: string[];
  dedup_window_seconds?: number;
  enabled?: boolean;
}): Promise<{ channel: V2NotificationChannel }> {
  return fetchV2Json("/notification-channels", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function updateNotificationChannelV2(
  id: string,
  input: {
    name?: string;
    config?: Record<string, unknown>;
    min_severity?: string;
    group_id?: string | null;
    categories?: string[];
    dedup_window_seconds?: number;
    enabled?: boolean;
  },
): Promise<{ ok: boolean }> {
  return fetchV2Json(`/notification-channels/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify(input),
  });
}

export async function deleteNotificationChannelV2(id: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/notification-channels/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function testNotificationChannelV2(id: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/notification-channels/${encodeURIComponent(id)}/test`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function fetchNotificationJobsV2(): Promise<{ items: V2NotificationJob[] }> {
  return fetchV2Json("/notification-jobs");
}

export async function fetchPoliciesV2(): Promise<{
  control_public_key_hex: string;
  versions: V2PolicyVersion[];
  node_states: V2PolicyNodeState[];
}> {
  return fetchV2Json("/policies");
}

export async function createPolicyV2(input: {
  name: string;
  target_scope: "global" | "group" | "node";
  target_id?: string;
  description?: string;
  body: ControlPolicyBody;
}): Promise<{ version: V2PolicyVersion }> {
  return fetchV2Json("/policies", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function publishPolicyV2(id: string): Promise<{ ok: boolean; revision: number }> {
  return fetchV2Json(`/policies/${encodeURIComponent(id)}/publish`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function fetchPolicyDiffV2(id: string): Promise<V2PolicyDiffResponse> {
  return fetchV2Json<V2PolicyDiffResponse>(`/policies/${encodeURIComponent(id)}/diff`);
}

export async function fetchCommandsV2(): Promise<{ items: V2CommandRow[] }> {
  return fetchV2Json("/commands");
}

export async function createCommandV2(input: {
  node_id: string;
  command_type:
    | "temp_ban_ip"
    | "contain_ip"
    | "remediate_risk"
    | "unban_ip"
    | "apply_policy"
    | "run_checks"
    | "upgrade_agent";
  args?: Record<string, unknown>;
  expires_in_seconds?: number;
}): Promise<{ command: V2CommandRow }> {
  return fetchV2Json("/commands", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function cancelCommandV2(id: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/commands/${encodeURIComponent(id)}/cancel`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function fetchIntelSummaryV2(): Promise<V2IntelSummary> {
  return fetchV2Json<V2IntelSummary>("/intel/summary");
}

export async function fetchIntelFeedsV2(): Promise<{ items: V2IntelFeed[] }> {
  return fetchV2Json("/intel/feeds");
}

export async function createIntelFeedV2(input: {
  name: string;
  provider_kind: string;
  url: string;
  api_key?: string;
  allow_private_network?: boolean;
  enabled?: boolean;
  sync_interval_seconds?: number;
  inline_content?: string;
}): Promise<{ feed: Partial<V2IntelFeed> }> {
  return fetchV2Json("/intel/feeds", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteIntelFeedV2(id: string): Promise<{ deleted: boolean }> {
  return fetchV2Json(`/intel/feeds/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function syncIntelFeedV2(
  id: string,
  inlineContent?: string,
): Promise<{ feed_id: string; indicator_count: number; synced_at: string; preview: Array<Record<string, unknown>> }> {
  return fetchV2Json(
    `/intel/feeds/${encodeURIComponent(id)}/sync`,
    {
      method: "POST",
      body: JSON.stringify(inlineContent ? { inline_content: inlineContent } : {}),
    },
    LONG_INTEL_TIMEOUT_MS,
  );
}

export async function syncAllIntelFeedsV2(): Promise<{
  ok: boolean;
  feeds_synced: number;
  total_indicators: number;
  bundle_version?: number;
}> {
  return fetchV2Json(
    "/intel/sync-all",
    {
      method: "POST",
      body: JSON.stringify({}),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function fetchCveSummaryV2(): Promise<import("@/types").V2CveSummary> {
  return fetchV2Json("/cve/summary");
}

export async function fetchCveListV2(params?: {
  node_id?: string;
  kev_only?: boolean;
  fixable_only?: boolean;
  severity?: string;
  status?: string;
  q?: string;
  limit?: number;
}): Promise<{ items: import("@/types").V2CveItem[]; total: number }> {
  const sp = new URLSearchParams();
  if (params?.node_id) sp.set("node_id", params.node_id);
  if (params?.kev_only) sp.set("kev_only", "true");
  if (params?.fixable_only) sp.set("fixable_only", "true");
  if (params?.severity) sp.set("severity", params.severity);
  if (params?.status) sp.set("status", params.status);
  if (params?.q?.trim()) sp.set("q", params.q.trim());
  if (params?.limit) sp.set("limit", String(params.limit));
  const qs = sp.toString();
  return fetchV2Json(`/cve/list${qs ? `?${qs}` : ""}`);
}

export async function syncCveCatalogV2(): Promise<{
  ok: boolean;
  kev: { kev_count: number; catalog_version: string };
  scan: {
    scanned_nodes: number;
    total_open_vulns: number;
    fixable_open_vulns?: number;
    kev_open_vulns: number;
  };
  auto_patch?: {
    ok: boolean;
    patched_nodes: number;
    patched_packages: number;
    l2_proposals_created: number;
    summary?: string;
  };
}> {
  return fetchV2Json(
    "/cve/sync",
    {
      method: "POST",
      body: JSON.stringify({}),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function patchCvePackagesV2(body: {
  node_id: string;
  packages: string[];
}): Promise<{
  ok: boolean;
  node_id: string;
  packages: string[];
  state: string;
  detail: string;
}> {
  return fetchV2Json(
    "/cve/patch",
    {
      method: "POST",
      body: JSON.stringify(body),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function triggerAutoPatchL1CveV2(): Promise<{
  ok: boolean;
  patched_nodes: number;
  patched_packages: number;
  l2_proposals_created: number;
  summary: string;
}> {
  return fetchV2Json(
    "/cve/auto-patch-l1",
    {
      method: "POST",
      body: JSON.stringify({}),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function lookupIntelIpV2(ip: string): Promise<V2IntelLookup> {
  return fetchV2Json<V2IntelLookup>(`/intel/lookup?ip=${encodeURIComponent(ip.trim())}`);
}

export async function refreshIntelAiKbV2(input?: {
  provider_id?: string;
}): Promise<import("@/types").V2IntelAiRefreshResponse> {
  return fetchV2Json(
    "/intel/ai-refresh",
    {
      method: "POST",
      body: JSON.stringify(input ?? {}),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function fetchMeshSummaryV2(): Promise<V2MeshSummary> {
  return fetchV2Json<V2MeshSummary>("/mesh/summary");
}

export async function runMeshAiAuditV2(input?: {
  node_id?: string;
  provider_id?: string;
}): Promise<import("@/types").V2MeshAiAuditResponse> {
  return fetchV2Json(
    "/mesh/ai-audit",
    {
      method: "POST",
      body: JSON.stringify(input ?? {}),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function fetchAiProvidersV2(): Promise<{ items: V2AiProvider[] }> {
  return fetchV2Json("/ai/providers");
}

export async function createAiProviderV2(
  input: V2AiProviderUpsertInput,
): Promise<{ provider: Partial<V2AiProvider> }> {
  return fetchV2Json("/ai/providers", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function updateAiProviderV2(
  id: string,
  input: V2AiProviderUpsertInput,
): Promise<{ provider: Partial<V2AiProvider> }> {
  return fetchV2Json(`/ai/providers/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export async function setDefaultAiProviderV2(
  id: string,
): Promise<{ default_provider_id: string }> {
  return fetchV2Json(`/ai/providers/${encodeURIComponent(id)}/default`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function probeAiProviderModelsV2(input: {
  protocol: string;
  base_url: string;
  api_key?: string;
  allow_private_network?: boolean;
  provider_id?: string;
}): Promise<{ endpoint: string; models: string[] }> {
  return fetchV2Json("/ai/providers/models", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteAiProviderV2(id: string): Promise<{ deleted: boolean }> {
  return fetchV2Json(`/ai/providers/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function testAiProviderV2(
  id: string,
): Promise<{ ok: boolean; provider_id: string; protocol: string; model: string; latency_ms: number; reply_preview: string }> {
  return fetchV2Json(
    `/ai/providers/${encodeURIComponent(id)}/test`,
    {
      method: "POST",
      body: JSON.stringify({}),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function resetAiProviderHealthV2(
  id: string,
): Promise<{ ok: boolean; provider_id: string }> {
  return fetchV2Json(`/ai/providers/${encodeURIComponent(id)}/reset-health`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function analyzeEventAiV2(input: {
  target_id: string;
  target_type?: string;
  provider_id?: string;
}): Promise<{ analysis: V2AiAnalysis }> {
  return fetchV2Json(
    "/ai/analyze-event",
    {
      method: "POST",
      body: JSON.stringify(input),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function analyzeFleetAiV2(input: {
  node_id?: string;
  provider_id?: string;
}): Promise<{ analysis: V2AiAnalysis }> {
  return fetchV2Json(
    "/ai/analyze-fleet",
    {
      method: "POST",
      body: JSON.stringify(input),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function recommendPolicyAiV2(input: {
  node_id?: string;
  provider_id?: string;
  goal?: string;
  save_as_draft?: boolean;
  target_scope?: "global" | "group" | "node";
  target_id?: string;
  draft_name?: string;
}): Promise<{ analysis: V2AiAnalysis; created_draft?: Record<string, unknown> | null }> {
  return fetchV2Json(
    "/ai/recommend-policy",
    {
      method: "POST",
      body: JSON.stringify(input),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function fetchAiAnalysesV2(params?: {
  scope?: string;
  target_id?: string;
  limit?: number;
}): Promise<{ items: V2AiAnalysis[] }> {
  const sp = new URLSearchParams();
  if (params?.scope) sp.set("scope", params.scope);
  if (params?.target_id) sp.set("target_id", params.target_id);
  if (params?.limit) sp.set("limit", String(params.limit));
  const qs = sp.toString();
  return fetchV2Json(`/ai/analyses${qs ? `?${qs}` : ""}`);
}

export async function fetchSystemSettingsV2(): Promise<V2SystemSettings> {
  return fetchV2Json("/system/settings");
}

export async function updateSystemSettingsV2(
  display_timezone: string,
): Promise<V2SystemSettings> {
  return fetchV2Json("/system/settings", {
    method: "PUT",
    body: JSON.stringify({ display_timezone }),
  });
}

export async function fetchSystemRetentionV2(): Promise<V2RetentionStatus> {
  return fetchV2Json("/system/retention");
}

export async function updateSystemRetentionV2(
  policy: Partial<V2RetentionPolicy>,
): Promise<V2RetentionStatus> {
  return fetchV2Json("/system/retention", {
    method: "PUT",
    body: JSON.stringify(policy),
  });
}

export async function runSystemRetentionCleanupV2(): Promise<{
  report: V2RetentionCleanupReport;
  retention: V2RetentionStatus;
}> {
  return fetchV2Json("/system/retention/run", {
    method: "POST",
  });
}

export async function executeAiActionV2(input: {
  analysis_id?: string;
  node_id: string;
  command_type: string;
  args: Record<string, unknown>;
}): Promise<{ command: Record<string, unknown>; analysis_id?: string }> {
  return fetchV2Json("/ai/execute-action", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function askAiCopilotV2(input: {
  question: string;
  node_id?: string;
  provider_id?: string;
}): Promise<V2CopilotAskResponse> {
  return fetchV2Json<V2CopilotAskResponse>(
    "/ai/ask",
    {
      method: "POST",
      body: JSON.stringify(input),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function batchReviewAiEventsV2(input: {
  items: Array<{ target_type: string; target_id: string; node_id?: string }>;
  state?: "accepted" | "closed" | "investigating";
  reason?: string;
}): Promise<{ updated_count: number; state: string; safety_notice?: string }> {
  return fetchV2Json("/ai/batch-review", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function fetchNetworkInventoryV2(params: {
  node_id?: string;
  direction?: string;
  scope?: string;
  q?: string;
  limit?: number;
  offset?: number;
} = {}): Promise<V2NetworkInventoryResponse> {
  const sp = new URLSearchParams();
  if (params.node_id) sp.set("node_id", params.node_id);
  if (params.direction && params.direction !== "all") sp.set("direction", params.direction);
  if (params.scope && params.scope !== "all") sp.set("scope", params.scope);
  if (params.q?.trim()) sp.set("q", params.q.trim());
  if (params.limit) sp.set("limit", String(params.limit));
  if (params.offset !== undefined) sp.set("offset", String(params.offset));
  const qs = sp.toString();
  return fetchV2Json<V2NetworkInventoryResponse>(`/network/inventory${qs ? `?${qs}` : ""}`);
}

export async function enrichNetworkGeoV2(
  ips: string[],
  force = false,
): Promise<{ queried_count: number; updated_count: number; entries: Array<{ ip: string; label: string }> }> {
  return fetchV2Json("/network/geoip/enrich", {
    method: "POST",
    body: JSON.stringify({ ips, force }),
  });
}

export async function syncNetworkGeoMmdbV2(): Promise<{
  ok: boolean;
  path: string;
  bytes: number;
  status: Record<string, unknown>;
}> {
  return fetchV2Json(
    "/network/geoip/sync-mmdb",
    {
      method: "POST",
      body: JSON.stringify({}),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function fetchReportSummaryV2(nodeId?: string): Promise<V2PostureReportSummary> {
  const qs = nodeId ? `?node_id=${encodeURIComponent(nodeId)}` : "";
  return fetchV2Json<V2PostureReportSummary>(`/report/summary${qs}`);
}

export async function fetchBotSessionsV2(): Promise<{
  items: V2BotSession[];
  pending_proposals_total: number;
}> {
  return fetchV2Json("/ai/bot/sessions");
}

export async function createBotSessionV2(body?: {
  title?: string;
  node_scope?: string;
}): Promise<V2BotSession> {
  return fetchV2Json("/ai/bot/sessions", {
    method: "POST",
    body: JSON.stringify(body ?? {}),
  });
}

export async function deleteBotSessionV2(sessionId: string): Promise<{ deleted: boolean }> {
  return fetchV2Json(`/ai/bot/sessions/${encodeURIComponent(sessionId)}`, {
    method: "DELETE",
  });
}

export async function fetchBotSessionMessagesV2(sessionId: string): Promise<{
  session: V2BotSession;
  messages: V2BotMessage[];
  proposals: V2BotProposal[];
}> {
  return fetchV2Json(`/ai/bot/sessions/${encodeURIComponent(sessionId)}/messages`);
}

export async function sendBotChatMessageV2(
  sessionId: string,
  body: { message: string; node_scope?: string; provider_id?: string },
): Promise<{
  session_id: string;
  session_title: string;
  assistant_message: V2BotMessage;
  proposals: V2BotProposal[];
  saved_memories: V2BotMemory[];
}> {
  return fetchV2Json(
    `/ai/bot/sessions/${encodeURIComponent(sessionId)}/chat`,
    {
      method: "POST",
      body: JSON.stringify(body),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function fetchBotProposalsV2(params?: {
  status?: string;
  session_id?: string;
  node_id?: string;
  limit?: number;
}): Promise<{
  items: V2BotProposal[];
  pending_count: number;
  executing_count: number;
}> {
  const sp = new URLSearchParams();
  if (params?.status) sp.set("status", params.status);
  if (params?.session_id) sp.set("session_id", params.session_id);
  if (params?.node_id) sp.set("node_id", params.node_id);
  if (params?.limit) sp.set("limit", String(params.limit));
  const qs = sp.toString();
  return fetchV2Json(`/ai/bot/proposals${qs ? `?${qs}` : ""}`);
}

export async function approveBotProposalV2(proposalId: string): Promise<{
  proposal_id: string;
  status: string;
  command_id?: string;
  result_detail: string;
}> {
  return fetchV2Json(`/ai/bot/proposals/${encodeURIComponent(proposalId)}/approve`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function batchApproveBotProposalsV2(proposalIds: string[]): Promise<{
  results: Array<{ proposal_id: string; status: string; result_detail: string }>;
  errors: Array<{ proposal_id: string; code: string; message: string }>;
}> {
  return fetchV2Json("/ai/bot/proposals/batch-approve", {
    method: "POST",
    body: JSON.stringify({ proposal_ids: proposalIds }),
  });
}

export async function rejectBotProposalV2(
  proposalId: string,
  reason?: string,
): Promise<{ proposal_id: string; status: string }> {
  return fetchV2Json(`/ai/bot/proposals/${encodeURIComponent(proposalId)}/reject`, {
    method: "POST",
    body: JSON.stringify({ reason: reason ?? "" }),
  });
}

export async function fetchBotMemoriesV2(): Promise<{ items: V2BotMemory[] }> {
  return fetchV2Json("/ai/bot/memories");
}

export async function createBotMemoryV2(body: {
  node_id?: string;
  category?: string;
  fact_text: string;
}): Promise<{ id: string }> {
  return fetchV2Json("/ai/bot/memories", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function deleteBotMemoryV2(memoryId: string): Promise<{ deleted: boolean }> {
  return fetchV2Json(`/ai/bot/memories/${encodeURIComponent(memoryId)}`, {
    method: "DELETE",
  });
}

export async function fetchBotPatrolSettingsV2(): Promise<V2BotPatrolSettings> {
  return fetchV2Json("/ai/bot/patrol/settings");
}

export async function updateBotPatrolSettingsV2(body: {
  enabled: boolean;
  interval_hours: number;
  autonomy_mode?: string;
  intel_auto_refresh?: boolean;
}): Promise<{
  enabled: boolean;
  interval_hours: number;
  autonomy_mode?: string;
  intel_auto_refresh?: boolean;
}> {
  return fetchV2Json("/ai/bot/patrol/settings", {
    method: "PUT",
    body: JSON.stringify(body),
  });
}

export async function runBotPatrolV2(body?: {
  node_id?: string;
  provider_id?: string;
}): Promise<{
  session_id: string;
  message_id: string;
  summary: string;
  provider_name: string;
  model_name: string;
  autonomy_mode?: string;
  tool_trace?: V2BotToolTraceStep[];
  new_proposals_count: number;
  proposals: V2BotProposal[];
  ran_at: string;
}> {
  return fetchV2Json(
    "/ai/bot/patrol/run",
    {
      method: "POST",
      body: JSON.stringify(body ?? {}),
    },
    LONG_AI_TIMEOUT_MS,
  );
}

export async function fetchMaintenanceModeV2(): Promise<{
  enabled: boolean;
  quiet_until: string;
  remaining_minutes: number;
}> {
  return fetchV2Json("/system/maintenance");
}

export async function updateMaintenanceModeV2(body: {
  enabled: boolean;
  duration_minutes?: number;
}): Promise<{
  enabled: boolean;
  quiet_until: string;
  remaining_minutes: number;
}> {
  return fetchV2Json("/system/maintenance", {
    method: "PUT",
    body: JSON.stringify(body),
  });
}

// --- Self-Evolving Offline Security Engine & Knowledge Hub APIs (v0.9.0) ---

export async function fetchKnowledgeOverviewV2(): Promise<V2KnowledgeOverview> {
  return fetchV2Json<V2KnowledgeOverview>("/knowledge/overview");
}

export async function updateKnowledgeSettingsV2(body: {
  auto_quarantine_enabled: boolean;
  auto_quarantine_threshold: number;
}): Promise<{
  ok: boolean;
  auto_quarantine_enabled: boolean;
  auto_quarantine_threshold: number;
  pack_version: number;
}> {
  return fetchV2Json("/knowledge/settings", {
    method: "PUT",
    body: JSON.stringify(body),
  });
}

export async function createKnowledgeRuleV2(body: {
  id?: string;
  title: string;
  kind: string;
  source?: string;
  verdict: string;
  action: string;
  confidence: number;
  scope_node_id?: string;
  match_spec: V2KnowledgeMatchSpec;
  explanation_zh?: string;
  enabled?: boolean;
  override_lock?: boolean;
}): Promise<{ ok: boolean; rule: V2KnowledgeRule; pack_version: number }> {
  return fetchV2Json("/knowledge/rules", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function patchKnowledgeRuleV2(
  id: string,
  body: {
    enabled?: boolean;
    title?: string;
    explanation_zh?: string;
    override_lock?: boolean;
  },
): Promise<{ ok: boolean; id: string; pack_version: number }> {
  return fetchV2Json(`/knowledge/rules/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });
}

export async function deleteKnowledgeRuleV2(
  id: string,
): Promise<{ ok: boolean; deleted: string; pack_version: number }> {
  return fetchV2Json(`/knowledge/rules/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function humanCorrectKnowledgeV2(body: {
  event_id?: string;
  target_type?: string;
  node_id?: string;
  rule_id?: string;
  subject?: string;
  sha256?: string;
  simhash?: string;
  verdict: "benign" | "malicious";
  scope_all_nodes?: boolean;
  note?: string;
  restore_quarantine_entry_id?: string;
}): Promise<{
  ok: boolean;
  correction_id: string;
  created_kb_rule_id: string;
  rule_skipped_reason: string;
  superseded_rule_ids: string[];
  pack_version: number;
  scope_all_nodes?: boolean;
  restore_command?: Record<string, unknown> | null;
  restore_error?: string;
}> {
  return fetchV2Json("/knowledge/correct", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function restoreQuarantineFileV2(body: {
  node_id: string;
  entry_id: string;
  sha256?: string;
  original_path?: string;
  trust_as_benign?: boolean;
  overwrite?: boolean;
  note?: string;
}): Promise<{
  ok: boolean;
  command: Record<string, unknown>;
  trusted_rule_id: string;
  pack_version: number;
}> {
  return fetchV2Json("/knowledge/quarantine/restore", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function triggerOfflineKnowledgeSweepV2(): Promise<{
  ok: boolean;
  summary: {
    scanned: number;
    auto_resolved_benign: number;
    matched_malicious: number;
    pack_version: number;
  };
}> {
  return fetchV2Json("/knowledge/offline-sweep", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function createKnowledgeFeedV2(body: {
  name: string;
  url: string;
  public_key_hex?: string;
  allow_private_network?: boolean;
  enabled?: boolean;
}): Promise<{ ok: boolean; id: string; name: string; url: string }> {
  return fetchV2Json("/knowledge/feeds", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function deleteKnowledgeFeedV2(id: string): Promise<{ ok: boolean }> {
  return fetchV2Json(`/knowledge/feeds/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function syncKnowledgeFeedV2(id: string): Promise<{
  ok: boolean;
  imported: number;
  rejected: number;
  remote_pack_version: number;
  pack_version: number;
}> {
  return fetchV2Json(`/knowledge/feeds/${encodeURIComponent(id)}/sync`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export function reportExportUrlV2(format: "html" | "markdown", nodeId?: string): string {
  const sp = new URLSearchParams();
  sp.set("format", format);
  if (nodeId) sp.set("node_id", nodeId);
  return `${API_V2_BASE}/report/export?${sp.toString()}`;
}

export async function fetchZeroGateConfigV2(): Promise<import("@/types").ZeroGateConfigResponse> {
  return fetchV2Json("/zerogate/config");
}

export async function updateZeroGateConfigV2(body: {
  issuer_url?: string;
  client_id?: string;
  client_secret?: string;
  oidc_enabled?: boolean;
  oidc_only?: boolean;
  admin_groups?: string[];
  operator_groups?: string[];
  approval_enabled?: boolean;
  approval_channel?: string;
  approval_required_for_l2?: boolean;
  kms_require_approval?: boolean;
  kms_host_name?: string;
}): Promise<{ ok: boolean }> {
  return fetchV2Json("/zerogate/config", {
    method: "PUT",
    body: JSON.stringify(body),
  });
}

export async function testZeroGateConnectionV2(): Promise<{
  ok: boolean;
  oidc_discovery_ok: boolean;
  jwks_key_count: number;
  kms_http_status: number;
  kms_status: Record<string, unknown>;
}> {
  return fetchV2Json("/zerogate/test", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function enableZeroGateKmsV2(body: {
  require_approval?: boolean;
  host_name?: string;
}): Promise<{
  ok: boolean;
  key_id: string;
  lease_id?: string | null;
  heartbeat_seconds: number;
  plaintext_key_wiped: boolean;
  offline_recovery_key: string;
  warning: string;
}> {
  return fetchV2Json("/zerogate/kms/enable", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function fetchZeroGateKmsStatusV2(): Promise<{
  sealed: boolean;
  kms_enabled: boolean;
  kms_managed: boolean;
  sealed_reason?: string | null;
  has_recovery_wrap: boolean;
  heartbeat_seconds: number;
  last_heartbeat_at?: string | null;
  last_heartbeat_error?: string | null;
  pending_unseal?: {
    ticket_id: string;
    challenge_code: string;
    approve_page_url: string;
    requested_at: string;
  } | null;
}> {
  return fetchV2Json("/zerogate/kms/status");
}

export async function unsealZeroGateKmsV2(body: {
  ticket_id?: string;
  reason?: string;
}): Promise<{
  status: "unsealed" | "pending";
  ticket_id?: string;
  challenge_code?: string;
  approve_page_url?: string;
  lease_id?: string | null;
  heartbeat_seconds?: number;
}> {
  return fetchV2Json("/zerogate/kms/unseal", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function recoverZeroGateKmsV2(recoveryKey: string): Promise<{
  status: "unsealed";
  method: string;
}> {
  return fetchV2Json("/zerogate/kms/recover", {
    method: "POST",
    body: JSON.stringify({ recovery_key: recoveryKey }),
  });
}

export async function sealZeroGateKmsV2(): Promise<{ sealed: boolean }> {
  return fetchV2Json("/zerogate/kms/seal", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function rotateZeroGateKmsDekV2(): Promise<{
  ok: boolean;
  key_id: string;
  lease_id?: string | null;
  heartbeat_seconds: number;
  reencrypted_counts: Record<string, number>;
  sqlcipher_rekeyed: boolean;
  plaintext_key_wiped: boolean;
  offline_recovery_key: string;
  warning?: string;
}> {
  return fetchV2Json("/zerogate/kms/rotate-dek", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function requestZeroGateApprovalV2(body: {
  action_title: string;
  action_detail?: string;
  risk_level?: "normal" | "high" | "critical";
  target_resource?: string;
  ttl_seconds?: number;
  channel?: string;
}): Promise<{
  ticket_id: string;
  status: string;
  challenge_code: string;
  approve_page_url: string;
  channels_sent?: unknown;
  expires_in: number;
}> {
  return fetchV2Json("/zerogate/approvals/request", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function waitZeroGateApprovalV2(
  ticketId: string,
  options?: { timeout?: number; action_title?: string },
): Promise<{
  ticket_id: string;
  status: "pending" | "approved" | "rejected" | "expired" | "canceled" | string;
  reauth_elevated: boolean;
}> {
  const sp = new URLSearchParams();
  if (options?.timeout) sp.set("timeout", String(options.timeout));
  if (options?.action_title) sp.set("action_title", options.action_title);
  const qs = sp.toString();
  return fetchV2Json(`/zerogate/approvals/${encodeURIComponent(ticketId)}/wait${qs ? `?${qs}` : ""}`);
}

export async function cancelZeroGateApprovalV2(ticketId: string): Promise<{ canceled: boolean }> {
  return fetchV2Json(`/zerogate/approvals/${encodeURIComponent(ticketId)}/cancel`, {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export interface ZeroGateOfflineChallengeResponse {
  challenge_id: string;
  poll_token: string;
  action: "login" | "kms_unseal" | "approve" | string;
  expires_at?: string | null;
  expires_in: number;
  qr_uri: string;
  host: string;
  app_name: string;
  kms_included: boolean;
  trusted_device_count: number;
}

export interface ZeroGateOfflineStatusResponse {
  status: "pending" | "expired" | "consumed" | "authenticated" | "unsealed" | "reauth_elevated" | string;
  offline_emergency?: boolean;
  device_name?: string;
  user?: AuthUser;
  csrf_token?: string;
  session_id?: string;
  expires_at?: string;
}

export async function createZeroGateOfflineChallengeV2(body: {
  action?: "login" | "kms_unseal" | "approve";
  title?: string;
}): Promise<ZeroGateOfflineChallengeResponse> {
  return fetchV2Json("/auth/offline/challenge", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function pollZeroGateOfflineStatusV2(
  cid: string,
  pollToken: string,
): Promise<ZeroGateOfflineStatusResponse> {
  const sp = new URLSearchParams({ cid, poll_token: pollToken });
  return fetchV2Json(`/auth/offline/status?${sp.toString()}`);
}

export async function verifyZeroGateOfflineTokenV2(body: {
  cid: string;
  poll_token: string;
  token: string;
}): Promise<ZeroGateOfflineStatusResponse> {
  return fetchV2Json("/auth/offline/verify", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export interface NodeLivenessPolicyV2 {
  suspect_after_seconds: number;
  offline_after_seconds: number;
  notify_enabled: boolean;
  notify_recovery: boolean;
  cooldown_seconds: number;
  boot_grace_seconds: number;
  mass_outage_ratio_percent: number;
  mass_outage_min_nodes: number;
}

export interface SystemLivenessStatusV2 {
  policy: NodeLivenessPolicyV2;
  enabled_notification_channels: number;
  runtime: {
    kms_sealed: boolean;
    boot_grace_remaining_seconds: number;
    maintenance_active: boolean;
    monitor_interval_seconds: number;
  };
  nodes: Array<{
    node_id: string;
    node_name: string;
    state: string;
    offline_since?: string | null;
    last_notified_offline_at?: string | null;
    last_recovered_at?: string | null;
    flap_count_1h: number;
    updated_at: string;
  }>;
}

export async function fetchSystemLivenessV2(): Promise<SystemLivenessStatusV2> {
  return fetchV2Json("/system/liveness");
}

export async function updateSystemLivenessV2(
  policy: Partial<NodeLivenessPolicyV2>,
): Promise<SystemLivenessStatusV2> {
  return fetchV2Json("/system/liveness", {
    method: "PUT",
    body: JSON.stringify(policy),
  });
}

function authHeader(): Record<string, string> {
  const token = panelToken();
  return token ? { authorization: `Bearer ${token}` } : {};
}

export function toApiTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toISOString();
}

export function rangePreset(preset: string): { from: string; to: string } {
  const now = new Date();
  const from = new Date(now);
  switch (preset) {
    case "1h":
      from.setHours(from.getHours() - 1);
      break;
    case "6h":
      from.setHours(from.getHours() - 6);
      break;
    case "24h":
      from.setDate(from.getDate() - 1);
      break;
    case "today":
      from.setHours(0, 0, 0, 0);
      break;
    case "7d":
      from.setDate(from.getDate() - 7);
      break;
    default:
      return { from: "", to: "" };
  }
  return { from: toDatetimeLocalValue(from), to: toDatetimeLocalValue(now) };
}

function toDatetimeLocalValue(date: Date): string {
  const offsetMs = date.getTimezoneOffset() * 60000;
  return new Date(date.getTime() - offsetMs).toISOString().slice(0, 16);
}
