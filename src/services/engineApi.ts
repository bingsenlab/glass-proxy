import type {
  EventDecodeMode,
  EventPayloadView,
  FlowAttachmentsAnalysis,
  FlowBodyPayload,
  FlowDetail,
  FlowEvent,
  FlowFacets,
  FlowsPageResponse,
} from "@/types/flow";
import type {
  AgentActivityEntry,
  BreakpointModifications,
  BreakpointsConfig,
  ComposeRequestPayload,
  ComposeResponseResult,
  DecryptHookRunResult,
  DecryptHooksConfig,
  DecryptHookTestPayload,
  EngineConnectionInfo,
  EngineHealth,
  FlowDebugContextResult,
  HarImportResult,
  HostMappingConfig,
  NetworkProfileConfig,
  NoCachingConfig,
  PausedBreakpointDetail,
  PausedBreakpointSummary,
  ProtobufDecodeResult,
  ProtoMappingRule,
  ProtoSchemasConfig,
  RewriteRulesConfig,
  SessionSummary,
  SessionsListResponse,
  SslRulesConfig,
  StoragePruneResult,
  WireGuardClientConfig,
} from "@/types/ipc";

export type CodeExportLang =
  | "curl"
  | "fetch"
  | "axios"
  | "python_requests"
  | "dart_dio"
  | "go_http"
  | "httpie";

export const MAX_HAR_EXPORT_ENTRIES = 5000;
const MAX_GET_QUERY_STRING_LEN = 4000;

export interface FlowsQueryParams {
  signal?: AbortSignal;
  sessionId?: string | null;
  cursorSeq?: number | null;
  limit?: number;
  q?: string;
  host?: string | null;
  clientIp?: string | null;
  protocol?: string | null;
  statusGroup?: string | null;
  method?: string | null;
  exclude?: readonly string[];
  focus?: readonly string[];
}

export class EngineApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly detail?: string;

  constructor(status: number, message: string, code?: string, detail?: string) {
    super(message);
    this.name = "EngineApiError";
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export class EngineApiClient {
  private readonly baseUrl: string;
  private readonly token: string;

  constructor(conn: Pick<EngineConnectionInfo, "controlBaseUrl" | "sessionToken">) {
    this.baseUrl = conn.controlBaseUrl.replace(/\/+$/, "");
    this.token = conn.sessionToken;
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    const resp = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.token}`,
        ...(init?.body ? { "Content-Type": "application/json" } : {}),
        ...(init?.headers ?? {}),
      },
    });
    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      let code: string | undefined;
      let detail: string | undefined;
      if (text) {
        try {
          const parsed = JSON.parse(text) as { code?: unknown; error?: unknown };
          if (typeof parsed.code === "string") code = parsed.code;
          if (typeof parsed.error === "string") detail = parsed.error;
        } catch {
          // Non-JSON error body; keep raw text
        }
      }
      throw new EngineApiError(
        resp.status,
        `Engine API ${resp.status}: ${text || resp.statusText}`,
        code,
        detail,
      );
    }
    return (await resp.json()) as T;
  }

  getHealth(): Promise<EngineHealth> {
    return this.request<EngineHealth>("/health");
  }

  setRecording(recording: boolean): Promise<{ recording: boolean }> {
    return this.request("/control/recording", {
      method: "POST",
      body: JSON.stringify({ recording }),
    });
  }

  setLocalCapture(
    enabled: boolean,
    appFilter?: string,
  ): Promise<{ enabled: boolean; app_filter: string }> {
    return this.request("/control/local-capture", {
      method: "POST",
      body: JSON.stringify({
        enabled,
        ...(appFilter !== undefined ? { app_filter: appFilter } : {}),
      }),
    });
  }

  clearSession(): Promise<{ cleared: boolean; session_id: string }> {
    return this.request("/control/clear", { method: "POST" });
  }

  setWireGuard(enabled: boolean, port?: number): Promise<{ enabled: boolean; port: number }> {
    return this.request("/control/wireguard", {
      method: "POST",
      body: JSON.stringify({
        enabled,
        ...(port !== undefined ? { port } : {}),
      }),
    });
  }

  getWireGuardConfig(endpointIp: string): Promise<WireGuardClientConfig> {
    const qs = new URLSearchParams({ endpoint_ip: endpointIp });
    return this.request<WireGuardClientConfig>(`/wireguard/config?${qs.toString()}`);
  }

  setCertPortal(enabled: boolean): Promise<{ enabled: boolean; port: number }> {
    return this.request("/control/cert-portal", {
      method: "POST",
      body: JSON.stringify({ enabled }),
    });
  }

  getAndroidCertHash(): Promise<{ hash: string; filename: string; pem_path: string }> {
    return this.request("/cert/android-hash");
  }

  getSslRules(): Promise<SslRulesConfig> {
    return this.request<SslRulesConfig>("/ssl-rules");
  }

  updateSslRules(config: SslRulesConfig): Promise<SslRulesConfig> {
    return this.request<SslRulesConfig>("/ssl-rules", {
      method: "PUT",
      body: JSON.stringify(config),
    });
  }

  toggleSslDomain(opts: {
    host: string;
    enable: boolean;
    wildcard?: boolean;
    port?: number;
  }): Promise<SslRulesConfig> {
    return this.request<SslRulesConfig>("/ssl-rules/toggle-domain", {
      method: "POST",
      body: JSON.stringify({
        host: opts.host,
        enable: opts.enable,
        wildcard: Boolean(opts.wildcard),
        ...(opts.port !== undefined ? { port: opts.port } : {}),
      }),
    });
  }

  clearEphemeralSslRules(): Promise<{ cleared: number; ssl_rules: SslRulesConfig }> {
    return this.request<{ cleared: number; ssl_rules: SslRulesConfig }>("/ssl-rules/ephemeral", {
      method: "DELETE",
    });
  }

  listFlows(params: FlowsQueryParams = {}): Promise<FlowsPageResponse> {
    const qs = new URLSearchParams();
    if (params.sessionId) qs.set("session_id", params.sessionId);
    if (params.cursorSeq != null) qs.set("cursor_seq", String(params.cursorSeq));
    if (params.limit != null) qs.set("limit", String(params.limit));
    if (params.q?.trim()) qs.set("q", params.q.trim());
    if (params.host) qs.set("host", params.host);
    if (params.clientIp) qs.set("client_ip", params.clientIp);
    if (params.protocol && params.protocol !== "all") qs.set("protocol", params.protocol);
    if (params.statusGroup && params.statusGroup !== "all") {
      qs.set("status_group", params.statusGroup);
    }
    if (params.method) qs.set("method", params.method);
    if (params.exclude?.length) {
      for (const pat of params.exclude) {
        if (pat.trim()) qs.append("exclude", pat.trim());
      }
    }
    if (params.focus?.length) {
      for (const pat of params.focus) {
        if (pat.trim()) qs.append("focus", pat.trim());
      }
    }
    const queryStr = qs.toString();
    if (queryStr.length > MAX_GET_QUERY_STRING_LEN) {
      return this.request<FlowsPageResponse>("/flows/query", {
        method: "POST",
        signal: params.signal,
        body: JSON.stringify({
          ...(params.sessionId ? { session_id: params.sessionId } : {}),
          ...(params.cursorSeq != null ? { cursor_seq: params.cursorSeq } : {}),
          ...(params.limit != null ? { limit: params.limit } : {}),
          ...(params.q?.trim() ? { q: params.q.trim() } : {}),
          ...(params.host ? { host: params.host } : {}),
          ...(params.clientIp ? { client_ip: params.clientIp } : {}),
          ...(params.protocol && params.protocol !== "all" ? { protocol: params.protocol } : {}),
          ...(params.statusGroup && params.statusGroup !== "all"
            ? { status_group: params.statusGroup }
            : {}),
          ...(params.method ? { method: params.method } : {}),
          ...(params.exclude?.length ? { exclude: params.exclude.map((p) => p.trim()).filter(Boolean) } : {}),
          ...(params.focus?.length ? { focus: params.focus.map((p) => p.trim()).filter(Boolean) } : {}),
        }),
      });
    }
    const suffix = queryStr ? `?${queryStr}` : "";
    return this.request<FlowsPageResponse>(`/flows${suffix}`, { signal: params.signal });
  }

  getFacets(sessionId?: string | null): Promise<FlowFacets> {
    const suffix = sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : "";
    return this.request<FlowFacets>(`/flows/facets${suffix}`);
  }

  // --- P1: Sessions, HAR 1.2 & Storage Quotas ---

  listSessions(): Promise<SessionsListResponse> {
    return this.request<SessionsListResponse>("/sessions");
  }

  createSession(name?: string): Promise<{ session: SessionSummary; active_session_id: string }> {
    return this.request("/sessions", {
      method: "POST",
      body: JSON.stringify(name ? { name } : {}),
    });
  }

  updateSession(
    sessionId: string,
    payload: { name?: string; pinned?: boolean },
  ): Promise<{ session: SessionSummary }> {
    return this.request(`/sessions/${encodeURIComponent(sessionId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  }

  deleteSession(sessionId: string): Promise<{ deleted: boolean; session_id: string }> {
    return this.request(`/sessions/${encodeURIComponent(sessionId)}`, {
      method: "DELETE",
    });
  }

  async exportHar(
    sessionId: string,
    opts?: {
      flowIds?: string[];
      q?: string;
      host?: string | null;
      clientIp?: string | null;
      protocol?: string | null;
      statusGroup?: string | null;
      exclude?: readonly string[];
      focus?: readonly string[];
      sanitize?: boolean;
    },
  ): Promise<{ content: string; entriesCount: number; filename: string }> {
    if (opts?.flowIds !== undefined && opts.flowIds.length === 0) {
      throw new EngineApiError(400, "flowIds must contain at least one flow id");
    }
    const qs = new URLSearchParams();
    if (opts?.flowIds && opts.flowIds.length > 0) qs.set("flow_ids", opts.flowIds.join(","));
    if (opts?.q?.trim()) qs.set("q", opts.q.trim());
    if (opts?.host) qs.set("host", opts.host);
    if (opts?.clientIp) qs.set("client_ip", opts.clientIp);
    if (opts?.protocol && opts.protocol !== "all") qs.set("protocol", opts.protocol);
    if (opts?.statusGroup && opts.statusGroup !== "all") qs.set("status_group", opts.statusGroup);
    if (opts?.exclude?.length) {
      for (const pat of opts.exclude) {
        if (pat.trim()) qs.append("exclude", pat.trim());
      }
    }
    if (opts?.focus?.length) {
      for (const pat of opts.focus) {
        if (pat.trim()) qs.append("focus", pat.trim());
      }
    }
    if (opts?.sanitize) qs.set("sanitize", "1");
    const queryStr = qs.toString();
    const usePostBody =
      Boolean(opts?.flowIds && opts.flowIds.length > 50) || queryStr.length > MAX_GET_QUERY_STRING_LEN;
    let resp: Response;
    if (usePostBody) {
      resp = await fetch(
        `${this.baseUrl}/sessions/${encodeURIComponent(sessionId)}/export/har`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${this.token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            ...(opts?.flowIds?.length ? { flow_ids: opts.flowIds } : {}),
            ...(opts?.q?.trim() ? { q: opts.q.trim() } : {}),
            ...(opts?.host ? { host: opts.host } : {}),
            ...(opts?.clientIp ? { client_ip: opts.clientIp } : {}),
            ...(opts?.protocol && opts.protocol !== "all" ? { protocol: opts.protocol } : {}),
            ...(opts?.statusGroup && opts.statusGroup !== "all"
              ? { status_group: opts.statusGroup }
              : {}),
            ...(opts?.exclude?.length
              ? { exclude: opts.exclude.map((p) => p.trim()).filter(Boolean) }
              : {}),
            ...(opts?.focus?.length
              ? { focus: opts.focus.map((p) => p.trim()).filter(Boolean) }
              : {}),
            sanitize: Boolean(opts?.sanitize),
          }),
        },
      );
    } else {
      const suffix = queryStr ? `?${queryStr}` : "";
      resp = await fetch(
        `${this.baseUrl}/sessions/${encodeURIComponent(sessionId)}/export/har${suffix}`,
        {
          headers: { Authorization: `Bearer ${this.token}` },
        },
      );
    }
    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      throw new Error(`Engine API ${resp.status}: ${text || resp.statusText}`);
    }
    const content = await resp.text();
    const entriesCount = Number(resp.headers.get("X-Glass-Har-Entries") || "0");
    const disp = resp.headers.get("Content-Disposition") || "";
    const match = /filename="([^"]+)"/.exec(disp);
    const filename = match ? match[1] : `glassproxy-${sessionId.slice(0, 12)}.har`;
    return { content, entriesCount, filename };
  }

  async importHar(file: Blob, filename?: string): Promise<HarImportResult> {
    const qs = filename ? `?filename=${encodeURIComponent(filename)}` : "";
    const resp = await fetch(`${this.baseUrl}/sessions/import/har${qs}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.token}`,
        "Content-Type": "application/json",
      },
      body: file,
    });
    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      throw new Error(`Engine API ${resp.status}: ${text || resp.statusText}`);
    }
    return (await resp.json()) as HarImportResult;
  }

  pruneStorage(): Promise<StoragePruneResult> {
    return this.request<StoragePruneResult>("/storage/prune", { method: "POST" });
  }

  updateStorageQuotas(payload: {
    max_sessions?: number;
    max_storage_mb?: number;
  }): Promise<StoragePruneResult> {
    return this.request<StoragePruneResult>("/storage/quotas", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
  }

  getFlowDetail(flowId: string): Promise<FlowDetail> {
    return this.request<FlowDetail>(`/flows/${encodeURIComponent(flowId)}`);
  }

  getFlowBody(
    flowId: string,
    side: "request" | "response",
    opts?: { view?: "text" | "raw" | "hex"; offset?: number; limit?: number },
  ): Promise<FlowBodyPayload> {
    const qs = new URLSearchParams();
    if (opts?.view) qs.set("view", opts.view);
    if (opts?.offset != null) qs.set("offset", String(opts.offset));
    if (opts?.limit != null) qs.set("limit", String(opts.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return this.request<FlowBodyPayload>(
      `/flows/${encodeURIComponent(flowId)}/body/${side}${suffix}`,
    );
  }

  getFlowAttachments(
    flowId: string,
    side: "request" | "response",
    signal?: AbortSignal,
  ): Promise<FlowAttachmentsAnalysis> {
    return this.request<FlowAttachmentsAnalysis>(
      `/flows/${encodeURIComponent(flowId)}/attachments/${side}`,
      signal ? { signal } : undefined,
    );
  }

  async fetchFlowAttachmentBlob(
    flowId: string,
    side: "request" | "response",
    attachmentId: string,
    signal?: AbortSignal,
  ): Promise<{ blob: Blob; contentType: string }> {
    const resp = await fetch(
      `${this.baseUrl}/flows/${encodeURIComponent(flowId)}/attachments/${side}/${encodeURIComponent(attachmentId)}`,
      {
        headers: { Authorization: `Bearer ${this.token}` },
        signal,
      },
    );
    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      throw new Error(`Engine API ${resp.status}: ${text || resp.statusText}`);
    }
    const blob = await resp.blob();
    const contentType = resp.headers.get("Content-Type") || blob.type || "application/octet-stream";
    return { blob, contentType };
  }

  async getFlowEvents(
    flowId: string,
    opts?: { afterSeq?: number; limit?: number },
  ): Promise<FlowEvent[]> {
    const qs = new URLSearchParams();
    if (opts?.afterSeq != null) qs.set("after_seq", String(opts.afterSeq));
    if (opts?.limit != null) qs.set("limit", String(opts.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    const res = await this.request<{ flow_id: string; events: FlowEvent[] }>(
      `/flows/${encodeURIComponent(flowId)}/events${suffix}`,
    );
    return res.events;
  }

  getEventPayload(
    eventId: number,
    opts?: {
      offset?: number;
      limit?: number;
      decode?: EventDecodeMode;
      view?: EventPayloadView;
      messageType?: string | null;
      forceBlind?: boolean;
      signal?: AbortSignal;
    },
  ): Promise<{
    id: number;
    flow_id: string;
    seq: number;
    offset: number;
    returned_bytes: number;
    total_bytes: number;
    raw_size_bytes?: number;
    has_more: boolean;
    is_binary: boolean;
    detected_encoding?: "gzip" | "zlib" | null;
    applied_decode?: EventDecodeMode;
    decode_ok?: boolean;
    decode_error?: string | null;
    view?: "text" | "hex" | "protobuf";
    content: string;
    protobuf?: ProtobufDecodeResult | null;
  }> {
    const qs = new URLSearchParams();
    if (opts?.offset != null) qs.set("offset", String(opts.offset));
    if (opts?.limit != null) qs.set("limit", String(opts.limit));
    if (opts?.decode) qs.set("decode", opts.decode);
    if (opts?.view) qs.set("view", opts.view);
    if (opts?.messageType) qs.set("message_type", opts.messageType);
    if (opts?.forceBlind) qs.set("force_blind", "1");
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return this.request(`/events/${eventId}/payload${suffix}`, opts?.signal ? { signal: opts.signal } : undefined);
  }

  async exportCurl(flowId: string): Promise<string> {
    const res = await this.request<{ flow_id: string; curl: string }>(
      `/flows/${encodeURIComponent(flowId)}/export/curl`,
    );
    return res.curl;
  }

  async exportCode(flowId: string, lang: CodeExportLang): Promise<string> {
    const qs = new URLSearchParams({ lang });
    const res = await this.request<{ flow_id: string; lang: string; code: string }>(
      `/flows/${encodeURIComponent(flowId)}/export/code?${qs.toString()}`,
    );
    return res.code;
  }

  // --- Phase 3: Map Local / Map Remote ---

  getRewriteRules(): Promise<RewriteRulesConfig> {
    return this.request<RewriteRulesConfig>("/rewrite-rules");
  }

  updateRewriteRules(config: RewriteRulesConfig): Promise<RewriteRulesConfig> {
    return this.request<RewriteRulesConfig>("/rewrite-rules", {
      method: "PUT",
      body: JSON.stringify(config),
    });
  }

  updateNoCaching(
    config: Partial<NoCachingConfig> & { enabled: boolean },
  ): Promise<RewriteRulesConfig> {
    return this.request<RewriteRulesConfig>("/rewrite-rules/no-caching", {
      method: "PUT",
      body: JSON.stringify(config),
    });
  }

  deleteEphemeralRewriteRule(
    ruleId: string,
  ): Promise<{ deleted: boolean; rule_id: string; rewrite_rules: RewriteRulesConfig }> {
    return this.request(`/rewrite-rules/ephemeral/${encodeURIComponent(ruleId)}`, {
      method: "DELETE",
    });
  }

  clearEphemeralRewriteRules(): Promise<{ cleared: number; rewrite_rules: RewriteRulesConfig }> {
    return this.request("/rewrite-rules/ephemeral", {
      method: "DELETE",
    });
  }

  // --- Phase 3: Breakpoints ---

  getBreakpoints(): Promise<BreakpointsConfig & { paused: PausedBreakpointSummary[] }> {
    return this.request<BreakpointsConfig & { paused: PausedBreakpointSummary[] }>("/breakpoints");
  }

  updateBreakpoints(config: {
    enabled: boolean;
    rules: BreakpointsConfig["rules"];
  }): Promise<BreakpointsConfig> {
    return this.request<BreakpointsConfig>("/breakpoints", {
      method: "PUT",
      body: JSON.stringify(config),
    });
  }

  getPausedBreakpoint(flowId: string): Promise<PausedBreakpointDetail> {
    return this.request<PausedBreakpointDetail>(
      `/breakpoints/paused/${encodeURIComponent(flowId)}`,
    );
  }

  resolvePausedBreakpoint(
    flowId: string,
    payload: {
      action: "resume" | "abort";
      modifications?: BreakpointModifications | null;
      pause_id?: string | null;
    },
  ): Promise<{ resolved: boolean; item: PausedBreakpointSummary }> {
    return this.request(`/breakpoints/paused/${encodeURIComponent(flowId)}/resolve`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  resumeAllBreakpoints(
    action: "resume" | "abort" = "resume",
  ): Promise<{ resumed_count: number; resumed_pause_ids?: string[] }> {
    return this.request("/breakpoints/resume-all", {
      method: "POST",
      body: JSON.stringify({ action }),
    });
  }

  // --- Phase 3: Compose / Repeat ---

  composeRequest(payload: ComposeRequestPayload): Promise<ComposeResponseResult> {
    return this.request<ComposeResponseResult>("/compose", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  repeatFlow(flowId: string): Promise<ComposeResponseResult> {
    return this.request<ComposeResponseResult>(
      `/flows/${encodeURIComponent(flowId)}/repeat`,
      { method: "POST" },
    );
  }

  sendWsMessage(
    flowId: string,
    payload: {
      direction: "to_server" | "to_client";
      opcode: "text" | "binary";
      text?: string;
      base64?: string;
    },
  ): Promise<{ sent: boolean; flow_id: string; direction: string; opcode: string; size_bytes: number }> {
    return this.request(`/flows/${encodeURIComponent(flowId)}/ws/send`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  // --- Phase 3: Protobuf / gRPC ---

  decodeProtobuf(
    flowId: string,
    side: "request" | "response",
    opts?: { messageType?: string | null; forceBlind?: boolean },
  ): Promise<ProtobufDecodeResult> {
    const qs = new URLSearchParams();
    if (opts?.messageType) qs.set("message_type", opts.messageType);
    if (opts?.forceBlind) qs.set("force_blind", "1");
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return this.request<ProtobufDecodeResult>(
      `/flows/${encodeURIComponent(flowId)}/decode/protobuf/${side}${suffix}`,
    );
  }

  getProtoSchemas(): Promise<ProtoSchemasConfig> {
    return this.request<ProtoSchemasConfig>("/proto-schemas");
  }

  addProtoSchema(payload: {
    name: string;
    filename?: string;
    content: string;
  }): Promise<ProtoSchemasConfig> {
    return this.request<ProtoSchemasConfig>("/proto-schemas", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  deleteProtoSchema(schemaId: string): Promise<ProtoSchemasConfig> {
    return this.request<ProtoSchemasConfig>(
      `/proto-schemas/${encodeURIComponent(schemaId)}`,
      { method: "DELETE" },
    );
  }

  updateProtoMappings(mappings: ProtoMappingRule[]): Promise<ProtoSchemasConfig> {
    return this.request<ProtoSchemasConfig>("/proto-schemas/mappings", {
      method: "PUT",
      body: JSON.stringify({ mappings }),
    });
  }

  // --- Phase 3: Custom Decrypt Hooks ---

  getDecryptHooks(): Promise<DecryptHooksConfig> {
    return this.request<DecryptHooksConfig>("/hooks");
  }

  updateDecryptHooks(config: {
    enabled: boolean;
    hooks: DecryptHooksConfig["hooks"];
  }): Promise<DecryptHooksConfig> {
    return this.request<DecryptHooksConfig>("/hooks", {
      method: "PUT",
      body: JSON.stringify(config),
    });
  }

  runDecryptHook(
    flowId: string,
    side: "request" | "response",
    hookId?: string | null,
  ): Promise<DecryptHookRunResult> {
    return this.request<DecryptHookRunResult>(
      `/flows/${encodeURIComponent(flowId)}/decode/hook/${side}`,
      {
        method: "POST",
        body: JSON.stringify(hookId ? { hook_id: hookId } : {}),
      },
    );
  }

  testDecryptHook(payload: DecryptHookTestPayload): Promise<DecryptHookRunResult> {
    return this.request<DecryptHookRunResult>("/hooks/test", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  // --- Phase 4: Host / DNS Mapping & Network Throttling / Chaos ---

  getHostMapping(): Promise<HostMappingConfig> {
    return this.request<HostMappingConfig>("/host-mapping");
  }

  updateHostMapping(config: HostMappingConfig): Promise<HostMappingConfig> {
    return this.request<HostMappingConfig>("/host-mapping", {
      method: "PUT",
      body: JSON.stringify(config),
    });
  }

  importHostsText(
    text: string,
    replace = false,
  ): Promise<HostMappingConfig & { imported_count: number }> {
    return this.request("/host-mapping/import-hosts", {
      method: "POST",
      body: JSON.stringify({ text, replace }),
    });
  }

  getNetworkProfile(): Promise<NetworkProfileConfig> {
    return this.request<NetworkProfileConfig>("/network-profile");
  }

  updateNetworkProfile(config: Partial<NetworkProfileConfig>): Promise<NetworkProfileConfig> {
    return this.request<NetworkProfileConfig>("/network-profile", {
      method: "PUT",
      body: JSON.stringify(config),
    });
  }

  exportRulesBundle(opts?: {
    sections?: string[];
    includeHooks?: boolean;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>("/rules-bundle/export", {
      method: "POST",
      body: JSON.stringify({
        ...(opts?.sections ? { sections: opts.sections } : {}),
        include_hooks: Boolean(opts?.includeHooks),
      }),
    });
  }

  importRulesBundle(payload: {
    bundle: Record<string, unknown>;
    mode: "merge" | "replace";
    allowHooks?: boolean;
  }): Promise<{ imported_sections: string[]; skipped_hooks: boolean }> {
    return this.request("/rules-bundle/import", {
      method: "POST",
      body: JSON.stringify({
        bundle: payload.bundle,
        mode: payload.mode,
        allow_hooks: Boolean(payload.allowHooks),
      }),
    });
  }

  getAgentActivity(limit = 100): Promise<{ items: AgentActivityEntry[] }> {
    return this.request<{ items: AgentActivityEntry[] }>(`/agent/activity?limit=${limit}`);
  }

  clearAgentActivity(): Promise<{ cleared: number }> {
    return this.request<{ cleared: number }>("/agent/activity", { method: "DELETE" });
  }

  getFlowDebugContext(flowId: string, maxBytes = 8192): Promise<FlowDebugContextResult> {
    return this.request<FlowDebugContextResult>(
      `/flows/${encodeURIComponent(flowId)}/debug-context?max_bytes=${maxBytes}`,
    );
  }
}
