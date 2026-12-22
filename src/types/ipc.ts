import type { FlowEvent, FlowSummary } from "./flow";

export interface PlatformInfo {
  os: "macos" | "windows" | "linux";
  overlayTitlebar: boolean;
}

export interface AppVersionInfo {
  version: string;
  platform: "macos" | "windows" | "linux";
  arch: string;
  updaterConfigured: boolean;
  releasesUrl: string;
}

export interface UpdateCheckResult {
  currentVersion: string;
  available: boolean;
  configured: boolean;
  version: string | null;
  date: string | null;
  body: string | null;
  releaseUrl: string;
}

export type UpdaterPhase = "downloading" | "verifying" | "installing" | "restarting";

export interface UpdaterProgressEvent {
  phase: UpdaterPhase;
  downloadedBytes: number;
  totalBytes: number | null;
}

export interface EngineConnectionInfo {
  status: string;
  controlBaseUrl: string;
  wsUrl: string;
  sessionToken: string;
  proxyHost: string;
  proxyPort: number;
  listenLan: boolean;
  upstreamProxy: string | null;
  hasUpstreamAuth: boolean;
  sessionId: string;
  mitmproxyVersion: string;
  enginePid: number;
  generation?: number;
}

export interface ProxyConflictDiagnostic {
  effectiveGlobally: boolean;
  conflictKind: "tun_primary_interface" | "overridden_by_other_proxy" | "inactive" | null;
  primaryInterface: string | null;
  effectiveProxy: string | null;
  summary: string | null;
  suggestion: string | null;
}

export interface SystemProxyStatus {
  enabled: boolean;
  host: string;
  port: number;
  recoveredOnBoot: boolean;
  recoveryMessage: string | null;
  platform: string;
  activeServices: string[];
  diagnostic: ProxyConflictDiagnostic | null;
}

export interface UpstreamTestResult {
  reachable: boolean;
  normalizedUrl: string;
  latencyMs: number | null;
  message: string;
}

export interface EngineCrashInfo {
  pid: number;
  generation?: number;
  proxyRestored: boolean;
  message: string;
}

export interface CaCertStatus {
  exists: boolean;
  trusted: boolean;
  certPath: string;
  fingerprintSha256: string | null;
  platform: string;
}

export interface ExportCaBundleResult {
  savedPath: string;
  filename: string;
  sizeBytes: number;
  restrictedPermissions: boolean;
}

export interface ImportCaBundleResult {
  imported: boolean;
  fingerprint_sha256: string;
  subject: string;
  issuer: string;
  not_before: string;
  not_after: string;
}

export interface LanInterface {
  name: string;
  ip: string;
  isPrimary: boolean;
}

export interface EngineHealth {
  status: string;
  protocol_version: number;
  mitmproxy_version: string;
  session_id: string;
  recording: boolean;
  proxy_host: string;
  proxy_port: number;
  upstream_proxy: string | null;
  local_capture: boolean;
  local_capture_filter: string;
  wireguard_enabled: boolean;
  wireguard_port: number;
  wireguard_restore_state?: "idle" | "restoring" | "ok" | "failed";
  cert_portal_port: number;
  flow_count: number;
}

export interface WireGuardClientConfig {
  enabled: boolean;
  endpoint: string;
  port: number;
  server_public_key: string;
  client_public_key: string;
  client_config: string;
}

export interface IosSimulatorDevice {
  udid: string;
  name: string;
  runtime: string;
  state: string;
  isBooted: boolean;
}

export interface IosSimulatorList {
  supported: boolean;
  available: boolean;
  devices: IosSimulatorDevice[];
  error: string | null;
}

export interface AdbDevice {
  serial: string;
  state: string;
  model: string | null;
  device: string | null;
  currentProxy: string | null;
  proxyUnknown?: boolean;
  /** Frontend-only hint carrying the last verified proxy when the latest probe returned `proxyUnknown`. */
  lastKnownProxy?: string | null;
  reversePorts: number[];
  ownedReversePorts?: number[];
  reverseUnknown?: boolean;
  externalReversePorts?: number[];
  managedByGlass?: boolean;
  proxyManagedByGlass?: boolean;
  autoReverseError?: string | null;
}

export type AdbProxyActionOutcome =
  | { kind: "restored"; proxy: string }
  | { kind: "cleared" }
  | { kind: "unverified" };

export interface AdbDeviceList {
  available: boolean;
  adbPath: string | null;
  devices: AdbDevice[];
  error: string | null;
  probeSkipped?: boolean;
  availabilityUnverified?: boolean;
  proxyOutcome?: AdbProxyActionOutcome;
}

export interface AndroidCertExportResult {
  hash: string;
  filename: string;
  exportedPath: string;
}

export interface AdbCertPushResult {
  remotePath: string;
  settingsOpened: boolean;
}

export interface ExportWireGuardKeysResult {
  savedPath: string;
  filename: string;
  sizeBytes: number;
  restrictedPermissions: boolean;
}

export interface ImportWireGuardKeysResult {
  imported: boolean;
  server_public_key: string;
  client_public_key: string;
  enabled: boolean;
  port: number;
}

export interface SetWireGuardResult {
  enabled: boolean;
  port: number;
  settings: AppSettings;
  preferenceError: string | null;
}

export interface SavedAttachmentResult {
  savedPath: string;
  filename: string;
  sizeBytes: number;
}

export interface SslRule {
  pattern: string;
  enabled: boolean;
}

export interface EphemeralSslRule {
  pattern: string;
  enabled: boolean;
  ephemeral: boolean;
  source?: string;
  created_at_ms?: number | null;
}

export interface SslRulesConfig {
  mode: "allowlist" | "all";
  include_rules: SslRule[];
  exclude_rules: SslRule[];
  ephemeral_rules?: EphemeralSslRule[];
}

// --- Phase 3: Map Local / Map Remote ---

export interface MapLocalRule {
  id: string;
  name: string;
  url_pattern: string;
  enabled: boolean;
  is_regex: boolean;
  methods: string[];
  status_code: number;
  content_type: string;
  headers: [string, string][];
  source_type: "inline" | "file";
  body_text: string;
  file_path: string;
  ephemeral?: boolean;
  source?: string;
  created_at_ms?: number | null;
  expires_at_ms?: number | null;
}

export interface MapRemoteRule {
  id: string;
  name: string;
  url_pattern: string;
  target_url: string;
  enabled: boolean;
  is_regex: boolean;
  methods: string[];
  preserve_path: boolean;
  preserve_host_header: boolean;
  ephemeral?: boolean;
  source?: string;
  created_at_ms?: number | null;
  expires_at_ms?: number | null;
}

export type ModifyScope = "request" | "response";

export type ModifyActionType =
  | "header_set"
  | "header_remove"
  | "query_set"
  | "query_remove"
  | "status_set"
  | "body_replace";

export interface ModifyAction {
  scope: ModifyScope;
  type: ModifyActionType;
  name: string;
  value: string;
  status_code: number;
  match: string;
  replace: string;
  is_regex: boolean;
  replace_all: boolean;
}

export interface ModifyRule {
  id: string;
  name: string;
  url_pattern: string;
  enabled: boolean;
  is_regex: boolean;
  methods: string[];
  actions: ModifyAction[];
}

export interface NoCachingConfig {
  enabled: boolean;
  scope: "all" | "patterns";
  patterns: string[];
}

export interface RewriteRulesConfig {
  map_local_enabled: boolean;
  map_remote_enabled: boolean;
  modify_enabled?: boolean;
  map_local_rules: MapLocalRule[];
  map_remote_rules: MapRemoteRule[];
  modify_rules?: ModifyRule[];
  no_caching?: NoCachingConfig;
  ephemeral_count?: number;
}

// --- Phase 3: Breakpoints ---

export interface BreakpointRule {
  id: string;
  name: string;
  url_pattern: string;
  enabled: boolean;
  is_regex: boolean;
  methods: string[];
  break_request: boolean;
  break_response: boolean;
}

export interface BreakpointsConfig {
  enabled: boolean;
  rules: BreakpointRule[];
  paused_count?: number;
}

export interface PausedBreakpointSummary {
  pause_id?: string;
  flow_id: string;
  seq_id: number;
  phase: "request" | "response";
  rule_id: string;
  rule_name: string;
  created_at_ms: number;
  method: string;
  url: string;
  host: string;
  path: string;
  status_code: number | null;
}

export interface PausedBreakpointDetail extends PausedBreakpointSummary {
  reason: string | null;
  headers: [string, string][];
  body_text: string;
  body_is_binary: boolean;
  body_is_truncated?: boolean;
  body_base64: string | null;
  content_type: string | null;
}

export interface BreakpointModifications {
  method?: string;
  url?: string;
  status_code?: number;
  reason?: string;
  headers?: [string, string][];
  body_text?: string;
  body_base64?: string;
}

// --- Phase 3: Compose / Replay ---

export interface ComposeRequestPayload {
  method: string;
  url: string;
  headers: [string, string][];
  body_text?: string;
  body_base64?: string;
  follow_redirects?: boolean;
  insecure_ssl?: boolean;
  timeout_s?: number;
}

export interface ComposeResponseResult {
  flow_id: string;
  seq_id: number;
  status_code: number | null;
  reason: string | null;
  duration_ms: number;
  res_headers: [string, string][];
  res_content_type: string | null;
  res_size_bytes: number;
  is_binary: boolean;
  body_text: string;
  error: string | null;
}

// --- Phase 3: Protobuf / gRPC ---

export interface ProtoRpcInfo {
  service: string;
  method: string;
  grpc_path: string;
  request_type: string;
  response_type: string;
}

export interface ProtoSchemaEntry {
  id: string;
  name: string;
  filename: string;
  content: string;
  package: string;
  messages: string[];
  enums: string[];
  rpcs: ProtoRpcInfo[];
}

export interface ProtoMappingRule {
  id: string;
  url_pattern: string;
  request_message: string;
  response_message: string;
  enabled: boolean;
  is_regex: boolean;
}

export interface ProtoSchemasConfig {
  schemas: ProtoSchemaEntry[];
  mappings: ProtoMappingRule[];
  all_messages: string[];
}

export interface ProtobufDecodeResult {
  ok: boolean;
  is_grpc: boolean;
  frame_count: number;
  schema_applied: boolean;
  message_type: string | null;
  trailers: Record<string, string>;
  warnings: string[];
  decoded: unknown;
  formatted_json: string;
  error: string | null;
}

// --- Phase 3: Custom Decrypt Hooks ---

export interface DecryptHook {
  id: string;
  name: string;
  url_pattern: string;
  code: string;
  enabled: boolean;
  is_regex: boolean;
  side: "both" | "request" | "response";
  timeout_ms: number;
}

export interface DecryptHookTemplate {
  id: string;
  name: string;
  description: string;
  code: string;
}

export interface DecryptHooksConfig {
  enabled: boolean;
  hooks: DecryptHook[];
  templates: DecryptHookTemplate[];
}

export interface DecryptHookRunResult {
  ok: boolean;
  matched: boolean;
  hook_id?: string | null;
  hook_name?: string | null;
  format: "json" | "text" | "hex";
  output: string;
  logs: string;
  error: string | null;
  duration_ms: number;
}

export interface DecryptHookTestPayload {
  code: string;
  timeout_ms?: number;
  flow_id?: string | null;
  side?: "request" | "response";
  sample_body_text?: string;
  sample_url?: string;
  sample_method?: string;
}

// --- P1: Sessions, HAR 1.2 & Storage Quotas ---

export interface SessionSummary {
  id: string;
  name: string;
  created_at_ms: number;
  closed_at_ms: number | null;
  source: "live" | "har_import" | string;
  pinned: boolean;
  is_active: boolean;
  flow_count: number;
  total_bytes: number;
}

export interface StorageStats {
  db_bytes: number;
  blob_bytes: number;
  total_bytes: number;
  session_count: number;
  flow_count: number;
  max_sessions: number;
  max_storage_mb: number;
}

export interface SessionsListResponse {
  active_session_id: string;
  sessions: SessionSummary[];
  storage: StorageStats;
}

export interface HarImportResult {
  session: SessionSummary;
  imported_count: number;
}

export interface StoragePruneResult {
  pruned_sessions: number;
  freed_bytes_estimate: number;
  storage: StorageStats;
}

export type AgentAccessMode = "off" | "read" | "debug";
export type LanMcpAccessMode = "read" | "debug";

export interface McpSessionInfo {
  sessionId: string;
  peerIp: string;
  clientName: string | null;
  clientVersion: string | null;
  protocolVersion: string;
  connectedAtMs: number;
  lastSeenAtMs: number;
  requestCount: number;
}

export interface McpHttpStatus {
  running: boolean;
  enabled: boolean;
  bindHost: string;
  port: number;
  requestedPort: number;
  portFallback: boolean;
  accessMode: LanMcpAccessMode;
  effectiveAccessMode: AgentAccessMode;
  allowUnredacted: boolean;
  localHostname: string | null;
  activeSessions: McpSessionInfo[];
  lastError: string | null;
}

export interface McpLanTokenView {
  token: string;
  createdAtMs: number;
  rotatedAtMs: number;
}

export interface McpSecurityEvent {
  tsMs: number;
  kind: string;
  peerIp: string;
  status: number;
  detail: string;
}

export interface UpdateMcpLanConfigArgs {
  enabled?: boolean;
  port?: number;
  accessMode?: LanMcpAccessMode;
  allowUnredacted?: boolean;
}

export interface UpdateMcpLanConfigResponse {
  status: McpHttpStatus;
  settings: AppSettings;
}

export interface RotateMcpLanTokenResponse {
  token: string;
  rotatedAtMs: number;
  status: McpHttpStatus;
}

export interface CliInstallStatus {
  inPath: boolean;
  pathResolved: string | null;
  installedPath: string | null;
  bundledPath: string | null;
  bundledExists: boolean;
  suggestedCommand: string;
}

export interface SkillTargetStatus {
  target: string;
  path: string;
  status: "not_installed" | "up_to_date" | "outdated" | "modified" | "unmanaged";
  managed: boolean;
  installed_version: string | null;
  bundled_version: string;
  needs_update: boolean;
  auto_updatable: boolean;
}

export interface SkillStatusSummary {
  skill: string;
  bundled_version: string;
  bundled_sha256: string;
  installed_count: number;
  outdated_count: number;
  modified_count: number;
  targets: SkillTargetStatus[];
  warnings: string[];
}

export interface AgentActivityEntry {
  id: string;
  ts_ms: number;
  transport: string;
  client: string | null;
  peer: string | null;
  tool: string | null;
  operation: string;
  method: string;
  path: string;
  status: number;
  duration_ms: number;
  mutating: boolean;
}

export interface FlowDebugContextResult {
  flow_id: string;
  seq_id: number | null;
  redacted: boolean;
  markdown: string;
}

export interface AppSettings {
  proxyPort: number;
  listenLan: boolean;
  streamLargeBodies: string;
  blobThresholdBytes: number;
  maxSessions: number;
  maxStorageMb: number;
  closeToTray: boolean;
  wireguardEnabled: boolean;
  wireguardPort: number;
  adbAutoReverse: boolean;
  agentAccessMode?: AgentAccessMode;
  allowCliUnredacted?: boolean;
  mcpLanEnabled?: boolean;
  mcpLanPort?: number;
  mcpLanAccessMode?: LanMcpAccessMode;
  mcpLanAllowUnredacted?: boolean;
  dataDir: string;
}

export interface UpdateAgentAccessArgs {
  agentAccessMode?: AgentAccessMode;
  allowCliUnredacted?: boolean;
}

export interface UpdateAgentAccessResponse {
  settings: AppSettings;
  result: {
    agentAccessMode: AgentAccessMode;
    allowCliUnredacted: boolean;
    tokenRotated: boolean;
    disconnectedCliWs: number;
  };
}

export interface InstallCliResult {
  installed: boolean;
  cliPath: string;
  targetPath: string;
  message: string;
}

export interface UpdateAppSettingsArgs {
  proxyPort?: number;
  listenLan?: boolean;
  streamLargeBodies?: string;
  blobThresholdBytes?: number;
  maxSessions?: number;
  maxStorageMb?: number;
  closeToTray?: boolean;
  wireguardEnabled?: boolean;
  wireguardPort?: number;
  adbAutoReverse?: boolean;
}

export interface UpdateAppSettingsResult {
  settings: AppSettings;
  restarted: boolean;
  connection: EngineConnectionInfo | null;
}

export interface SyncTrayStateArgs {
  systemProxy: boolean;
  localCapture: boolean;
  recording: boolean;
  labels?: {
    show: string;
    systemProxy: string;
    localCapture: string;
    recording: string;
    quit: string;
  };
}

// --- Phase 4: Host Mapping & Network Throttling / Chaos ---

export interface HostMappingRule {
  id: string;
  name: string;
  source_host: string;
  source_port: number | null;
  target_host: string;
  target_port: number | null;
  enabled: boolean;
}

export interface HostMappingConfig {
  enabled: boolean;
  rules: HostMappingRule[];
}

export interface ThrottlePresetDef {
  label: string;
  latency_ms: number;
  jitter_ms: number;
  down_kbps: number;
  up_kbps: number;
  packet_loss_pct: number;
  offline: boolean;
}

export interface ChaosRule {
  id: string;
  name: string;
  url_pattern: string;
  enabled: boolean;
  is_regex: boolean;
  methods: string[];
  probability: number;
  action: "delay" | "status" | "reset" | "timeout";
  delay_ms: number;
  status_code: number;
  body_text: string;
}

export interface NetworkProfileConfig {
  throttle_enabled: boolean;
  preset: string;
  latency_ms: number;
  jitter_ms: number;
  down_kbps: number;
  up_kbps: number;
  packet_loss_pct: number;
  offline: boolean;
  chaos_enabled: boolean;
  chaos_rules: ChaosRule[];
  presets?: Record<string, ThrottlePresetDef>;
  active?: boolean;
}

export type ServerWsMessage =
  | {
      type: "auth_ok";
      session_id: string;
      recording: boolean;
      local_capture?: boolean;
      local_capture_filter?: string;
      wireguard_enabled?: boolean;
      wireguard_port?: number;
      wireguard_restore_state?: "idle" | "restoring" | "ok" | "failed";
      cert_portal_port?: number;
      ssl_rules?: SslRulesConfig;
      rewrite_rules?: RewriteRulesConfig;
      breakpoints?: BreakpointsConfig;
      paused_breakpoints?: PausedBreakpointSummary[];
      decrypt_hooks?: DecryptHooksConfig;
      host_mapping?: HostMappingConfig;
      network_profile?: NetworkProfileConfig;
    }
  | { type: "flow.batch"; upserts: FlowSummary[] }
  | { type: "flow.events"; flow_id: string; events: FlowEvent[] }
  | { type: "session.cleared"; session_id: string }
  | { type: "recording.changed"; recording: boolean }
  | { type: "local_capture.changed"; enabled: boolean; app_filter: string }
  | {
      type: "wireguard.changed";
      enabled: boolean;
      port: number;
      server_public_key?: string;
      restore_state?: "idle" | "restoring" | "ok" | "failed";
    }
  | { type: "ssl_rules.changed"; ssl_rules: SslRulesConfig }
  | { type: "rewrite_rules.changed"; rewrite_rules: RewriteRulesConfig }
  | { type: "breakpoints.changed"; breakpoints: BreakpointsConfig }
  | { type: "breakpoint.paused"; item: PausedBreakpointSummary }
  | { type: "breakpoint.resumed"; pause_id?: string; flow_id: string; phase: "request" | "response"; action: string }
  | { type: "hooks.changed"; decrypt_hooks: DecryptHooksConfig }
  | { type: "host_mapping.changed"; host_mapping: HostMappingConfig }
  | { type: "network_profile.changed"; network_profile: NetworkProfileConfig }
  | { type: "ca_cert.changed"; fingerprint_sha256: string }
  | { type: "agent.activity"; entry: AgentActivityEntry }
  | { type: "heartbeat"; ts_ms: number }
  | { type: "pong"; ts_ms: number };
