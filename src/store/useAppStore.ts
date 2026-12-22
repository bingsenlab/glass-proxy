import { listen } from "@tauri-apps/api/event";
import { create } from "zustand";
import { clearDetailCache } from "@/hooks/useFlowDetail";
import { EngineApiClient } from "@/services/engineApi";
import { EngineWsClient } from "@/services/engineWs";
import {
  adbConnectUsbProxy as ipcAdbConnectUsbProxy,
  adbDisconnectDevice as ipcAdbDisconnectDevice,
  adbInstallCaCert as ipcAdbInstallCaCert,
  adbRestoreProxy as ipcAdbRestoreProxy,
  adbSetProxy as ipcAdbSetProxy,
  adbToggleReverse as ipcAdbToggleReverse,
  disconnectMcpLanSession as ipcDisconnectMcpLanSession,
  exportCaBundle as ipcExportCaBundle,
  exportWireGuardKeys as ipcExportWireGuardKeys,
  getAppSettings,
  getCaCertStatus,
  getEngineConnection,
  getMcpLanStatus as ipcGetMcpLanStatus,
  getNetworkInterfaces,
  getSystemProxyStatus,
  importCaBundle as ipcImportCaBundle,
  importWireGuardKeys as ipcImportWireGuardKeys,
  installCaCert,
  installCliToPath as ipcInstallCliToPath,
  isTauriRuntime,
  listAdbDevices as ipcListAdbDevices,
  restartEngine,
  revealCaCert,
  rotateCliToken as ipcRotateCliToken,
  rotateMcpLanToken as ipcRotateMcpLanToken,
  setWireGuardState as ipcSetWireGuardState,
  toggleSystemProxy,
  updateAgentAccess as ipcUpdateAgentAccess,
  updateAppSettings as ipcUpdateAppSettings,
  updateMcpLanConfig as ipcUpdateMcpLanConfig,
} from "@/services/tauriBridge";
import type {
  AdbDeviceList,
  AgentAccessMode,
  AgentActivityEntry,
  AppSettings,
  BreakpointModifications,
  BreakpointsConfig,
  CaCertStatus,
  ComposeResponseResult,
  DecryptHooksConfig,
  EngineConnectionInfo,
  EngineCrashInfo,
  ExportCaBundleResult,
  ExportWireGuardKeysResult,
  HostMappingConfig,
  ImportCaBundleResult,
  ImportWireGuardKeysResult,
  LanInterface,
  McpHttpStatus,
  McpSecurityEvent,
  NetworkProfileConfig,
  NoCachingConfig,
  PausedBreakpointSummary,
  ProtoMappingRule,
  ProtoSchemasConfig,
  RewriteRulesConfig,
  SessionSummary,
  SslRulesConfig,
  StorageStats,
  SystemProxyStatus,
  UpdateAppSettingsArgs,
  UpdateMcpLanConfigArgs,
} from "@/types/ipc";
import { t as tr } from "@/i18n";
import { formatBytes, hasFreeTextQuery } from "@/utils/format";
import { useFlowStore } from "./useFlowStore";
import { useLayoutStore } from "./useLayoutStore";
import { usePreferencesStore } from "./usePreferencesStore";

export interface ToastNotice {
  id: number;
  tone: "info" | "success" | "warn" | "error";
  message: string;
}

export type ImportCaBundleActionResult =
  | { ok: true; result: ImportCaBundleResult; trusted: boolean }
  | { ok: false; code?: string; error: string };

type FacetRefresh = "now" | "live" | "recount";

interface AppStoreState {
  booting: boolean;
  bootError: string | null;
  engineCrash: EngineCrashInfo | null;
  connection: EngineConnectionInfo | null;
  api: EngineApiClient | null;
  refreshFacets: (mode?: FacetRefresh) => void;
  reconnectRevision: number;
  liveFtsTick: number;
  wsConnected: boolean;
  recording: boolean;
  localCapture: boolean;
  localCaptureFilter: string;
  wireguardEnabled: boolean;
  wireguardPort: number;
  wireguardRestoreState: "idle" | "restoring" | "ok" | "failed";
  wireguardKeysVersion: number;
  certPortalPort: number;
  sslRules: SslRulesConfig | null;
  rewriteRules: RewriteRulesConfig | null;
  breakpoints: BreakpointsConfig | null;
  pausedBreakpoints: PausedBreakpointSummary[];
  protoSchemas: ProtoSchemasConfig | null;
  decryptHooks: DecryptHooksConfig | null;
  hostMapping: HostMappingConfig | null;
  networkProfile: NetworkProfileConfig | null;
  sessions: SessionSummary[];
  storageStats: StorageStats | null;
  appSettings: AppSettings | null;
  systemProxy: SystemProxyStatus | null;
  caCert: CaCertStatus | null;
  lanInterfaces: LanInterface[];
  adbDevices: AdbDeviceList | null;
  mcpLanStatus: McpHttpStatus | null;
  agentActivity: AgentActivityEntry[];
  lastAgentActivityAtMs: number;
  busyMcpLan: boolean;
  busyProxy: boolean;
  busyLocalCapture: boolean;
  busyWireguard: boolean;
  busyWgKeyTransfer: boolean;
  busyAdbSerial: string | null;
  busyCert: boolean;
  busyCertTransfer: boolean;
  busyEngine: boolean;
  busySessions: boolean;
  toast: ToastNotice | null;

  bootstrap: () => Promise<void>;
  recoverFromCrash: () => Promise<void>;
  shutdownWs: () => void;
  toggleRecording: () => Promise<void>;
  setLocalCapture: (enabled: boolean, appFilter?: string) => Promise<boolean>;
  setWireGuard: (enabled: boolean, port?: number) => Promise<boolean>;
  disableWireGuardAutoStart: () => Promise<void>;
  exportWgKeys: () => Promise<ExportWireGuardKeysResult | null>;
  importWgKeys: () => Promise<ImportWireGuardKeysResult | null>;
  refreshAdbDevices: (options?: { passive?: boolean }) => Promise<AdbDeviceList | null>;
  setAdbAutoReverse: (enabled: boolean) => Promise<void>;
  adbToggleDeviceReverse: (serial: string, enable: boolean) => Promise<void>;
  adbSetUsbCapture: (serial: string, hasReverse: boolean) => Promise<void>;
  adbSetLanProxy: (serial: string, ip: string) => Promise<void>;
  adbRestoreProxy: (serial: string) => Promise<void>;
  adbClearProxy: (serial: string) => Promise<void>;
  adbDisconnect: (serial: string) => Promise<void>;
  adbPushCaCert: (serial: string) => Promise<void>;
  setCertPortal: (enabled: boolean, targetApi?: EngineApiClient | null) => Promise<number>;
  switchToLocalCaptureFromConflict: () => Promise<void>;
  updateSslRules: (config: SslRulesConfig) => Promise<boolean>;
  clearEphemeralSslRules: () => Promise<void>;
  toggleSslDomain: (host: string, enable: boolean, wildcard?: boolean, port?: number) => Promise<void>;
  updateRewriteRules: (config: RewriteRulesConfig) => Promise<boolean>;
  updateNoCaching: (config: Partial<NoCachingConfig> & { enabled: boolean }) => Promise<boolean>;
  deleteEphemeralRewriteRule: (ruleId: string) => Promise<void>;
  clearEphemeralRewriteRules: () => Promise<void>;
  updateBreakpoints: (config: { enabled: boolean; rules: BreakpointsConfig["rules"] }) => Promise<boolean>;
  addQuickBreakpoint: (opts: { urlPattern: string; name?: string; breakRequest?: boolean; breakResponse?: boolean }) => Promise<void>;
  resolvePausedBreakpoint: (
    flowId: string,
    action: "resume" | "abort",
    modifications?: BreakpointModifications | null,
    pauseId?: string | null,
  ) => Promise<boolean>;
  resumeAllBreakpoints: (action?: "resume" | "abort") => Promise<void>;
  repeatFlow: (flowId: string) => Promise<ComposeResponseResult | null>;
  refreshProtoSchemas: () => Promise<void>;
  addProtoSchema: (payload: { name: string; filename?: string; content: string }) => Promise<boolean>;
  deleteProtoSchema: (schemaId: string) => Promise<boolean>;
  updateProtoMappings: (mappings: ProtoMappingRule[]) => Promise<boolean>;
  updateDecryptHooks: (config: { enabled: boolean; hooks: DecryptHooksConfig["hooks"] }) => Promise<boolean>;
  updateHostMapping: (config: HostMappingConfig) => Promise<boolean>;
  importHostsText: (text: string, replace?: boolean) => Promise<number>;
  updateNetworkProfile: (config: Partial<NetworkProfileConfig>) => Promise<boolean>;
  disableNetworkCondition: () => Promise<void>;
  clearSession: () => Promise<void>;
  refreshSessions: () => Promise<void>;
  createNewSession: (name?: string) => Promise<boolean>;
  renameSession: (sessionId: string, name: string) => Promise<boolean>;
  togglePinSession: (sessionId: string, pinned: boolean) => Promise<boolean>;
  deleteSession: (sessionId: string) => Promise<boolean>;
  openSession: (sessionId: string | null) => void;
  exportHar: (opts?: {
    sessionId?: string | null;
    flowIds?: string[];
    sanitize?: boolean;
    truncatedFromTotal?: number;
  }) => Promise<boolean>;
  importHarFile: (file: File) => Promise<boolean>;
  pruneStorage: () => Promise<void>;
  updateStorageQuotas: (opts: { maxSessions?: number; maxStorageMb?: number }) => Promise<boolean>;
  refreshAppSettings: () => Promise<void>;
  saveAppSettings: (args: UpdateAppSettingsArgs) => Promise<boolean>;
  updateAgentAccess: (args: { agentAccessMode?: AgentAccessMode; allowCliUnredacted?: boolean }) => Promise<boolean>;
  rotateCliToken: () => Promise<boolean>;
  installCliToPath: () => Promise<void>;
  refreshMcpLanStatus: () => Promise<McpHttpStatus | null>;
  updateMcpLanConfig: (args: UpdateMcpLanConfigArgs) => Promise<boolean>;
  rotateMcpLanToken: () => Promise<string | null>;
  disconnectMcpLanSession: (sessionId: string) => Promise<void>;
  clearAgentActivity: () => Promise<void>;
  clearAllEphemeralRules: () => Promise<void>;
  toggleProxy: () => Promise<void>;
  installCert: () => Promise<void>;
  revealCert: () => Promise<void>;
  exportCaBundle: () => Promise<ExportCaBundleResult | null>;
  importCaBundle: () => Promise<ImportCaBundleActionResult>;
  refreshPlatformState: () => Promise<void>;
  refreshLanInterfaces: () => Promise<void>;
  refreshProxyStatus: (opts?: { notify?: boolean }) => Promise<void>;
  setListenLan: (listenLan: boolean, proxyPort?: number) => Promise<void>;
  setUpstreamProxy: (opts: {
    enabled: boolean;
    upstreamProxy?: string;
    upstreamAuth?: string;
  }) => Promise<boolean>;
  showToast: (tone: ToastNotice["tone"], message: string) => void;
  dismissToast: () => void;
}

let activeWsClient: EngineWsClient | null = null;
let liveFtsTimer: number | null = null;
let inflightBootstrap: Promise<void> | null = null;
let crashListenerRegistered = false;
let toastSeq = 1;
let caStatusSeq = 0;
let lanInterfacesSeq = 0;
let appSettingsReadSeq = 0;
let appSettingsMutationSeq = 0;
let appSettingsMutationsInFlight = 0;
let mcpLanReadSeq = 0;
let mcpLanMutationSeq = 0;
let mcpLanMutationsInFlight = 0;
let wireguardStateSeq = 0;
let rewriteRulesSeq = 0;
let adbRefreshSeq = 0;
function mergeAdbDeviceList(
  existing: AdbDeviceList | null,
  incoming: AdbDeviceList,
): AdbDeviceList | null {
  if (incoming.probeSkipped && existing !== null) {
    return null;
  }
  if (incoming.availabilityUnverified && existing !== null && existing.available === false) {
    return null;
  }
  if (existing === null) {
    return incoming;
  }
  return {
    ...incoming,
    devices: incoming.devices.map((dev) => {
      if (!dev.proxyUnknown) {
        return { ...dev, lastKnownProxy: null };
      }
      const prev = existing.devices.find(
        (p) => p.serial === dev.serial && p.state === "device",
      );
      const lastKnownProxy = prev
        ? !prev.proxyUnknown
          ? prev.currentProxy
          : (prev.lastKnownProxy ?? null)
        : null;
      return { ...dev, currentProxy: null, lastKnownProxy };
    }),
  };
}

let inflightPassiveAdbRefresh: Promise<AdbDeviceList | null> | null = null;
let inflightExplicitAdbRefresh: Promise<AdbDeviceList | null> | null = null;
let certPortalDesired = false;
let certPortalOpSeq = 0;
let certPortalQueue: Promise<void> = Promise.resolve();

function extractErrorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err && typeof err === "object") {
    const rec = err as Record<string, unknown>;
    if (typeof rec.message === "string") return rec.message;
  }
  if (err instanceof Error) return err.message;
  return tr("toast.unexpectedError");
}

function extractErrorCode(err: unknown): string | undefined {
  if (err && typeof err === "object") {
    const code = (err as Record<string, unknown>).code;
    if (typeof code === "string" && code.trim()) return code;
  }
  return undefined;
}

export const useAppStore = create<AppStoreState>((set, get) => {
  // One queue per view. A previous generation can finish, but cannot publish
  // or release the new queue, even after live → archive → live.
  let queue: {
    api: EngineApiClient;
    sessionId: string | undefined;
    revision: number;
    timer?: number;
    running: boolean;
    pending: boolean;
    recount: boolean;
  } | undefined;

  const refreshFacets = (mode: FacetRefresh = "now") => {
    const live = mode !== "now";
    const { api, connection } = get();
    const { viewingSessionId, viewRevision } = useFlowStore.getState();
    if (!api || (live && viewingSessionId !== null)) return;
    const sessionId = connection?.sessionId;
    if (queue?.api !== api || queue.sessionId !== sessionId || queue.revision !== viewRevision) {
      window.clearTimeout(queue?.timer);
      queue = { api, sessionId, revision: viewRevision, running: false, pending: false, recount: false };
    }
    const current = queue;
    current.recount ||= mode === "recount";
    const valid = () =>
      current === queue && get().api === api && get().connection?.sessionId === sessionId &&
      useFlowStore.getState().viewRevision === viewRevision;

    const run = async () => {
      current.timer = undefined;
      if (!valid()) return;
      if (current.running) {
        current.pending = true;
        return;
      }
      current.running = true;
      try {
        const facets = await api.getFacets(viewingSessionId);
        if (!valid()) return;
        useFlowStore.getState().setFacets(facets);

        // A row missing from the loaded window may already be counted. Reconcile
        // once traffic settles, without keeping an unbounded membership index.
        if (!current.recount || current.pending || current.timer !== undefined) return;
        const { filter, scopeFilter } = useFlowStore.getState();
        if (hasFreeTextQuery(filter.query)) return;
        const { host, clientIp, protocol, statusGroup, query } = filter;
        const hasScope =
          scopeFilter.excludePatterns.length > 0 || scopeFilter.focusPatterns.length > 0;
        const filtered =
          host || clientIp || protocol !== "all" || statusGroup !== "all" || query || hasScope;
        const totalMatched = filtered
          ? (
              await api.listFlows({
                host,
                clientIp,
                protocol,
                statusGroup,
                q: query,
                ...(scopeFilter.excludePatterns.length > 0
                  ? { exclude: scopeFilter.excludePatterns }
                  : {}),
                ...(scopeFilter.focusPatterns.length > 0
                  ? { focus: scopeFilter.focusPatterns }
                  : {}),
                limit: 1,
              })
            ).total_matched
          : facets.total;
        const latest = useFlowStore.getState();
        if (
          valid() &&
          latest.filter === filter &&
          latest.scopeFilter === scopeFilter &&
          !current.pending &&
          current.timer === undefined
        ) {
          current.recount = false;
          if (totalMatched >= latest.items.length) useFlowStore.setState({ totalMatched });
        }
      } catch {
        // Keep the last snapshot until the next trigger.
      } finally {
        current.running = false;
        if (valid() && current.pending) {
          current.pending = false;
          void run();
        }
      }
    };

    if (current.pending || current.timer !== undefined) return;
    if (live || current.running) current.timer = window.setTimeout(run, 350);
    else void run();
  };

  const scheduleLiveFtsSync = () => {
    if (liveFtsTimer !== null) return;
    liveFtsTimer = window.setTimeout(() => {
      liveFtsTimer = null;
      set((s) => ({ liveFtsTick: s.liveFtsTick + 1 }));
    }, 500);
  };

  const resetSessionLocalState = () => {
    clearDetailCache();
    useFlowStore.getState().clearAll();
    const layout = useLayoutStore.getState();
    layout.setDiffBaseFlowId(null);
    layout.setActivePausedFlowId(null);
    layout.setSelectedTreeNodeKey(null);
  };

  const applySessionCleared = (targetApi: EngineApiClient, newSessionId: string) => {
    if (get().api !== targetApi) return;
    // Idempotent across both WS `session.cleared` broadcast and HTTP clearSession() response
    if (get().connection?.sessionId === newSessionId) return;
    resetSessionLocalState();
    set((prev) => ({
      connection: prev.connection ? { ...prev.connection, sessionId: newSessionId } : prev.connection,
    }));
  };

  // HTTP may complete after a WS confirmation or an engine replacement.
  const finishSessionChange = (api: EngineApiClient, previous: string | undefined, next: string) => {
    const current = get().connection?.sessionId;
    if (get().api !== api || (current !== previous && current !== next)) return false;
    if (useFlowStore.getState().viewingSessionId !== null) get().openSession(null);
    applySessionCleared(api, next);
    return true;
  };

  const attachEngineConnection = async (conn: EngineConnectionInfo) => {
    if (activeWsClient) {
      activeWsClient.disconnect();
      activeWsClient = null;
    }

    const prevSessionId = get().connection?.sessionId ?? null;
    if (prevSessionId && prevSessionId !== conn.sessionId) {
      resetSessionLocalState();
    }

    const api = new EngineApiClient(conn);
    set((prev) => ({
      connection: conn,
      api,
      bootError: null,
      certPortalPort: 0,
      // Clear stale crash state from an older generation once a newer live engine attaches
      // (e.g. recovered via Settings port change, LAN toggle, or upstream switch).
      engineCrash:
        prev.engineCrash &&
        conn.generation !== undefined &&
        prev.engineCrash.generation !== undefined &&
        prev.engineCrash.generation >= conn.generation
          ? prev.engineCrash
          : null,
    }));

    const ws = new EngineWsClient(conn, {
      onConnected: ({
        sessionId,
        isReconnect,
        recording,
        localCapture,
        localCaptureFilter,
        wireguardEnabled,
        wireguardPort,
        wireguardRestoreState,
        certPortalPort,
        sslRules,
        rewriteRules,
        breakpoints,
        pausedBreakpoints,
        decryptHooks,
        hostMapping,
        networkProfile,
      }) => {
        if (activeWsClient !== ws) return;
        const curSession = get().connection?.sessionId;
        const sessionChanged = Boolean(curSession && curSession !== sessionId);
        if (sessionChanged) {
          resetSessionLocalState();
        }
        ++wireguardStateSeq;
        if (rewriteRules) {
          ++rewriteRulesSeq;
        }
        set((prev) => ({
          wsConnected: true,
          recording,
          localCapture,
          localCaptureFilter,
          wireguardEnabled,
          wireguardPort,
          wireguardRestoreState,
          connection: prev.connection ? { ...prev.connection, sessionId } : prev.connection,
          // Never let a stale auth_ok (cert_portal_port: 0) clobber an active CertPortal startup
          certPortalPort:
            certPortalPort > 0
              ? certPortalPort
              : certPortalDesired
                ? prev.certPortalPort
                : 0,
          ...(sslRules ? { sslRules } : {}),
          ...(rewriteRules ? { rewriteRules } : {}),
          ...(breakpoints ? { breakpoints } : {}),
          ...(pausedBreakpoints ? { pausedBreakpoints } : {}),
          ...(decryptHooks ? { decryptHooks } : {}),
          ...(hostMapping ? { hostMapping } : {}),
          ...(networkProfile ? { networkProfile } : {}),
          ...(isReconnect && !sessionChanged ? { reconnectRevision: prev.reconnectRevision + 1 } : {}),
        }));
        if (isReconnect) {
          refreshFacets("live");
        }
      },
      onDisconnected: () => {
        if (activeWsClient !== ws) return;
        set({ wsConnected: false });
      },
      onFlowBatch: (upserts) => {
        if (activeWsClient !== ws) return;
        const flowStore = useFlowStore.getState();
        if (flowStore.viewingSessionId !== null) return;
        const recount = flowStore.applyLiveBatch(upserts);
        refreshFacets(recount ? "recount" : "live");
        if (hasFreeTextQuery(flowStore.filter.query)) {
          scheduleLiveFtsSync();
        }
      },
      onFlowEvents: (flowId, events) => {
        if (activeWsClient !== ws) return;
        useFlowStore.getState().appendLiveEvents(flowId, events);
      },
      onSessionCleared: (newSessionId) => {
        if (activeWsClient !== ws) return;
        applySessionCleared(api, newSessionId);
      },
      onRecordingChanged: (recording) => {
        if (activeWsClient !== ws) return;
        set({ recording });
      },
      onLocalCaptureChanged: (enabled, appFilter) => {
        if (activeWsClient !== ws) return;
        set({ localCapture: enabled, localCaptureFilter: appFilter });
      },
      onWireGuardChanged: (enabled, port, serverPublicKey, restoreState) => {
        if (activeWsClient !== ws) return;
        ++wireguardStateSeq;
        set((prev) => ({
          wireguardEnabled: enabled,
          wireguardPort: port,
          wireguardRestoreState: restoreState ?? (enabled ? "ok" : prev.wireguardRestoreState),
          wireguardKeysVersion: serverPublicKey
            ? prev.wireguardKeysVersion + 1
            : prev.wireguardKeysVersion,
        }));
      },
      onSslRulesChanged: (sslRules) => {
        if (activeWsClient !== ws) return;
        set({ sslRules });
      },
      onRewriteRulesChanged: (rewriteRules) => {
        if (activeWsClient !== ws) return;
        ++rewriteRulesSeq;
        set({ rewriteRules });
      },
      onBreakpointsChanged: (breakpoints) => {
        if (activeWsClient !== ws) return;
        set({ breakpoints });
      },
      onBreakpointPaused: (item) => {
        if (activeWsClient !== ws) return;
        set((prev) => {
          const filtered = prev.pausedBreakpoints.filter((p) => p.flow_id !== item.flow_id);
          return { pausedBreakpoints: [...filtered, item] };
        });
      },
      onBreakpointResumed: (flowId, pauseId) => {
        if (activeWsClient !== ws) return;
        set((prev) => ({
          pausedBreakpoints: prev.pausedBreakpoints.filter((p) =>
            pauseId && p.pause_id ? p.pause_id !== pauseId : p.flow_id !== flowId,
          ),
        }));
      },
      onDecryptHooksChanged: (decryptHooks) => {
        if (activeWsClient !== ws) return;
        set({ decryptHooks });
      },
      onHostMappingChanged: (hostMapping) => {
        if (activeWsClient !== ws) return;
        set({ hostMapping });
      },
      onNetworkProfileChanged: (networkProfile) => {
        if (activeWsClient !== ws) return;
        set({ networkProfile });
      },
      onCaCertChanged: (fingerprintSha256) => {
        if (activeWsClient !== ws) return;
        const reqSeq = ++caStatusSeq;
        const normalizedFp = fingerprintSha256.toUpperCase();
        if (!isTauriRuntime()) {
          set((prev) => ({
            caCert: prev.caCert
              ? {
                  ...prev.caCert,
                  exists: true,
                  trusted:
                    prev.caCert.fingerprintSha256?.toUpperCase() === normalizedFp
                      ? prev.caCert.trusted
                      : false,
                  fingerprintSha256: normalizedFp,
                }
              : prev.caCert,
          }));
          return;
        }
        void getCaCertStatus()
          .then((status) => {
            if (activeWsClient !== ws || reqSeq !== caStatusSeq) return;
            if (status.fingerprintSha256?.toUpperCase() === normalizedFp) {
              set({ caCert: status });
            } else {
              set((prev) => ({
                caCert: {
                  exists: true,
                  trusted: false,
                  certPath: status.certPath || prev.caCert?.certPath || "",
                  fingerprintSha256: normalizedFp,
                  platform: status.platform || prev.caCert?.platform || "macos",
                },
              }));
            }
          })
          .catch(() => {
            if (activeWsClient !== ws || reqSeq !== caStatusSeq) return;
            set((prev) => ({
              caCert: prev.caCert
                ? {
                    ...prev.caCert,
                    exists: true,
                    trusted: false,
                    fingerprintSha256: normalizedFp,
                  }
                : null,
            }));
          });
      },
      onAgentActivity: (entry) => {
        if (activeWsClient !== ws) return;
        set((prev) => ({
          agentActivity: [entry, ...prev.agentActivity.filter((e) => e.id !== entry.id)].slice(0, 100),
          lastAgentActivityAtMs: entry.ts_ms || Date.now(),
        }));
      },
    });
    activeWsClient = ws;
    ws.connect();

    // useSearchQuerySync owns the initial list and sidebar, including reattachment.
    const initialRewriteSeq = ++rewriteRulesSeq;
    const [
      sslRules,
      rewriteRules,
      breakpointsResp,
      protoSchemas,
      decryptHooks,
      sessionsResp,
      hostMapping,
      networkProfile,
      activityResp,
    ] = await Promise.all([
      api.getSslRules(),
      api.getRewriteRules(),
      api.getBreakpoints(),
      api.getProtoSchemas(),
      api.getDecryptHooks(),
      api.listSessions(),
      api.getHostMapping(),
      api.getNetworkProfile(),
      api.getAgentActivity(100).catch(() => ({ items: [] as AgentActivityEntry[] })),
    ]);
    if (get().api !== api) return;
    set((prev) => ({
      sslRules,
      rewriteRules: initialRewriteSeq === rewriteRulesSeq ? rewriteRules : prev.rewriteRules,
      breakpoints: {
        enabled: breakpointsResp.enabled,
        rules: breakpointsResp.rules,
        paused_count: breakpointsResp.paused.length,
      },
      pausedBreakpoints: breakpointsResp.paused,
      protoSchemas,
      decryptHooks,
      hostMapping,
      networkProfile,
      sessions: sessionsResp.sessions,
      storageStats: sessionsResp.storage,
      agentActivity: activityResp.items,
    }));
  };

  return {
    booting: true,
    bootError: null,
    engineCrash: null,
    connection: null,
    api: null,
    refreshFacets,
    reconnectRevision: 0,
    liveFtsTick: 0,
    wsConnected: false,
    recording: true,
    localCapture: false,
    localCaptureFilter: "",
    wireguardEnabled: false,
    wireguardPort: 51820,
    wireguardRestoreState: "idle",
    wireguardKeysVersion: 0,
    certPortalPort: 0,
    sslRules: null,
    rewriteRules: null,
    breakpoints: null,
    pausedBreakpoints: [],
    protoSchemas: null,
    decryptHooks: null,
    hostMapping: null,
    networkProfile: null,
    sessions: [],
    storageStats: null,
    appSettings: null,
    systemProxy: null,
    caCert: null,
    lanInterfaces: [],
    adbDevices: null,
    mcpLanStatus: null,
    agentActivity: [],
    lastAgentActivityAtMs: 0,
    busyMcpLan: false,
    busyProxy: false,
    busyLocalCapture: false,
    busyWireguard: false,
    busyWgKeyTransfer: false,
    busyAdbSerial: null,
    busyCert: false,
    busyCertTransfer: false,
    busyEngine: false,
    busySessions: false,
    toast: null,

    showToast: (tone, message) => {
      const id = toastSeq++;
      set({ toast: { id, tone, message } });
      window.setTimeout(() => {
        if (get().toast?.id === id) {
          set({ toast: null });
        }
      }, 5000);
    },

    dismissToast: () => set({ toast: null }),

    shutdownWs: () => {
      if (activeWsClient) {
        activeWsClient.disconnect();
        activeWsClient = null;
      }
    },

    bootstrap: async () => {
      if (inflightBootstrap) {
        return inflightBootstrap;
      }

      const run = async () => {
        set({ booting: true, bootError: null });
        if (!isTauriRuntime()) {
          set({
            booting: false,
            bootError: tr("toast.tauriRuntimeRequired"),
          });
          return;
        }
        try {
          if (!crashListenerRegistered) {
            crashListenerRegistered = true;
            void listen<EngineCrashInfo>("engine-crashed", (event) => {
              const liveGen = get().connection?.generation;
              if (liveGen && event.payload.generation && event.payload.generation < liveGen) {
                // Ignore strictly older sidecar crash events after a newer engine generation is attached
                return;
              }
              get().shutdownWs();
              ++wireguardStateSeq;
              set({
                wsConnected: false,
                localCapture: false,
                wireguardEnabled: false,
                wireguardRestoreState: "idle",
                certPortalPort: 0,
                engineCrash: event.payload,
              });
              void get().refreshProxyStatus();
            });
            void listen<string>("tray-action", (event) => {
              const action = event.payload;
              if (action === "toggle_system_proxy") {
                void get().toggleProxy();
              } else if (action === "toggle_local_capture") {
                void get().setLocalCapture(!get().localCapture);
              } else if (action === "toggle_recording") {
                void get().toggleRecording();
              }
            });
            void listen<McpSecurityEvent>("mcp-lan-event", (event) => {
              const ev = event.payload;
              const entry: AgentActivityEntry = {
                id: `lan-${ev.tsMs}-${Math.random().toString(36).slice(2, 7)}`,
                ts_ms: ev.tsMs,
                transport: "mcp-http-lan",
                client: null,
                peer: ev.peerIp,
                tool: ev.kind,
                operation: ev.detail,
                method: "MCP",
                path: "/mcp",
                status: ev.status,
                duration_ms: 0,
                mutating: false,
              };
              set((prev) => ({
                agentActivity: [entry, ...prev.agentActivity].slice(0, 100),
                lastAgentActivityAtMs: ev.tsMs || Date.now(),
              }));
              if (ev.kind === "session_connected" || ev.kind === "session_closed") {
                void get().refreshMcpLanStatus();
              }
            });
          }

          const conn = await getEngineConnection();
          await attachEngineConnection(conn);
          await get().refreshPlatformState();

          const proxyState = get().systemProxy;
          if (proxyState?.recoveredOnBoot && proxyState.recoveryMessage) {
            get().showToast("warn", proxyState.recoveryMessage);
          }
          set({ booting: false, engineCrash: null });
        } catch (err) {
          set({ booting: false, bootError: extractErrorMessage(err) });
        } finally {
          inflightBootstrap = null;
        }
      };

      inflightBootstrap = run();
      return inflightBootstrap;
    },

    recoverFromCrash: async () => {
      if (get().busyEngine) return;
      set({ busyEngine: true });
      try {
        const conn = await restartEngine({});
        await attachEngineConnection(conn);
        await get().refreshPlatformState();
        set({ busyEngine: false, engineCrash: null });
        get().showToast("success", tr("toast.engineRestartOk"));
      } catch (err) {
        set({ busyEngine: false });
        get().showToast("error", extractErrorMessage(err));
      }
    },

    refreshLanInterfaces: async () => {
      if (!isTauriRuntime()) return;
      const seq = ++lanInterfacesSeq;
      try {
        const interfaces = await getNetworkInterfaces();
        if (seq === lanInterfacesSeq) {
          set({ lanInterfaces: interfaces.filter(({ ip }) => ip && ip !== "0.0.0.0" && !ip.startsWith("127.")) });
        }
      } catch {
        // Don't advertise an address from a previous network after a failed lookup.
        if (seq === lanInterfacesSeq) set({ lanInterfaces: [] });
      }
    },

    refreshPlatformState: async () => {
      if (!isTauriRuntime()) return;
      const certSeq = ++caStatusSeq;
      const settingsReadSeq = ++appSettingsReadSeq;
      const settingsMutSeq = appSettingsMutationSeq;
      const mcpReadSeq = ++mcpLanReadSeq;
      const mcpMutSeq = mcpLanMutationSeq;
      const [proxyRes, certRes, settingsRes, mcpRes] = await Promise.allSettled([
        getSystemProxyStatus(),
        getCaCertStatus(),
        getAppSettings(),
        ipcGetMcpLanStatus(),
        get().refreshLanInterfaces(),
      ]);
      set({
        systemProxy: proxyRes.status === "fulfilled" ? proxyRes.value : get().systemProxy,
        caCert:
          certRes.status === "fulfilled" && certSeq === caStatusSeq
            ? certRes.value
            : get().caCert,
        appSettings:
          settingsRes.status === "fulfilled" &&
          settingsReadSeq === appSettingsReadSeq &&
          settingsMutSeq === appSettingsMutationSeq &&
          appSettingsMutationsInFlight === 0
            ? settingsRes.value
            : get().appSettings,
        mcpLanStatus:
          mcpRes.status === "fulfilled" &&
          mcpReadSeq === mcpLanReadSeq &&
          mcpMutSeq === mcpLanMutationSeq &&
          mcpLanMutationsInFlight === 0
            ? mcpRes.value
            : get().mcpLanStatus,
      });
    },

    refreshProxyStatus: async (opts) => {
      if (!isTauriRuntime()) return;
      try {
        const status = await getSystemProxyStatus();
        set({ systemProxy: status });
        if (opts?.notify) {
          if (status.enabled && status.diagnostic && !status.diagnostic.effectiveGlobally) {
            const iface = status.diagnostic.primaryInterface ?? "TUN";
            get().showToast("warn", tr("toast.proxyStillShadowed", { iface }));
          } else if (status.enabled) {
            get().showToast(
              "success",
              tr("toast.proxyEffectiveGlobal", { host: status.host, port: status.port }),
            );
          } else {
            get().showToast("info", tr("toast.proxyOff"));
          }
        }
      } catch (err) {
        if (opts?.notify) {
          get().showToast("error", extractErrorMessage(err));
        }
      }
    },

    toggleRecording: async () => {
      const { api, recording } = get();
      if (!api) return;
      try {
        const res = await api.setRecording(!recording);
        set({ recording: res.recording });
        get().showToast(
          "info",
          res.recording ? tr("toast.recordingResumed") : tr("toast.recordingPaused"),
        );
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    setLocalCapture: async (enabled, appFilter) => {
      const { api, busyLocalCapture } = get();
      if (!api || busyLocalCapture) return false;
      set({ busyLocalCapture: true });
      try {
        const res = await api.setLocalCapture(enabled, appFilter);
        set({
          localCapture: res.enabled,
          localCaptureFilter: res.app_filter,
          busyLocalCapture: false,
        });
        get().showToast(
          res.enabled ? "success" : "info",
          res.enabled
            ? res.app_filter
              ? tr("toast.localCaptureFilterOn", { filter: res.app_filter })
              : tr("toast.localCaptureAllOn")
            : tr("toast.localCaptureStopped"),
        );
        return true;
      } catch (err) {
        // Reconcile actual localCapture state from engine health in case teardown partially succeeded
        try {
          const health = await api.getHealth();
          set({
            localCapture: health.local_capture,
            localCaptureFilter: health.local_capture_filter ?? "",
            busyLocalCapture: false,
          });
        } catch {
          set({ busyLocalCapture: false });
        }
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    setWireGuard: async (enabled, port) => {
      const { api, busyWireguard } = get();
      if (!api || busyWireguard) return false;
      ++wireguardStateSeq;
      set({ busyWireguard: true });
      try {
        if (isTauriRuntime()) {
          // Toggle live WireGuard + persist startup preference atomically under host lifecycle locks
          appSettingsMutationsInFlight++;
          const settingsMutSeq = ++appSettingsMutationSeq;
          ++appSettingsReadSeq;
          let res;
          try {
            res = await ipcSetWireGuardState(enabled, port);
          } finally {
            appSettingsMutationsInFlight = Math.max(0, appSettingsMutationsInFlight - 1);
          }
          ++appSettingsReadSeq;
          ++wireguardStateSeq;
          set({
            wireguardEnabled: res.enabled,
            wireguardPort: res.port,
            wireguardRestoreState: res.enabled ? "ok" : "idle",
            appSettings:
              settingsMutSeq === appSettingsMutationSeq ? res.settings : get().appSettings,
            busyWireguard: false,
          });
          if (res.preferenceError) {
            get().showToast(
              "error",
              res.enabled
                ? tr("toast.wgStartedPrefFailed", {
                    port: res.port,
                    error: res.preferenceError,
                  })
                : tr("toast.wgStoppedPrefFailed", {
                    error: res.preferenceError,
                  }),
            );
            return true;
          }
          get().showToast(
            res.enabled ? "success" : "info",
            res.enabled
              ? tr("toast.wgStarted", { port: res.port })
              : tr("toast.wgStopped"),
          );
          return true;
        }

        const res = await api.setWireGuard(enabled, port);
        ++wireguardStateSeq;
        set({
          wireguardEnabled: res.enabled,
          wireguardPort: res.port,
          wireguardRestoreState: res.enabled ? "ok" : "idle",
          busyWireguard: false,
        });
        get().showToast(
          res.enabled ? "success" : "info",
          res.enabled
            ? tr("toast.wgStarted", { port: res.port })
            : tr("toast.wgStopped"),
        );
        return true;
      } catch (err) {
        set({ busyWireguard: false });
        get().showToast("error", extractErrorMessage(err));
        // If the backend reconciled persisted preferences from `/health` after a dropped/timed-out
        // HTTP response or failed disable rollback, immediately resync both saved settings and live
        // engine WireGuard status — guarded by BOTH `appSettingsSeq` AND `wireguardStateSeq` so a
        // slow error-path snapshot can NEVER overwrite a newer retry or WS update!
        const settingsReadSeq = ++appSettingsReadSeq;
        const settingsMutSeq = appSettingsMutationSeq;
        const wgSeq = ++wireguardStateSeq;
        void Promise.allSettled([
          isTauriRuntime() ? getAppSettings() : Promise.resolve(null),
          api.getHealth(),
        ]).then(([settingsRes, healthRes]) => {
          const patch: Partial<AppStoreState> = {};
          if (
            settingsRes.status === "fulfilled" &&
            settingsRes.value !== null &&
            settingsReadSeq === appSettingsReadSeq &&
            settingsMutSeq === appSettingsMutationSeq &&
            appSettingsMutationsInFlight === 0
          ) {
            patch.appSettings = settingsRes.value;
          }
          if (
            healthRes.status === "fulfilled" &&
            wgSeq === wireguardStateSeq &&
            get().api === api
          ) {
            patch.wireguardEnabled = Boolean(healthRes.value.wireguard_enabled);
            if (healthRes.value.wireguard_port) {
              patch.wireguardPort = healthRes.value.wireguard_port;
            }
            if (healthRes.value.wireguard_restore_state) {
              patch.wireguardRestoreState = healthRes.value.wireguard_restore_state;
            }
          }
          if (Object.keys(patch).length > 0) {
            set(patch);
          }
        });
        return false;
      }
    },

    disableWireGuardAutoStart: async () => {
      if (!isTauriRuntime() || get().busyWireguard) return;
      set({ busyWireguard: true });
      appSettingsMutationsInFlight++;
      const settingsMutSeq = ++appSettingsMutationSeq;
      ++appSettingsReadSeq;
      try {
        const saved = await ipcUpdateAppSettings({ wireguardEnabled: false });
        ++appSettingsReadSeq;
        set({
          appSettings:
            settingsMutSeq === appSettingsMutationSeq ? saved.settings : get().appSettings,
          busyWireguard: false,
        });
        get().showToast("info", tr("mobile.wgAutoStartDisabledToast"));
      } catch (err) {
        set({ busyWireguard: false });
        get().showToast("error", extractErrorMessage(err));
      } finally {
        appSettingsMutationsInFlight = Math.max(0, appSettingsMutationsInFlight - 1);
      }
    },

    exportWgKeys: async () => {
      if (!isTauriRuntime() || get().busyWgKeyTransfer) return null;
      set({ busyWgKeyTransfer: true });
      try {
        const locale = usePreferencesStore.getState().locale;
        const result = await ipcExportWireGuardKeys(locale);
        get().showToast(
          result.restrictedPermissions ? "success" : "info",
          result.restrictedPermissions
            ? tr("mobile.wgKeysExportedToast", { filename: result.filename })
            : tr("mobile.wgKeysExportedUnrestrictedToast", { filename: result.filename }),
        );
        return result;
      } catch (err) {
        if (extractErrorCode(err) !== "user_cancelled") {
          get().showToast("error", extractErrorMessage(err));
        }
        return null;
      } finally {
        set({ busyWgKeyTransfer: false });
      }
    },

    importWgKeys: async () => {
      if (!isTauriRuntime() || get().busyWgKeyTransfer) return null;
      set({ busyWgKeyTransfer: true });
      try {
        const locale = usePreferencesStore.getState().locale;
        const result = await ipcImportWireGuardKeys(locale);
        ++wireguardStateSeq;
        set((prev) => ({
          wireguardEnabled: result.enabled,
          wireguardPort: result.port,
          wireguardKeysVersion: prev.wireguardKeysVersion + 1,
        }));
        get().showToast("success", tr("mobile.wgKeysImportedToast"));
        return result;
      } catch (err) {
        if (extractErrorCode(err) !== "user_cancelled") {
          get().showToast("error", extractErrorMessage(err));
        }
        return null;
      } finally {
        set({ busyWgKeyTransfer: false });
      }
    },

    refreshAdbDevices: async (options) => {
      if (!isTauriRuntime()) return null;
      const passive = Boolean(options?.passive);
      // Coalesce passive polls onto any active explicit or passive refresh; coalesce duplicate
      // explicit clicks onto an active explicit refresh; NEVER await an in-flight passive poll
      // before dispatching an explicit manual refresh so Rust's `enter_poll_cancel()` preempts
      // the passive poll immediately!
      if (passive) {
        if (inflightExplicitAdbRefresh) return inflightExplicitAdbRefresh;
        if (inflightPassiveAdbRefresh) return inflightPassiveAdbRefresh;
      } else if (inflightExplicitAdbRefresh) {
        return inflightExplicitAdbRefresh;
      }

      const reqSeq = ++adbRefreshSeq;
      const task = ipcListAdbDevices(passive)
        .then((list) => {
          // Drop stale results if a newer explicit refresh or ADB mutation has already started.
          if (reqSeq !== adbRefreshSeq) {
            return get().adbDevices;
          }
          const existing = get().adbDevices;
          const mergedList = mergeAdbDeviceList(existing, list);
          if (mergedList === null) {
            return existing;
          }
          set({ adbDevices: mergedList });
          return mergedList;
        })
        .catch(() => null)
        .finally(() => {
          if (passive) {
            if (inflightPassiveAdbRefresh === task) {
              inflightPassiveAdbRefresh = null;
            }
          } else if (inflightExplicitAdbRefresh === task) {
            inflightExplicitAdbRefresh = null;
          }
        });
      if (passive) {
        inflightPassiveAdbRefresh = task;
      } else {
        inflightExplicitAdbRefresh = task;
      }
      return task;
    },

    setAdbAutoReverse: async (enabled) => {
      if (!isTauriRuntime()) return;
      appSettingsMutationsInFlight++;
      const settingsMutSeq = ++appSettingsMutationSeq;
      ++appSettingsReadSeq;
      try {
        const res = await ipcUpdateAppSettings({ adbAutoReverse: enabled });
        ++appSettingsReadSeq;
        if (settingsMutSeq === appSettingsMutationSeq) {
          set({ appSettings: res.settings });
        }
        const port = get().connection?.proxyPort ?? res.settings.proxyPort ?? 8888;
        get().showToast(
          enabled ? "success" : "info",
          enabled
            ? tr("mobile.adbAutoReverseOnToast", { port })
            : tr("mobile.adbAutoReverseOffToast"),
        );
        if (enabled) {
          await get().refreshAdbDevices();
        }
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      } finally {
        appSettingsMutationsInFlight = Math.max(0, appSettingsMutationsInFlight - 1);
      }
    },

    adbToggleDeviceReverse: async (serial, enable) => {
      if (!isTauriRuntime() || get().busyAdbSerial) return;
      const port = get().connection?.proxyPort ?? 8888;
      set({ busyAdbSerial: serial });
      try {
        const updated = await ipcAdbToggleReverse(serial, port, enable);
        const merged = mergeAdbDeviceList(get().adbDevices, updated);
        if (merged !== null) {
          ++adbRefreshSeq;
          set({ adbDevices: merged });
        }
        get().showToast(
          "success",
          enable
            ? tr("mobile.adbReverseOnToast", { port })
            : tr("mobile.adbReverseOffToast", { port }),
        );
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      } finally {
        set({ busyAdbSerial: null });
      }
    },

    adbSetUsbCapture: async (serial, _hasReverse) => {
      if (!isTauriRuntime() || get().busyAdbSerial) return;
      const port = get().connection?.proxyPort ?? 8888;
      set({ busyAdbSerial: serial });
      try {
        const updated = await ipcAdbConnectUsbProxy(serial, port);
        const merged = mergeAdbDeviceList(get().adbDevices, updated);
        if (merged !== null) {
          ++adbRefreshSeq;
          set({ adbDevices: merged });
        }
        get().showToast("success", tr("mobile.adbUsbRoutedToast", { serial, port }));
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      } finally {
        set({ busyAdbSerial: null });
      }
    },

    adbSetLanProxy: async (serial, ip) => {
      if (!isTauriRuntime() || !ip || get().busyAdbSerial) return;
      const port = get().connection?.proxyPort ?? 8888;
      set({ busyAdbSerial: serial });
      try {
        const updated = await ipcAdbSetProxy(serial, `${ip}:${port}`);
        const merged = mergeAdbDeviceList(get().adbDevices, updated);
        if (merged !== null) {
          ++adbRefreshSeq;
          set({ adbDevices: merged });
        }
        get().showToast("success", tr("mobile.adbLanSetToast", { serial, ip, port }));
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      } finally {
        set({ busyAdbSerial: null });
      }
    },

    adbRestoreProxy: async (serial) => {
      if (!isTauriRuntime() || get().busyAdbSerial) return;
      set({ busyAdbSerial: serial });
      try {
        const updated = await ipcAdbRestoreProxy(serial);
        const merged = mergeAdbDeviceList(get().adbDevices, updated);
        if (merged !== null) {
          ++adbRefreshSeq;
          set({ adbDevices: merged });
        }
        const dev = (merged ?? updated).devices.find((d) => d.serial === serial);
        const outcome = updated.proxyOutcome;
        if (outcome?.kind === "restored") {
          get().showToast(
            "info",
            tr("mobile.adbRestoredProxyToast", { serial, proxy: outcome.proxy }),
          );
        } else if (outcome?.kind === "cleared") {
          get().showToast("info", tr("mobile.adbClearedToast", { serial }));
        } else if (dev && dev.state === "device" && !dev.proxyUnknown) {
          if (dev.currentProxy) {
            get().showToast(
              "info",
              tr("mobile.adbRestoredProxyToast", { serial, proxy: dev.currentProxy }),
            );
          } else {
            get().showToast("info", tr("mobile.adbClearedToast", { serial }));
          }
        } else {
          get().showToast("info", tr("mobile.adbProxyUnverifiedToast", { serial }));
        }
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        void get().refreshAdbDevices();
      } finally {
        set({ busyAdbSerial: null });
      }
    },

    adbClearProxy: async (serial) => {
      if (!isTauriRuntime() || get().busyAdbSerial) return;
      set({ busyAdbSerial: serial });
      try {
        const updated = await ipcAdbSetProxy(serial, null);
        const merged = mergeAdbDeviceList(get().adbDevices, updated);
        if (merged !== null) {
          ++adbRefreshSeq;
          set({ adbDevices: merged });
        }
        const dev = (merged ?? updated).devices.find((d) => d.serial === serial);
        const outcome = updated.proxyOutcome;
        if (outcome?.kind === "restored") {
          get().showToast(
            "info",
            tr("mobile.adbRestoredProxyToast", { serial, proxy: outcome.proxy }),
          );
        } else if (outcome?.kind === "cleared") {
          get().showToast("info", tr("mobile.adbClearedToast", { serial }));
        } else if (dev && dev.state === "device" && !dev.proxyUnknown) {
          if (dev.currentProxy) {
            get().showToast(
              "info",
              tr("mobile.adbRestoredProxyToast", { serial, proxy: dev.currentProxy }),
            );
          } else {
            get().showToast("info", tr("mobile.adbClearedToast", { serial }));
          }
        } else {
          get().showToast("info", tr("mobile.adbProxyUnverifiedToast", { serial }));
        }
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      } finally {
        set({ busyAdbSerial: null });
      }
    },

    adbDisconnect: async (serial) => {
      if (!isTauriRuntime() || get().busyAdbSerial) return;
      const port = get().connection?.proxyPort ?? 8888;
      set({ busyAdbSerial: serial });
      try {
        const updated = await ipcAdbDisconnectDevice(serial, port);
        const merged = mergeAdbDeviceList(get().adbDevices, updated);
        if (merged !== null) {
          ++adbRefreshSeq;
          set({ adbDevices: merged });
        }
        const dev = (merged ?? updated).devices.find((d) => d.serial === serial);
        const outcome = updated.proxyOutcome;
        if (outcome?.kind === "restored") {
          get().showToast(
            "info",
            tr("mobile.adbDisconnectedRestoredToast", { serial, proxy: outcome.proxy }),
          );
        } else if (outcome?.kind === "cleared") {
          get().showToast("info", tr("mobile.adbDisconnectedToast", { serial }));
        } else if (dev && dev.state === "device" && !dev.proxyUnknown) {
          if (dev.currentProxy) {
            get().showToast(
              "info",
              tr("mobile.adbDisconnectedRestoredToast", { serial, proxy: dev.currentProxy }),
            );
          } else {
            get().showToast("info", tr("mobile.adbDisconnectedToast", { serial }));
          }
        } else {
          get().showToast("info", tr("mobile.adbDisconnectedUnverifiedToast", { serial }));
        }
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        void get().refreshAdbDevices();
      } finally {
        set({ busyAdbSerial: null });
      }
    },

    adbPushCaCert: async (serial) => {
      if (!isTauriRuntime() || get().busyAdbSerial) return;
      set({ busyAdbSerial: serial });
      try {
        const res = await ipcAdbInstallCaCert(serial);
        get().showToast(
          "success",
          res.settingsOpened
            ? tr("mobile.adbCertPushedOpenedToast", { path: res.remotePath })
            : tr("mobile.adbCertPushedToast", { path: res.remotePath }),
        );
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      } finally {
        set({ busyAdbSerial: null });
      }
    },

    setCertPortal: async (enabled, targetApi) => {
      const currentApi = get().api;
      const effectiveApi = targetApi ?? currentApi;
      if (!effectiveApi) return 0;

      // Cleanup from a previous engine instance after restart MUST NOT stop the new engine's portal
      if (targetApi && targetApi !== currentApi) {
        return 0;
      }

      certPortalDesired = enabled;
      const opSeq = ++certPortalOpSeq;
      let resolvedPort = 0;

      const task = certPortalQueue.then(async () => {
        // Skip superseded operations (e.g., StrictMode unmount/remount or rapid toggle)
        if (opSeq !== certPortalOpSeq || get().api !== effectiveApi) {
          resolvedPort = get().certPortalPort;
          return;
        }
        try {
          const res = await effectiveApi.setCertPortal(enabled);
          if (opSeq === certPortalOpSeq && get().api === effectiveApi) {
            const port = res.enabled ? res.port : 0;
            resolvedPort = port;
            set({ certPortalPort: port });
          }
        } catch {
          if (opSeq === certPortalOpSeq && get().api === effectiveApi) {
            resolvedPort = 0;
            set({ certPortalPort: 0 });
          }
        }
      });

      certPortalQueue = task.catch(() => {});
      await task;
      return resolvedPort;
    },

    switchToLocalCaptureFromConflict: async () => {
      const { systemProxy } = get();
      if (systemProxy?.enabled) {
        try {
          const restored = await toggleSystemProxy(false);
          set({ systemProxy: restored });
        } catch (err) {
          get().showToast("error", extractErrorMessage(err));
          return;
        }
      }
      await get().setLocalCapture(true);
    },

    updateSslRules: async (config) => {
      const { api } = get();
      if (!api) return false;
      try {
        const updated = await api.updateSslRules(config);
        set({ sslRules: updated });
        get().showToast(
          "success",
          updated.mode === "allowlist"
            ? tr("toast.sslUpdatedAllowlist", {
                count: updated.include_rules.filter((r) => r.enabled).length,
              })
            : tr("toast.sslUpdatedAll"),
        );
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    clearEphemeralSslRules: async () => {
      const { api } = get();
      if (!api) return;
      try {
        const res = await api.clearEphemeralSslRules();
        set({ sslRules: res.ssl_rules });
        get().showToast("success", tr("toast.ephemeralSslCleared", { count: res.cleared }));
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    toggleSslDomain: async (host, enable, wildcard = false, port) => {
      const { api } = get();
      if (!api) return;
      try {
        const updated = await api.toggleSslDomain({ host, enable, wildcard, port });
        set({ sslRules: updated });
        const target = wildcard ? `*.${host.split(".").slice(-2).join(".")}` : host;
        get().showToast(
          "success",
          enable
            ? tr("toast.sslDomainEnabled", { target })
            : tr("toast.sslDomainBypassed", { host }),
        );
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    updateRewriteRules: async (config) => {
      const { api } = get();
      if (!api) return false;
      const reqSeq = ++rewriteRulesSeq;
      try {
        const updated = await api.updateRewriteRules(config);
        if (get().api === api && reqSeq === rewriteRulesSeq) {
          set({ rewriteRules: updated });
        }
        const localCnt = updated.map_local_rules.filter(
          (r) => r.enabled && (Boolean(r.ephemeral) || updated.map_local_enabled),
        ).length;
        const remoteCnt = updated.map_remote_rules.filter(
          (r) => r.enabled && (Boolean(r.ephemeral) || updated.map_remote_enabled),
        ).length;
        const modifyCnt =
          (updated.modify_enabled ?? true)
            ? (updated.modify_rules ?? []).filter((r) => r.enabled).length
            : 0;
        get().showToast(
          "success",
          tr("toast.rewriteSaved", { local: localCnt, remote: remoteCnt, modify: modifyCnt }),
        );
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    updateNoCaching: async (config) => {
      const { api, rewriteRules } = get();
      if (!api) return false;
      const wasEnabled = Boolean(rewriteRules?.no_caching?.enabled);
      const reqSeq = ++rewriteRulesSeq;
      try {
        const updated = await api.updateNoCaching(config);
        if (get().api === api && reqSeq === rewriteRulesSeq) {
          set({ rewriteRules: updated });
        }
        const nc = updated.no_caching;
        if (nc?.enabled) {
          get().showToast(
            "success",
            nc.scope === "patterns"
              ? tr("toast.noCachingEnabledPatterns", { count: nc.patterns.length })
              : tr("toast.noCachingEnabledAll"),
          );
        } else if (wasEnabled) {
          get().showToast("info", tr("toast.noCachingDisabled"));
        }
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    deleteEphemeralRewriteRule: async (ruleId) => {
      const { api } = get();
      if (!api) return;
      const reqSeq = ++rewriteRulesSeq;
      try {
        const res = await api.deleteEphemeralRewriteRule(ruleId);
        if (get().api === api && reqSeq === rewriteRulesSeq) {
          set({ rewriteRules: res.rewrite_rules });
        }
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    clearEphemeralRewriteRules: async () => {
      const { api } = get();
      if (!api) return;
      const reqSeq = ++rewriteRulesSeq;
      try {
        const res = await api.clearEphemeralRewriteRules();
        if (get().api === api && reqSeq === rewriteRulesSeq) {
          set({ rewriteRules: res.rewrite_rules });
        }
        get().showToast("success", tr("toast.ephemeralMocksCleared", { count: res.cleared }));
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    updateBreakpoints: async (config) => {
      const { api } = get();
      if (!api) return false;
      try {
        const updated = await api.updateBreakpoints(config);
        set({ breakpoints: updated });
        const cnt = updated.rules.filter((r) => r.enabled).length;
        get().showToast(
          "success",
          updated.enabled
            ? tr("toast.breakpointsUpdated", { count: cnt })
            : tr("toast.breakpointsPausedGlobal"),
        );
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    addQuickBreakpoint: async ({
      urlPattern,
      name,
      breakRequest = true,
      breakResponse = true,
    }) => {
      const current = get().breakpoints ?? { enabled: true, rules: [] };
      const existing = current.rules.find((r) => r.url_pattern === urlPattern);
      const nextRules = existing
        ? current.rules.map((r) =>
            r.id === existing.id
              ? { ...r, enabled: true, break_request: breakRequest, break_response: breakResponse }
              : r,
          )
        : [
            ...current.rules,
            {
              id: `bp-${Date.now().toString(36)}`,
              name: name || urlPattern,
              url_pattern: urlPattern,
              enabled: true,
              is_regex: false,
              methods: [],
              break_request: breakRequest,
              break_response: breakResponse,
            },
          ];
      await get().updateBreakpoints({ enabled: true, rules: nextRules });
    },

    resolvePausedBreakpoint: async (flowId, action, modifications, pauseId) => {
      const { api } = get();
      if (!api) return false;
      try {
        const res = await api.resolvePausedBreakpoint(flowId, {
          action,
          modifications,
          ...(pauseId ? { pause_id: pauseId } : {}),
        });
        const resolvedPauseId = res.item.pause_id ?? pauseId ?? null;
        set((prev) => ({
          pausedBreakpoints: prev.pausedBreakpoints.filter((p) =>
            resolvedPauseId && p.pause_id ? p.pause_id !== resolvedPauseId : p.flow_id !== flowId,
          ),
        }));
        get().showToast(
          action === "abort" ? "warn" : "success",
          action === "abort"
            ? tr("toast.bpAborted")
            : modifications
              ? tr("toast.bpResumedWithEdits")
              : tr("toast.bpResumed"),
        );
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    resumeAllBreakpoints: async (action = "resume") => {
      const { api } = get();
      if (!api) return;
      try {
        const res = await api.resumeAllBreakpoints(action);
        const resolvedIds = res.resumed_pause_ids;
        if (Array.isArray(resolvedIds) && resolvedIds.length > 0) {
          const removedSet = new Set(resolvedIds);
          set((prev) => ({
            pausedBreakpoints: prev.pausedBreakpoints.filter(
              (p) => !p.pause_id || !removedSet.has(p.pause_id),
            ),
          }));
        } else if (res.resumed_count > 0) {
          const refreshed = await api.getBreakpoints().catch(() => null);
          if (refreshed) {
            set({ pausedBreakpoints: refreshed.paused });
          }
        }
        get().showToast(
          "info",
          action === "abort"
            ? tr("toast.bpAbortedAll", { count: res.resumed_count })
            : tr("toast.bpResumedAll", { count: res.resumed_count }),
        );
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    repeatFlow: async (flowId) => {
      const { api } = get();
      if (!api) return null;
      try {
        const res = await api.repeatFlow(flowId);
        if (res.error) {
          get().showToast("error", tr("toast.repeatFailed", { error: res.error }));
        } else {
          get().showToast(
            "success",
            tr("toast.replayedOk", {
              seq: res.seq_id,
              status: res.status_code ?? "?",
              ms: res.duration_ms,
            }),
          );
          useFlowStore.getState().selectFlow(res.flow_id);
        }
        return res;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return null;
      }
    },

    refreshProtoSchemas: async () => {
      const { api } = get();
      if (!api) return;
      try {
        const snap = await api.getProtoSchemas();
        set({ protoSchemas: snap });
      } catch {
        // ignore
      }
    },

    addProtoSchema: async (payload) => {
      const { api } = get();
      if (!api) return false;
      try {
        const snap = await api.addProtoSchema(payload);
        set({ protoSchemas: snap });
        get().showToast(
          "success",
          tr("toast.protoLoaded", { count: snap.all_messages.length }),
        );
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    deleteProtoSchema: async (schemaId) => {
      const { api } = get();
      if (!api) return false;
      try {
        const snap = await api.deleteProtoSchema(schemaId);
        set({ protoSchemas: snap });
        get().showToast("info", tr("toast.protoRemoved"));
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    updateProtoMappings: async (mappings) => {
      const { api } = get();
      if (!api) return false;
      try {
        const snap = await api.updateProtoMappings(mappings);
        set({ protoSchemas: snap });
        get().showToast("success", tr("toast.protoMappingsUpdated"));
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    updateDecryptHooks: async (config) => {
      const { api } = get();
      if (!api) return false;
      try {
        const snap = await api.updateDecryptHooks(config);
        set({ decryptHooks: snap });
        const cnt = snap.hooks.filter((h) => h.enabled).length;
        get().showToast(
          "success",
          snap.enabled
            ? tr("toast.hooksUpdated", { count: cnt })
            : tr("toast.hooksDisabledGlobal"),
        );
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    updateHostMapping: async (config) => {
      const { api } = get();
      if (!api) return false;
      try {
        const snap = await api.updateHostMapping(config);
        set({ hostMapping: snap });
        const active = snap.enabled ? snap.rules.filter((r) => r.enabled).length : 0;
        get().showToast("success", tr("toast.hostMapSaved", { count: active }));
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    importHostsText: async (text, replace = false) => {
      const { api } = get();
      if (!api) return 0;
      try {
        const res = await api.importHostsText(text, replace);
        set({ hostMapping: { enabled: res.enabled, rules: res.rules } });
        get().showToast("success", tr("toast.hostMapImported", { count: res.imported_count }));
        return res.imported_count;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return 0;
      }
    },

    updateNetworkProfile: async (config) => {
      const { api } = get();
      if (!api) return false;
      try {
        const snap = await api.updateNetworkProfile(config);
        set({ networkProfile: snap });
        get().showToast(
          snap.active ? "warn" : "info",
          snap.active
            ? tr("toast.networkActive", { preset: snap.preset })
            : tr("toast.networkDisabled"),
        );
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    disableNetworkCondition: async () => {
      const cur = get().networkProfile;
      await get().updateNetworkProfile({
        ...(cur ?? {}),
        throttle_enabled: false,
        preset: "normal",
        offline: false,
        chaos_enabled: false,
      });
    },

    clearSession: async () => {
      const { api, connection } = get();
      if (!api) return;
      try {
        const res = await api.clearSession();
        if (!finishSessionChange(api, connection?.sessionId, res.session_id)) return;
        void get().refreshSessions();
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    refreshSessions: async () => {
      const { api } = get();
      if (!api) return;
      try {
        const res = await api.listSessions();
        if (get().api !== api) return;
        set({ sessions: res.sessions, storageStats: res.storage });
      } catch {
        // Ignore transient refresh failure
      }
    },

    createNewSession: async (name) => {
      const { api, busySessions, connection } = get();
      if (!api || busySessions) return false;
      set({ busySessions: true });
      try {
        const res = await api.createSession(name);
        if (!finishSessionChange(api, connection?.sessionId, res.active_session_id)) return false;
        await get().refreshSessions();
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      } finally {
        set({ busySessions: false });
      }
    },

    renameSession: async (sessionId, name) => {
      const { api } = get();
      if (!api) return false;
      try {
        await api.updateSession(sessionId, { name });
        await get().refreshSessions();
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    togglePinSession: async (sessionId, pinned) => {
      const { api } = get();
      if (!api) return false;
      try {
        await api.updateSession(sessionId, { pinned });
        await get().refreshSessions();
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    deleteSession: async (sessionId) => {
      const { api } = get();
      if (!api) return false;
      try {
        await api.deleteSession(sessionId);
        if (useFlowStore.getState().viewingSessionId === sessionId) {
          get().openSession(null);
        }
        await get().refreshSessions();
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    openSession: (sessionId) => {
      const activeId = get().connection?.sessionId ?? null;
      const target = sessionId && sessionId !== activeId ? sessionId : null;
      if (target === useFlowStore.getState().viewingSessionId) return;
      clearDetailCache();
      useFlowStore.getState().setViewingSessionId(target);
      useLayoutStore.getState().setDiffBaseFlowId(null);
      useLayoutStore.getState().setSelectedTreeNodeKey(null);
    },

    exportHar: async (opts) => {
      const { api, connection } = get();
      if (!api || !connection) return false;
      const targetSessionId =
        opts?.sessionId ?? useFlowStore.getState().viewingSessionId ?? connection.sessionId;
      const { filter, scopeFilter } = useFlowStore.getState();
      try {
        const res = await api.exportHar(targetSessionId, {
          flowIds: opts?.flowIds,
          ...(opts?.flowIds
            ? {}
            : {
                q: filter.query || undefined,
                host: filter.host,
                clientIp: filter.clientIp,
                protocol: filter.protocol,
                statusGroup: filter.statusGroup,
                ...(scopeFilter.excludePatterns.length > 0
                  ? { exclude: scopeFilter.excludePatterns }
                  : {}),
                ...(scopeFilter.focusPatterns.length > 0
                  ? { focus: scopeFilter.focusPatterns }
                  : {}),
              }),
          sanitize: opts?.sanitize,
        });
        const blob = new Blob([res.content], { type: "application/json;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = res.filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        if (opts?.truncatedFromTotal && opts.truncatedFromTotal > res.entriesCount) {
          get().showToast(
            "warn",
            tr("toast.exportHarTruncated", {
              count: res.entriesCount,
              total: opts.truncatedFromTotal,
            }),
          );
        } else {
          get().showToast("success", tr("toast.exportHarSuccess", { count: res.entriesCount }));
        }
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    importHarFile: async (file) => {
      const { api, busySessions } = get();
      if (!api || busySessions) return false;
      set({ busySessions: true });
      try {
        const res = await api.importHar(file, file.name);
        await get().refreshSessions();
        get().openSession(res.session.id);
        set({ busySessions: false });
        get().showToast(
          "success",
          tr("toast.importHarSuccess", {
            name: res.session.name,
            count: res.imported_count,
          }),
        );
        return true;
      } catch (err) {
        set({ busySessions: false });
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    pruneStorage: async () => {
      const { api } = get();
      if (!api) return;
      try {
        const res = await api.pruneStorage();
        set({ storageStats: res.storage });
        await get().refreshSessions();
        get().showToast(
          "info",
          tr("toast.storagePruned", {
            sessions: res.pruned_sessions,
            bytes: formatBytes(res.freed_bytes_estimate),
          }),
        );
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    updateStorageQuotas: async ({ maxSessions, maxStorageMb }) => {
      const { api } = get();
      if (!api) return false;
      try {
        const res = await api.updateStorageQuotas({
          ...(maxSessions !== undefined ? { max_sessions: maxSessions } : {}),
          ...(maxStorageMb !== undefined ? { max_storage_mb: maxStorageMb } : {}),
        });
        set({ storageStats: res.storage });
        await get().refreshSessions();
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    refreshAppSettings: async () => {
      if (!isTauriRuntime()) return;
      const readSeq = ++appSettingsReadSeq;
      const mutSeq = appSettingsMutationSeq;
      try {
        const settings = await getAppSettings();
        if (
          readSeq === appSettingsReadSeq &&
          mutSeq === appSettingsMutationSeq &&
          appSettingsMutationsInFlight === 0
        ) {
          set({ appSettings: settings });
        }
      } catch {
        // Ignore
      }
    },

    saveAppSettings: async (args) => {
      if (get().busyEngine) return false;
      set({ busyEngine: true });
      appSettingsMutationsInFlight++;
      const settingsMutSeq = ++appSettingsMutationSeq;
      ++appSettingsReadSeq;
      try {
        let res;
        try {
          res = await ipcUpdateAppSettings(args);
        } finally {
          appSettingsMutationsInFlight = Math.max(0, appSettingsMutationsInFlight - 1);
        }
        ++appSettingsReadSeq;
        if (settingsMutSeq === appSettingsMutationSeq) {
          set({ appSettings: res.settings });
        }
        if (res.restarted && res.connection) {
          await attachEngineConnection(res.connection);
          await get().refreshPlatformState();
          set({ busyEngine: false });
          get().showToast(
            "success",
            tr("toast.engineRestarted", { port: res.connection.proxyPort }),
          );
        } else {
          if (args.maxSessions !== undefined || args.maxStorageMb !== undefined) {
            await get().updateStorageQuotas({
              maxSessions: res.settings.maxSessions,
              maxStorageMb: res.settings.maxStorageMb,
            });
          }
          set({ busyEngine: false });
          get().showToast("success", tr("toast.settingsSaved"));
        }
        return true;
      } catch (err) {
        set({ busyEngine: false });
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    updateAgentAccess: async (args) => {
      if (!isTauriRuntime()) return false;
      appSettingsMutationsInFlight++;
      const settingsMutSeq = ++appSettingsMutationSeq;
      ++appSettingsReadSeq;
      try {
        let res;
        try {
          res = await ipcUpdateAgentAccess(args);
        } finally {
          appSettingsMutationsInFlight = Math.max(0, appSettingsMutationsInFlight - 1);
        }
        ++appSettingsReadSeq;
        if (settingsMutSeq === appSettingsMutationSeq) {
          set({ appSettings: res.settings });
        }
        void get().refreshMcpLanStatus();
        get().showToast(
          "success",
          tr("toast.agentAccessUpdated", { mode: res.result.agentAccessMode }),
        );
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },

    rotateCliToken: async () => {
      if (!isTauriRuntime()) return false;
      appSettingsMutationsInFlight++;
      const settingsMutSeq = ++appSettingsMutationSeq;
      ++appSettingsReadSeq;
      try {
        const res = await ipcRotateCliToken();
        ++appSettingsReadSeq;
        if (settingsMutSeq === appSettingsMutationSeq) {
          set({ appSettings: res.settings });
        }
        get().showToast("success", tr("toast.cliTokenRotated"));
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
      } finally {
        appSettingsMutationsInFlight = Math.max(0, appSettingsMutationsInFlight - 1);
      }
    },

    installCliToPath: async () => {
      if (!isTauriRuntime()) return;
      try {
        const res = await ipcInstallCliToPath();
        get().showToast(res.installed ? "success" : "info", res.message);
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    refreshMcpLanStatus: async () => {
      if (!isTauriRuntime()) return null;
      const readSeq = ++mcpLanReadSeq;
      const mutSeq = mcpLanMutationSeq;
      try {
        const status = await ipcGetMcpLanStatus();
        if (
          readSeq === mcpLanReadSeq &&
          mutSeq === mcpLanMutationSeq &&
          mcpLanMutationsInFlight === 0
        ) {
          set({ mcpLanStatus: status });
        }
        return status;
      } catch {
        return null;
      }
    },

    updateMcpLanConfig: async (args) => {
      if (!isTauriRuntime()) return false;
      set({ busyMcpLan: true });
      appSettingsMutationsInFlight++;
      mcpLanMutationsInFlight++;
      const settingsMutSeq = ++appSettingsMutationSeq;
      const mcpMutSeq = ++mcpLanMutationSeq;
      ++appSettingsReadSeq;
      ++mcpLanReadSeq;
      try {
        const res = await ipcUpdateMcpLanConfig(args);
        ++appSettingsReadSeq;
        ++mcpLanReadSeq;
        set({
          appSettings:
            settingsMutSeq === appSettingsMutationSeq ? res.settings : get().appSettings,
          mcpLanStatus: mcpMutSeq === mcpLanMutationSeq ? res.status : get().mcpLanStatus,
          busyMcpLan: false,
        });
        if (args.enabled === true && res.status.running) {
          get().showToast("success", tr("toast.mcpLanEnabled", { port: res.status.port }));
        } else if (args.enabled === false) {
          get().showToast("info", tr("toast.mcpLanDisabled"));
        } else {
          get().showToast("success", tr("toast.mcpLanUpdated"));
        }
        return true;
      } catch (err) {
        set({ busyMcpLan: false });
        get().showToast("error", extractErrorMessage(err));
        return false;
      } finally {
        appSettingsMutationsInFlight = Math.max(0, appSettingsMutationsInFlight - 1);
        mcpLanMutationsInFlight = Math.max(0, mcpLanMutationsInFlight - 1);
      }
    },

    rotateMcpLanToken: async () => {
      if (!isTauriRuntime()) return null;
      set({ busyMcpLan: true });
      mcpLanMutationsInFlight++;
      const mcpMutSeq = ++mcpLanMutationSeq;
      ++mcpLanReadSeq;
      try {
        const res = await ipcRotateMcpLanToken();
        ++mcpLanReadSeq;
        set({
          mcpLanStatus: mcpMutSeq === mcpLanMutationSeq ? res.status : get().mcpLanStatus,
          busyMcpLan: false,
        });
        get().showToast("success", tr("toast.mcpLanTokenRotated"));
        return res.token;
      } catch (err) {
        set({ busyMcpLan: false });
        get().showToast("error", extractErrorMessage(err));
        return null;
      } finally {
        mcpLanMutationsInFlight = Math.max(0, mcpLanMutationsInFlight - 1);
      }
    },

    disconnectMcpLanSession: async (sessionId) => {
      if (!isTauriRuntime()) return;
      mcpLanMutationsInFlight++;
      const mcpMutSeq = ++mcpLanMutationSeq;
      ++mcpLanReadSeq;
      try {
        const status = await ipcDisconnectMcpLanSession(sessionId);
        ++mcpLanReadSeq;
        if (mcpMutSeq === mcpLanMutationSeq) {
          set({ mcpLanStatus: status });
        }
        get().showToast("info", tr("toast.mcpLanSessionDisconnected"));
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      } finally {
        mcpLanMutationsInFlight = Math.max(0, mcpLanMutationsInFlight - 1);
      }
    },

    clearAgentActivity: async () => {
      const { api } = get();
      set({ agentActivity: [] });
      if (!api) return;
      try {
        await api.clearAgentActivity();
      } catch {
        // local state already cleared
      }
    },

    clearAllEphemeralRules: async () => {
      const { api } = get();
      if (!api) return;
      const rwSeq = ++rewriteRulesSeq;
      try {
        const [rwRes, sslRes] = await Promise.all([
          api.clearEphemeralRewriteRules(),
          api.clearEphemeralSslRules(),
        ]);
        if (get().api !== api) return;
        set((prev) => ({
          rewriteRules: rwSeq === rewriteRulesSeq ? rwRes.rewrite_rules : prev.rewriteRules,
          sslRules: sslRes.ssl_rules,
        }));
        const total = rwRes.cleared + sslRes.cleared;
        get().showToast("success", tr("toast.clearedEphemeralAll", { count: total }));
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    toggleProxy: async () => {
      const { systemProxy, busyProxy } = get();
      if (busyProxy) return;
      const next = !(systemProxy?.enabled ?? false);
      set({ busyProxy: true });
      try {
        const updated = await toggleSystemProxy(next);
        set({ systemProxy: updated, busyProxy: false });
        // Conflict details are displayed prominently in the persistent top banner; avoid duplicate toast.
        if (!(updated.enabled && updated.diagnostic && !updated.diagnostic.effectiveGlobally)) {
          get().showToast(
            updated.enabled ? "success" : "info",
            updated.enabled
              ? tr("toast.proxyEnabled", { host: updated.host, port: updated.port })
              : tr("toast.proxyDisabled"),
          );
        }
      } catch (err) {
        set({ busyProxy: false });
        get().showToast("error", extractErrorMessage(err));
      }
    },

    installCert: async () => {
      if (get().busyCert || get().busyCertTransfer) return;
      set({ busyCert: true });
      try {
        const installedStatus = await installCaCert();
        // Allocate sequence AFTER native Keychain / Root Store install finishes so any
        // refreshPlatformState() fired while waiting for OS auth cannot clobber `trusted: true`.
        const postSeq = ++caStatusSeq;
        const installedFp = installedStatus.fingerprintSha256?.toUpperCase() ?? null;
        const liveFp = get().caCert?.fingerprintSha256?.toUpperCase() ?? null;
        let effectiveStatus = installedStatus;

        if (liveFp && installedFp && liveFp !== installedFp) {
          // Another CA replaced the active certificate while the OS auth sheet was open.
          try {
            const fresh = await getCaCertStatus();
            if (postSeq === caStatusSeq) {
              effectiveStatus = fresh;
              set({ caCert: fresh, busyCert: false });
            } else {
              set({ busyCert: false });
            }
          } catch {
            set({ busyCert: false });
          }
        } else {
          set({ caCert: installedStatus, busyCert: false });
        }

        get().showToast(
          effectiveStatus.trusted ? "success" : "warn",
          effectiveStatus.trusted
            ? tr("toast.caInstalledTrusted")
            : tr("toast.caInstalledPending"),
        );
      } catch (err) {
        set({ busyCert: false });
        get().showToast("error", extractErrorMessage(err));
      }
    },

    revealCert: async () => {
      try {
        await revealCaCert();
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
      }
    },

    exportCaBundle: async () => {
      if (get().busyCert || get().busyCertTransfer) return null;
      if (!isTauriRuntime()) {
        get().showToast("error", tr("toast.tauriRuntimeRequired"));
        return null;
      }
      set({ busyCertTransfer: true });
      try {
        const locale = usePreferencesStore.getState().locale;
        const res = await ipcExportCaBundle(locale);
        set({ busyCertTransfer: false });
        get().showToast("success", tr("toast.caExported", { filename: res.filename }));
        return res;
      } catch (err) {
        set({ busyCertTransfer: false });
        if (extractErrorCode(err) !== "user_cancelled") {
          get().showToast("error", extractErrorMessage(err));
        }
        return null;
      }
    },

    importCaBundle: async () => {
      const { busyCert, busyCertTransfer } = get();
      if (busyCert || busyCertTransfer) {
        return { ok: false, error: tr("toast.unexpectedError") };
      }
      if (!isTauriRuntime()) {
        const msg = tr("toast.tauriRuntimeRequired");
        get().showToast("error", msg);
        return { ok: false, error: msg };
      }
      set({ busyCertTransfer: true });
      try {
        const locale = usePreferencesStore.getState().locale;
        const result = await ipcImportCaBundle(locale);
        const importedFp = result.fingerprint_sha256.toUpperCase();
        const certSeq = ++caStatusSeq;
        let verifiedStatus: CaCertStatus | null = null;
        try {
          const queried = await getCaCertStatus();
          if (queried.fingerprintSha256?.toUpperCase() === importedFp) {
            // Fingerprint matches this import: preserve the verified trust verdict even if
            // a concurrent `ca_cert.changed` WS event for this same import advanced `caStatusSeq`.
            verifiedStatus = queried;
            if (certSeq === caStatusSeq) {
              set({ caCert: queried });
            }
          }
        } catch {
          // Fall through to safe untrusted fallback below
        }
        if (!verifiedStatus && certSeq === caStatusSeq) {
          const prev = get().caCert;
          set({
            caCert: {
              exists: true,
              trusted: false,
              certPath: prev?.certPath ?? "",
              fingerprintSha256: importedFp,
              platform: prev?.platform ?? "macos",
            },
          });
        }
        set({ busyCertTransfer: false });
        const trusted = Boolean(verifiedStatus?.trusted);
        get().showToast(
          trusted ? "success" : "info",
          trusted ? tr("toast.caImportedTrusted") : tr("toast.caImportedUntrusted"),
        );
        return { ok: true, result, trusted };
      } catch (err) {
        set({ busyCertTransfer: false });
        const code = extractErrorCode(err);
        return { ok: false, code, error: extractErrorMessage(err) };
      }
    },

    setListenLan: async (listenLan, proxyPort) => {
      if (get().busyEngine) return;
      set({ busyEngine: true });
      try {
        const conn = await restartEngine({ listenLan, proxyPort });
        await attachEngineConnection(conn);
        await get().refreshPlatformState();
        set({ busyEngine: false });
        get().showToast(
          "success",
          listenLan
            ? tr("toast.lanEnabled", { port: conn.proxyPort })
            : tr("toast.lanDisabled", { port: conn.proxyPort }),
        );
      } catch (err) {
        set({ busyEngine: false });
        get().showToast("error", extractErrorMessage(err));
      }
    },

    setUpstreamProxy: async ({ enabled, upstreamProxy, upstreamAuth }) => {
      if (get().busyEngine) return false;
      set({ busyEngine: true });
      try {
        const conn = await restartEngine(
          enabled
            ? {
                upstreamProxy: upstreamProxy ?? "",
                ...(upstreamAuth !== undefined ? { upstreamAuth } : {}),
                clearUpstream: false,
              }
            : { clearUpstream: true },
        );
        await attachEngineConnection(conn);
        await get().refreshPlatformState();
        set({ busyEngine: false });
        get().showToast(
          "success",
          conn.upstreamProxy
            ? tr("toast.upstreamEnabled", { upstream: conn.upstreamProxy })
            : tr("toast.upstreamDisabled"),
        );
        return true;
      } catch (err) {
        set({ busyEngine: false });
        get().showToast("error", extractErrorMessage(err));
        return false;
      }
    },
  };
});
