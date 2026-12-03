import { listen } from "@tauri-apps/api/event";
import { create } from "zustand";
import { clearDetailCache } from "@/hooks/useFlowDetail";
import { EngineApiClient } from "@/services/engineApi";
import { EngineWsClient } from "@/services/engineWs";
import {
  exportCaBundle as ipcExportCaBundle,
  getAppSettings,
  getCaCertStatus,
  getEngineConnection,
  getNetworkInterfaces,
  getSystemProxyStatus,
  importCaBundle as ipcImportCaBundle,
  installCaCert,
  isTauriRuntime,
  restartEngine,
  revealCaCert,
  toggleSystemProxy,
  updateAppSettings as ipcUpdateAppSettings,
} from "@/services/tauriBridge";
import type {
  AppSettings,
  BreakpointModifications,
  BreakpointsConfig,
  CaCertStatus,
  ComposeResponseResult,
  DecryptHooksConfig,
  EngineConnectionInfo,
  EngineCrashInfo,
  ExportCaBundleResult,
  HostMappingConfig,
  ImportCaBundleResult,
  LanInterface,
  NetworkProfileConfig,
  PausedBreakpointSummary,
  ProtoMappingRule,
  ProtoSchemasConfig,
  RewriteRulesConfig,
  SessionSummary,
  SslRulesConfig,
  StorageStats,
  SystemProxyStatus,
  UpdateAppSettingsArgs,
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

interface AppStoreState {
  booting: boolean;
  bootError: string | null;
  engineCrash: EngineCrashInfo | null;
  connection: EngineConnectionInfo | null;
  api: EngineApiClient | null;
  sessionRevision: number;
  reconnectRevision: number;
  liveFtsTick: number;
  wsConnected: boolean;
  recording: boolean;
  localCapture: boolean;
  localCaptureFilter: string;
  wireguardEnabled: boolean;
  wireguardPort: number;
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
  busyProxy: boolean;
  busyLocalCapture: boolean;
  busyWireguard: boolean;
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
  setCertPortal: (enabled: boolean, targetApi?: EngineApiClient | null) => Promise<number>;
  switchToLocalCaptureFromConflict: () => Promise<void>;
  updateSslRules: (config: SslRulesConfig) => Promise<boolean>;
  toggleSslDomain: (host: string, enable: boolean, wildcard?: boolean, port?: number) => Promise<void>;
  updateRewriteRules: (config: RewriteRulesConfig) => Promise<boolean>;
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
  }) => Promise<boolean>;
  importHarFile: (file: File) => Promise<boolean>;
  pruneStorage: () => Promise<void>;
  updateStorageQuotas: (opts: { maxSessions?: number; maxStorageMb?: number }) => Promise<boolean>;
  refreshAppSettings: () => Promise<void>;
  saveAppSettings: (args: UpdateAppSettingsArgs) => Promise<boolean>;
  toggleProxy: () => Promise<void>;
  installCert: () => Promise<void>;
  revealCert: () => Promise<void>;
  exportCaBundle: () => Promise<ExportCaBundleResult | null>;
  importCaBundle: () => Promise<ImportCaBundleActionResult>;
  refreshPlatformState: () => Promise<void>;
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
let facetsRefreshTimer: number | null = null;
let liveFtsTimer: number | null = null;
let inflightBootstrap: Promise<void> | null = null;
let crashListenerRegistered = false;
let toastSeq = 1;
let caStatusSeq = 0;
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
  const scheduleFacetsSync = (api: EngineApiClient) => {
    if (facetsRefreshTimer !== null) return;
    facetsRefreshTimer = window.setTimeout(async () => {
      facetsRefreshTimer = null;
      if (get().api !== api) return;
      if (useFlowStore.getState().viewingSessionId !== null) return;
      const reqSessionId = get().connection?.sessionId ?? null;
      try {
        const facets = await api.getFacets();
        if (
          get().api === api &&
          useFlowStore.getState().viewingSessionId === null &&
          (get().connection?.sessionId ?? null) === reqSessionId
        ) {
          useFlowStore.getState().setFacets(facets);
        }
      } catch {
        // Ignore transient refresh failure
      }
    }, 350);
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
  };

  const applySessionCleared = (targetApi: EngineApiClient, newSessionId: string) => {
    if (get().api !== targetApi) return;
    // Idempotent across both WS `session.cleared` broadcast and HTTP clearSession() response
    if (get().connection?.sessionId === newSessionId) return;
    resetSessionLocalState();
    set((prev) => ({
      connection: prev.connection ? { ...prev.connection, sessionId: newSessionId } : prev.connection,
      sessionRevision: prev.sessionRevision + 1,
    }));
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
    set({ connection: conn, api, bootError: null, certPortalPort: 0 });

    const ws = new EngineWsClient(conn, {
      onConnected: ({
        sessionId,
        isReconnect,
        recording,
        localCapture,
        localCaptureFilter,
        wireguardEnabled,
        wireguardPort,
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
        set((prev) => ({
          wsConnected: true,
          recording,
          localCapture,
          localCaptureFilter,
          wireguardEnabled,
          wireguardPort,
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
          ...(sessionChanged
            ? { sessionRevision: prev.sessionRevision + 1 }
            : isReconnect
              ? { reconnectRevision: prev.reconnectRevision + 1 }
              : {}),
        }));
        if (isReconnect) {
          scheduleFacetsSync(api);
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
        flowStore.applyLiveBatch(upserts);
        scheduleFacetsSync(api);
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
      onWireGuardChanged: (enabled, port) => {
        if (activeWsClient !== ws) return;
        set({ wireguardEnabled: enabled, wireguardPort: port });
      },
      onSslRulesChanged: (sslRules) => {
        if (activeWsClient !== ws) return;
        set({ sslRules });
      },
      onRewriteRulesChanged: (rewriteRules) => {
        if (activeWsClient !== ws) return;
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
    });
    activeWsClient = ws;
    ws.connect();

    // Load initial flows, facets, SSL rules, sessions, and Phase 3/4 configs
    const [
      page,
      facets,
      sslRules,
      rewriteRules,
      breakpointsResp,
      protoSchemas,
      decryptHooks,
      sessionsResp,
      hostMapping,
      networkProfile,
    ] = await Promise.all([
      api.listFlows({ limit: 500 }),
      api.getFacets(),
      api.getSslRules(),
      api.getRewriteRules(),
      api.getBreakpoints(),
      api.getProtoSchemas(),
      api.getDecryptHooks(),
      api.listSessions(),
      api.getHostMapping(),
      api.getNetworkProfile(),
    ]);
    if (get().api !== api) return;
    useFlowStore.getState().setViewingSessionId(null);
    useFlowStore.getState().setServerResults(page.items, page.total_matched);
    useFlowStore.getState().setFacets(facets);
    set((prev) => ({
      sslRules,
      rewriteRules,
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
      sessionRevision: prev.sessionRevision + 1,
    }));
  };

  return {
    booting: true,
    bootError: null,
    engineCrash: null,
    connection: null,
    api: null,
    sessionRevision: 0,
    reconnectRevision: 0,
    liveFtsTick: 0,
    wsConnected: false,
    recording: true,
    localCapture: false,
    localCaptureFilter: "",
    wireguardEnabled: false,
    wireguardPort: 51820,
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
    busyProxy: false,
    busyLocalCapture: false,
    busyWireguard: false,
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
              get().shutdownWs();
              set({
                wsConnected: false,
                localCapture: false,
                wireguardEnabled: false,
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

    refreshPlatformState: async () => {
      if (!isTauriRuntime()) return;
      const certSeq = ++caStatusSeq;
      const [proxyRes, certRes, netRes, settingsRes] = await Promise.allSettled([
        getSystemProxyStatus(),
        getCaCertStatus(),
        getNetworkInterfaces(),
        getAppSettings(),
      ]);
      set({
        systemProxy: proxyRes.status === "fulfilled" ? proxyRes.value : get().systemProxy,
        caCert:
          certRes.status === "fulfilled" && certSeq === caStatusSeq
            ? certRes.value
            : get().caCert,
        lanInterfaces: netRes.status === "fulfilled" ? netRes.value : get().lanInterfaces,
        appSettings: settingsRes.status === "fulfilled" ? settingsRes.value : get().appSettings,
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
      set({ busyWireguard: true });
      try {
        const res = await api.setWireGuard(enabled, port);
        set({
          wireguardEnabled: res.enabled,
          wireguardPort: res.port,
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
        return false;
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
      try {
        const updated = await api.updateRewriteRules(config);
        set({ rewriteRules: updated });
        const localCnt = updated.map_local_rules.filter((r) => r.enabled).length;
        const remoteCnt = updated.map_remote_rules.filter((r) => r.enabled).length;
        get().showToast(
          "success",
          tr("toast.rewriteSaved", { local: localCnt, remote: remoteCnt }),
        );
        return true;
      } catch (err) {
        get().showToast("error", extractErrorMessage(err));
        return false;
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
      const { api } = get();
      if (!api) return;
      try {
        const res = await api.clearSession();
        useFlowStore.getState().setViewingSessionId(null);
        applySessionCleared(api, res.session_id);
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
        set({ sessions: res.sessions, storageStats: res.storage });
      } catch {
        // Ignore transient refresh failure
      }
    },

    createNewSession: async (name) => {
      const { api, busySessions } = get();
      if (!api || busySessions) return false;
      set({ busySessions: true });
      try {
        const res = await api.createSession(name);
        useFlowStore.getState().setViewingSessionId(null);
        applySessionCleared(api, res.active_session_id);
        await get().refreshSessions();
        set({ busySessions: false });
        return true;
      } catch (err) {
        set({ busySessions: false });
        get().showToast("error", extractErrorMessage(err));
        return false;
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
          useFlowStore.getState().setViewingSessionId(null);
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
      clearDetailCache();
      useFlowStore.getState().setViewingSessionId(target);
      useLayoutStore.getState().setDiffBaseFlowId(null);
    },

    exportHar: async (opts) => {
      const { api, connection } = get();
      if (!api || !connection) return false;
      const targetSessionId =
        opts?.sessionId ?? useFlowStore.getState().viewingSessionId ?? connection.sessionId;
      const filter = useFlowStore.getState().filter;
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
        get().showToast("success", tr("toast.exportHarSuccess", { count: res.entriesCount }));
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
      try {
        const settings = await getAppSettings();
        set({ appSettings: settings });
      } catch {
        // Ignore
      }
    },

    saveAppSettings: async (args) => {
      if (get().busyEngine) return false;
      set({ busyEngine: true });
      try {
        const res = await ipcUpdateAppSettings(args);
        set({ appSettings: res.settings });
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
