import type { FlowEvent, FlowSummary } from "@/types/flow";
import type {
  AgentActivityEntry,
  BreakpointsConfig,
  DecryptHooksConfig,
  EngineConnectionInfo,
  HostMappingConfig,
  NetworkProfileConfig,
  PausedBreakpointSummary,
  RewriteRulesConfig,
  ServerWsMessage,
  SslRulesConfig,
} from "@/types/ipc";

export interface EngineWsHandlers {
  onConnected?: (info: {
    sessionId: string;
    isReconnect: boolean;
    recording: boolean;
    localCapture: boolean;
    localCaptureFilter: string;
    wireguardEnabled: boolean;
    wireguardPort: number;
    wireguardRestoreState: "idle" | "restoring" | "ok" | "failed";
    certPortalPort: number;
    sslRules?: SslRulesConfig;
    rewriteRules?: RewriteRulesConfig;
    breakpoints?: BreakpointsConfig;
    pausedBreakpoints?: PausedBreakpointSummary[];
    decryptHooks?: DecryptHooksConfig;
    hostMapping?: HostMappingConfig;
    networkProfile?: NetworkProfileConfig;
  }) => void;
  onDisconnected?: () => void;
  onFlowBatch?: (upserts: FlowSummary[]) => void;
  onFlowEvents?: (flowId: string, events: FlowEvent[]) => void;
  onSessionCleared?: (sessionId: string) => void;
  onRecordingChanged?: (recording: boolean) => void;
  onLocalCaptureChanged?: (enabled: boolean, appFilter: string) => void;
  onWireGuardChanged?: (
    enabled: boolean,
    port: number,
    serverPublicKey?: string,
    restoreState?: "idle" | "restoring" | "ok" | "failed",
  ) => void;
  onSslRulesChanged?: (rules: SslRulesConfig) => void;
  onRewriteRulesChanged?: (rules: RewriteRulesConfig) => void;
  onBreakpointsChanged?: (config: BreakpointsConfig) => void;
  onBreakpointPaused?: (item: PausedBreakpointSummary) => void;
  onBreakpointResumed?: (flowId: string, pauseId?: string) => void;
  onDecryptHooksChanged?: (config: DecryptHooksConfig) => void;
  onHostMappingChanged?: (config: HostMappingConfig) => void;
  onNetworkProfileChanged?: (config: NetworkProfileConfig) => void;
  onCaCertChanged?: (fingerprintSha256: string) => void;
  onAgentActivity?: (entry: AgentActivityEntry) => void;
}

const FLUSH_INTERVAL_MS = 50;

/**
 * WebSocket client with first-frame session token auth, automatic reconnect,
 * and 50ms micro-batching to keep the React virtual list locked at 60fps.
 */
export class EngineWsClient {
  private readonly wsUrl: string;
  private readonly token: string;
  private readonly handlers: EngineWsHandlers;
  private socket: WebSocket | null = null;
  private closedManually = false;
  private hasConnectedOnce = false;
  private reconnectAttempt = 0;
  private reconnectTimer: number | null = null;
  private flushTimer: number | null = null;

  private pendingUpserts = new Map<string, FlowSummary>();
  private pendingEvents = new Map<string, FlowEvent[]>();

  constructor(
    conn: Pick<EngineConnectionInfo, "wsUrl" | "sessionToken">,
    handlers: EngineWsHandlers,
  ) {
    this.wsUrl = conn.wsUrl;
    this.token = conn.sessionToken;
    this.handlers = handlers;
  }

  connect(): void {
    this.closedManually = false;
    this.openSocket();
  }

  disconnect(): void {
    this.closedManually = true;
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.flushTimer !== null) {
      window.clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    this.pendingUpserts.clear();
    this.pendingEvents.clear();
    if (this.socket) {
      this.socket.close();
      this.socket = null;
    }
  }

  private openSocket(): void {
    if (this.closedManually) return;
    const ws = new WebSocket(this.wsUrl);
    this.socket = ws;

    ws.onopen = () => {
      if (this.socket !== ws || this.closedManually) return;
      // First-frame token authentication (token is never placed in URL query string)
      ws.send(JSON.stringify({ type: "auth", token: this.token }));
    };

    ws.onmessage = (event) => {
      if (this.socket !== ws || this.closedManually) return;
      if (typeof event.data !== "string") return;
      let msg: ServerWsMessage;
      try {
        msg = JSON.parse(event.data) as ServerWsMessage;
      } catch {
        return;
      }

      switch (msg.type) {
        case "auth_ok": {
          const isReconnect = this.hasConnectedOnce;
          this.hasConnectedOnce = true;
          this.reconnectAttempt = 0;
          this.handlers.onConnected?.({
            sessionId: msg.session_id,
            isReconnect,
            recording: msg.recording,
            localCapture: msg.local_capture ?? false,
            localCaptureFilter: msg.local_capture_filter ?? "",
            wireguardEnabled: msg.wireguard_enabled ?? false,
            wireguardPort: msg.wireguard_port ?? 51820,
            wireguardRestoreState: msg.wireguard_restore_state ?? "idle",
            certPortalPort: msg.cert_portal_port ?? 0,
            sslRules: msg.ssl_rules,
            rewriteRules: msg.rewrite_rules,
            breakpoints: msg.breakpoints,
            pausedBreakpoints: msg.paused_breakpoints,
            decryptHooks: msg.decrypt_hooks,
            hostMapping: msg.host_mapping,
            networkProfile: msg.network_profile,
          });
          break;
        }
        case "flow.batch":
          for (const item of msg.upserts) {
            this.pendingUpserts.set(item.id, item);
          }
          this.scheduleFlush();
          break;
        case "flow.events": {
          const list = this.pendingEvents.get(msg.flow_id) ?? [];
          list.push(...msg.events);
          this.pendingEvents.set(msg.flow_id, list);
          this.scheduleFlush();
          break;
        }
        case "session.cleared":
          this.pendingUpserts.clear();
          this.pendingEvents.clear();
          this.handlers.onSessionCleared?.(msg.session_id);
          break;
        case "recording.changed":
          this.handlers.onRecordingChanged?.(msg.recording);
          break;
        case "local_capture.changed":
          this.handlers.onLocalCaptureChanged?.(msg.enabled, msg.app_filter);
          break;
        case "wireguard.changed":
          this.handlers.onWireGuardChanged?.(
            msg.enabled,
            msg.port,
            msg.server_public_key,
            msg.restore_state,
          );
          break;
        case "ssl_rules.changed":
          this.handlers.onSslRulesChanged?.(msg.ssl_rules);
          break;
        case "rewrite_rules.changed":
          this.handlers.onRewriteRulesChanged?.(msg.rewrite_rules);
          break;
        case "breakpoints.changed":
          this.handlers.onBreakpointsChanged?.(msg.breakpoints);
          break;
        case "breakpoint.paused":
          this.handlers.onBreakpointPaused?.(msg.item);
          break;
        case "breakpoint.resumed":
          this.handlers.onBreakpointResumed?.(msg.flow_id, msg.pause_id);
          break;
        case "hooks.changed":
          this.handlers.onDecryptHooksChanged?.(msg.decrypt_hooks);
          break;
        case "host_mapping.changed":
          this.handlers.onHostMappingChanged?.(msg.host_mapping);
          break;
        case "network_profile.changed":
          this.handlers.onNetworkProfileChanged?.(msg.network_profile);
          break;
        case "ca_cert.changed":
          this.handlers.onCaCertChanged?.(msg.fingerprint_sha256);
          break;
        case "agent.activity":
          this.handlers.onAgentActivity?.(msg.entry);
          break;
        case "heartbeat":
        case "pong":
          break;
      }
    };

    ws.onclose = () => {
      if (this.socket !== ws) return;
      this.socket = null;
      this.handlers.onDisconnected?.();
      if (!this.closedManually) {
        const delay = Math.min(3000, 300 * 2 ** this.reconnectAttempt);
        this.reconnectAttempt += 1;
        this.reconnectTimer = window.setTimeout(() => this.openSocket(), delay);
      }
    };

    ws.onerror = () => {
      // onclose handles reconnect cleanly
    };
  }

  private scheduleFlush(): void {
    if (this.flushTimer !== null) return;
    this.flushTimer = window.setTimeout(() => {
      this.flushTimer = null;
      if (this.pendingUpserts.size > 0) {
        const batch = Array.from(this.pendingUpserts.values());
        this.pendingUpserts.clear();
        this.handlers.onFlowBatch?.(batch);
      }
      if (this.pendingEvents.size > 0) {
        const entries = Array.from(this.pendingEvents.entries());
        this.pendingEvents.clear();
        for (const [flowId, events] of entries) {
          this.handlers.onFlowEvents?.(flowId, events);
        }
      }
    }, FLUSH_INTERVAL_MS);
  }
}
