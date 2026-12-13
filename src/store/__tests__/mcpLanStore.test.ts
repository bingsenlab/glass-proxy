import { afterEach, describe, expect, it, vi } from "vitest";
import * as tauriBridge from "@/services/tauriBridge";
import type { AppSettings, McpHttpStatus, UpdateMcpLanConfigResponse } from "@/types/ipc";
import { useAppStore } from "../useAppStore";

function createDeferred<T>() {
  let resolve!: (val: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeSettings(overrides: Partial<AppSettings> = {}): AppSettings {
  return {
    proxyPort: 8888,
    listenLan: false,
    streamLargeBodies: "5m",
    blobThresholdBytes: 65536,
    maxSessions: 20,
    maxStorageMb: 512,
    closeToTray: true,
    wireguardEnabled: false,
    wireguardPort: 51820,
    adbAutoReverse: false,
    agentAccessMode: "debug",
    allowCliUnredacted: false,
    mcpLanEnabled: false,
    mcpLanPort: 8889,
    mcpLanAccessMode: "debug",
    mcpLanAllowUnredacted: false,
    dataDir: "/tmp",
    ...overrides,
  };
}

function makeStatus(overrides: Partial<McpHttpStatus> = {}): McpHttpStatus {
  return {
    running: false,
    enabled: false,
    bindHost: "0.0.0.0",
    port: 0,
    requestedPort: 8889,
    portFallback: false,
    accessMode: "debug",
    effectiveAccessMode: "debug",
    allowUnredacted: false,
    localHostname: "macbook.local",
    activeSessions: [],
    lastError: null,
    ...overrides,
  };
}

describe("useAppStore LAN MCP read-vs-mutation sequencing", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    useAppStore.setState({
      appSettings: null,
      mcpLanStatus: null,
      busyMcpLan: false,
      toast: null,
    });
  });

  it("keeps authoritative running=true from updateMcpLanConfig when concurrent refreshMcpLanStatus resolves with stale running=false", async () => {
    vi.spyOn(tauriBridge, "isTauriRuntime").mockReturnValue(true);

    const mutationDeferred = createDeferred<UpdateMcpLanConfigResponse>();
    vi.spyOn(tauriBridge, "updateMcpLanConfig").mockReturnValue(mutationDeferred.promise);
    vi.spyOn(tauriBridge, "getMcpLanStatus").mockResolvedValue(
      makeStatus({ running: false, enabled: false, port: 0 }),
    );

    useAppStore.setState({
      appSettings: makeSettings({ mcpLanEnabled: false }),
      mcpLanStatus: makeStatus({ running: false, enabled: false, port: 0 }),
      busyMcpLan: false,
    });

    const mutationPromise = useAppStore.getState().updateMcpLanConfig({ enabled: true });

    // Interleaved fast status refresh while mutation awaits backend lifecycle lock
    await useAppStore.getState().refreshMcpLanStatus();

    mutationDeferred.resolve({
      settings: makeSettings({ mcpLanEnabled: true }),
      status: makeStatus({ running: true, enabled: true, port: 8889 }),
    });

    const ok = await mutationPromise;
    expect(ok).toBe(true);
    expect(useAppStore.getState().appSettings?.mcpLanEnabled).toBe(true);
    expect(useAppStore.getState().mcpLanStatus?.running).toBe(true);
    expect(useAppStore.getState().mcpLanStatus?.port).toBe(8889);
    expect(useAppStore.getState().busyMcpLan).toBe(false);
  });

  it("drops a stale read started before updateMcpLanConfig that resolves after the mutation completes", async () => {
    vi.spyOn(tauriBridge, "isTauriRuntime").mockReturnValue(true);

    const staleReadDeferred = createDeferred<McpHttpStatus>();
    vi.spyOn(tauriBridge, "getMcpLanStatus").mockReturnValue(staleReadDeferred.promise);
    vi.spyOn(tauriBridge, "updateMcpLanConfig").mockResolvedValue({
      settings: makeSettings({ mcpLanEnabled: true }),
      status: makeStatus({ running: true, enabled: true, port: 8889 }),
    });

    const staleReadPromise = useAppStore.getState().refreshMcpLanStatus();
    const ok = await useAppStore.getState().updateMcpLanConfig({ enabled: true });
    expect(ok).toBe(true);
    expect(useAppStore.getState().mcpLanStatus?.running).toBe(true);

    staleReadDeferred.resolve(makeStatus({ running: false, enabled: false, port: 0 }));
    await staleReadPromise;

    expect(useAppStore.getState().mcpLanStatus?.running).toBe(true);
    expect(useAppStore.getState().mcpLanStatus?.port).toBe(8889);
  });
});
