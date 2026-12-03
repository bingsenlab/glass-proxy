import { afterEach, describe, expect, it, vi } from "vitest";
import * as tauriBridge from "@/services/tauriBridge";
import type { CaCertStatus } from "@/types/ipc";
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

describe("useAppStore CA export/import native host integration & trust reconciliation", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    useAppStore.setState({
      api: null,
      caCert: null,
      busyCert: false,
      busyCertTransfer: false,
      toast: null,
    });
  });

  it("never reuses stale trusted=true from replaced CA when getCaCertStatus fails", async () => {
    vi.spyOn(tauriBridge, "isTauriRuntime").mockReturnValue(true);
    const importSpy = vi.spyOn(tauriBridge, "importCaBundle").mockResolvedValue({
      imported: true,
      fingerprint_sha256: "NEW_FINGERPRINT_9999",
      subject: "MacA Root CA",
      issuer: "MacA Root CA",
      not_before: "2026-01-01T00:00:00+00:00",
      not_after: "2036-01-01T00:00:00+00:00",
    });
    vi.spyOn(tauriBridge, "getCaCertStatus").mockRejectedValue(new Error("keychain busy"));

    useAppStore.setState({
      caCert: {
        exists: true,
        trusted: true,
        certPath: "/Users/test/certs/mitmproxy-ca-cert.pem",
        fingerprintSha256: "OLD_TRUSTED_FP_1111",
        platform: "macos",
      },
      busyCert: false,
      busyCertTransfer: false,
    });

    const res = await useAppStore.getState().importCaBundle();

    expect(importSpy).toHaveBeenCalledTimes(1);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.trusted).toBe(false);
    }
    const updated = useAppStore.getState().caCert;
    expect(updated?.trusted).toBe(false);
    expect(updated?.fingerprintSha256).toBe("NEW_FINGERPRINT_9999");
  });

  it("preserves trusted=true verdict even if concurrent refresh advances sequence during same import", async () => {
    vi.spyOn(tauriBridge, "isTauriRuntime").mockReturnValue(true);
    vi.spyOn(tauriBridge, "getSystemProxyStatus").mockRejectedValue(new Error("skip"));
    vi.spyOn(tauriBridge, "getNetworkInterfaces").mockRejectedValue(new Error("skip"));
    vi.spyOn(tauriBridge, "getAppSettings").mockRejectedValue(new Error("skip"));

    vi.spyOn(tauriBridge, "importCaBundle").mockResolvedValue({
      imported: true,
      fingerprint_sha256: "matching_fp_2222",
      subject: "MacA Root CA",
      issuer: "MacA Root CA",
      not_before: "2026-01-01T00:00:00+00:00",
      not_after: "2036-01-01T00:00:00+00:00",
    });

    const importQuery = createDeferred<CaCertStatus>();
    let callIdx = 0;
    vi.spyOn(tauriBridge, "getCaCertStatus").mockImplementation(() => {
      callIdx += 1;
      if (callIdx === 1) return importQuery.promise;
      return Promise.resolve({
        exists: true,
        trusted: true,
        certPath: "/Users/test/certs/mitmproxy-ca-cert.pem",
        fingerprintSha256: "MATCHING_FP_2222",
        platform: "macos",
      });
    });

    const importPromise = useAppStore.getState().importCaBundle();
    // Wait a tick for importCaBundle to start its getCaCertStatus call, then fire concurrent refresh
    await Promise.resolve();
    await Promise.resolve();
    await useAppStore.getState().refreshPlatformState();

    importQuery.resolve({
      exists: true,
      trusted: true,
      certPath: "/Users/test/certs/mitmproxy-ca-cert.pem",
      fingerprintSha256: "MATCHING_FP_2222",
      platform: "macos",
    });

    const res = await importPromise;
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.trusted).toBe(true);
    }
    expect(useAppStore.getState().caCert?.trusted).toBe(true);
    expect(useAppStore.getState().caCert?.fingerprintSha256).toBe("MATCHING_FP_2222");
  });

  it("applies trusted=true from installCert even when refreshPlatformState ran while awaiting OS auth", async () => {
    vi.spyOn(tauriBridge, "isTauriRuntime").mockReturnValue(true);
    vi.spyOn(tauriBridge, "getSystemProxyStatus").mockRejectedValue(new Error("skip"));
    vi.spyOn(tauriBridge, "getNetworkInterfaces").mockRejectedValue(new Error("skip"));
    vi.spyOn(tauriBridge, "getAppSettings").mockRejectedValue(new Error("skip"));

    const installDeferred = createDeferred<CaCertStatus>();
    vi.spyOn(tauriBridge, "installCaCert").mockReturnValue(installDeferred.promise);
    vi.spyOn(tauriBridge, "getCaCertStatus").mockResolvedValue({
      exists: true,
      trusted: false,
      certPath: "/Users/test/certs/mitmproxy-ca-cert.pem",
      fingerprintSha256: "SAME_FP_3333",
      platform: "macos",
    });

    useAppStore.setState({
      caCert: {
        exists: true,
        trusted: false,
        certPath: "/Users/test/certs/mitmproxy-ca-cert.pem",
        fingerprintSha256: "SAME_FP_3333",
        platform: "macos",
      },
    });

    const installPromise = useAppStore.getState().installCert();
    // Simulate refreshPlatformState running while macOS Keychain sheet is open
    await useAppStore.getState().refreshPlatformState();
    expect(useAppStore.getState().caCert?.trusted).toBe(false);

    // User approves Touch ID -> installCaCert resolves with trusted: true
    installDeferred.resolve({
      exists: true,
      trusted: true,
      certPath: "/Users/test/certs/mitmproxy-ca-cert.pem",
      fingerprintSha256: "SAME_FP_3333",
      platform: "macos",
    });
    await installPromise;

    expect(useAppStore.getState().caCert?.trusted).toBe(true);
  });

  it("preserves user_cancelled code silently without error toast on native cancel", async () => {
    vi.spyOn(tauriBridge, "isTauriRuntime").mockReturnValue(true);
    vi.spyOn(tauriBridge, "exportCaBundle").mockRejectedValue({
      code: "user_cancelled",
      message: "Root CA backup export was cancelled.",
    });
    vi.spyOn(tauriBridge, "importCaBundle").mockRejectedValue({
      code: "user_cancelled",
      message: "Root CA import was cancelled.",
    });

    const expRes = await useAppStore.getState().exportCaBundle();
    expect(expRes).toBeNull();
    expect(useAppStore.getState().toast).toBeNull();

    const impRes = await useAppStore.getState().importCaBundle();
    expect(impRes.ok).toBe(false);
    if (!impRes.ok) {
      expect(impRes.code).toBe("user_cancelled");
    }
    expect(useAppStore.getState().toast).toBeNull();
  });

  it("discards stale out-of-order getCaCertStatus responses via sequence guard", async () => {
    vi.spyOn(tauriBridge, "isTauriRuntime").mockReturnValue(true);
    vi.spyOn(tauriBridge, "getSystemProxyStatus").mockRejectedValue(new Error("skip"));
    vi.spyOn(tauriBridge, "getNetworkInterfaces").mockRejectedValue(new Error("skip"));
    vi.spyOn(tauriBridge, "getAppSettings").mockRejectedValue(new Error("skip"));

    const firstQuery = createDeferred<CaCertStatus>();
    const secondQuery = createDeferred<CaCertStatus>();
    let callIdx = 0;
    vi.spyOn(tauriBridge, "getCaCertStatus").mockImplementation(() => {
      callIdx += 1;
      return callIdx === 1 ? firstQuery.promise : secondQuery.promise;
    });

    const p1 = useAppStore.getState().refreshPlatformState();
    const p2 = useAppStore.getState().refreshPlatformState();

    secondQuery.resolve({
      exists: true,
      trusted: false,
      certPath: "/certs/mitmproxy-ca-cert.pem",
      fingerprintSha256: "NEWER_FP_B",
      platform: "macos",
    });
    await p2;
    expect(useAppStore.getState().caCert?.fingerprintSha256).toBe("NEWER_FP_B");

    firstQuery.resolve({
      exists: true,
      trusted: true,
      certPath: "/certs/mitmproxy-ca-cert.pem",
      fingerprintSha256: "STALE_FP_A",
      platform: "macos",
    });
    await p1;

    expect(useAppStore.getState().caCert?.fingerprintSha256).toBe("NEWER_FP_B");
    expect(useAppStore.getState().caCert?.trusted).toBe(false);
  });
});
