import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AppVersionInfo, UpdateCheckResult, UpdaterProgressEvent } from "@/types/ipc";

const mocks = vi.hoisted(() => ({
  getAppVersion: vi.fn<() => Promise<AppVersionInfo>>(),
  checkForUpdate: vi.fn<() => Promise<UpdateCheckResult>>(),
  downloadAndInstallUpdate: vi.fn<(expectedVersion?: string | null) => Promise<void>>(),
  openReleasePage: vi.fn<(url?: string) => Promise<void>>(),
  tauriRuntime: true,
  listenedEventName: null as string | null,
  progressHandler: null as ((event: { payload: UpdaterProgressEvent }) => void) | null,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, cb: (event: { payload: UpdaterProgressEvent }) => void) => {
    mocks.listenedEventName = name;
    mocks.progressHandler = cb;
    return () => {
      mocks.progressHandler = null;
    };
  }),
}));

vi.mock("@/services/tauriBridge", async (importOriginal) => {
  const orig = await importOriginal<typeof import("@/services/tauriBridge")>();
  return {
    ...orig,
    isTauriRuntime: () => mocks.tauriRuntime,
    getAppVersion: () => mocks.getAppVersion(),
    checkForUpdate: () => mocks.checkForUpdate(),
    downloadAndInstallUpdate: (expectedVersion?: string | null) =>
      mocks.downloadAndInstallUpdate(expectedVersion),
    openReleasePage: (url?: string) => mocks.openReleasePage(url),
  };
});

import { useAppStore } from "../useAppStore";
import { useLayoutStore } from "../useLayoutStore";
import { usePreferencesStore } from "../usePreferencesStore";
import {
  __resetUpdaterStoreInternalsForTest,
  useUpdaterStore,
} from "../useUpdaterStore";

describe("useUpdaterStore", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    localStorage.clear();
    mocks.tauriRuntime = true;
    mocks.listenedEventName = null;
    mocks.progressHandler = null;
    __resetUpdaterStoreInternalsForTest();

    useAppStore.setState({ toast: null });
    useLayoutStore.setState({ updateModalOpen: false });
    usePreferencesStore.setState({
      locale: "en",
      autoCheckUpdates: true,
      skippedUpdateVersion: null,
    });
    useUpdaterStore.setState({
      initialized: false,
      currentVersion: "",
      updaterConfigured: false,
      releasesUrl: "https://github.com/bingsenlab/glass-proxy/releases/latest",
      status: "idle",
      updateInfo: null,
      progress: { downloadedBytes: 0, totalBytes: null, percent: null },
      error: null,
      engineStoppedOnInstallError: false,
      lastCheckedAt: null,
    });
  });

  it("loads version info and tracks full progress lifecycle on updater-progress channel", async () => {
    mocks.getAppVersion.mockResolvedValue({
      version: "0.3.1",
      platform: "macos",
      arch: "aarch64",
      updaterConfigured: true,
      releasesUrl: "https://github.com/bingsenlab/glass-proxy/releases/latest",
    });

    await useUpdaterStore.getState().initUpdater();
    expect(useUpdaterStore.getState().currentVersion).toBe("0.3.1");
    expect(useUpdaterStore.getState().updaterConfigured).toBe(true);
    expect(mocks.listenedEventName).toBe("updater-progress");
    expect(mocks.progressHandler).not.toBeNull();

    mocks.progressHandler?.({
      payload: { phase: "downloading", downloadedBytes: 500, totalBytes: 1000 },
    });
    expect(useUpdaterStore.getState().status).toBe("downloading");
    expect(useUpdaterStore.getState().progress).toEqual({
      downloadedBytes: 500,
      totalBytes: 1000,
      percent: 50,
    });

    mocks.progressHandler?.({
      payload: { phase: "verifying", downloadedBytes: 1000, totalBytes: 1000 },
    });
    expect(useUpdaterStore.getState().status).toBe("verifying");
    expect(useUpdaterStore.getState().progress.downloadedBytes).toBe(1000);
    expect(useUpdaterStore.getState().progress.percent).toBe(100);

    mocks.progressHandler?.({
      payload: { phase: "installing", downloadedBytes: 1000, totalBytes: 1000 },
    });
    expect(useUpdaterStore.getState().status).toBe("installing");

    mocks.progressHandler?.({
      payload: { phase: "restarting", downloadedBytes: 1, totalBytes: 1 },
    });
    expect(useUpdaterStore.getState().status).toBe("restarting");
  });

  it("handles silent vs manual update availability and skip version", async () => {
    mocks.checkForUpdate.mockResolvedValue({
      currentVersion: "0.3.1",
      available: true,
      configured: true,
      version: "0.3.2",
      date: "2026-12-12T00:00:00Z",
      body: "### Added\n- Theme presets",
      releaseUrl: "https://github.com/bingsenlab/glass-proxy/releases/tag/v0.3.2",
    });

    // Silent check sets available state without interrupting by opening modal
    await useUpdaterStore.getState().checkForUpdates({ silent: true });
    expect(useUpdaterStore.getState().status).toBe("available");
    expect(useUpdaterStore.getState().updateInfo?.version).toBe("0.3.2");
    expect(useLayoutStore.getState().updateModalOpen).toBe(false);

    // Skipping version persists to preferences and closes modal
    useLayoutStore.getState().setUpdateModalOpen(true);
    useUpdaterStore.getState().skipAvailableVersion();
    expect(usePreferencesStore.getState().skippedUpdateVersion).toBe("0.3.2");
    expect(useLayoutStore.getState().updateModalOpen).toBe(false);

    // Explicit manual check clears skipped state for that version and opens modal
    await useUpdaterStore.getState().checkForUpdates({ silent: false });
    expect(usePreferencesStore.getState().skippedUpdateVersion).toBeNull();
    expect(useLayoutStore.getState().updateModalOpen).toBe(true);
  });

  it("reports up-to-date and unconfigured builds cleanly without opening modal", async () => {
    mocks.checkForUpdate.mockResolvedValueOnce({
      currentVersion: "0.3.1",
      available: false,
      configured: true,
      version: null,
      date: null,
      body: null,
      releaseUrl: "https://github.com/bingsenlab/glass-proxy/releases/latest",
    });

    await useUpdaterStore.getState().checkForUpdates({ silent: false });
    expect(useUpdaterStore.getState().status).toBe("up-to-date");
    expect(useAppStore.getState().toast?.tone).toBe("success");

    mocks.checkForUpdate.mockResolvedValueOnce({
      currentVersion: "0.3.1",
      available: false,
      configured: false,
      version: null,
      date: null,
      body: null,
      releaseUrl: "https://github.com/bingsenlab/glass-proxy/releases/latest",
    });

    await useUpdaterStore.getState().checkForUpdates({ silent: false });
    expect(useUpdaterStore.getState().status).toBe("unconfigured");
    expect(useAppStore.getState().toast?.tone).toBe("info");
  });

  it("blocks install while checking and prevents stale check results from overwriting an active download", async () => {
    let resolveCheck!: (val: UpdateCheckResult) => void;
    mocks.checkForUpdate.mockReturnValueOnce(
      new Promise<UpdateCheckResult>((resolve) => {
        resolveCheck = resolve;
      }),
    );

    useUpdaterStore.setState({
      status: "available",
      updateInfo: {
        currentVersion: "0.3.1",
        available: true,
        configured: true,
        version: "0.3.2",
        date: null,
        body: null,
        releaseUrl: "https://github.com/bingsenlab/glass-proxy/releases/tag/v0.3.2",
      },
    });

    // Start delayed check while previous updateInfo is still present
    const pendingCheck = useUpdaterStore.getState().checkForUpdates({ silent: true });
    expect(useUpdaterStore.getState().status).toBe("checking");

    // Attempting install during an in-flight check MUST be ignored
    await useUpdaterStore.getState().installUpdate();
    expect(mocks.downloadAndInstallUpdate).not.toHaveBeenCalled();

    // Finish the check cleanly -> now install is permitted and passes expectedVersion
    resolveCheck({
      currentVersion: "0.3.1",
      available: true,
      configured: true,
      version: "0.3.2",
      date: null,
      body: null,
      releaseUrl: "https://github.com/bingsenlab/glass-proxy/releases/tag/v0.3.2",
    });
    await pendingCheck;
    expect(useUpdaterStore.getState().status).toBe("available");

    let resolveInstall!: () => void;
    mocks.downloadAndInstallUpdate.mockReturnValueOnce(
      new Promise<void>((resolve) => {
        resolveInstall = resolve;
      }),
    );

    const pendingInstall = useUpdaterStore.getState().installUpdate();
    expect(useUpdaterStore.getState().status).toBe("downloading");
    expect(mocks.downloadAndInstallUpdate).toHaveBeenCalledWith("0.3.2");

    // A check requested during active download MUST be ignored
    await useUpdaterStore.getState().checkForUpdates({ silent: true });
    expect(mocks.checkForUpdate).toHaveBeenCalledTimes(1);
    expect(useUpdaterStore.getState().status).toBe("downloading");

    resolveInstall();
    await pendingInstall;
  });

  it("distinguishes pre-shutdown proxy restore failures from post-shutdown UPDATER_INSTALL_FAILED", async () => {
    mocks.checkForUpdate.mockRejectedValueOnce({
      code: "UPDATER_TIMEOUT",
      message: "Timed out after 20s",
    });

    await useUpdaterStore.getState().checkForUpdates({ silent: true });
    expect(useUpdaterStore.getState().status).toBe("error");
    expect(useAppStore.getState().toast).toBeNull();

    useUpdaterStore.setState({
      status: "available",
      updateInfo: {
        currentVersion: "0.3.1",
        available: true,
        configured: true,
        version: "0.3.2",
        date: null,
        body: null,
        releaseUrl: "https://github.com/bingsenlab/glass-proxy/releases/tag/v0.3.2",
      },
    });

    // Proxy restore failure aborts BEFORE stopping sidecar -> engineStoppedOnInstallError stays false
    mocks.downloadAndInstallUpdate.mockRejectedValueOnce({
      code: "UPDATER_PROXY_RESTORE_FAILED",
      message: "Failed to restore OS System Proxy before updating",
    });
    await useUpdaterStore.getState().installUpdate();
    expect(useUpdaterStore.getState().status).toBe("error");
    expect(useUpdaterStore.getState().engineStoppedOnInstallError).toBe(false);

    // Post-shutdown installer failure sets engineStoppedOnInstallError = true
    mocks.downloadAndInstallUpdate.mockRejectedValueOnce({
      code: "UPDATER_INSTALL_FAILED",
      message: "Permission denied writing /Applications/GlassProxy.app",
      hint: "Download manually from GitHub Releases.",
    });

    await useUpdaterStore.getState().installUpdate();
    expect(useUpdaterStore.getState().status).toBe("error");
    expect(useUpdaterStore.getState().engineStoppedOnInstallError).toBe(true);
    expect(useUpdaterStore.getState().error).toContain("Permission denied");
  });
});
