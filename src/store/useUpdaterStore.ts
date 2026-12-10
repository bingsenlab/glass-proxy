import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { create } from "zustand";
import { t as tr } from "@/i18n";
import {
  checkForUpdate as ipcCheckForUpdate,
  downloadAndInstallUpdate as ipcDownloadAndInstallUpdate,
  getAppVersion as ipcGetAppVersion,
  isTauriRuntime,
  openReleasePage as ipcOpenReleasePage,
} from "@/services/tauriBridge";
import type { UpdateCheckResult, UpdaterProgressEvent } from "@/types/ipc";
import { useAppStore } from "./useAppStore";
import { useLayoutStore } from "./useLayoutStore";
import { usePreferencesStore } from "./usePreferencesStore";

export type UpdaterStatus =
  | "idle"
  | "checking"
  | "up-to-date"
  | "available"
  | "downloading"
  | "verifying"
  | "installing"
  | "restarting"
  | "error"
  | "unconfigured";

export interface UpdaterProgress {
  downloadedBytes: number;
  totalBytes: number | null;
  percent: number | null;
}

interface ParsedInvokeError {
  code?: string;
  message: string;
  hint?: string;
}

const DEFAULT_RELEASES_URL = "https://github.com/bingsenlab/glass-proxy/releases/latest";

function parseInvokeError(err: unknown): ParsedInvokeError {
  if (err && typeof err === "object") {
    const rec = err as Record<string, unknown>;
    if (typeof rec.message === "string" && rec.message.trim()) {
      return {
        code: typeof rec.code === "string" ? rec.code : undefined,
        message: rec.message.trim(),
        hint: typeof rec.hint === "string" && rec.hint.trim() ? rec.hint.trim() : undefined,
      };
    }
  }
  if (err instanceof Error && err.message.trim()) {
    return { message: err.message.trim() };
  }
  const raw = String(err ?? "").trim();
  return { message: raw || "Unknown updater error" };
}

function formatErrorDisplay(parsed: ParsedInvokeError): string {
  return parsed.hint ? `${parsed.message} ${parsed.hint}` : parsed.message;
}

interface UpdaterStoreState {
  initialized: boolean;
  currentVersion: string;
  updaterConfigured: boolean;
  releasesUrl: string;
  status: UpdaterStatus;
  updateInfo: UpdateCheckResult | null;
  progress: UpdaterProgress;
  error: string | null;
  engineStoppedOnInstallError: boolean;
  lastCheckedAt: number | null;

  initUpdater: () => Promise<void>;
  checkForUpdates: (opts?: { silent?: boolean; openModalIfAvailable?: boolean }) => Promise<void>;
  installUpdate: () => Promise<void>;
  skipAvailableVersion: () => void;
  openManualDownload: (url?: string) => Promise<void>;
  clearError: () => void;
}

let progressUnlisten: UnlistenFn | null = null;
let initPromise: Promise<void> | null = null;
let activeCheckSeq = 0;

function isInstallLifecycleStatus(status: UpdaterStatus): boolean {
  return (
    status === "downloading" ||
    status === "verifying" ||
    status === "installing" ||
    status === "restarting"
  );
}

export function __resetUpdaterStoreInternalsForTest(): void {
  if (progressUnlisten) {
    progressUnlisten();
    progressUnlisten = null;
  }
  initPromise = null;
  activeCheckSeq = 0;
}

export const useUpdaterStore = create<UpdaterStoreState>((set, get) => ({
  initialized: false,
  currentVersion: "",
  updaterConfigured: false,
  releasesUrl: DEFAULT_RELEASES_URL,
  status: "idle",
  updateInfo: null,
  progress: { downloadedBytes: 0, totalBytes: null, percent: null },
  error: null,
  engineStoppedOnInstallError: false,
  lastCheckedAt: null,

  initUpdater: async () => {
    if (get().initialized) return;
    if (initPromise) return initPromise;

    initPromise = (async () => {
      if (!isTauriRuntime()) {
        set({ initialized: true });
        return;
      }

      if (!progressUnlisten) {
        try {
          progressUnlisten = await listen<UpdaterProgressEvent>("updater-progress", (event) => {
            const payload = event.payload;
            if (!payload) return;
            const total = payload.totalBytes && payload.totalBytes > 0 ? payload.totalBytes : null;
            const percent = total
              ? Math.min(100, Math.round((payload.downloadedBytes / total) * 100))
              : null;
            set({
              status: payload.phase,
              progress: {
                downloadedBytes: payload.downloadedBytes,
                totalBytes: total,
                percent,
              },
            });
          });
        } catch {
          // Non-fatal in minimal environments
        }
      }

      try {
        const info = await ipcGetAppVersion();
        set({
          currentVersion: info.version,
          updaterConfigured: info.updaterConfigured,
          releasesUrl: info.releasesUrl || DEFAULT_RELEASES_URL,
          initialized: true,
        });
      } catch {
        set({ initialized: true });
      }
    })();

    try {
      await initPromise;
    } finally {
      initPromise = null;
    }
  },

  checkForUpdates: async (opts = {}) => {
    const { silent = false, openModalIfAvailable = true } = opts;
    const currentStatus = get().status;
    if (currentStatus === "checking" || isInstallLifecycleStatus(currentStatus)) {
      return;
    }

    if (!isTauriRuntime()) {
      if (!silent) {
        useAppStore.getState().showToast("info", tr("updater.desktopOnly"));
      }
      return;
    }

    const reqSeq = ++activeCheckSeq;
    set({
      status: "checking",
      error: null,
      engineStoppedOnInstallError: false,
    });

    try {
      const res = await ipcCheckForUpdate();
      // Discard stale check response if superseded or if an install has already started.
      if (reqSeq !== activeCheckSeq || isInstallLifecycleStatus(get().status)) {
        return;
      }
      const now = Date.now();

      if (!res.configured) {
        set({
          currentVersion: res.currentVersion || get().currentVersion,
          updaterConfigured: false,
          releasesUrl: res.releaseUrl || get().releasesUrl,
          status: "unconfigured",
          updateInfo: null,
          lastCheckedAt: now,
          error: null,
        });
        if (!silent) {
          useAppStore.getState().showToast("info", tr("updater.notConfiguredToast"));
        }
        return;
      }

      if (res.available && res.version) {
        set({
          currentVersion: res.currentVersion || get().currentVersion,
          updaterConfigured: true,
          releasesUrl: res.releaseUrl || get().releasesUrl,
          status: "available",
          updateInfo: res,
          lastCheckedAt: now,
          error: null,
        });

        if (!silent) {
          if (usePreferencesStore.getState().skippedUpdateVersion === res.version) {
            usePreferencesStore.getState().setSkippedUpdateVersion(null);
          }
          if (openModalIfAvailable) {
            useLayoutStore.getState().setUpdateModalOpen(true);
          }
        }
      } else {
        set({
          currentVersion: res.currentVersion || get().currentVersion,
          updaterConfigured: true,
          releasesUrl: res.releaseUrl || get().releasesUrl,
          status: "up-to-date",
          updateInfo: null,
          lastCheckedAt: now,
          error: null,
        });
        if (!silent) {
          useAppStore.getState().showToast(
            "success",
            tr("updater.upToDateToast", {
              version: res.currentVersion || get().currentVersion,
            }),
          );
        }
      }
    } catch (err) {
      if (reqSeq !== activeCheckSeq || isInstallLifecycleStatus(get().status)) {
        return;
      }
      const parsed = parseInvokeError(err);
      const msg = formatErrorDisplay(parsed);
      set({
        status: "error",
        error: msg,
        lastCheckedAt: Date.now(),
      });
      if (!silent) {
        useAppStore.getState().showToast("error", tr("updater.checkFailedToast", { error: msg }));
      }
    }
  },

  installUpdate: async () => {
    const state = get();
    if (state.status === "checking" || isInstallLifecycleStatus(state.status)) {
      return;
    }
    if (!state.updateInfo?.available || !state.updateInfo.version) {
      return;
    }

    // Invalidate any previous check sequence so nothing can overwrite active install status.
    activeCheckSeq += 1;
    const expectedVersion = state.updateInfo.version;
    set({
      status: "downloading",
      error: null,
      engineStoppedOnInstallError: false,
      progress: { downloadedBytes: 0, totalBytes: null, percent: null },
    });

    try {
      await ipcDownloadAndInstallUpdate(expectedVersion);
    } catch (err) {
      const parsed = parseInvokeError(err);
      const msg = formatErrorDisplay(parsed);
      const engineStopped = parsed.code === "UPDATER_INSTALL_FAILED";
      set({
        status: "error",
        error: msg,
        engineStoppedOnInstallError: engineStopped,
      });
      useAppStore.getState().showToast("error", msg);
    }
  },

  skipAvailableVersion: () => {
    const ver = get().updateInfo?.version;
    if (ver) {
      usePreferencesStore.getState().setSkippedUpdateVersion(ver);
    }
    useLayoutStore.getState().setUpdateModalOpen(false);
  },

  openManualDownload: async (url?: string) => {
    const target = url || get().updateInfo?.releaseUrl || get().releasesUrl || DEFAULT_RELEASES_URL;
    try {
      if (isTauriRuntime()) {
        await ipcOpenReleasePage(target);
      } else if (typeof window !== "undefined") {
        window.open(target, "_blank", "noopener,noreferrer");
      }
    } catch (err) {
      const parsed = parseInvokeError(err);
      useAppStore.getState().showToast("error", parsed.message);
    }
  },

  clearError: () => set({ error: null }),
}));
