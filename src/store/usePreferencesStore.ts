import { create } from "zustand";
import { getPlatformInfo, isTauriRuntime, setWindowTheme } from "@/services/tauriBridge";
import type { PlatformInfo } from "@/types/ipc";

export type ThemeMode = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";
export type AppLocale = "en" | "zh-CN";
export type UiDensity = "compact" | "default" | "comfortable";
export type CodeFontSize = 11 | 12 | 13 | 14;

const STORAGE_THEME = "glassproxy.theme";
const STORAGE_LOCALE = "glassproxy.locale";
const STORAGE_DENSITY = "glassproxy.density";
const STORAGE_CODE_FONT = "glassproxy.codeFontSize";
const STORAGE_AUTO_CHECK_UPDATES = "glassproxy.autoCheckUpdates";
const STORAGE_SKIPPED_UPDATE_VERSION = "glassproxy.skippedUpdateVersion";

function safeGetItem(key: string): string | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage.getItem(key) : null;
  } catch {
    return null;
  }
}

function safeSetItem(key: string, value: string): void {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(key, value);
    }
  } catch {
    // Ignore storage quota / privacy mode errors
  }
}

function safeRemoveItem(key: string): void {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.removeItem(key);
    }
  } catch {
    // Ignore
  }
}

export function getSystemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return "dark";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function detectInitialLocale(): AppLocale {
  const stored = safeGetItem(STORAGE_LOCALE);
  if (stored === "zh-CN" || stored === "en") return stored;
  if (typeof navigator !== "undefined" && /^zh/i.test(navigator.language || "")) {
    return "zh-CN";
  }
  return "en";
}

function detectInitialThemeMode(): ThemeMode {
  const stored = safeGetItem(STORAGE_THEME);
  if (stored === "light" || stored === "dark") return stored;
  return "system";
}

function detectInitialDensity(): UiDensity {
  const stored = safeGetItem(STORAGE_DENSITY);
  if (stored === "compact" || stored === "default" || stored === "comfortable") return stored;
  return "default";
}

function detectInitialCodeFontSize(): CodeFontSize {
  const raw = Number(safeGetItem(STORAGE_CODE_FONT));
  if (raw === 11 || raw === 12 || raw === 13 || raw === 14) return raw;
  return 12;
}

function detectInitialAutoCheckUpdates(): boolean {
  const stored = safeGetItem(STORAGE_AUTO_CHECK_UPDATES);
  if (stored === "false") return false;
  return true;
}

function detectInitialSkippedUpdateVersion(): string | null {
  const stored = safeGetItem(STORAGE_SKIPPED_UPDATE_VERSION)?.trim();
  return stored ? stored : null;
}

function applyThemeToDom(mode: ThemeMode): void {
  if (typeof document === "undefined") return;
  let meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (!meta) {
    meta = document.createElement("meta");
    meta.name = "color-scheme";
    document.head.appendChild(meta);
  }
  meta.content = mode === "system" ? "light dark" : mode;
}

function applyLocaleToDom(locale: AppLocale): void {
  if (typeof document !== "undefined") {
    document.documentElement.lang = locale;
  }
}

function applyDensityToDom(density: UiDensity): void {
  if (typeof document !== "undefined") {
    document.documentElement.dataset.density = density;
  }
}

function applyCodeFontSizeToDom(size: CodeFontSize): void {
  if (typeof document !== "undefined") {
    document.documentElement.style.setProperty("--gp-code-size", `${size}px`);
  }
}

function resolveTheme(mode: ThemeMode, systemTheme: ResolvedTheme): ResolvedTheme {
  return mode === "system" ? systemTheme : mode;
}

interface PreferencesState {
  themeMode: ThemeMode;
  systemTheme: ResolvedTheme;
  resolvedTheme: ResolvedTheme;
  locale: AppLocale;
  density: UiDensity;
  codeFontSize: CodeFontSize;
  autoCheckUpdates: boolean;
  skippedUpdateVersion: string | null;
  platformInfo: PlatformInfo;
  initialized: boolean;

  initPreferences: () => void;
  setThemeMode: (mode: ThemeMode) => void;
  setLocale: (locale: AppLocale) => void;
  setDensity: (density: UiDensity) => void;
  setCodeFontSize: (size: CodeFontSize) => void;
  setAutoCheckUpdates: (enabled: boolean) => void;
  setSkippedUpdateVersion: (version: string | null) => void;
}

let mediaListenerAttached = false;

const initialThemeMode = detectInitialThemeMode();
const initialSystemTheme = getSystemTheme();

export const usePreferencesStore = create<PreferencesState>((set, get) => ({
  themeMode: initialThemeMode,
  systemTheme: initialSystemTheme,
  resolvedTheme: resolveTheme(initialThemeMode, initialSystemTheme),
  locale: detectInitialLocale(),
  density: detectInitialDensity(),
  codeFontSize: detectInitialCodeFontSize(),
  autoCheckUpdates: detectInitialAutoCheckUpdates(),
  skippedUpdateVersion: detectInitialSkippedUpdateVersion(),
  platformInfo: {
    os:
      typeof navigator !== "undefined" && /mac/i.test(navigator.platform || navigator.userAgent)
        ? "macos"
        : typeof navigator !== "undefined" && /win/i.test(navigator.platform || navigator.userAgent)
          ? "windows"
          : "linux",
    overlayTitlebar:
      isTauriRuntime() &&
      typeof navigator !== "undefined" &&
      /mac/i.test(navigator.platform || navigator.userAgent),
  },
  initialized: false,

  initPreferences: () => {
    const state = get();
    applyThemeToDom(state.themeMode);
    applyLocaleToDom(state.locale);
    applyDensityToDom(state.density);
    applyCodeFontSizeToDom(state.codeFontSize);

    if (isTauriRuntime()) {
      void setWindowTheme(state.themeMode).catch(() => {});
      void getPlatformInfo()
        .then((info) => set({ platformInfo: info }))
        .catch(() => {});
    }

    if (!mediaListenerAttached && typeof window !== "undefined" && typeof window.matchMedia === "function") {
      mediaListenerAttached = true;
      const mq = window.matchMedia("(prefers-color-scheme: dark)");
      const onChange = (e: MediaQueryListEvent) => {
        const nextSys: ResolvedTheme = e.matches ? "dark" : "light";
        const curMode = get().themeMode;
        // Never erase an explicit user override when OS preference happens to match it
        set({
          systemTheme: nextSys,
          resolvedTheme: resolveTheme(curMode, nextSys),
        });
      };
      mq.addEventListener("change", onChange);

      window.addEventListener("storage", (e) => {
        if (e.key === STORAGE_THEME) {
          const nextMode: ThemeMode =
            e.newValue === "light" || e.newValue === "dark" ? e.newValue : "system";
          applyThemeToDom(nextMode);
          set({
            themeMode: nextMode,
            resolvedTheme: resolveTheme(nextMode, get().systemTheme),
          });
        } else if (e.key === STORAGE_LOCALE && (e.newValue === "en" || e.newValue === "zh-CN")) {
          applyLocaleToDom(e.newValue);
          set({ locale: e.newValue });
        }
      });
    }

    set({ initialized: true });
  },

  setThemeMode: (mode) => {
    if (mode === "system") {
      safeRemoveItem(STORAGE_THEME);
    } else {
      safeSetItem(STORAGE_THEME, mode);
    }
    applyThemeToDom(mode);
    const sys = getSystemTheme();
    set({
      themeMode: mode,
      systemTheme: sys,
      resolvedTheme: resolveTheme(mode, sys),
    });
    if (isTauriRuntime()) {
      void setWindowTheme(mode).catch(() => {});
    }
  },

  setLocale: (locale) => {
    safeSetItem(STORAGE_LOCALE, locale);
    applyLocaleToDom(locale);
    set({ locale });
  },

  setDensity: (density) => {
    safeSetItem(STORAGE_DENSITY, density);
    applyDensityToDom(density);
    set({ density });
  },

  setCodeFontSize: (size) => {
    safeSetItem(STORAGE_CODE_FONT, String(size));
    applyCodeFontSizeToDom(size);
    set({ codeFontSize: size });
  },

  setAutoCheckUpdates: (enabled) => {
    safeSetItem(STORAGE_AUTO_CHECK_UPDATES, enabled ? "true" : "false");
    set({ autoCheckUpdates: enabled });
  },

  setSkippedUpdateVersion: (version) => {
    const clean = version?.trim() || null;
    if (clean) {
      safeSetItem(STORAGE_SKIPPED_UPDATE_VERSION, clean);
    } else {
      safeRemoveItem(STORAGE_SKIPPED_UPDATE_VERSION);
    }
    set({ skippedUpdateVersion: clean });
  },
}));
