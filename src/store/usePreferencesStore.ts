import { create } from "zustand";
import { getPlatformInfo, isTauriRuntime, setWindowTheme } from "@/services/tauriBridge";
import {
  DEFAULT_PRISM_ATMOSPHERE,
  DEFAULT_THEME_PRESET,
  isPrismAtmosphere,
  isThemePreset,
  type PrismAtmosphere,
  type ThemePreset,
} from "@/styles/themes";
import type { PlatformInfo } from "@/types/ipc";
import { MAX_SCOPE_PATTERNS, normalizeScopePattern } from "@/utils/format";

export type { PrismAtmosphere, ThemePreset };
export type ThemeMode = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";
export type AppLocale = "en" | "zh-CN";
export type UiDensity = "compact" | "default" | "comfortable";
export type CodeFontSize = 11 | 12 | 13 | 14;
export type FlowViewMode = "sequence" | "structure";

const STORAGE_THEME = "glassproxy.theme";
const STORAGE_THEME_PRESET = "glassproxy.themePreset";
const STORAGE_PRISM_ATMOSPHERE = "glassproxy.prismAtmosphere";
const STORAGE_LOCALE = "glassproxy.locale";
const STORAGE_DENSITY = "glassproxy.density";
const STORAGE_CODE_FONT = "glassproxy.codeFontSize";
const STORAGE_AUTO_CHECK_UPDATES = "glassproxy.autoCheckUpdates";
const STORAGE_SKIPPED_UPDATE_VERSION = "glassproxy.skippedUpdateVersion";
const STORAGE_FLOW_VIEW_MODE = "glassproxy.flowViewMode";
const STORAGE_FOCUS_ENABLED = "glassproxy.focusEnabled";
const STORAGE_FOCUS_PATTERNS = "glassproxy.focusPatterns";
const STORAGE_EXCLUDE_ENABLED = "glassproxy.excludeEnabled";
const STORAGE_EXCLUDE_PATTERNS = "glassproxy.excludePatterns";
const STORAGE_SEQUENCE_FOCUS_ONLY = "glassproxy.sequenceFocusOnly";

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
    return "light";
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

function detectInitialThemePreset(): ThemePreset {
  const stored = safeGetItem(STORAGE_THEME_PRESET);
  return isThemePreset(stored) ? stored : DEFAULT_THEME_PRESET;
}

function detectInitialPrismAtmosphere(): PrismAtmosphere {
  const stored = safeGetItem(STORAGE_PRISM_ATMOSPHERE);
  return isPrismAtmosphere(stored) ? stored : DEFAULT_PRISM_ATMOSPHERE;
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

function detectInitialFlowViewMode(): FlowViewMode {
  return safeGetItem(STORAGE_FLOW_VIEW_MODE) === "structure" ? "structure" : "sequence";
}

function detectInitialBool(key: string, fallback = false): boolean {
  const stored = safeGetItem(key);
  if (stored === "true") return true;
  if (stored === "false") return false;
  return fallback;
}

function parsePatternList(raw: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const seen = new Set<string>();
    const out: string[] = [];
    for (const item of parsed) {
      if (typeof item !== "string") continue;
      const norm = normalizeScopePattern(item);
      if (norm && !seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
        if (out.length >= MAX_SCOPE_PATTERNS) break;
      }
    }
    return out;
  } catch {
    return [];
  }
}

function detectInitialPatternList(key: string): string[] {
  return parsePatternList(safeGetItem(key));
}

function persistPatternList(key: string, patterns: string[]): void {
  if (patterns.length === 0) {
    safeRemoveItem(key);
  } else {
    safeSetItem(key, JSON.stringify(patterns));
  }
}

function applyThemeToDom(
  preset: ThemePreset,
  atmosphere: PrismAtmosphere,
  mode: ThemeMode,
  resolved: ResolvedTheme,
): void {
  if (typeof document === "undefined") return;
  document.documentElement.dataset.theme = preset;
  document.documentElement.dataset.prismAtmosphere = atmosphere;
  document.documentElement.dataset.resolvedTheme = resolved;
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
  themePreset: ThemePreset;
  prismAtmosphere: PrismAtmosphere;
  themeMode: ThemeMode;
  systemTheme: ResolvedTheme;
  resolvedTheme: ResolvedTheme;
  locale: AppLocale;
  density: UiDensity;
  codeFontSize: CodeFontSize;
  autoCheckUpdates: boolean;
  skippedUpdateVersion: string | null;
  flowViewMode: FlowViewMode;
  focusEnabled: boolean;
  focusPatterns: string[];
  excludeEnabled: boolean;
  excludePatterns: string[];
  sequenceFocusOnly: boolean;
  platformInfo: PlatformInfo;
  initialized: boolean;

  initPreferences: () => void;
  setThemePreset: (preset: ThemePreset) => void;
  setPrismAtmosphere: (atmosphere: PrismAtmosphere) => void;
  setThemeMode: (mode: ThemeMode) => void;
  setLocale: (locale: AppLocale) => void;
  setDensity: (density: UiDensity) => void;
  setCodeFontSize: (size: CodeFontSize) => void;
  setAutoCheckUpdates: (enabled: boolean) => void;
  setSkippedUpdateVersion: (version: string | null) => void;
  setFlowViewMode: (mode: FlowViewMode) => void;
  setFocusEnabled: (enabled: boolean) => void;
  addFocusPattern: (raw: string) => string | null;
  removeFocusPattern: (pattern: string) => void;
  toggleFocusPattern: (raw: string) => boolean;
  clearFocusPatterns: () => void;
  setExcludeEnabled: (enabled: boolean) => void;
  addExcludePattern: (raw: string) => string | null;
  removeExcludePattern: (pattern: string) => void;
  clearExcludePatterns: () => void;
  setSequenceFocusOnly: (enabled: boolean) => void;
}

let mediaListenerAttached = false;

const initialThemePreset = detectInitialThemePreset();
const initialPrismAtmosphere = detectInitialPrismAtmosphere();
const initialThemeMode = detectInitialThemeMode();
const initialSystemTheme = getSystemTheme();

export const usePreferencesStore = create<PreferencesState>((set, get) => ({
  themePreset: initialThemePreset,
  prismAtmosphere: initialPrismAtmosphere,
  themeMode: initialThemeMode,
  systemTheme: initialSystemTheme,
  resolvedTheme: resolveTheme(initialThemeMode, initialSystemTheme),
  locale: detectInitialLocale(),
  density: detectInitialDensity(),
  codeFontSize: detectInitialCodeFontSize(),
  autoCheckUpdates: detectInitialAutoCheckUpdates(),
  skippedUpdateVersion: detectInitialSkippedUpdateVersion(),
  flowViewMode: detectInitialFlowViewMode(),
  focusEnabled: detectInitialBool(STORAGE_FOCUS_ENABLED, false),
  focusPatterns: detectInitialPatternList(STORAGE_FOCUS_PATTERNS),
  excludeEnabled: detectInitialBool(STORAGE_EXCLUDE_ENABLED, false),
  excludePatterns: detectInitialPatternList(STORAGE_EXCLUDE_PATTERNS),
  sequenceFocusOnly: detectInitialBool(STORAGE_SEQUENCE_FOCUS_ONLY, false),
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
    const resolved = resolveTheme(state.themeMode, state.systemTheme);
    applyThemeToDom(state.themePreset, state.prismAtmosphere, state.themeMode, resolved);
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
        const cur = get();
        const nextResolved = resolveTheme(cur.themeMode, nextSys);
        // Never erase an explicit user override when OS preference happens to match it
        applyThemeToDom(cur.themePreset, cur.prismAtmosphere, cur.themeMode, nextResolved);
        set({
          systemTheme: nextSys,
          resolvedTheme: nextResolved,
        });
      };
      mq.addEventListener("change", onChange);

      window.addEventListener("storage", (e) => {
        if (e.key === STORAGE_THEME) {
          const nextMode: ThemeMode =
            e.newValue === "light" || e.newValue === "dark" ? e.newValue : "system";
          const cur = get();
          const nextResolved = resolveTheme(nextMode, cur.systemTheme);
          applyThemeToDom(cur.themePreset, cur.prismAtmosphere, nextMode, nextResolved);
          set({
            themeMode: nextMode,
            resolvedTheme: nextResolved,
          });
        } else if (e.key === STORAGE_THEME_PRESET) {
          const nextPreset: ThemePreset = isThemePreset(e.newValue)
            ? e.newValue
            : DEFAULT_THEME_PRESET;
          const cur = get();
          applyThemeToDom(nextPreset, cur.prismAtmosphere, cur.themeMode, cur.resolvedTheme);
          set({ themePreset: nextPreset });
        } else if (e.key === STORAGE_PRISM_ATMOSPHERE) {
          const nextAtmo: PrismAtmosphere = isPrismAtmosphere(e.newValue)
            ? e.newValue
            : DEFAULT_PRISM_ATMOSPHERE;
          const cur = get();
          applyThemeToDom(cur.themePreset, nextAtmo, cur.themeMode, cur.resolvedTheme);
          set({ prismAtmosphere: nextAtmo });
        } else if (e.key === STORAGE_LOCALE && (e.newValue === "en" || e.newValue === "zh-CN")) {
          applyLocaleToDom(e.newValue);
          set({ locale: e.newValue });
        } else if (e.key === STORAGE_FLOW_VIEW_MODE) {
          set({ flowViewMode: e.newValue === "structure" ? "structure" : "sequence" });
        } else if (e.key === STORAGE_FOCUS_ENABLED) {
          set({ focusEnabled: e.newValue === "true" });
        } else if (e.key === STORAGE_FOCUS_PATTERNS) {
          set({ focusPatterns: parsePatternList(e.newValue) });
        } else if (e.key === STORAGE_EXCLUDE_ENABLED) {
          set({ excludeEnabled: e.newValue === "true" });
        } else if (e.key === STORAGE_EXCLUDE_PATTERNS) {
          set({ excludePatterns: parsePatternList(e.newValue) });
        } else if (e.key === STORAGE_SEQUENCE_FOCUS_ONLY) {
          set({ sequenceFocusOnly: e.newValue === "true" });
        }
      });
    }

    set({ initialized: true });
  },

  setThemePreset: (preset) => {
    const validPreset: ThemePreset = isThemePreset(preset) ? preset : DEFAULT_THEME_PRESET;
    if (validPreset === DEFAULT_THEME_PRESET) {
      safeRemoveItem(STORAGE_THEME_PRESET);
    } else {
      safeSetItem(STORAGE_THEME_PRESET, validPreset);
    }
    const cur = get();
    applyThemeToDom(validPreset, cur.prismAtmosphere, cur.themeMode, cur.resolvedTheme);
    set({ themePreset: validPreset });
  },

  setPrismAtmosphere: (atmosphere) => {
    const validAtmo: PrismAtmosphere = isPrismAtmosphere(atmosphere)
      ? atmosphere
      : DEFAULT_PRISM_ATMOSPHERE;
    if (validAtmo === DEFAULT_PRISM_ATMOSPHERE) {
      safeRemoveItem(STORAGE_PRISM_ATMOSPHERE);
    } else {
      safeSetItem(STORAGE_PRISM_ATMOSPHERE, validAtmo);
    }
    const cur = get();
    applyThemeToDom(cur.themePreset, validAtmo, cur.themeMode, cur.resolvedTheme);
    set({ prismAtmosphere: validAtmo });
  },

  setThemeMode: (mode) => {
    if (mode === "system") {
      safeRemoveItem(STORAGE_THEME);
    } else {
      safeSetItem(STORAGE_THEME, mode);
    }
    const sys = getSystemTheme();
    const resolved = resolveTheme(mode, sys);
    const cur = get();
    applyThemeToDom(cur.themePreset, cur.prismAtmosphere, mode, resolved);
    set({
      themeMode: mode,
      systemTheme: sys,
      resolvedTheme: resolved,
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

  setFlowViewMode: (mode) => {
    if (mode === "sequence") {
      safeRemoveItem(STORAGE_FLOW_VIEW_MODE);
    } else {
      safeSetItem(STORAGE_FLOW_VIEW_MODE, mode);
    }
    set({ flowViewMode: mode });
  },

  setFocusEnabled: (enabled) => {
    safeSetItem(STORAGE_FOCUS_ENABLED, enabled ? "true" : "false");
    set({ focusEnabled: enabled });
  },

  addFocusPattern: (raw) => {
    const norm = normalizeScopePattern(raw);
    if (!norm) return null;
    const cur = get();
    const exists = cur.focusPatterns.includes(norm);
    if (!exists && cur.focusPatterns.length >= MAX_SCOPE_PATTERNS) {
      return null;
    }
    const nextPatterns = exists ? cur.focusPatterns : [...cur.focusPatterns, norm];
    persistPatternList(STORAGE_FOCUS_PATTERNS, nextPatterns);
    safeSetItem(STORAGE_FOCUS_ENABLED, "true");
    set({ focusPatterns: nextPatterns, focusEnabled: true });
    return norm;
  },

  removeFocusPattern: (pattern) => {
    const norm = normalizeScopePattern(pattern) || pattern.trim().toLowerCase();
    const nextPatterns = get().focusPatterns.filter((p) => p !== norm);
    persistPatternList(STORAGE_FOCUS_PATTERNS, nextPatterns);
    set({ focusPatterns: nextPatterns });
  },

  toggleFocusPattern: (raw) => {
    const norm = normalizeScopePattern(raw);
    if (!norm) return false;
    const cur = get();
    const exists = cur.focusPatterns.includes(norm);
    if (cur.focusEnabled && exists) {
      const nextPatterns = cur.focusPatterns.filter((p) => p !== norm);
      persistPatternList(STORAGE_FOCUS_PATTERNS, nextPatterns);
      set({ focusPatterns: nextPatterns });
      return false;
    }
    if (!exists && cur.focusPatterns.length >= MAX_SCOPE_PATTERNS) {
      return false;
    }
    const nextPatterns = exists ? cur.focusPatterns : [...cur.focusPatterns, norm];
    persistPatternList(STORAGE_FOCUS_PATTERNS, nextPatterns);
    safeSetItem(STORAGE_FOCUS_ENABLED, "true");
    set({ focusPatterns: nextPatterns, focusEnabled: true });
    return true;
  },

  clearFocusPatterns: () => {
    safeRemoveItem(STORAGE_FOCUS_PATTERNS);
    safeSetItem(STORAGE_FOCUS_ENABLED, "false");
    set({ focusPatterns: [], focusEnabled: false });
  },

  setExcludeEnabled: (enabled) => {
    safeSetItem(STORAGE_EXCLUDE_ENABLED, enabled ? "true" : "false");
    set({ excludeEnabled: enabled });
  },

  addExcludePattern: (raw) => {
    const norm = normalizeScopePattern(raw);
    if (!norm) return null;
    const cur = get();
    const exists = cur.excludePatterns.includes(norm);
    if (!exists && cur.excludePatterns.length >= MAX_SCOPE_PATTERNS) {
      return null;
    }
    const nextPatterns = exists ? cur.excludePatterns : [...cur.excludePatterns, norm];
    persistPatternList(STORAGE_EXCLUDE_PATTERNS, nextPatterns);
    safeSetItem(STORAGE_EXCLUDE_ENABLED, "true");
    set({ excludePatterns: nextPatterns, excludeEnabled: true });
    return norm;
  },

  removeExcludePattern: (pattern) => {
    const norm = normalizeScopePattern(pattern) || pattern.trim().toLowerCase();
    const nextPatterns = get().excludePatterns.filter((p) => p !== norm);
    persistPatternList(STORAGE_EXCLUDE_PATTERNS, nextPatterns);
    set({ excludePatterns: nextPatterns });
  },

  clearExcludePatterns: () => {
    safeRemoveItem(STORAGE_EXCLUDE_PATTERNS);
    safeSetItem(STORAGE_EXCLUDE_ENABLED, "false");
    set({ excludePatterns: [], excludeEnabled: false });
  },

  setSequenceFocusOnly: (enabled) => {
    safeSetItem(STORAGE_SEQUENCE_FOCUS_ONLY, enabled ? "true" : "false");
    set({ sequenceFocusOnly: enabled });
  },
}));
