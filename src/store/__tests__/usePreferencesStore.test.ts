import fs from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { getSystemTheme, usePreferencesStore } from "../usePreferencesStore";

describe("usePreferencesStore", () => {
  let darkMatches = true;
  let changeListeners: Array<(e: MediaQueryListEvent) => void> = [];

  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: query.includes("dark") ? darkMatches : !darkMatches,
      media: query,
      addEventListener: (_ev: string, cb: (e: MediaQueryListEvent) => void) => {
        changeListeners.push(cb);
      },
      removeEventListener: (_ev: string, cb: (e: MediaQueryListEvent) => void) => {
        changeListeners = changeListeners.filter((l) => l !== cb);
      },
    })),
  });

  beforeEach(() => {
    localStorage.clear();
    document.head.innerHTML = '<meta name="color-scheme" content="light dark">';
    document.documentElement.lang = "en";
    delete document.documentElement.dataset.theme;
    delete document.documentElement.dataset.prismAtmosphere;
    delete document.documentElement.dataset.resolvedTheme;
    darkMatches = true;

    usePreferencesStore.setState({
      themePreset: "frosted-grid",
      prismAtmosphere: "sage-coral",
      themeMode: "system",
      systemTheme: "dark",
      resolvedTheme: "dark",
      locale: "en",
      density: "default",
      codeFontSize: 12,
      initialized: false,
    });
  });

  it("syncs tri-state theme mode to color-scheme meta, resolvedTheme attr, and localStorage", () => {
    usePreferencesStore.getState().setThemeMode("light");
    expect(usePreferencesStore.getState().resolvedTheme).toBe("light");
    expect(localStorage.getItem("glassproxy.theme")).toBe("light");
    expect(document.documentElement.dataset.resolvedTheme).toBe("light");
    expect(document.querySelector('meta[name="color-scheme"]')?.getAttribute("content")).toBe(
      "light",
    );

    usePreferencesStore.getState().setThemeMode("system");
    expect(localStorage.getItem("glassproxy.theme")).toBeNull();
    expect(document.documentElement.dataset.resolvedTheme).toBe("dark");
    expect(document.querySelector('meta[name="color-scheme"]')?.getAttribute("content")).toBe(
      "light dark",
    );
  });

  it("switches theme presets orthogonally to light/dark mode and persists to DOM + storage", () => {
    usePreferencesStore.getState().initPreferences();
    expect(document.documentElement.dataset.theme).toBe("frosted-grid");
    expect(document.documentElement.dataset.resolvedTheme).toBe("dark");

    usePreferencesStore.getState().setThemePreset("prism-glass");
    expect(usePreferencesStore.getState().themePreset).toBe("prism-glass");
    expect(localStorage.getItem("glassproxy.themePreset")).toBe("prism-glass");
    expect(document.documentElement.dataset.theme).toBe("prism-glass");
    expect(document.documentElement.dataset.resolvedTheme).toBe("dark");

    // Switching light/dark mode preserves selected theme preset
    usePreferencesStore.getState().setThemeMode("light");
    expect(usePreferencesStore.getState().themePreset).toBe("prism-glass");
    expect(document.documentElement.dataset.theme).toBe("prism-glass");
    expect(document.documentElement.dataset.resolvedTheme).toBe("light");

    // Returning to default preset clears storage override cleanly
    usePreferencesStore.getState().setThemePreset("frosted-grid");
    expect(localStorage.getItem("glassproxy.themePreset")).toBeNull();
    expect(document.documentElement.dataset.theme).toBe("frosted-grid");
    expect(document.documentElement.dataset.resolvedTheme).toBe("light");
  });

  it("persists Prism atmosphere independently of theme preset and color mode", () => {
    usePreferencesStore.getState().initPreferences();
    expect(document.documentElement.dataset.prismAtmosphere).toBe("sage-coral");

    usePreferencesStore.getState().setThemePreset("prism-glass");
    usePreferencesStore.getState().setPrismAtmosphere("frost-olive");
    expect(usePreferencesStore.getState().prismAtmosphere).toBe("frost-olive");
    expect(localStorage.getItem("glassproxy.prismAtmosphere")).toBe("frost-olive");
    expect(document.documentElement.dataset.prismAtmosphere).toBe("frost-olive");

    // Switching color mode or theme preset preserves chosen atmosphere
    usePreferencesStore.getState().setThemeMode("light");
    usePreferencesStore.getState().setThemePreset("frosted-grid");
    expect(usePreferencesStore.getState().prismAtmosphere).toBe("frost-olive");
    expect(document.documentElement.dataset.prismAtmosphere).toBe("frost-olive");

    // Resetting to default atmosphere clears storage override cleanly
    usePreferencesStore.getState().setPrismAtmosphere("sage-coral");
    expect(localStorage.getItem("glassproxy.prismAtmosphere")).toBeNull();
    expect(document.documentElement.dataset.prismAtmosphere).toBe("sage-coral");
  });

  it("keeps explicit user theme override and themePreset when OS color scheme changes", () => {
    usePreferencesStore.getState().initPreferences();
    usePreferencesStore.getState().setThemePreset("prism-glass");
    usePreferencesStore.getState().setThemeMode("dark");

    // Simulate OS switching to light mode
    darkMatches = false;
    for (const cb of changeListeners) {
      cb({ matches: false } as MediaQueryListEvent);
    }

    expect(usePreferencesStore.getState().systemTheme).toBe("light");
    expect(usePreferencesStore.getState().themePreset).toBe("prism-glass");
    expect(usePreferencesStore.getState().themeMode).toBe("dark");
    expect(usePreferencesStore.getState().resolvedTheme).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("prism-glass");
    expect(document.documentElement.dataset.resolvedTheme).toBe("dark");
  });

  it("updates document lang and persists locale", () => {
    usePreferencesStore.getState().setLocale("zh-CN");
    expect(document.documentElement.lang).toBe("zh-CN");
    expect(localStorage.getItem("glassproxy.locale")).toBe("zh-CN");
  });

  it("persists autoCheckUpdates and skippedUpdateVersion preferences", () => {
    usePreferencesStore.getState().setAutoCheckUpdates(false);
    expect(usePreferencesStore.getState().autoCheckUpdates).toBe(false);
    expect(localStorage.getItem("glassproxy.autoCheckUpdates")).toBe("false");

    usePreferencesStore.getState().setSkippedUpdateVersion("0.3.2");
    expect(usePreferencesStore.getState().skippedUpdateVersion).toBe("0.3.2");
    expect(localStorage.getItem("glassproxy.skippedUpdateVersion")).toBe("0.3.2");

    usePreferencesStore.getState().setSkippedUpdateVersion(null);
    expect(usePreferencesStore.getState().skippedUpdateVersion).toBeNull();
    expect(localStorage.getItem("glassproxy.skippedUpdateVersion")).toBeNull();
  });

  it("matches public/theme-init.js bootstrap output across persisted legacy settings and absent matchMedia", () => {
    const initScript = fs.readFileSync(
      path.resolve(__dirname, "../../../public/theme-init.js"),
      "utf8",
    );

    // Case 1: Persisted Prism Glass + frost-olive + legacy dark theme override
    localStorage.setItem("glassproxy.themePreset", "prism-glass");
    localStorage.setItem("glassproxy.prismAtmosphere", "frost-olive");
    localStorage.setItem("glassproxy.theme", "dark");
    new Function(initScript)();

    expect(document.documentElement.dataset.theme).toBe("prism-glass");
    expect(document.documentElement.dataset.prismAtmosphere).toBe("frost-olive");
    expect(document.documentElement.dataset.resolvedTheme).toBe("dark");
    expect(document.querySelector('meta[name="color-scheme"]')?.getAttribute("content")).toBe("dark");

    // Case 2: System mode when window.matchMedia is unavailable -> both script and store resolve to "light"
    localStorage.clear();
    const origMatchMedia = window.matchMedia;
    Object.defineProperty(window, "matchMedia", { writable: true, value: undefined });
    try {
      new Function(initScript)();
      expect(document.documentElement.dataset.theme).toBe("frosted-grid");
      expect(document.documentElement.dataset.prismAtmosphere).toBe("sage-coral");
      expect(document.documentElement.dataset.resolvedTheme).toBe("light");
      expect(getSystemTheme()).toBe("light");
    } finally {
      Object.defineProperty(window, "matchMedia", { writable: true, value: origMatchMedia });
    }
  });
});
