import { beforeEach, describe, expect, it, vi } from "vitest";
import { usePreferencesStore } from "../usePreferencesStore";

describe("usePreferencesStore", () => {
  let darkMatches = true;
  let changeListeners: Array<(e: MediaQueryListEvent) => void> = [];

  beforeEach(() => {
    localStorage.clear();
    document.head.innerHTML = '<meta name="color-scheme" content="light dark">';
    document.documentElement.lang = "en";
    darkMatches = true;
    changeListeners = [];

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

    usePreferencesStore.setState({
      themeMode: "system",
      systemTheme: "dark",
      resolvedTheme: "dark",
      locale: "en",
      density: "default",
      codeFontSize: 12,
      initialized: false,
    });
  });

  it("syncs tri-state theme mode to color-scheme meta and localStorage", () => {
    usePreferencesStore.getState().setThemeMode("light");
    expect(usePreferencesStore.getState().resolvedTheme).toBe("light");
    expect(localStorage.getItem("glassproxy.theme")).toBe("light");
    expect(document.querySelector('meta[name="color-scheme"]')?.getAttribute("content")).toBe(
      "light",
    );

    usePreferencesStore.getState().setThemeMode("system");
    expect(localStorage.getItem("glassproxy.theme")).toBeNull();
    expect(document.querySelector('meta[name="color-scheme"]')?.getAttribute("content")).toBe(
      "light dark",
    );
  });

  it("keeps explicit user theme override when OS color scheme changes", () => {
    usePreferencesStore.getState().initPreferences();
    usePreferencesStore.getState().setThemeMode("dark");

    // Simulate OS switching to light mode
    darkMatches = false;
    for (const cb of changeListeners) {
      cb({ matches: false } as MediaQueryListEvent);
    }

    expect(usePreferencesStore.getState().systemTheme).toBe("light");
    expect(usePreferencesStore.getState().themeMode).toBe("dark");
    expect(usePreferencesStore.getState().resolvedTheme).toBe("dark");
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
});
