import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import * as bridge from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import type { EngineConnectionInfo } from "@/types/ipc";
import { StatusBar } from "../StatusBar";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

it("shows the primary LAN IPv4 independently of the proxy binding and keeps the port offline", () => {
  const el = document.createElement("div");
  const root = createRoot(el);
  const previous = useAppStore.getState();
  const { locale, setLocale } = usePreferencesStore.getState();
  const connection: EngineConnectionInfo = {
    status: "ready", controlBaseUrl: "", wsUrl: "", sessionToken: "", sessionId: "test",
    proxyHost: "127.0.0.1", proxyPort: 65106, listenLan: false, upstreamProxy: null,
    hasUpstreamAuth: false, mitmproxyVersion: "", enginePid: 1,
  };
  const secondary = { name: "en1", ip: "10.0.0.2", isPrimary: false };
  try {
    setLocale("en");
    useAppStore.setState({ connection, lanInterfaces: [
      secondary, { name: "en0", ip: "192.168.1.42", isPrimary: true },
    ] });
    act(() => root.render(<StatusBar />));
    expect(el.textContent).toContain("192.168.1.42:65106");
    expect(el.textContent).toContain("Local only");
    expect(el.textContent).not.toContain("127.0.0.1");
    act(() => {
      setLocale("zh-CN");
      useAppStore.setState({
        connection: { ...connection, proxyHost: "0.0.0.0", listenLan: true },
        lanInterfaces: [secondary],
      });
    });
    expect(el.textContent).toContain("10.0.0.2:65106");
    expect(el.textContent).toContain("允许局域网");
    act(() => useAppStore.setState({ lanInterfaces: [] }));
    expect(el.textContent).toContain("端口 65106");
    expect(el.textContent).not.toContain("0.0.0.0");
    act(() => useAppStore.setState({ connection: null }));
    expect(el.textContent).not.toContain("65106");
    expect(el.textContent).not.toContain("允许局域网");
  } finally {
    act(() => root.unmount());
    useAppStore.setState(previous);
    setLocale(locale);
  }
});

it("refreshes on network changes and ignores late replies after refocusing", async () => {
  const el = document.createElement("div");
  const root = createRoot(el);
  const previous = useAppStore.getState().lanInterfaces;
  const current = { name: "en0", ip: "192.168.0.5", isPrimary: true };
  let resolve!: (rows: typeof previous) => void;
  const slow = new Promise<typeof previous>((done) => { resolve = done; });
  vi.spyOn(bridge, "isTauriRuntime").mockReturnValue(true);
  const read = vi.spyOn(bridge, "getNetworkInterfaces")
    .mockReturnValueOnce(slow)
    .mockResolvedValueOnce([{ ...current, ip: "0.0.0.0" }, { ...current, ip: "127.0.0.1" }, current])
    .mockResolvedValueOnce([]);
  try {
    act(() => root.render(<StatusBar />));
    await act(async () => {
      window.dispatchEvent(new Event("online"));
      window.dispatchEvent(new Event("focus"));
    });
    await act(async () => resolve([{ ...current, ip: "10.0.0.2" }]));
    expect(useAppStore.getState().lanInterfaces).toEqual([current]);
    await act(async () => { window.dispatchEvent(new Event("offline")); });
    expect(useAppStore.getState().lanInterfaces).toEqual([]);
    expect(read).toHaveBeenCalledTimes(3);
  } finally {
    act(() => root.unmount());
    vi.restoreAllMocks();
    useAppStore.setState({ lanInterfaces: previous });
  }
});
