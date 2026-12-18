import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import * as bridge from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import { AgentHubModal } from "../AgentHubModal";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

it("distinguishes installation from GUI PATH resolution after install and reopen", async () => {
  const el = document.createElement("div");
  document.body.appendChild(el);
  const root = createRoot(el);
  const app = useAppStore.getState();
  const layout = useLayoutStore.getState();
  const { locale, setLocale } = usePreferencesStore.getState();
  const path = "/opt/homebrew/bin/glassproxy";
  const initial = {
    inPath: false, installedPath: null, pathResolved: null, bundledExists: true,
    bundledPath: "/app/glassproxy", suggestedCommand: "/app/glassproxy",
  };
  try {
    HTMLDialogElement.prototype.showModal = function () { this.open = true; };
    HTMLDialogElement.prototype.close = function () { this.open = false; };
    setLocale("zh-CN");
    vi.spyOn(bridge, "isTauriRuntime").mockReturnValue(true);
    vi.spyOn(bridge, "getSkillStatus").mockRejectedValue(new Error("unavailable"));
    vi.spyOn(bridge, "getMcpLanToken").mockRejectedValue(new Error("unavailable"));
    const status = vi.spyOn(bridge, "getCliInstallStatus").mockResolvedValue(initial);
    useAppStore.setState({
      refreshPlatformState: vi.fn(), refreshMcpLanStatus: vi.fn(),
      installCliToPath: async () => { status.mockResolvedValue({ ...initial, installedPath: path }); },
    });
    layout.openAgentHubModal("setup");
    await act(async () => root.render(<AgentHubModal />));
    expect(el.textContent).toContain("未加入 PATH");
    const install = [...el.querySelectorAll("button")].find(b => b.textContent?.includes("安装 CLI"));
    await act(async () => install!.click());
    expect(el.textContent).toContain(path);
    expect(el.textContent).toContain("已安装");
    expect(el.textContent).toContain("glassproxy --version");
    expect(el.textContent).not.toContain("未加入 PATH");
    await act(async () => layout.setAgentHubModalOpen(false));
    status.mockResolvedValue({ ...initial, inPath: true, installedPath: path, pathResolved: path });
    await act(async () => layout.openAgentHubModal("setup"));
    expect(el.textContent).toContain("已加入 PATH");
    expect(el.textContent).not.toContain("glassproxy --version");
  } finally {
    act(() => root.unmount());
    vi.restoreAllMocks();
    useAppStore.setState(app);
    useLayoutStore.setState(layout);
    setLocale(locale);
    el.remove();
  }
});
