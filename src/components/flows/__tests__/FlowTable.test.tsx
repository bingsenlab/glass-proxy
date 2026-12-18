import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { StatusBar } from "@/components/layout/StatusBar";
import { makeFlow } from "@/store/__tests__/makeFlow";
import { useFlowStore } from "@/store/useFlowStore";
import { FlowTable } from "../FlowTable";

const virtualizer = vi.hoisted(() => ({
  measure: vi.fn(),
  scrollToIndex: vi.fn(),
  getTotalSize: () => 3000,
  getVirtualItems: () => [],
}));
vi.mock("@tanstack/react-virtual", () => ({ useVirtualizer: () => virtualizer }));
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

it("anchors by sequence, distinguishes manual pause and resumes on demand", () => {
  const div = document.createElement("div");
  const root = createRoot(div);
  const store = useFlowStore.getState();
  const page = (start: number) => Array.from({ length: 100 }, (_, i) => makeFlow(start + 99 - i));
  store.setServerResults(page(1), 100);
  store.selectFlow("30");
  act(() => root.render(<><FlowTable /><StatusBar /></>));
  try {
    const viewport = div.querySelector('[role="table"]')!.parentElement!.parentElement!;
    Object.defineProperties(viewport, { scrollHeight: { value: 3028 }, clientHeight: { value: 328 } });
    const scroll = (top: number) => act(() => {
      viewport.scrollTop = top;
      viewport.dispatchEvent(new Event("scroll"));
    });
    const toggle = () => div.querySelector<HTMLButtonElement>("footer [aria-pressed]")!;
    act(() => store.setServerResults(page(2), 101));
    expect(virtualizer.scrollToIndex).toHaveBeenCalledTimes(2);
    scroll(607);
    expect(toggle().getAttribute("aria-pressed")).toBe("false");
    act(() => store.setServerResults(page(12), 111));
    expect(viewport.scrollTop).toBe(307);
    act(() => store.setServerResults(page(23), 122));
    expect(viewport.scrollTop).toBe(0);
    scroll(307);
    act(() => store.setProtocolFilter("http"));
    act(() => store.setServerResults(page(1), 100));
    expect(viewport.scrollTop).toBe(0);
    scroll(2690);
    expect(useFlowStore.getState().autoScroll).toBe(true);
    act(() => toggle().click());
    scroll(2700);
    expect(useFlowStore.getState().autoScroll).toBe(false);
    act(() => toggle().click());
    expect(virtualizer.scrollToIndex).toHaveBeenCalledTimes(4);
    expect(useFlowStore.getState().selectedFlowId).toBe("30");
    act(() => store.setViewingSessionId("har"));
    expect(toggle()).toBeNull();
  } finally {
    act(() => root.unmount());
  }
});
