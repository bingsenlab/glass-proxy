import { makeDetail } from "@/store/__tests__/makeFlow";
import { FlowInspector } from "../FlowInspector";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import { EngineApiClient } from "@/services/engineApi";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import type { FlowEvent } from "@/types/flow";
import { SseStreamTab } from "../SseStreamTab";
import { WsMessagesTab } from "../WsMessagesTab";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
function event(seq: number, kind: FlowEvent["kind"] = "ws"): FlowEvent {
  return {
    flow_id: "a", seq, kind, direction: seq % 2 ? "out" : "in", timestamp_ms: 1000,
    sse_event: null, sse_id: null, sse_retry: null, ws_opcode: null, size_bytes: 16,
    is_binary: false, payload_text: "preview " + seq, is_preview: true,
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  useAppStore.setState({ api: null });
  useFlowStore.getState().clearAll();
});

function stubViewportRect(height = 480, width = 640) {
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(height);
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(width);
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (
    this: HTMLElement,
  ) {
    const h = this.hasAttribute("data-sse-row") ? 96 : height;
    return {
      width,
      height: h,
      top: 0,
      left: 0,
      bottom: h,
      right: width,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect;
  });
  if (typeof Range !== "undefined" && !Range.prototype.getClientRects) {
    Range.prototype.getClientRects = () => ({ length: 0, item: () => null, [Symbol.iterator]: function* () {} }) as unknown as DOMRectList;
    Range.prototype.getBoundingClientRect = () =>
      ({ width: 0, height: 0, top: 0, left: 0, bottom: 0, right: 0, x: 0, y: 0, toJSON: () => ({}) }) as DOMRect;
  }
}

it.each(["sse", "ws"] as const)("reconciles %s by flow and sequence across reconnect", (kind) => {
  const s = useFlowStore.getState();
  s.selectFlow("a");
  s.appendLiveEvents("a", [event(3, kind), event(1, kind), event(1, kind)]);
  s.appendLiveEvents("b", [event(5, kind)]);
  const full = { ...event(1, kind), id: 10, payload_text: "complete payload", is_preview: false };
  s.mergeLiveEvents("a", [event(2, kind), full, { ...event(4, kind), flow_id: "b" }]);
  s.appendLiveEvents("a", [event(1, kind)]);
  s.mergeLiveEvents("a", [{ ...event(1, kind), id: 10 }]);
  expect(useFlowStore.getState().liveEvents).toEqual([full, event(2, kind), event(3, kind)]);
  s.selectFlow("b");
  s.mergeLiveEvents("a", [event(5, kind)]);
  expect(useFlowStore.getState().liveEvents).toEqual([]);
});

it("filters WS direction, loads a selected frame and copies only filtered SSE data", async () => {
  stubViewportRect();
  const api = new EngineApiClient({ controlBaseUrl: "http://localhost", sessionToken: "" });
  vi.spyOn(api, "getEventPayload").mockImplementation(async (id) => ({
    id, seq: id, flow_id: "a", offset: 0, returned_bytes: 8, total_bytes: 8,
    has_more: false, is_binary: false, content: "full " + id,
  }));
  useAppStore.setState({ api });
  const writeText = vi.fn();
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  const el = document.createElement("div");
  const root = createRoot(el);
  const events = [1, 2, 3].map((id) => ({ ...event(id), id }));
  try {
    act(() => root.render(<WsMessagesTab events={events} isStreaming={false} />));
    const findButtonByText = (rootEl: HTMLElement, text: string): HTMLButtonElement => {
      const btn = Array.from(rootEl.querySelectorAll("button")).find((b) =>
        b.textContent?.includes(text),
      );
      if (!btn) throw new Error(`Button containing "${text}" not found`);
      return btn;
    };
    act(() => findButtonByText(el, "Sent").click());
    expect(el.textContent).not.toContain("preview 2");
    act(() => el.querySelector<HTMLElement>('[data-ws-row="1"]')!.click());
    await act(async () => findButtonByText(el, "Load Full").click());
    expect(el.querySelector(".cm-content")!.textContent).toBe("full 1");
    const sse = events.map((e) => ({ ...e, kind: "sse" as const }));
    act(() => root.render(<SseStreamTab events={sse} isStreaming={false} />));
    act(() => {
      const input = el.querySelector("input")!;
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, "preview 2");
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    expect(el.querySelectorAll("pre")).toHaveLength(1);
    await act(async () => findButtonByText(el, "Copy All Data").click());
    expect(writeText).toHaveBeenCalledWith("full 2");
  } finally {
    act(() => root.unmount());
  }
});

it("resumes from the REST cursor on reconnect and resets the inspector on selection", async () => {
  stubViewportRect();
  const api = new EngineApiClient({ controlBaseUrl: "http://localhost", sessionToken: "" });
  vi.spyOn(api, "getFlowDetail").mockImplementation(async (id) => ({
    ...makeDetail(1, id), protocol: "sse", event_count: 3,
  }));
  const read = vi.spyOn(api, "getFlowEvents").mockResolvedValueOnce([event(1, "sse")])
    .mockResolvedValueOnce([event(2, "sse"), event(3, "sse")])
    .mockResolvedValueOnce([{ ...event(1, "sse"), flow_id: "b", payload_text: "different" }]);
  useAppStore.setState({ api });
  const s = useFlowStore.getState();
  s.selectFlow("a");
  const div = document.createElement("div");
  const root = createRoot(div);
  try {
    await act(async () => root.render(<FlowInspector />));
    act(() => s.appendLiveEvents("a", [event(3, "sse")]));
    await act(async () => {
      useAppStore.setState((state) => ({ reconnectRevision: state.reconnectRevision + 1 }));
    });
    expect(read).toHaveBeenLastCalledWith("a", { afterSeq: 1, limit: 500 });
    expect(useFlowStore.getState().liveEvents.map((e) => e.seq)).toEqual([1, 2, 3]);
    const search = div.querySelector('input[type="search"]');
    expect(search).toBeTruthy();
    await act(async () => s.selectFlow("b"));
    expect(read).toHaveBeenLastCalledWith("b", { afterSeq: 0, limit: 500 });
    expect(div.querySelector('input[type="search"]')).not.toBe(search);
    expect(div.textContent).toContain("different");
    expect(div.textContent).not.toContain("preview 3");
  } finally {
    act(() => root.unmount());
  }
});
