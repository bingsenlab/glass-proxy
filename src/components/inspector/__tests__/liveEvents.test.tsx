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
  useAppStore.setState({ api: null });
  useFlowStore.getState().clearAll();
});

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
    act(() => el.querySelectorAll("button")[1].click());
    expect(el.textContent).not.toContain("preview 2");
    act(() => el.querySelector<HTMLElement>("div.cursor-pointer")!.click());
    await act(async () => el.querySelectorAll("button")[3].click());
    expect(el.querySelector("pre")!.textContent).toBe("full 1");
    const sse = events.map((e) => ({ ...e, kind: "sse" as const }));
    act(() => root.render(<SseStreamTab events={sse} isStreaming={false} />));
    act(() => {
      const input = el.querySelector("input")!;
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, "preview 2");
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    expect(el.querySelectorAll("pre")).toHaveLength(1);
    await act(async () => el.querySelectorAll("button")[1].click());
    expect(writeText).toHaveBeenCalledWith("full 2");
  } finally {
    act(() => root.unmount());
  }
});
