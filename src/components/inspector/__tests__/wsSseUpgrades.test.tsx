import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { EngineApiClient } from "@/services/engineApi";
import { useAppStore } from "@/store/useAppStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import type { EventDecodeMode, EventPayloadView, FlowEvent } from "@/types/flow";
import { SseStreamTab } from "../SseStreamTab";
import { WsMessagesTab } from "../WsMessagesTab";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function setInputValue(input: HTMLInputElement, value: string): void {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

function setSelectValue(select: HTMLSelectElement, value: string): void {
  Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")!.set!.call(select, value);
  select.dispatchEvent(new Event("change", { bubbles: true }));
}

function findButton(rootEl: HTMLElement, text: string): HTMLButtonElement {
  const btn = Array.from(rootEl.querySelectorAll("button")).find((b) =>
    b.textContent?.includes(text),
  );
  if (!btn) {
    throw new Error(`Button containing "${text}" not found`);
  }
  return btn;
}

function findTab(rootEl: HTMLElement, label: string): HTMLButtonElement {
  const tab = Array.from(rootEl.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find(
    (b) => b.textContent?.trim() === label,
  );
  if (!tab) {
    throw new Error(`Tab "${label}" not found`);
  }
  return tab;
}

function stubViewportRect(
  height = 480,
  width = 640,
  sseHeightResolver?: (seq: number) => number,
) {
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(height);
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(width);
  HTMLElement.prototype.scrollTo = function (
    arg1?: ScrollToOptions | number,
    arg2?: number,
  ) {
    if (typeof arg1 === "object" && arg1 !== null) {
      if (typeof arg1.top === "number") this.scrollTop = arg1.top;
      if (typeof arg1.left === "number") this.scrollLeft = arg1.left;
    } else if (typeof arg2 === "number") {
      this.scrollTop = arg2;
    }
  };
  vi.spyOn(HTMLElement.prototype, "offsetHeight", "get").mockImplementation(function (
    this: HTMLElement,
  ) {
    if (this.hasAttribute("data-sse-row")) {
      const seq = Number(this.getAttribute("data-sse-row") || "0");
      return sseHeightResolver ? sseHeightResolver(seq) : 96;
    }
    return height;
  });
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (
    this: HTMLElement,
  ) {
    let h = height;
    if (this.hasAttribute("data-sse-row")) {
      const seq = Number(this.getAttribute("data-sse-row") || "0");
      h = sseHeightResolver ? sseHeightResolver(seq) : 96;
    }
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
    Range.prototype.getClientRects = () =>
      ({ length: 0, item: () => null, [Symbol.iterator]: function* () {} }) as unknown as DOMRectList;
    Range.prototype.getBoundingClientRect = () =>
      ({ width: 0, height: 0, top: 0, left: 0, bottom: 0, right: 0, x: 0, y: 0, toJSON: () => ({}) }) as DOMRect;
  }
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  useAppStore.setState({ api: null, protoSchemas: null, toast: null });
  usePreferencesStore.setState({ locale: "en" });
});

describe("WsMessagesTab upgrades (M3)", () => {
  it("searches auto-decoded GZIP binary frames, switches views/codecs, formats lossless JSON, and reports actual Hex slice", async () => {
    stubViewportRect();
    const api = new EngineApiClient({ controlBaseUrl: "http://localhost:9000/api/v1", sessionToken: "tok" });
    const getEventPayloadSpy = vi.spyOn(api, "getEventPayload").mockImplementation(
      async (
        id,
        opts?: { decode?: EventDecodeMode; view?: EventPayloadView },
      ) => {
        const decode = opts?.decode ?? "none";
        const view = opts?.view ?? "auto";
        // Frame 3: uncompressed binary JSON (tests F-07 explicit JSON view vs auto Hex)
        if (id === 3) {
          if (view === "text") {
            return {
              id,
              flow_id: "ws-1",
              seq: 3,
              offset: 0,
              returned_bytes: 29,
              total_bytes: 29,
              raw_size_bytes: 29,
              has_more: false,
              is_binary: true,
              detected_encoding: null,
              applied_decode: "none",
              decode_ok: true,
              decode_error: null,
              view: "text",
              content: '{"uncompressedBinJson":true}',
              protobuf: null,
            };
          }
          return {
            id,
            flow_id: "ws-1",
            seq: 3,
            offset: 0,
            returned_bytes: 65_536,
            total_bytes: 102_400,
            raw_size_bytes: 102_400,
            has_more: true,
            is_binary: true,
            detected_encoding: null,
            applied_decode: "none",
            decode_ok: true,
            decode_error: null,
            view: "hex",
            content: "00000000  7b 22 75 6e 63 6f 6d 70  72 65 73 73 65 64 42 69  |{\"uncompressedBi|",
            protobuf: null,
          };
        }
        if (view === "hex" || decode === "none") {
          return {
            id,
            flow_id: "ws-1",
            seq: id,
            offset: 0,
            returned_bytes: 32,
            total_bytes: 32,
            raw_size_bytes: 32,
            has_more: false,
            is_binary: id !== 1,
            detected_encoding: id === 2 ? "gzip" : null,
            applied_decode: "none",
            decode_ok: true,
            decode_error: null,
            view: view === "text" ? "text" : "hex",
            content:
              view === "text"
                ? '{"op":"subscribe"}'
                : "00000000  1f 8b 08 00 00 00 00 00  02 ff ab 56 4a 2c 49 55  |...........VJ,IU|",
            protobuf: null,
          };
        }
        if (view === "protobuf") {
          return {
            id,
            flow_id: "ws-1",
            seq: id,
            offset: 0,
            returned_bytes: 18,
            total_bytes: 18,
            raw_size_bytes: 18,
            has_more: false,
            is_binary: true,
            detected_encoding: "gzip",
            applied_decode: decode === "auto" ? "gzip" : decode,
            decode_ok: true,
            decode_error: null,
            view: "protobuf",
            content: '{\n  "1": "BTC-USDT"\n}',
            protobuf: {
              ok: true,
              is_grpc: false,
              frame_count: 1,
              schema_applied: false,
              message_type: null,
              trailers: {},
              warnings: [],
              decoded: { "1": "BTC-USDT" },
              formatted_json: '{\n  "1": "BTC-USDT"\n}',
              error: null,
            },
          };
        }
        if (decode === "brotli") {
          return {
            id,
            flow_id: "ws-1",
            seq: id,
            offset: 0,
            returned_bytes: 28,
            total_bytes: 28,
            raw_size_bytes: 28,
            has_more: false,
            is_binary: true,
            detected_encoding: "gzip",
            applied_decode: "none",
            decode_ok: false,
            decode_error: "Brotli decompression failed",
            view: "hex",
            content: "00000000  1f 8b 08 00",
            protobuf: null,
          };
        }
        return {
          id,
          flow_id: "ws-1",
          seq: id,
          offset: 0,
          returned_bytes: 64,
          total_bytes: 64,
          raw_size_bytes: 32,
          has_more: false,
          is_binary: true,
          detected_encoding: "gzip",
          applied_decode: "gzip",
          decode_ok: true,
          decode_error: null,
          view: "text",
          content: '{"symbol":"BTC_PERP","orderId":9007199254740993}',
          protobuf: null,
        };
      },
    );
    useAppStore.setState({ api });

    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });

    const events: FlowEvent[] = [
      {
        id: 1,
        flow_id: "ws-1",
        seq: 1,
        kind: "ws",
        direction: "out",
        timestamp_ms: 1_700_000_000_000,
        sse_event: null,
        sse_id: null,
        sse_retry: null,
        ws_opcode: "text",
        size_bytes: 18,
        is_binary: false,
        payload_text: '{"op":"subscribe"}',
      },
      {
        id: 2,
        flow_id: "ws-1",
        seq: 2,
        kind: "ws",
        direction: "in",
        timestamp_ms: 1_700_000_001_000,
        sse_event: null,
        sse_id: null,
        sse_retry: null,
        ws_opcode: "binary",
        size_bytes: 32,
        is_binary: true,
        detected_encoding: "gzip",
        payload_text: '{"symbol":"BTC_PERP","orderId":9007199254740993}',
      },
      {
        id: 3,
        flow_id: "ws-1",
        seq: 3,
        kind: "ws",
        direction: "in",
        timestamp_ms: 1_700_000_002_000,
        sse_event: null,
        sse_id: null,
        sse_retry: null,
        ws_opcode: "binary",
        size_bytes: 102_400,
        is_binary: true,
        detected_encoding: null,
        payload_text: "<102400 bytes binary>",
      },
    ];

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<WsMessagesTab flowId="ws-1" events={events} isStreaming />);
      });

      // F-04: Active frame #3 (100 KiB opaque binary) auto-falls back to 64 KiB Hex and reports exact returned size (not 2 MiB)
      expect(el.textContent).toContain("Showing first 64.0 KB of 100.0 KB.");
      expect(el.textContent).not.toContain("2 MiB");

      // F-07: Switching uncompressed binary JSON frame #3 to explicit JSON view requests view=text and formats JSON
      await act(async () => {
        findTab(el, "JSON").click();
      });
      expect(getEventPayloadSpy).toHaveBeenCalledWith(
        3,
        expect.objectContaining({ decode: "auto", view: "text" }),
      );
      expect(el.querySelector(".cm-content")!.textContent).toContain('"uncompressedBinJson": true');

      // Reset to Auto view and test BIN · GZIP badge + search
      await act(async () => {
        findTab(el, "Auto").click();
      });
      const gzRow = el.querySelector<HTMLElement>('[data-ws-row="2"]');
      expect(gzRow).toBeTruthy();
      expect(gzRow!.textContent).toContain("BIN · GZIP");

      // Keyword search hits the auto-decoded GZIP frame and hides non-matching frames
      const searchInput = el.querySelector<HTMLInputElement>('input[type="search"]')!;
      await act(async () => {
        setInputValue(searchInput, "btc_perp");
      });
      expect(el.querySelector('[data-ws-row="1"]')).toBeNull();
      expect(el.querySelector('[data-ws-row="2"]')).toBeTruthy();

      // CodeEditorView formats JSON losslessly (preserves 64-bit integer 9007199254740993)
      const editorText = el.querySelector(".cm-content")!.textContent ?? "";
      expect(editorText).toContain('"symbol": "BTC_PERP"');
      expect(editorText).toContain("9007199254740993");

      // Copy button copies formatted editor content
      await act(async () => {
        findButton(el, "Copy").click();
      });
      expect(writeText).toHaveBeenCalledTimes(1);
      expect(writeText.mock.calls[0][0]).toContain("9007199254740993");

      // Switch decode mode to Raw -> lossless original 1f 8b 08 00 hex readback
      const decodeSelect = el.querySelector<HTMLSelectElement>('select[aria-label="Decode"]')!;
      await act(async () => {
        setSelectValue(decodeSelect, "none");
      });
      expect(el.querySelector(".cm-content")!.textContent).toContain("1f 8b 08 00");

      // Switch view to Protobuf with decode=auto
      await act(async () => {
        setSelectValue(decodeSelect, "auto");
        findTab(el, "Protobuf").click();
      });
      expect(el.querySelector(".cm-content")!.textContent).toContain("BTC-USDT");

      // Switch to Text view + Brotli decode -> surfaces decode error banner cleanly
      await act(async () => {
        findTab(el, "Text").click();
        setSelectValue(decodeSelect, "brotli");
      });
      expect(el.textContent).toContain("Brotli decompression failed");

      // F-08: Clone Selected on text frame #1 while viewing Hex STILL clones raw text, never Hexdump
      await act(async () => {
        setInputValue(searchInput, "");
        setSelectValue(decodeSelect, "auto");
        el.querySelector<HTMLElement>('[data-ws-row="1"]')!.click();
        findTab(el, "Hex").click();
      });
      expect(el.querySelector(".cm-content")!.textContent).toContain("1f 8b 08 00");
      await act(async () => {
        findButton(el, "Clone Selected").click();
      });
      const textarea = el.querySelector<HTMLTextAreaElement>("textarea")!;
      expect(textarea.value).toBe('{"op":"subscribe"}');

      // Opcode filter (Text vs Binary)
      await act(async () => {
        findButton(el, "Binary").click();
      });
      expect(el.querySelector('[data-ws-row="1"]')).toBeNull();
      expect(el.querySelector('[data-ws-row="2"]')).toBeTruthy();

      await act(async () => {
        findButton(el, "Text").click();
      });
      expect(el.querySelector('[data-ws-row="1"]')).toBeTruthy();
      expect(el.querySelector('[data-ws-row="2"]')).toBeNull();
    } finally {
      act(() => root.unmount());
    }
  });

  it("virtualizes 10,000 WebSocket frames, pauses auto-follow on upward scroll, and resumes to bottom on click", () => {
    stubViewportRect();
    const tenThousand: FlowEvent[] = Array.from({ length: 10_000 }, (_, i) => ({
      id: i + 1,
      flow_id: "ws-huge",
      seq: i + 1,
      kind: "ws",
      direction: i % 2 === 0 ? "in" : "out",
      timestamp_ms: 1_700_000_000_000 + i * 10,
      sse_event: null,
      sse_id: null,
      sse_retry: null,
      ws_opcode: "text",
      size_bytes: 32,
      is_binary: false,
      payload_text: `{"idx":${i + 1},"msg":"frame-${i + 1}"}`,
    }));

    const el = document.createElement("div");
    document.body.appendChild(el);
    const root = createRoot(el);
    try {
      act(() => {
        root.render(<WsMessagesTab flowId="ws-huge" events={tenThousand} isStreaming />);
      });

      const renderedRows = el.querySelectorAll("[data-ws-row]");
      expect(renderedRows.length).toBeGreaterThan(0);
      expect(renderedRows.length).toBeLessThan(100);
      expect(el.textContent).toContain("10000 frames");

      // Simulate scrolling up far away from bottom -> auto-follow pauses
      const listEl = el.querySelector<HTMLDivElement>('[data-testid="ws-frame-list"]')!;
      Object.defineProperty(listEl, "scrollHeight", { configurable: true, value: 300_000 });
      listEl.scrollTop = 1_000;
      act(() => {
        listEl.dispatchEvent(new Event("scroll"));
      });
      const followBtn = findButton(el, "Follow");
      expect(followBtn.getAttribute("aria-pressed")).toBe("false");

      // Appending a new frame while paused must keep scrollTop anchored (does not jump to bottom)
      const appended: FlowEvent[] = [
        ...tenThousand,
        {
          id: 10_001,
          flow_id: "ws-huge",
          seq: 10_001,
          kind: "ws",
          direction: "in",
          timestamp_ms: 1_700_000_200_000,
          sse_event: null,
          sse_id: null,
          sse_retry: null,
          ws_opcode: "text",
          size_bytes: 32,
          is_binary: false,
          payload_text: '{"idx":10001}',
        },
      ];
      act(() => {
        root.render(<WsMessagesTab flowId="ws-huge" events={appended} isStreaming />);
      });
      expect(listEl.scrollTop).toBe(1_000);

      // Clicking Follow resumes auto-follow and scrolls back to the bottom of the list
      act(() => followBtn.click());
      expect(followBtn.getAttribute("aria-pressed")).toBe("true");
      expect(listEl.scrollTop).toBeGreaterThan(290_000);
    } finally {
      act(() => root.unmount());
      el.remove();
    }
  });

  it("clones multi-page (>2 MiB) WS text frames completely and refuses truncated unpersisted or oversized clones", async () => {
    stubViewportRect();
    const api = new EngineApiClient({ controlBaseUrl: "http://localhost:9000/api/v1", sessionToken: "tok" });
    const getPayloadSpy = vi.spyOn(api, "getEventPayload").mockImplementation(async (id, opts) => {
      const offset = opts?.offset ?? 0;
      if (offset === 0) {
        return {
          id,
          flow_id: "ws-clone-big",
          seq: 1,
          offset: 0,
          returned_bytes: 2_097_152,
          total_bytes: 3_000_000,
          raw_size_bytes: 3_000_000,
          has_more: true,
          is_binary: false,
          is_readable_text: true,
          detected_encoding: null,
          applied_decode: "none",
          decode_ok: true,
          decode_error: null,
          view: "text",
          content: "WS_PAGE_1_",
          protobuf: null,
        };
      }
      return {
        id,
        flow_id: "ws-clone-big",
        seq: 1,
        offset,
        returned_bytes: 902_848,
        total_bytes: 3_000_000,
        raw_size_bytes: 3_000_000,
        has_more: false,
        is_binary: false,
        is_readable_text: true,
        detected_encoding: null,
        applied_decode: "none",
        decode_ok: true,
        decode_error: null,
        view: "text",
        content: "WS_PAGE_2",
        protobuf: null,
      };
    });
    useAppStore.setState({ api, toast: null });

    const events: FlowEvent[] = [
      {
        id: 101,
        flow_id: "ws-clone-big",
        seq: 1,
        kind: "ws",
        direction: "out",
        timestamp_ms: 1000,
        sse_event: null,
        sse_id: null,
        sse_retry: null,
        ws_opcode: "text",
        size_bytes: 3_000_000,
        is_binary: false,
        is_blob: true,
        is_preview: true,
        payload_text: "truncated-preview",
      },
      {
        // Unpersisted live preview without DB id
        flow_id: "ws-clone-big",
        seq: 2,
        kind: "ws",
        direction: "out",
        timestamp_ms: 1005,
        sse_event: null,
        sse_id: null,
        sse_retry: null,
        ws_opcode: "text",
        size_bytes: 10_000,
        is_binary: false,
        is_preview: true,
        payload_text: "live-preview-only",
      },
      {
        // Capture-truncated persisted frame whose stored prefix fits in 1 page (hasMore=false)
        id: 103,
        flow_id: "ws-clone-big",
        seq: 3,
        kind: "ws",
        direction: "out",
        timestamp_ms: 1010,
        sse_event: null,
        sse_id: null,
        sse_retry: null,
        ws_opcode: "text",
        size_bytes: 50_000,
        is_binary: false,
        is_preview: true,
        is_truncated: true,
        payload_text: "truncated-inline-prefix",
      },
    ];

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      await act(async () => {
        root.render(<WsMessagesTab flowId="ws-clone-big" events={events} isStreaming />);
      });
      // Select frame #1 (3 MiB) — initial preview load caches page 1 with hasMore=true
      await act(async () => {
        el.querySelector<HTMLElement>('[data-ws-row="1"]')!.click();
      });
      await act(async () => {
        findButton(el, "Load Full").click();
      });
      expect(getPayloadSpy).toHaveBeenCalledTimes(1);

      // Clone Selected MUST NOT stop at partial cached page 1; it must fetch page 1 + page 2
      await act(async () => {
        findButton(el, "Clone Selected").click();
      });
      const textarea = el.querySelector<HTMLTextAreaElement>("textarea")!;
      expect(textarea.value).toBe("WS_PAGE_1_WS_PAGE_2");

      // Clear send box, select unpersisted truncated frame #2 -> Clone Selected must abort with error toast
      act(() => {
        Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(textarea, "");
        textarea.dispatchEvent(new Event("input", { bubbles: true }));
      });
      await act(async () => {
        el.querySelector<HTMLElement>('[data-ws-row="2"]')!.click();
      });
      useAppStore.setState({ toast: null });
      await act(async () => {
        findButton(el, "Clone Selected").click();
      });
      expect(textarea.value).toBe("");
      expect(useAppStore.getState().toast?.tone).toBe("error");

      // Select capture-truncated frame #3, populate payloadCache with hasMore=false, then click Clone Selected:
      // must STILL reject cloning (cache hit must NOT bypass is_truncated guard).
      getPayloadSpy.mockResolvedValueOnce({
        id: 103,
        flow_id: "ws-clone-big",
        seq: 3,
        offset: 0,
        returned_bytes: 23,
        total_bytes: 23,
        raw_size_bytes: 23,
        has_more: false,
        is_binary: false,
        detected_encoding: null,
        applied_decode: "none",
        decode_ok: true,
        decode_error: null,
        view: "text",
        content: "truncated-inline-prefix",
        protobuf: null,
      });
      await act(async () => {
        el.querySelector<HTMLElement>('[data-ws-row="3"]')!.click();
      });
      await act(async () => {
        findButton(el, "Load Full").click();
      });
      useAppStore.setState({ toast: null });
      await act(async () => {
        findButton(el, "Clone Selected").click();
      });
      expect(textarea.value).toBe("");
      expect(useAppStore.getState().toast?.tone).toBe("error");
    } finally {
      act(() => root.unmount());
    }
  });
});

describe("SseStreamTab virtualization, dynamic heights, and paged full copy (M3)", () => {
  it("virtualizes 10,000 SSE events with variable measured heights, supports scroll-pause/resume, and copies all 10,000 items", async () => {
    // Variable heights per card (80px, 160px, 120px) to verify dynamic measureElement works beyond estimated 96px
    stubViewportRect(480, 640, (seq) => (seq % 3 === 0 ? 160 : seq % 2 === 0 ? 120 : 80));
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });

    const tenThousand: FlowEvent[] = Array.from({ length: 10_000 }, (_, i) => ({
      id: i + 1,
      flow_id: "sse-huge",
      seq: i + 1,
      kind: "sse",
      direction: "in",
      timestamp_ms: 1_700_000_000_000 + i * 5,
      sse_event: i % 2 === 0 ? "delta" : "done",
      sse_id: `ev-${i + 1}`,
      sse_retry: null,
      ws_opcode: null,
      size_bytes: 28,
      is_binary: false,
      is_preview: false,
      payload_text: `{"chunk":${i + 1}}`,
    }));

    const el = document.createElement("div");
    document.body.appendChild(el);
    const root = createRoot(el);
    try {
      act(() => {
        root.render(<SseStreamTab events={tenThousand} isStreaming />);
      });

      // Only viewport + overscan SSE cards mounted (far below 10,000)
      const renderedCards = el.querySelectorAll<HTMLElement>("[data-sse-row]");
      expect(renderedCards.length).toBeGreaterThan(0);
      expect(renderedCards.length).toBeLessThan(60);

      // Verify variable measured card heights produced non-uniform vertical spacing (different from uniform 96 + 8 = 104)
      const measureDeltas = () => {
        const cards = el.querySelectorAll<HTMLElement>("[data-sse-row]");
        const positions = Array.from(cards).map((node) => {
          const m = /translateY\(([0-9.]+)px\)/.exec(node.style.transform);
          return m ? Number(m[1]) : 0;
        });
        return positions.slice(1).map((y, idx) => y - positions[idx]);
      };
      expect(new Set(measureDeltas()).size).toBeGreaterThan(1);

      // Toggling Format JSON resets and re-measures mounted rows without collapsing back to uniform estimated heights
      act(() => findButton(el, "Format JSON").click());
      expect(new Set(measureDeltas()).size).toBeGreaterThan(1);
      act(() => findButton(el, "Format JSON").click());

      // Scroll up -> pauses auto-follow; appending keeps position; click resumes to bottom
      const listEl = el.querySelector<HTMLDivElement>('[data-testid="sse-event-list"]')!;
      Object.defineProperty(listEl, "scrollHeight", { configurable: true, value: 1_040_000 });
      listEl.scrollTop = 2_000;
      act(() => {
        listEl.dispatchEvent(new Event("scroll"));
      });
      const followBtn = findButton(el, "Follow Latest");
      expect(followBtn.getAttribute("aria-pressed")).toBe("false");
      act(() => followBtn.click());
      expect(followBtn.getAttribute("aria-pressed")).toBe("true");
      expect(listEl.scrollTop).toBeGreaterThan(1_000_000);

      // Copy All Data copies ALL 10,000 events despite virtualized DOM
      await act(async () => {
        findButton(el, "Copy All Data").click();
      });
      expect(writeText).toHaveBeenCalledTimes(1);
      const copiedLines = (writeText.mock.calls[0][0] as string).split("\n");
      expect(copiedLines).toHaveLength(10_000);
      expect(copiedLines[0]).toBe('{"chunk":1}');
      expect(copiedLines[9999]).toBe('{"chunk":10000}');

      // Filtering narrows Copy All Data to matched events (5,000 "done" events) without losing any
      const searchInput = el.querySelector<HTMLInputElement>('input[type="search"]')!;
      act(() => {
        setInputValue(searchInput, "done");
      });
      expect(el.textContent).toContain("5000 / 10000 events");
      await act(async () => {
        findButton(el, "Copy All Data").click();
      });
      expect(writeText).toHaveBeenCalledTimes(2);
      const filteredLines = (writeText.mock.calls[1][0] as string).split("\n");
      expect(filteredLines).toHaveLength(5_000);
      expect(filteredLines[0]).toBe('{"chunk":2}');
      expect(filteredLines[4999]).toBe('{"chunk":10000}');
    } finally {
      act(() => root.unmount());
      el.remove();
    }
  });

  it("pages multi-chunk (>2 MiB) SSE events in full copy and aborts without writing clipboard on fetch failure", async () => {
    stubViewportRect();
    const api = new EngineApiClient({ controlBaseUrl: "http://localhost:9000/api/v1", sessionToken: "tok" });
    let failEvent2 = false;
    const getPayloadSpy = vi.spyOn(api, "getEventPayload").mockImplementation(async (id, opts) => {
      if (id === 2 && failEvent2) {
        throw new Error("network boom");
      }
      const offset = opts?.offset ?? 0;
      if (offset === 0) {
        return {
          id,
          flow_id: "sse-paged",
          seq: id,
          offset: 0,
          returned_bytes: 2_097_152,
          total_bytes: 3_000_000,
          has_more: true,
          is_binary: false,
          content: `PART1_${id}_`,
        };
      }
      return {
        id,
        flow_id: "sse-paged",
        seq: id,
        offset,
        returned_bytes: 902_848,
        total_bytes: 3_000_000,
        has_more: false,
        is_binary: false,
        content: `PART2_${id}`,
      };
    });
    useAppStore.setState({ api });

    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });

    const events: FlowEvent[] = [
      {
        id: 1,
        flow_id: "sse-paged",
        seq: 1,
        kind: "sse",
        direction: "in",
        timestamp_ms: 1000,
        sse_event: "chunk",
        sse_id: null,
        sse_retry: null,
        ws_opcode: null,
        size_bytes: 3_000_000,
        is_binary: false,
        is_blob: true,
        is_preview: true,
        payload_text: "preview-1",
      },
      {
        id: 2,
        flow_id: "sse-paged",
        seq: 2,
        kind: "sse",
        direction: "in",
        timestamp_ms: 1005,
        sse_event: "chunk",
        sse_id: null,
        sse_retry: null,
        ws_opcode: null,
        size_bytes: 3_000_000,
        is_binary: false,
        is_blob: true,
        is_preview: true,
        payload_text: "preview-2",
      },
    ];

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      act(() => {
        root.render(<SseStreamTab events={events} isStreaming={false} />);
      });

      // Multi-page Copy All Data stitches both pages cleanly across offset advances
      await act(async () => {
        findButton(el, "Copy All Data").click();
      });
      expect(getPayloadSpy).toHaveBeenCalledWith(1, {
        offset: 0,
        limit: 2_097_152,
        decode: "none",
        view: "text",
      });
      expect(getPayloadSpy).toHaveBeenCalledWith(1, {
        offset: 2_097_152,
        limit: 2_097_152,
        decode: "none",
        view: "text",
      });
      expect(writeText).toHaveBeenCalledTimes(1);
      expect(writeText).toHaveBeenCalledWith("PART1_1_PART2_1\nPART1_2_PART2_2");

      // When a fetch fails, copy aborts, clipboard is NOT called, and an error toast is shown
      failEvent2 = true;
      await act(async () => {
        findButton(el, "Copy All Data").click();
      });
      expect(writeText).toHaveBeenCalledTimes(1);
      expect(useAppStore.getState().toast?.tone).toBe("error");
    } finally {
      act(() => root.unmount());
    }
  });

  it("aborts Copy All Data on unpersisted live SSE previews and missing on-disk blobs", async () => {
    stubViewportRect();
    const api = new EngineApiClient({ controlBaseUrl: "http://localhost:9000/api/v1", sessionToken: "tok" });
    vi.spyOn(api, "getEventPayload").mockResolvedValue({
      id: 9,
      flow_id: "sse-missing",
      seq: 1,
      offset: 0,
      returned_bytes: 0,
      total_bytes: 0,
      has_more: false,
      is_binary: false,
      content: "",
    });
    useAppStore.setState({ api, toast: null });
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });

    const el = document.createElement("div");
    const root = createRoot(el);
    try {
      // Case 1: Unpersisted live SSE preview without DB id (even when is_preview omitted on legacy push)
      const unpersistedLive: FlowEvent[] = [
        {
          flow_id: "sse-live",
          seq: 1,
          kind: "sse",
          direction: "in",
          timestamp_ms: 1000,
          sse_event: "delta",
          sse_id: null,
          sse_retry: null,
          ws_opcode: null,
          size_bytes: 10_000,
          is_binary: false,
          payload_text: "X".repeat(4096),
        },
      ];
      act(() => {
        root.render(<SseStreamTab events={unpersistedLive} isStreaming />);
      });
      await act(async () => {
        findButton(el, "Copy All Data").click();
      });
      expect(writeText).not.toHaveBeenCalled();
      expect(useAppStore.getState().toast?.tone).toBe("error");

      // Case 2: Persisted non-empty blob whose disk file went missing (0 bytes returned)
      useAppStore.setState({ toast: null });
      const missingBlob: FlowEvent[] = [
        {
          id: 9,
          flow_id: "sse-missing",
          seq: 1,
          kind: "sse",
          direction: "in",
          timestamp_ms: 1000,
          sse_event: "delta",
          sse_id: null,
          sse_retry: null,
          ws_opcode: null,
          size_bytes: 120_000,
          is_binary: false,
          is_blob: true,
          is_preview: true,
          payload_text: "preview",
        },
      ];
      act(() => {
        root.render(<SseStreamTab events={missingBlob} isStreaming={false} />);
      });
      await act(async () => {
        findButton(el, "Copy All Data").click();
      });
      expect(writeText).not.toHaveBeenCalled();
      expect(useAppStore.getState().toast?.tone).toBe("error");
    } finally {
      act(() => root.unmount());
    }
  });
});
