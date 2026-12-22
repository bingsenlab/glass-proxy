import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { EngineApiClient } from "@/services/engineApi";
import { makeFlow } from "@/store/__tests__/makeFlow";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import { useSearchQuerySync } from "../useSearchQuery";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
const store = useFlowStore.getState();
let root: ReturnType<typeof createRoot>;
let api: EngineApiClient;
function Sync() {
  useSearchQuerySync();
  return null;
}
function page(seq: number, next: number | null = null) {
  return { items: [makeFlow(seq)], next_cursor: next, total_matched: seq };
}
const tick = (ms = 0) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
beforeEach(() => {
  vi.useFakeTimers();
  api = new EngineApiClient({ controlBaseUrl: "http://localhost", sessionToken: "" });
  store.setViewingSessionId(null);
  store.resetFilters();
  vi.spyOn(api, "getFacets").mockResolvedValue(store.facets);
  useAppStore.setState({ api });
  root = createRoot(document.createElement("div"));
  act(() => root.render(<Sync />));
});
afterEach(() => {
  act(() => root.unmount());
  vi.useRealTimers();
  useAppStore.setState({ api: null });
  usePreferencesStore.setState({
    flowViewMode: "sequence",
    focusEnabled: false,
    focusPatterns: [],
    excludeEnabled: false,
    excludePatterns: [],
    sequenceFocusOnly: false,
  });
});

it("keeps WS changes newer than a slow initial snapshot", async () => {
  const read = vi.spyOn(api, "listFlows").mockImplementation(async () => {
    await new Promise((resolve) => setTimeout(resolve, 100));
    return page(1);
  });
  await tick();
  expect(read).toHaveBeenCalledWith(expect.objectContaining({ limit: 500 }));
  const updated = { ...makeFlow(1), status_code: 204 };
  store.applyLiveBatch([updated, makeFlow(2)]);
  await tick(100);
  expect(useFlowStore.getState().items).toEqual([updated, makeFlow(2)]);
  expect(useFlowStore.getState().totalMatched).toBe(2);
});

it("isolates archive replacement from an old query and reconnect", async () => {
  const read = vi.spyOn(api, "listFlows").mockImplementationOnce(async () => {
    await new Promise((resolve) => setTimeout(resolve, 400));
    return page(1);
  }).mockResolvedValue(page(9));
  await tick();
  act(() => store.setViewingSessionId("archive"));
  await tick(500);
  act(() => useAppStore.setState({ reconnectRevision: 2 }));
  expect(read).toHaveBeenCalledTimes(2);
  expect(api.getFacets).toHaveBeenLastCalledWith("archive");
  expect(useFlowStore.getState().items).toEqual([makeFlow(9)]);
});

it("backfills at most five pages and retains earlier loaded rows", async () => {
  let seq = 10;
  const read = vi.spyOn(api, "listFlows").mockResolvedValueOnce(page(1))
    .mockImplementation(async () => page(seq, --seq));
  await tick();
  act(() => useAppStore.setState((s) => ({ reconnectRevision: s.reconnectRevision + 1 })));
  await tick();
  expect(read).toHaveBeenCalledTimes(6);
  expect(useFlowStore.getState().items.map((f) => f.seq_id)).toEqual([1, 6, 7, 8, 9, 10]);
});

it("queues a single FTS refresh behind a slow first query even on failure", async () => {
  act(() => store.setQuery("needle"));
  const read = vi.spyOn(api, "listFlows").mockImplementationOnce(async () => {
    await new Promise((resolve) => setTimeout(resolve, 800));
    throw new Error("offline");
  }).mockResolvedValue(page(7));
  await tick(220);
  for (let i = 0; i < 3; i++) {
    act(() => useAppStore.setState((s) => ({ liveFtsTick: s.liveFtsTick + 1 })));
    await tick(100);
  }
  expect(read).toHaveBeenCalledTimes(1);
  await tick(500);
  expect(read).toHaveBeenCalledTimes(2);
  expect(useFlowStore.getState().items).toEqual([makeFlow(7)]);
});

it("counts new WS rows exactly once during backfill and ignores same-filter clicks", async () => {
  const read = vi.spyOn(api, "listFlows").mockResolvedValueOnce(page(1)).mockImplementation(async () => {
    await new Promise((resolve) => setTimeout(resolve, 200));
    return page(2);
  });
  await tick();
  act(() => useAppStore.setState((s) => ({ reconnectRevision: s.reconnectRevision + 1 })));
  store.applyLiveBatch([makeFlow(3)]);
  await tick(200);
  expect(useFlowStore.getState().totalMatched).toBe(3);
  expect(useFlowStore.getState().items.map((f) => f.seq_id)).toEqual([1, 2, 3]);
  act(() => store.setProtocolFilter("all"));
  act(() => store.resetFilters());
  await tick();
  expect(read).toHaveBeenCalledTimes(2);
});

it("remembers the gap start when reconnect is queued behind a slow read", async () => {
  store.setServerResults([makeFlow(1)], 1);
  const read = vi.spyOn(api, "listFlows").mockImplementationOnce(async () => {
    await new Promise((resolve) => setTimeout(resolve, 200));
    return page(1);
  }).mockResolvedValueOnce(page(3, 2)).mockResolvedValueOnce({ ...page(2), total_matched: 3 });
  await tick();
  act(() => useAppStore.setState((s) => ({ reconnectRevision: s.reconnectRevision + 1 })));
  store.applyLiveBatch([makeFlow(3)]);
  await tick(200);
  expect(read).toHaveBeenCalledTimes(3);
  expect(useFlowStore.getState().items.map((f) => f.seq_id)).toEqual([1, 2, 3]);
});

it("does not skip a reconnect gap while the first page is still empty", async () => {
  const read = vi.spyOn(api, "listFlows").mockImplementationOnce(async () => {
    await new Promise((resolve) => setTimeout(resolve, 200));
    return page(1);
  }).mockResolvedValueOnce(page(3, 3)).mockResolvedValueOnce({ ...page(2), total_matched: 3 });
  await tick();
  act(() => useAppStore.setState((s) => ({ reconnectRevision: s.reconnectRevision + 1 })));
  store.applyLiveBatch([makeFlow(3)]);
  await tick(200);
  expect(read).toHaveBeenCalledTimes(3);
  expect(useFlowStore.getState().items.map((f) => f.seq_id)).toEqual([1, 2, 3]);
});

it("uses the first page count when a new flow arrives between cursor reads", async () => {
  vi.spyOn(api, "listFlows").mockResolvedValueOnce(page(1)).mockResolvedValueOnce(page(3, 3))
    .mockImplementationOnce(async () => {
      store.applyLiveBatch([makeFlow(4)]);
      return { ...page(2), total_matched: 4 };
    });
  await tick();
  act(() => useAppStore.setState((s) => ({ reconnectRevision: s.reconnectRevision + 1 })));
  await tick();
  expect(useFlowStore.getState().totalMatched).toBe(4);
  expect(useFlowStore.getState().items.map((f) => f.seq_id)).toEqual([1, 2, 3, 4]);
});

it("cancels an obsolete snapshot and releases its live updates on filter change", async () => {
  const read = vi.spyOn(api, "listFlows").mockImplementationOnce(() => new Promise(() => {}))
    .mockResolvedValue(page(2));
  await tick();
  store.applyLiveBatch([makeFlow(1)]);
  act(() => store.setHostFilter("api.example.com"));
  await tick();
  expect(read.mock.calls[0][0]?.signal?.aborted).toBe(true);
  expect(useFlowStore.getState().items).toEqual([makeFlow(2)]);
});

it("cancels an overflowing replay and resyncs without replacing the live window", async () => {
  const read = vi.spyOn(api, "listFlows").mockImplementationOnce(({ signal } = {}) =>
    new Promise((_, reject) => signal?.addEventListener("abort", () => reject(signal.reason))),
  ).mockResolvedValue({ ...page(50_000), items: [{ ...makeFlow(50_000), state: "pending" }] });
  vi.mocked(api.getFacets).mockResolvedValue({ ...store.facets, total: 50_001 });
  await tick();
  store.applyLiveBatch(Array.from({ length: 50_000 }, (_, i) => makeFlow(i + 1)));
  store.applyLiveBatch([makeFlow(50_000)]);
  expect(read.mock.calls[0][0]?.signal?.aborted).toBe(false);
  store.applyLiveBatch([makeFlow(50_001)]);
  await tick();
  expect(read.mock.calls[0][0]?.signal?.aborted).toBe(true);
  expect(read).toHaveBeenCalledTimes(2);
  const { items, totalMatched } = useFlowStore.getState();
  expect(items).toHaveLength(50_000);
  expect(items[0].seq_id).toBe(2);
  expect(items.at(-1)?.seq_id).toBe(50_001);
  expect(items.at(-2)?.state).toBe("completed");
  await tick(350);
  expect(useFlowStore.getState().totalMatched).toBe(50_001);
  expect(totalMatched).toBe(50_001);
});

it.each(["reconnect", "retry"])("isolates failed filter results on %s", async (recovery) => {
  const old = makeFlow(1, "1", "old.example");
  const read = vi.spyOn(api, "listFlows").mockResolvedValueOnce({ ...page(1), items: [old] })
    .mockRejectedValueOnce(new Error("offline")).mockResolvedValue({ ...page(2), total_matched: 1 });
  await tick();
  expect(useFlowStore.getState().items).toEqual([old]);
  act(() => store.setHostFilter("api.example.com"));
  await tick();
  expect(useFlowStore.getState().items).toEqual([]);
  if (recovery === "reconnect") {
    act(() => useAppStore.setState((s) => ({ reconnectRevision: s.reconnectRevision + 1 })));
  } else {
    act(() => store.setHostFilter("api.example.com"));
  }
  await tick();
  expect(read).toHaveBeenCalledTimes(3);
  const state = useFlowStore.getState();
  expect(state.items).toEqual([makeFlow(2)]);
  expect(state.appliedFilter).toBe(state.filter);
  expect(state.totalMatched).toBe(1);
});

it("retries an archive read even when the previous view used the same filter", async () => {
  const read = vi.spyOn(api, "listFlows").mockResolvedValueOnce(page(1))
    .mockRejectedValueOnce(new Error("offline")).mockResolvedValue(page(2));
  await tick();
  act(() => store.setViewingSessionId("archive"));
  await tick();
  act(() => store.setProtocolFilter("all"));
  await tick();
  expect(read).toHaveBeenCalledTimes(3);
  expect(read).toHaveBeenLastCalledWith(expect.objectContaining({ sessionId: "archive" }));
  expect(useFlowStore.getState().items).toEqual([makeFlow(2)]);
});

it("preserves more than a page of live data across a retry with a lagging database", async () => {
  const older = { ...makeFlow(999), state: "pending" as const, status_code: null };
  vi.spyOn(api, "listFlows").mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValue({ ...page(999), items: [older] });
  await tick();
  store.applyLiveBatch(Array.from({ length: 1000 }, (_, i) => makeFlow(i + 1)));
  act(() => store.resetFilters());
  await tick();
  const { items, totalMatched } = useFlowStore.getState();
  expect(items).toHaveLength(1000);
  expect(items[998].state).toBe("completed");
  expect(totalMatched).toBe(1000);
});

it("keeps arrivals between returning to live and the first list request", async () => {
  vi.spyOn(api, "listFlows").mockResolvedValue({ items: [], total_matched: 0, next_cursor: null });
  act(() => store.setViewingSessionId("archive"));
  await tick();
  act(() => store.setViewingSessionId(null));
  store.applyLiveBatch([makeFlow(1)]);
  await tick();
  expect(useFlowStore.getState().items).toEqual([makeFlow(1)]);
  expect(useFlowStore.getState().totalMatched).toBe(1);
});

it("accepts completed REST rows after a failed reconnect", async () => {
  vi.spyOn(api, "listFlows").mockResolvedValueOnce({
    ...page(1), items: [{ ...makeFlow(1), state: "pending", status_code: null }],
  }).mockRejectedValueOnce(new Error("offline")).mockResolvedValue(page(1));
  await tick();
  for (let i = 0; i < 2; i++) {
    act(() => useAppStore.setState((s) => ({ reconnectRevision: s.reconnectRevision + 1 })));
    await tick();
  }
  expect(useFlowStore.getState().items).toEqual([makeFlow(1)]);
});

it("drops former matches when reconnect returns the complete structured result", async () => {
  vi.spyOn(api, "listFlows").mockResolvedValueOnce(page(1))
    .mockResolvedValue({ items: [], total_matched: 0, next_cursor: null });
  act(() => store.setProtocolFilter("https"));
  await tick();
  expect(useFlowStore.getState().items).toHaveLength(1);
  act(() => useAppStore.setState((s) => ({ reconnectRevision: s.reconnectRevision + 1 })));
  await tick();
  expect(useFlowStore.getState()).toMatchObject({ items: [], totalMatched: 0 });
});

it("keeps a WS arrival immediately after changing a structured filter", async () => {
  vi.spyOn(api, "listFlows").mockResolvedValueOnce(page(1))
    .mockResolvedValue({ items: [], total_matched: 0, next_cursor: null });
  await tick();
  const next = makeFlow(2, "2", "new.example");
  act(() => {
    store.setHostFilter("new.example");
    store.applyLiveBatch([next]);
  });
  await tick();
  expect(useFlowStore.getState().items).toEqual([next]);
});

it("reconciles membership only in the covered range of a partial reconnect", async () => {
  const read = vi.spyOn(api, "listFlows").mockResolvedValueOnce({
    items: [makeFlow(502), makeFlow(501), makeFlow(500), makeFlow(1)],
    total_matched: 502, next_cursor: 1,
  }).mockResolvedValue({ items: [makeFlow(502), makeFlow(500)], total_matched: 501, next_cursor: 500 });
  act(() => store.setProtocolFilter("https"));
  await tick();
  act(() => useAppStore.setState((s) => ({ reconnectRevision: s.reconnectRevision + 1 })));
  await tick();
  expect(read).toHaveBeenCalledTimes(2);
  expect(useFlowStore.getState().items.map((row) => row.seq_id)).toEqual([1, 500, 502]);
  expect(useFlowStore.getState().totalMatched).toBe(501);
});

it("passes Exclude and Sequence Focus-Only to listFlows and avoids refetching on view toggle when Focus-Only is off", async () => {
  const read = vi.spyOn(api, "listFlows").mockResolvedValue(page(1));
  await tick();
  expect(read).toHaveBeenCalledTimes(1);

  // Switching Sequence <-> Structure with sequenceFocusOnly=false does NOT trigger a network refetch
  act(() => usePreferencesStore.getState().setFlowViewMode("structure"));
  await tick();
  expect(read).toHaveBeenCalledTimes(1);

  // Adding Exclude triggers a server query with `exclude` param and filters live WS batches symmetrically
  act(() => {
    usePreferencesStore.getState().addExcludePattern("noise.example.com");
  });
  await tick();
  expect(read).toHaveBeenCalledTimes(2);
  expect(read).toHaveBeenLastCalledWith(
    expect.objectContaining({ exclude: ["noise.example.com"] }),
  );
  act(() => {
    store.applyLiveBatch([
      makeFlow(2, "noise-2", "noise.example.com"),
      makeFlow(3, "keep-3", "api.example.com"),
    ]);
  });
  expect(useFlowStore.getState().items.map((f) => f.id)).toEqual(["1", "keep-3"]);

  // Enabling Focus in Structure mode does NOT pass `focus` to listFlows (Structure folds into Other Hosts)
  act(() => {
    usePreferencesStore.getState().addFocusPattern("api.example.com");
    usePreferencesStore.getState().setSequenceFocusOnly(true);
  });
  await tick();
  expect(read).toHaveBeenCalledTimes(2);

  // Switching to Sequence mode WITH sequenceFocusOnly=true DOES pass `focus` to listFlows
  act(() => usePreferencesStore.getState().setFlowViewMode("sequence"));
  await tick();
  expect(read).toHaveBeenCalledTimes(3);
  expect(read).toHaveBeenLastCalledWith(
    expect.objectContaining({
      exclude: ["noise.example.com"],
      focus: ["api.example.com"],
    }),
  );
});
