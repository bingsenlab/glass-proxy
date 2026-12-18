import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { EngineApiClient } from "@/services/engineApi";
import { makeFlow } from "@/store/__tests__/makeFlow";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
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
