import { beforeEach, describe, expect, it } from "vitest";
import { makeFlow } from "./makeFlow";
import { useFlowStore } from "../useFlowStore";


describe("useFlowStore", () => {
  beforeEach(() => {
    useFlowStore.getState().clearAll();
    useFlowStore.getState().setViewingSessionId(null);
    useFlowStore.getState().resetFilters();
  });

  it("reverses newest-first server pages into chronological order and merges live batches", () => {
    useFlowStore.getState().setServerResults([makeFlow(2, "f2"), makeFlow(1, "f1")], 2);
    expect(useFlowStore.getState().items.map((f) => f.id)).toEqual(["f1", "f2"]);

    useFlowStore.getState().applyLiveBatch([makeFlow(3, "f3")]);
    expect(useFlowStore.getState().items.map((f) => f.id)).toEqual(["f1", "f2", "f3"]);
    expect(useFlowStore.getState().totalMatched).toBe(3);
  });

  it("isolates archived/HAR session viewing from incoming live WS batches", () => {
    useFlowStore.getState().setViewingSessionId("archived-har-session");
    useFlowStore.getState().setServerResults([makeFlow(10, "har-1", "har.example.com")], 1);

    // Incoming live traffic MUST be ignored while viewing archived session
    useFlowStore.getState().applyLiveBatch([makeFlow(11, "live-1", "live.example.com")]);
    expect(useFlowStore.getState().items.map((f) => f.id)).toEqual(["har-1"]);
    expect(useFlowStore.getState().totalMatched).toBe(1);
  });
});

describe("live batch reduction", () => {
  const store = useFlowStore.getState();
  beforeEach(() => {
    store.setViewingSessionId(null);
    store.resetFilters();
    store.setHostFilter("api.example.com");
  });

  it("uses the final upsert per ID, preserves references and compacts before sorting", () => {
    const first = makeFlow(1);
    const third = makeFlow(3);
    const miss = makeFlow(1, "1", "other.test");
    store.applyLiveBatch([first, third]);
    const before = useFlowStore.getState();
    store.applyLiveBatch([]);
    store.applyLiveBatch([miss, first, makeFlow(4), makeFlow(4, "4", "other.test")]);
    expect(useFlowStore.getState()).toBe(before);
    store.applyLiveBatch([miss, makeFlow(5), makeFlow(2)]);
    const after = useFlowStore.getState();
    expect(after.items.map((f) => f.seq_id)).toEqual([2, 3, 5]);
    expect(after.items[1]).toBe(third);
    expect(after.totalMatched).toBe(3);
    expect(before.items).toEqual([first, third]);
    store.applyLiveBatch([first]);
    expect(useFlowStore.getState().totalMatched).toBe(4);
  });

  it("leaves membership and count to FTS and isolates clear and reconnect", () => {
    store.setQuery("needle");
    store.setServerResults([makeFlow(1)], 8);
    const changed = makeFlow(1, "1", "other.test");
    store.applyLiveBatch([changed, makeFlow(2)]);
    expect(useFlowStore.getState()).toMatchObject({ items: [changed], totalMatched: 8 });
    store.clearAll();
    store.mergeServerResults([makeFlow(4)], 1);
    expect(useFlowStore.getState().items).toEqual([makeFlow(4)]);
  });

  it("bounds scans and preserves the newest window including late updates", () => {
    let reads = 0;
    const rows = Array.from({ length: 49_999 }, (_, i) => ({
      ...makeFlow(i + 1),
      get id() {
        reads++;
        return String(i + 1);
      },
    }));
    store.setServerResults(rows.reverse(), rows.length);
    store.applyLiveBatch([makeFlow(50_000)]);
    expect(useFlowStore.getState().items).toHaveLength(50_000);
    store.applyLiveBatch([makeFlow(50_001)]);
    expect(useFlowStore.getState().totalMatched).toBe(50_001);
    store.applyLiveBatch([makeFlow(1)]);
    const before = useFlowStore.getState();
    expect(before.items).toHaveLength(50_000);
    expect(before.items[0].seq_id).toBe(2);
    store.applyLiveBatch([makeFlow(55_000, "x", "other.test")]);
    expect(useFlowStore.getState()).toBe(before);
    reads = 0;
    store.applyLiveBatch(Array.from({ length: 20 }, (_, i) => makeFlow(i + 2, String(i + 2), "other.test")));
    expect(reads).toBeLessThanOrEqual(150_000);
    expect(useFlowStore.getState().items[0].seq_id).toBe(22);
  });
});

it("requests a recount for unseen historical rows even inside a gap", () => {
  const store = useFlowStore.getState();
  store.setViewingSessionId(null);
  store.resetFilters();
  store.setHostFilter("api.example.com");
  store.setServerResults([makeFlow(1000), makeFlow(501)], 1000);
  expect(store.applyLiveBatch([makeFlow(100)])).toBe(true);
  useFlowStore.setState({ totalMatched: 1000 });
  expect(store.applyLiveBatch([makeFlow(200)])).toBe(true);
  expect(store.applyLiveBatch([makeFlow(200)])).toBe(false);
  expect(store.applyLiveBatch([makeFlow(1001)])).toBe(false);
  expect(store.applyLiveBatch([makeFlow(300, "300", "other.test")])).toBe(true);
});
