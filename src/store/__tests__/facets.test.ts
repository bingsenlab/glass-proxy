import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { EngineApiClient } from "@/services/engineApi";
import { useAppStore } from "../useAppStore";
import { useFlowStore } from "../useFlowStore";

const client = () => new EngineApiClient({ controlBaseUrl: "http://localhost", sessionToken: "" });
const snapshot = (total: number) => ({
  ...useFlowStore.getInitialState().facets,
  total,
  protocols: { https: total },
  hosts: [{ host: "example.test", count: total }],
  clients: [{ ip: "127.0.0.1", count: total }],
});
const refresh = (live = false) => useAppStore.getState().refreshFacets(live ? "live" : "now");
beforeEach(() => {
  vi.useFakeTimers();
  useFlowStore.getState().setViewingSessionId(null);
  useAppStore.setState({ api: client() });
});
afterEach(() => {
  vi.useRealTimers();
  useAppStore.setState({ api: null });
});

it.each([100, 400, 800])("serializes %i ms requests and drains the last update", async (delay) => {
  let active = 0;
  let max = 0;
  let total = 0;
  const read = vi.spyOn(useAppStore.getState().api!, "getFacets").mockImplementation(async () => {
    const result = snapshot(total);
    max = Math.max(max, ++active);
    await new Promise((resolve) => setTimeout(resolve, delay));
    active--;
    return result;
  });
  refresh();
  for (let i = 1; i <= 30; i++) {
    total = i;
    refresh(true);
    await vi.advanceTimersByTimeAsync(50);
  }
  await vi.runAllTimersAsync();
  expect(max).toBe(1);
  expect(read.mock.calls.length).toBeLessThanOrEqual(6);
  expect(useFlowStore.getState().facets).toEqual(snapshot(30));
  expect(vi.getTimerCount()).toBe(0);
});

it("isolates late archive, clear and replaced engine responses", async () => {
  const read = vi.spyOn(useAppStore.getState().api!, "getFacets").mockImplementation(async () => {
    await new Promise((resolve) => setTimeout(resolve, 800));
    return snapshot(1);
  });
  refresh();
  useFlowStore.getState().setViewingSessionId("har");
  refresh();
  refresh(true);
  expect(read).toHaveBeenLastCalledWith("har");
  useFlowStore.getState().setViewingSessionId(null);
  refresh();
  useFlowStore.getState().clearAll();
  refresh();
  expect(read).toHaveBeenCalledTimes(4);
  const api = client();
  useAppStore.setState({ api });
  vi.spyOn(api, "getFacets").mockResolvedValue(snapshot(7));
  refresh();
  await vi.runAllTimersAsync();
  expect(useFlowStore.getState().facets).toEqual(snapshot(7));
});

it("releases failures without spinning or dropping queued work", async () => {
  const read = vi.spyOn(useAppStore.getState().api!, "getFacets")
    .mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValue(snapshot(2));
  refresh();
  await vi.runAllTimersAsync();
  expect(read).toHaveBeenCalledTimes(1);
  refresh(true);
  await vi.advanceTimersByTimeAsync(349);
  expect(read).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(1);
  expect(useFlowStore.getState().facets.total).toBe(2);
});

it("reconciles replayed rows outside the window only after the final snapshot", async () => {
  const api = useAppStore.getState().api!;
  vi.spyOn(api, "getFacets").mockResolvedValue(snapshot(90));
  const count = vi.spyOn(api, "listFlows").mockResolvedValue({ items: [], total_matched: 23, next_cursor: null });
  useFlowStore.setState({ totalMatched: 91 });
  useAppStore.getState().refreshFacets("recount");
  await vi.runAllTimersAsync();
  expect(useFlowStore.getState().totalMatched).toBe(90);
  expect(count).not.toHaveBeenCalled();
  useFlowStore.getState().setHostFilter("example.test");
  useAppStore.getState().refreshFacets("recount");
  await vi.runAllTimersAsync();
  expect(count).toHaveBeenCalledWith(expect.objectContaining({ limit: 1, host: "example.test" }));
  expect(useFlowStore.getState().totalMatched).toBe(23);
});

it.each(["clear", "create"])("ignores a stale %s completion after engine replacement", async (kind) => {
  const api = useAppStore.getState().api!;
  vi.spyOn(api, "clearSession").mockResolvedValue({ session_id: "late", cleared: true });
  vi.spyOn(api, "createSession").mockResolvedValue({
    active_session_id: "late",
    session: {
      id: "late", name: "s", created_at_ms: 0, closed_at_ms: null, source: "live",
      pinned: false, is_active: true, flow_count: 0, total_bytes: 0,
    },
  });
  const app = useAppStore.getState();
  const operation = kind === "clear" ? app.clearSession() : app.createNewSession();
  useAppStore.setState({ api: client() });
  app.openSession("har");
  await operation;
  expect(useFlowStore.getState().viewingSessionId).toBe("har");
  expect(useAppStore.getState().busySessions).toBe(false);
});

it("returns from archive on a confirmed local clear", async () => {
  const app = useAppStore.getState();
  vi.spyOn(app.api!, "clearSession").mockResolvedValue({ session_id: "new", cleared: true });
  vi.spyOn(app.api!, "listSessions").mockRejectedValue(new Error("offline"));
  app.openSession("har");
  await app.clearSession();
  expect(useFlowStore.getState().viewingSessionId).toBeNull();
});
