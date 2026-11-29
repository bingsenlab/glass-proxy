import { beforeEach, describe, expect, it } from "vitest";
import type { FlowSummary } from "@/types/flow";
import { useFlowStore } from "../useFlowStore";

function makeFlow(seq: number, id: string, host = "api.example.com"): FlowSummary {
  return {
    seq_id: seq,
    id,
    protocol: "https",
    http_version: "HTTP/2",
    method: "GET",
    scheme: "https",
    host,
    port: 443,
    path: `/item/${seq}`,
    url: `https://${host}/item/${seq}`,
    status_code: 200,
    state: "completed",
    req_content_type: null,
    res_content_type: "application/json",
    req_size_bytes: 0,
    res_size_bytes: 64,
    started_at_ms: 1_700_000_000_000 + seq * 10,
    duration_ms: 12,
    client_ip: "127.0.0.1",
    tls_error_category: null,
    is_req_streamed: false,
    is_res_streamed: false,
    event_count: 0,
    tags: [],
  };
}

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
