import { afterEach, describe, expect, it, vi } from "vitest";
import { EngineApiClient, EngineApiError } from "../engineApi";

describe("EngineApiClient scope & HAR POST fallback", () => {
  const origFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = origFetch;
    vi.restoreAllMocks();
  });

  it("uses GET for short listFlows queries and switches to POST /flows/query when query string exceeds 4000 chars", async () => {
    const fetchMock = vi.fn().mockImplementation(async () =>
      new Response(
        JSON.stringify({
          session_id: "s1",
          items: [],
          total_matched: 0,
          next_cursor: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const client = new EngineApiClient({
      controlBaseUrl: "http://127.0.0.1:9999/api/v1",
      sessionToken: "tok-test",
    });

    await client.listFlows({
      sessionId: "s1",
      exclude: ["noise.example.com"],
      focus: ["api.example.com"],
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [shortUrl, shortInit] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(shortUrl).toContain("/api/v1/flows?");
    expect(shortInit?.method).toBeUndefined();

    const longExcludes = Array.from(
      { length: 80 },
      (_, i) => `long-noise-host-${i.toString().padStart(2, "0")}.analytics.example.com/collect/v1`,
    );
    await client.listFlows({
      sessionId: "s1",
      exclude: longExcludes,
      focus: ["api.example.com"],
      limit: 500,
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [postUrl, postInit] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(postUrl).toBe("http://127.0.0.1:9999/api/v1/flows/query");
    expect(postInit.method).toBe("POST");
    const parsedBody = JSON.parse(String(postInit.body));
    expect(parsedBody.session_id).toBe("s1");
    expect(parsedBody.exclude).toEqual(longExcludes);
    expect(parsedBody.focus).toEqual(["api.example.com"]);
    expect(parsedBody.limit).toBe(500);
  });

  it("rejects empty flowIds on exportHar and falls back to POST when exclude/focus query is long", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response('{"log":{"entries":[]}}', {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "X-Glass-Har-Entries": "2",
        },
      }),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const client = new EngineApiClient({
      controlBaseUrl: "http://127.0.0.1:9999/api/v1",
      sessionToken: "tok-test",
    });

    await expect(client.exportHar("s1", { flowIds: [] })).rejects.toBeInstanceOf(EngineApiError);
    expect(fetchMock).not.toHaveBeenCalled();

    const longExcludes = Array.from(
      { length: 80 },
      (_, i) => `long-noise-host-${i.toString().padStart(2, "0")}.analytics.example.com/collect/v1`,
    );
    const res = await client.exportHar("s1", { exclude: longExcludes, sanitize: true });
    expect(res.entriesCount).toBe(2);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [harUrl, harInit] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(harUrl).toBe("http://127.0.0.1:9999/api/v1/sessions/s1/export/har");
    expect(harInit.method).toBe("POST");
    const harBody = JSON.parse(String(harInit.body));
    expect(harBody.exclude).toEqual(longExcludes);
    expect(harBody.sanitize).toBe(true);
  });

  it("serializes decode, view, and protobuf query params on getEventPayload while preserving legacy defaults", async () => {
    const fetchMock = vi.fn().mockImplementation(async () =>
      new Response(
        JSON.stringify({
          id: 7,
          flow_id: "f1",
          seq: 1,
          offset: 0,
          returned_bytes: 4,
          total_bytes: 4,
          has_more: false,
          is_binary: true,
          content: "test",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const client = new EngineApiClient({
      controlBaseUrl: "http://127.0.0.1:9999/api/v1",
      sessionToken: "tok-test",
    });

    await client.getEventPayload(7, { offset: 0, limit: 1024 });
    expect(fetchMock.mock.calls[0][0]).toBe(
      "http://127.0.0.1:9999/api/v1/events/7/payload?offset=0&limit=1024",
    );

    await client.getEventPayload(7, {
      offset: 0,
      limit: 65536,
      decode: "raw_deflate",
      view: "protobuf",
      messageType: "market.Ticker",
      forceBlind: true,
    });
    const url = new URL(String(fetchMock.mock.calls[1][0]));
    expect(url.pathname).toBe("/api/v1/events/7/payload");
    expect(url.searchParams.get("decode")).toBe("raw_deflate");
    expect(url.searchParams.get("view")).toBe("protobuf");
    expect(url.searchParams.get("message_type")).toBe("market.Ticker");
    expect(url.searchParams.get("force_blind")).toBe("1");
  });
});
