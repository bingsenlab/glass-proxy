import { describe, expect, it } from "vitest";
import { detectGraphQLPayload, formatGraphQLQuery } from "../GraphQLViewer";

describe("GraphQLViewer detection & formatting", () => {
  it("detects single and batched GraphQL requests and formats single-line queries", () => {
    const req = JSON.stringify({
      operationName: "GetUser",
      query: "query GetUser($id: ID!) { user(id: $id) { id, name } }",
      variables: { id: "42" },
    });
    const parsed = detectGraphQLPayload(req, "request");
    expect(parsed?.kind).toBe("request");
    if (parsed?.kind === "request") {
      expect(parsed.items).toHaveLength(1);
      expect(parsed.items[0].operationType).toBe("query");
      expect(parsed.items[0].operationName).toBe("GetUser");
      expect(parsed.items[0].query).toContain("\n");
      expect(parsed.items[0].variables).toEqual({ id: "42" });
    }

    expect(formatGraphQLQuery("mutation Save { save { ok } }")).toContain("{\n");
  });

  it("detects GraphQL response envelopes with data & errors", () => {
    const res = JSON.stringify({
      data: { user: null },
      errors: [{ message: "Not found", path: ["user"], locations: [{ line: 1, column: 3 }] }],
    });
    const parsed = detectGraphQLPayload(res, "response");
    expect(parsed?.kind).toBe("response");
    if (parsed?.kind === "response") {
      expect(parsed.errors).toHaveLength(1);
      expect(parsed.errors[0].message).toBe("Not found");
    }

    // Non-GraphQL JSON response should return null
    expect(detectGraphQLPayload('{"status":"ok","items":[]}', "response")).toBeNull();
  });
});
