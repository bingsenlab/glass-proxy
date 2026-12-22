import { describe, expect, it } from "vitest";
import { makeFlow } from "@/store/__tests__/makeFlow";
import type { FlowSummary } from "@/types/flow";
import {
  buildFlowStructureTree,
  buildRulePatternForNode,
  collectExpandableNodeKeys,
  collectNodeFlows,
  flattenStructureTree,
  MAX_TREE_DIR_DEPTH,
  OTHER_HOSTS_NODE_KEY,
} from "../flowTree";

describe("flowTree Structure model", () => {
  it("isolates origins by scheme (http/https/ws/wss), SSE scheme, non-default port, and IPv6", () => {
    const flows: FlowSummary[] = [
      { ...makeFlow(1, "f1", "api.example.com"), protocol: "https", scheme: "https", port: 443, path: "/v1/items" },
      { ...makeFlow(2, "f2", "api.example.com"), protocol: "wss", scheme: "https", port: 443, path: "/stream" },
      { ...makeFlow(3, "f3", "api.example.com"), protocol: "https", scheme: "https", port: 8443, path: "/admin" },
      { ...makeFlow(4, "f4", "api.example.com"), protocol: "sse", scheme: "https", port: 443, path: "/v1/events" },
      { ...makeFlow(5, "f5", "localhost"), protocol: "http", scheme: "http", port: 80, path: "/ping" },
      { ...makeFlow(6, "f6", "localhost"), protocol: "ws", scheme: "http", port: 3000, path: "/ws" },
      { ...makeFlow(7, "f7", "::1"), protocol: "http", scheme: "http", port: 8080, path: "/health" },
    ];

    const tree = buildFlowStructureTree(flows);
    const originKeys = tree.roots.map((r) => r.originKey);
    expect(originKeys).toEqual([
      "http://[::1]:8080",
      "http://localhost",
      "https://api.example.com",
      "https://api.example.com:8443",
      "ws://localhost:3000",
      "wss://api.example.com",
    ]);

    // SSE over HTTPS merges into https://api.example.com alongside normal HTTPS
    const httpsRoot = tree.nodeMap.get("https://api.example.com")!;
    expect(httpsRoot.count).toBe(2);
    expect(httpsRoot.scopePattern).toBe("api.example.com");
    expect(buildRulePatternForNode(httpsRoot)).toBe("api.example.com/*");

    // Non-default port origin preserves explicit scheme+port in rule pattern
    const portRoot = tree.nodeMap.get("https://api.example.com:8443")!;
    expect(portRoot.scopePattern).toBe("api.example.com:8443");
    expect(buildRulePatternForNode(portRoot)).toBe("https://api.example.com:8443/*");
  });

  it("handles nested paths and same-path folder + leaf coexistence identically regardless of insertion order", () => {
    const fParent: FlowSummary = {
      ...makeFlow(1, "parent-1", "api.example.com"),
      path: "/api/v1?page=1",
      status_code: 200,
    };
    const fChild1: FlowSummary = {
      ...makeFlow(2, "child-1", "api.example.com"),
      path: "/api/v1/users?active=true",
      status_code: 500,
    };
    const fChild2: FlowSummary = {
      ...makeFlow(3, "child-2", "api.example.com"),
      path: "/api/v1/users",
      state: "streaming",
      status_code: null,
    };
    const fRoot: FlowSummary = {
      ...makeFlow(4, "root-1", "api.example.com"),
      path: "/",
    };

    const treeA = buildFlowStructureTree([fParent, fChild1, fChild2, fRoot]);
    const treeB = buildFlowStructureTree([fChild1, fChild2, fParent, fRoot]);

    for (const tree of [treeA, treeB]) {
      const origin = tree.nodeMap.get("https://api.example.com")!;
      expect(origin.count).toBe(4);
      expect(origin.errorCount).toBe(1);
      expect(origin.activeCount).toBe(1);
      expect(origin.leaves.map((l) => l.flow.id)).toEqual(["root-1"]);
      expect(origin.leaves[0].label).toBe("/");

      const apiDir = tree.nodeMap.get("https://api.example.com|/api")!;
      expect(apiDir.count).toBe(3);
      expect(apiDir.leaves).toHaveLength(0);
      expect(apiDir.children.map((c) => c.label)).toEqual(["v1"]);

      const v1Dir = tree.nodeMap.get("https://api.example.com|/api/v1")!;
      expect(v1Dir.count).toBe(3);
      expect(v1Dir.errorCount).toBe(1);
      expect(v1Dir.activeCount).toBe(1);
      expect(v1Dir.scopePattern).toBe("api.example.com/api/v1");
      expect(buildRulePatternForNode(v1Dir)).toBe("api.example.com/api/v1/*");

      // Self-leaf `/api/v1?page=1` lives inside `v1` folder alongside `users` leaves
      expect(v1Dir.leaves.map((l) => [l.flow.id, l.label])).toEqual([
        ["parent-1", "/?page=1"],
        ["child-1", "users?active=true"],
        ["child-2", "users"],
      ]);

      // collectNodeFlows returns chronological order
      expect(collectNodeFlows(v1Dir).map((f) => f.id)).toEqual([
        "parent-1",
        "child-1",
        "child-2",
      ]);
    }
  });

  it("pins focused hosts & sub-directories to the top and folds non-focused hosts into Other Hosts", () => {
    const flows: FlowSummary[] = [
      { ...makeFlow(1, "a1", "zeta.example.com"), path: "/v2/other" },
      { ...makeFlow(2, "a2", "zeta.example.com"), path: "/v1/orders" },
      { ...makeFlow(3, "b1", "alpha.noise.io"), path: "/ping" },
      { ...makeFlow(4, "b2", "beta.noise.io"), path: "/track", state: "error", status_code: null },
    ];

    const tree = buildFlowStructureTree(flows, {
      focusEnabled: true,
      focusPatterns: ["zeta.example.com/v1"],
    });

    expect(tree.focusActive).toBe(true);
    expect(tree.focusedOriginCount).toBe(1);
    expect(tree.otherOriginCount).toBe(2);
    expect(tree.roots.map((r) => r.key)).toEqual([
      "https://zeta.example.com",
      OTHER_HOSTS_NODE_KEY,
    ]);

    // Inside zeta.example.com, focused directory `v1` sorts ahead of `v2`
    const zeta = tree.nodeMap.get("https://zeta.example.com")!;
    expect(zeta.hasFocusedFlow).toBe(true);
    expect(zeta.children.map((c) => [c.label, c.hasFocusedFlow])).toEqual([
      ["v1", true],
      ["v2", false],
    ]);

    const otherGroup = tree.nodeMap.get(OTHER_HOSTS_NODE_KEY)!;
    expect(otherGroup.kind).toBe("other_group");
    expect(otherGroup.count).toBe(2);
    expect(otherGroup.errorCount).toBe(1);
    expect(otherGroup.children.map((c) => c.originKey)).toEqual([
      "https://alpha.noise.io",
      "https://beta.noise.io",
    ]);

    // Default collapsed flatten shows 2 top rows (focused origin + collapsed Other Hosts)
    const collapsed = flattenStructureTree(tree, {});
    expect(collapsed.map((r) => r.key)).toEqual([
      "https://zeta.example.com",
      OTHER_HOSTS_NODE_KEY,
    ]);

    // collectExpandableNodeKeys skips Other Hosts by default
    const expandKeys = collectExpandableNodeKeys(tree);
    expect(expandKeys).not.toContain(OTHER_HOSTS_NODE_KEY);
    expect(expandKeys).toContain("https://zeta.example.com");

    // Expanding Other Hosts reveals folded origins at depth 1
    const expandedOther = flattenStructureTree(tree, { [OTHER_HOSTS_NODE_KEY]: true });
    expect(expandedOther.map((r) => [r.key, r.depth])).toEqual([
      ["https://zeta.example.com", 0],
      [OTHER_HOSTS_NODE_KEY, 0],
      ["https://alpha.noise.io", 1],
      ["https://beta.noise.io", 1],
    ]);
  });

  it("omits Other Hosts when all origins match Focus", () => {
    const flows = [makeFlow(1, "f1", "api.example.com")];
    const tree = buildFlowStructureTree(flows, {
      focusEnabled: true,
      focusPatterns: ["api.example.com"],
    });
    expect(tree.nodeMap.has(OTHER_HOSTS_NODE_KEY)).toBe(false);
    expect(tree.roots).toHaveLength(1);
  });

  it("pins focused sub-directories and direct leaves ahead of alphabetically earlier unfocused siblings", () => {
    const flows: FlowSummary[] = [
      { ...makeFlow(1, "dir-a", "zeta.example.com"), path: "/v1/alpha" },
      { ...makeFlow(2, "dir-b", "zeta.example.com"), path: "/v2/beta" },
      { ...makeFlow(3, "leaf-unfocused", "zeta.example.com"), path: "/health" },
      { ...makeFlow(4, "leaf-focused", "zeta.example.com"), path: "/orders" },
    ];
    const tree = buildFlowStructureTree(flows, {
      focusEnabled: true,
      focusPatterns: ["zeta.example.com/v2", "zeta.example.com/orders"],
    });
    const zeta = tree.nodeMap.get("https://zeta.example.com")!;
    // `v2` is alphabetically after `v1` but pinned first because it matches Focus
    expect(zeta.children.map((c) => [c.label, c.hasFocusedFlow])).toEqual([
      ["v2", true],
      ["v1", false],
    ]);
    // Direct focused leaf `/orders` (seq 4) pins ahead of unfocused `/health` (seq 3)
    expect(zeta.leaves.map((l) => [l.flow.id, l.isFocused])).toEqual([
      ["leaf-focused", true],
      ["leaf-unfocused", false],
    ]);
  });

  it("maps ws/wss non-default port origins to http/https in buildRulePatternForNode", () => {
    const flows: FlowSummary[] = [
      { ...makeFlow(1, "ws-1", "localhost"), protocol: "ws", scheme: "http", port: 3000, path: "/stream/chat" },
      { ...makeFlow(2, "wss-1", "api.example.com"), protocol: "wss", scheme: "https", port: 8443, path: "/live/feed" },
    ];
    const tree = buildFlowStructureTree(flows);
    const wsOrigin = tree.nodeMap.get("ws://localhost:3000")!;
    const wsDir = tree.nodeMap.get("ws://localhost:3000|/stream")!;
    const wssOrigin = tree.nodeMap.get("wss://api.example.com:8443")!;

    expect(buildRulePatternForNode(wsOrigin)).toBe("http://localhost:3000/*");
    expect(buildRulePatternForNode(wsDir)).toBe("http://localhost:3000/stream/*");
    expect(buildRulePatternForNode(wssOrigin)).toBe("https://api.example.com:8443/*");
  });

  it("caps extremely deep path hierarchies to MAX_TREE_DIR_DEPTH without stack overflow", () => {
    const deepSegments = Array.from({ length: 5_000 }, (_, i) => `seg-${i}`);
    const deepFlow: FlowSummary = {
      ...makeFlow(1, "deep-1", "deep.example.com"),
      path: `/${deepSegments.join("/")}?k=1`,
    };
    const tree = buildFlowStructureTree([deepFlow]);
    expect(tree.totalFlows).toBe(1);

    const origin = tree.nodeMap.get("https://deep.example.com")!;
    let cur = origin;
    let depth = 0;
    while (cur.children.length > 0) {
      cur = cur.children[0];
      depth += 1;
    }
    expect(depth).toBe(MAX_TREE_DIR_DEPTH);
    expect(cur.leaves).toHaveLength(1);
    expect(cur.leaves[0].flow.id).toBe("deep-1");
    expect(cur.leaves[0].label).toContain(`seg-${MAX_TREE_DIR_DEPTH}/`);
    expect(cur.leaves[0].label).toContain("seg-4999?k=1");

    const allKeys = collectExpandableNodeKeys(tree);
    const expanded: Record<string, boolean> = {};
    for (const k of allKeys) expanded[k] = true;
    const rows = flattenStructureTree(tree, expanded);
    expect(rows.some((r) => r.rowType === "leaf" && r.leaf.flow.id === "deep-1")).toBe(true);
  });

  it("builds and flattens 50,000 flows cleanly within desktop latency budget", () => {
    const hosts = Array.from({ length: 40 }, (_, i) => `svc-${i}.example.com`);
    const prefixes = ["/api/v1/orders", "/api/v1/users", "/api/v2/market", "/static/chunks", "/health"];
    const flows: FlowSummary[] = Array.from({ length: 50_000 }, (_, i) => {
      const host = hosts[i % hosts.length];
      const prefix = prefixes[i % prefixes.length];
      return {
        ...makeFlow(i + 1, `f-${i + 1}`, host),
        protocol: i % 7 === 0 ? "wss" : "https",
        path: `${prefix}/item-${i % 25}?p=${i % 5}`,
      };
    });

    const t0 = performance.now();
    const tree = buildFlowStructureTree(flows, {
      focusEnabled: true,
      focusPatterns: ["svc-0.example.com", "svc-1.example.com"],
    });
    const buildMs = performance.now() - t0;

    const t1 = performance.now();
    const collapsedRows = flattenStructureTree(tree, {});
    const expandedSvc0 = flattenStructureTree(tree, {
      "https://svc-0.example.com": true,
      "https://svc-0.example.com|/api": true,
      "https://svc-0.example.com|/api/v1": true,
      "https://svc-0.example.com|/api/v1/orders": true,
    });
    const flattenMs = performance.now() - t1;

    expect(tree.totalFlows).toBe(50_000);
    expect(tree.focusedOriginCount).toBe(4); // https + wss for svc-0 and svc-1
    expect(collapsedRows.length).toBe(5); // 4 focused origins + Other Hosts
    expect(expandedSvc0.length).toBeGreaterThan(200);
    expect(buildMs).toBeLessThan(1500);
    expect(flattenMs).toBeLessThan(100);
  });
});
