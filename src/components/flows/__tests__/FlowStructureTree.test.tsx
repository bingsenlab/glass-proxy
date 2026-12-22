import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppShell } from "@/components/layout/AppShell";
import { makeFlow } from "@/store/__tests__/makeFlow";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import type { FlowSummary } from "@/types/flow";
import { OTHER_HOSTS_NODE_KEY } from "@/utils/flowTree";

vi.mock("@/components/toolbar/TopToolbar", () => ({ TopToolbar: () => null }));
vi.mock("@/components/sidebar/FilterSidebar", () => ({ FilterSidebar: () => null }));
vi.mock("@/components/inspector/FlowInspector", () => ({
  FlowInspector: () => <div data-testid="mock-flow-inspector" />,
}));

vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({
    count,
    estimateSize,
    scrollMargin = 0,
  }: {
    count: number;
    estimateSize: () => number;
    scrollMargin?: number;
  }) => {
    const size = estimateSize();
    return {
      getTotalSize: () => count * size,
      getVirtualItems: () =>
        Array.from({ length: count }, (_, index) => ({
          index,
          key: index,
          start: scrollMargin + index * size,
          size,
        })),
      measure: vi.fn(),
      scrollToIndex: vi.fn(),
    };
  },
}));

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function seedSampleFlows(): FlowSummary[] {
  const f1: FlowSummary = {
    ...makeFlow(1, "f-orders", "api.example.com"),
    path: "/api/v1/orders?limit=20",
    method: "GET",
    status_code: 200,
    duration_ms: 42,
  };
  const f2: FlowSummary = {
    ...makeFlow(2, "f-users", "api.example.com"),
    path: "/api/v1/users",
    method: "POST",
    status_code: 500,
    duration_ms: 120,
  };
  const f3: FlowSummary = {
    ...makeFlow(3, "f-ws", "api.example.com"),
    protocol: "wss",
    scheme: "https",
    path: "/stream/live",
    status_code: 101,
  };
  const f4: FlowSummary = {
    ...makeFlow(4, "f-noise", "telemetry.noise.io"),
    path: "/collect/ping",
    status_code: 204,
  };
  // Server returns newest-first
  useFlowStore.getState().setServerResults([f4, f3, f2, f1], 4);
  useFlowStore.getState().setFacets({
    total: 4,
    protocols: { https: 3, wss: 1 },
    status_groups: { "2xx": 2, "3xx": 0, "4xx": 0, "5xx": 1, error: 1 },
    hosts: [
      { host: "api.example.com", count: 3 },
      { host: "telemetry.noise.io", count: 1 },
    ],
    clients: [{ ip: "127.0.0.1", count: 4 }],
  });
  return [f1, f2, f3, f4];
}

beforeEach(() => {
  localStorage.clear();
  usePreferencesStore.setState({
    locale: "en",
    flowViewMode: "sequence",
    focusEnabled: false,
    focusPatterns: [],
    excludeEnabled: false,
    excludePatterns: [],
    sequenceFocusOnly: false,
  });
  useFlowStore.getState().clearAll();
  useFlowStore.getState().resetFilters();
  useLayoutStore.setState({
    summaryPanelOpen: false,
    selectedTreeNodeKey: null,
    treeExpandedKeys: {},
    rulesModalOpen: false,
    rulesModalPrefill: null,
  });
});

afterEach(() => {
  useFlowStore.getState().clearAll();
  useLayoutStore.setState({
    summaryPanelOpen: false,
    selectedTreeNodeKey: null,
    treeExpandedKeys: {},
    rulesModalOpen: false,
    rulesModalPrefill: null,
  });
});

describe("Structure view, keyboard navigation, tree context menu, and Focus/Exclude UI", () => {
  it("switches Sequence <-> Structure, opens FlowSummaryPanel on directory click, and navigates with keyboard", () => {
    seedSampleFlows();
    const div = document.createElement("div");
    document.body.appendChild(div);
    const root = createRoot(div);

    try {
      act(() => root.render(<AppShell />));

      // Starts in Sequence view
      expect(div.querySelector('[data-testid="flow-structure-tree"]')).toBeNull();
      const structureBtn = div.querySelector<HTMLButtonElement>('[data-testid="view-mode-structure"]')!;
      expect(structureBtn).not.toBeNull();

      // Switch to Structure view
      act(() => structureBtn.click());
      expect(usePreferencesStore.getState().flowViewMode).toBe("structure");
      const treeEl = div.querySelector<HTMLElement>('[data-testid="flow-structure-tree"]')!;
      expect(treeEl).not.toBeNull();

      // Origins are isolated: https://api.example.com, https://telemetry.noise.io, wss://api.example.com
      const apiOriginRow = div.querySelector<HTMLElement>(
        '[data-testid="tree-node-https://api.example.com"]',
      )!;
      expect(apiOriginRow).not.toBeNull();
      expect(div.querySelector('[data-testid="tree-node-wss://api.example.com"]')).not.toBeNull();

      // Clicking chevron ONLY toggles expand/collapse and does NOT open FlowSummaryPanel
      const apiChevron = div.querySelector<HTMLButtonElement>(
        '[data-testid="tree-chevron-https://api.example.com"]',
      )!;
      act(() => apiChevron.click());
      expect(useLayoutStore.getState().selectedTreeNodeKey).toBeNull();
      expect(div.querySelector('[data-testid="flow-summary-panel"]')).toBeNull();
      expect(
        div.querySelector('[data-testid="tree-node-https://api.example.com|/api"]'),
      ).not.toBeNull();

      // Expand /api -> /api/v1 and click /api/v1 row body -> opens FlowSummaryPanel for that directory
      act(() => {
        div
          .querySelector<HTMLButtonElement>(
            '[data-testid="tree-chevron-https://api.example.com|/api"]',
          )!
          .click();
      });
      const v1Row = div.querySelector<HTMLElement>(
        '[data-testid="tree-node-https://api.example.com|/api/v1"]',
      )!;
      expect(v1Row).not.toBeNull();
      act(() => v1Row.click());

      expect(useLayoutStore.getState().selectedTreeNodeKey).toBe("https://api.example.com|/api/v1");
      const summaryPanel = div.querySelector('[data-testid="flow-summary-panel"]');
      expect(summaryPanel).not.toBeNull();
      expect(summaryPanel?.textContent).toContain("https://api.example.com/api/v1");
      expect(summaryPanel?.textContent).toContain("2 reqs");

      // Keyboard: ArrowRight expands /api/v1, ArrowRight again selects first leaf (f-orders -> FlowInspector)
      act(() => {
        treeEl.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
      });
      expect(useLayoutStore.getState().treeExpandedKeys["https://api.example.com|/api/v1"]).toBe(
        true,
      );
      act(() => {
        treeEl.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
      });
      expect(useFlowStore.getState().selectedFlowId).toBe("f-orders");
      expect(div.querySelector('[data-testid="mock-flow-inspector"]')).not.toBeNull();

      // Keyboard: ArrowDown moves to second leaf (f-users), ArrowLeft jumps back to parent /api/v1
      act(() => {
        treeEl.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
      });
      expect(useFlowStore.getState().selectedFlowId).toBe("f-users");

      act(() => {
        treeEl.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
      });
      expect(useFlowStore.getState().selectedFlowId).toBeNull();
      expect(useLayoutStore.getState().selectedTreeNodeKey).toBe("https://api.example.com|/api/v1");

      // Keyboard: ArrowLeft on expanded /api/v1 collapses it
      act(() => {
        treeEl.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
      });
      expect(useLayoutStore.getState().treeExpandedKeys["https://api.example.com|/api/v1"]).toBeFalsy();
    } finally {
      act(() => root.unmount());
      div.remove();
    }
  });

  it("supports TreeNodeContextMenu Focus, Exclude, SSL, Map Local/Remote, Breakpoint, and Export Node HAR", () => {
    seedSampleFlows();
    usePreferencesStore.getState().setFlowViewMode("structure");

    const toggleSslSpy = vi.fn().mockResolvedValue(undefined);
    const addBreakpointSpy = vi.fn().mockResolvedValue(undefined);
    const exportHarSpy = vi.fn().mockResolvedValue(true);
    useAppStore.setState({
      sslRules: { mode: "allowlist", include_rules: [], exclude_rules: [] },
      toggleSslDomain: toggleSslSpy,
      addQuickBreakpoint: addBreakpointSpy,
      exportHar: exportHarSpy,
    });

    const div = document.createElement("div");
    document.body.appendChild(div);
    const root = createRoot(div);

    try {
      act(() => root.render(<AppShell />));

      const openNodeMenu = (testId: string) => {
        const el = div.querySelector<HTMLElement>(`[data-testid="${testId}"]`)!;
        expect(el).not.toBeNull();
        act(() => {
          el.dispatchEvent(
            new MouseEvent("contextmenu", { bubbles: true, clientX: 200, clientY: 160 }),
          );
        });
        const menu = document.body.querySelector<HTMLElement>(
          '[data-testid="tree-node-context-menu"]',
        )!;
        expect(menu).not.toBeNull();
        return menu;
      };

      const clickMenuItem = (menu: HTMLElement, text: string) => {
        const btn = Array.from(menu.querySelectorAll("button")).find((b) =>
          b.textContent?.includes(text),
        );
        expect(btn, `Expected menu item containing "${text}"`).toBeDefined();
        act(() => btn!.click());
      };

      // 1. Focus api.example.com -> telemetry.noise.io folds into Other Hosts
      let menu = openNodeMenu("tree-node-https://api.example.com");
      clickMenuItem(menu, "Focus This Host");
      expect(usePreferencesStore.getState().focusEnabled).toBe(true);
      expect(usePreferencesStore.getState().focusPatterns).toEqual(["api.example.com"]);
      expect(
        div.querySelector(`[data-testid="tree-node-${OTHER_HOSTS_NODE_KEY}"]`),
      ).not.toBeNull();

      // 2. Enable wildcard SSL decryption on origin
      menu = openNodeMenu("tree-node-https://api.example.com");
      clickMenuItem(menu, "Enable SSL for *.example.com");
      expect(toggleSslSpy).toHaveBeenCalledWith("api.example.com", true, true, 443);

      // 3. Map Local on origin prefills `api.example.com/*`
      menu = openNodeMenu("tree-node-https://api.example.com");
      clickMenuItem(menu, "Map Local...");
      expect(useLayoutStore.getState().rulesModalOpen).toBe(true);
      expect(useLayoutStore.getState().rulesModalPrefill).toMatchObject({
        tab: "local",
        urlPattern: "api.example.com/*",
      });
      act(() => useLayoutStore.getState().closeRulesModal());

      // 4. Expand to directory `/api/v1` and test Map Remote + Breakpoint + Export Node HAR
      act(() => {
        useLayoutStore.getState().setTreeExpandedKeys([
          "https://api.example.com",
          "https://api.example.com|/api",
        ]);
      });
      menu = openNodeMenu("tree-node-https://api.example.com|/api/v1");
      clickMenuItem(menu, "Map Remote...");
      expect(useLayoutStore.getState().rulesModalPrefill).toMatchObject({
        tab: "remote",
        urlPattern: "api.example.com/api/v1/*",
      });
      act(() => useLayoutStore.getState().closeRulesModal());

      menu = openNodeMenu("tree-node-https://api.example.com|/api/v1");
      clickMenuItem(menu, "Rewrite Rule...");
      expect(useLayoutStore.getState().rulesModalPrefill).toMatchObject({
        tab: "modify",
        urlPattern: "api.example.com/api/v1/*",
      });
      act(() => useLayoutStore.getState().closeRulesModal());

      menu = openNodeMenu("tree-node-https://api.example.com|/api/v1");
      clickMenuItem(menu, "Add Breakpoint");
      expect(addBreakpointSpy).toHaveBeenCalledWith(
        expect.objectContaining({ urlPattern: "api.example.com/api/v1/*" }),
      );

      menu = openNodeMenu("tree-node-https://api.example.com|/api/v1");
      clickMenuItem(menu, "Export Node as HAR");
      expect(exportHarSpy).toHaveBeenCalledWith({ flowIds: ["f-orders", "f-users"] });

      // 5. Exclude path adds `api.example.com/api/v1` to excludePatterns
      menu = openNodeMenu("tree-node-https://api.example.com|/api/v1");
      clickMenuItem(menu, "Exclude (Hide) Path");
      expect(usePreferencesStore.getState().excludeEnabled).toBe(true);
      expect(usePreferencesStore.getState().excludePatterns).toEqual(["api.example.com/api/v1"]);
    } finally {
      act(() => root.unmount());
      div.remove();
    }
  });

  it("manages Focus and Exclude patterns via FocusExcludePopover and highlights focused rows in Sequence", () => {
    seedSampleFlows();
    const div = document.createElement("div");
    document.body.appendChild(div);
    const root = createRoot(div);

    try {
      act(() => root.render(<AppShell />));

      // Open Focus/Exclude popover and add a Focus rule
      const trigger = div.querySelector<HTMLButtonElement>('[data-testid="focus-exclude-trigger"]')!;
      expect(trigger).not.toBeNull();
      act(() => trigger.click());

      const input = document.body.querySelector<HTMLInputElement>(
        '[data-testid="scope-pattern-input"]',
      )!;
      expect(input).not.toBeNull();

      // React controlled input value change
      const nativeSetter = Object.getOwnPropertyDescriptor(
        HTMLInputElement.prototype,
        "value",
      )!.set!;
      act(() => {
        nativeSetter.call(input, "api.example.com");
        input.dispatchEvent(new Event("input", { bubbles: true }));
      });
      const addBtn = document.body.querySelector<HTMLButtonElement>(
        '[data-testid="scope-pattern-add-btn"]',
      )!;
      act(() => addBtn.click());

      expect(usePreferencesStore.getState().focusPatterns).toEqual(["api.example.com"]);
      expect(trigger.textContent).toContain("Focus (1)");
      // In Sequence view with sequenceFocusOnly=false, focused rows carry a Focus badge indicator
      expect(div.querySelector('[aria-label="Focused"]')).not.toBeNull();

      // Clear all removes focus rules
      const clearBtn = document.body.querySelector<HTMLButtonElement>(
        '[data-testid="scope-clear-all-btn"]',
      )!;
      act(() => clearBtn.click());
      expect(usePreferencesStore.getState().focusPatterns).toEqual([]);
      expect(usePreferencesStore.getState().focusEnabled).toBe(false);
    } finally {
      act(() => root.unmount());
      div.remove();
    }
  });

  it("re-enables paused Focus from node context menu, auto-clears stale Other Hosts selection, and bounds node HAR export", () => {
    seedSampleFlows();
    usePreferencesStore.setState({
      flowViewMode: "structure",
      focusEnabled: true,
      focusPatterns: ["api.example.com"],
    });

    const exportHarSpy = vi.fn().mockResolvedValue(true);
    const showToastSpy = vi.fn();
    useAppStore.setState({
      exportHar: exportHarSpy,
      showToast: showToastSpy,
    });

    const div = document.createElement("div");
    document.body.appendChild(div);
    const root = createRoot(div);

    try {
      act(() => root.render(<AppShell />));

      // F-09: Selecting Other Hosts then disabling Focus clears selectedTreeNodeKey & never shows raw "__other_hosts__"
      const otherRow = div.querySelector<HTMLElement>(
        `[data-testid="tree-node-${OTHER_HOSTS_NODE_KEY}"]`,
      )!;
      expect(otherRow).not.toBeNull();
      act(() => otherRow.click());
      expect(useLayoutStore.getState().selectedTreeNodeKey).toBe(OTHER_HOSTS_NODE_KEY);
      expect(div.querySelector('[data-testid="flow-summary-panel"]')?.textContent).toContain(
        "Other Hosts",
      );

      act(() => usePreferencesStore.getState().setFocusEnabled(false));
      expect(useLayoutStore.getState().selectedTreeNodeKey).toBeNull();
      expect(div.querySelector('[data-testid="flow-summary-panel"]')).toBeNull();
      expect(div.textContent).not.toContain(OTHER_HOSTS_NODE_KEY);

      // F-07: With Focus paused (`focusEnabled=false`) and saved rule `api.example.com`,
      // menu shows "Focus This Host" and clicking re-enables Focus preserving the rule
      const apiNode = div.querySelector<HTMLElement>(
        '[data-testid="tree-node-https://api.example.com"]',
      )!;
      act(() => {
        apiNode.dispatchEvent(
          new MouseEvent("contextmenu", { bubbles: true, clientX: 160, clientY: 160 }),
        );
      });
      const menu = document.body.querySelector<HTMLElement>(
        '[data-testid="tree-node-context-menu"]',
      )!;
      const focusBtn = Array.from(menu.querySelectorAll("button")).find((b) =>
        b.textContent?.includes("Focus This Host"),
      );
      expect(focusBtn).toBeDefined();
      act(() => focusBtn!.click());
      expect(usePreferencesStore.getState().focusEnabled).toBe(true);
      expect(usePreferencesStore.getState().focusPatterns).toEqual(["api.example.com"]);

      // F-05a: Passthrough-only node refuses HAR export with info toast
      act(() => {
        useFlowStore.getState().setServerResults(
          [
            {
              ...makeFlow(10, "pt-1", "tunnel.example.com"),
              state: "passthrough",
              status_code: null,
            },
          ],
          1,
        );
      });
      act(() => usePreferencesStore.getState().setFocusEnabled(false));
      const ptNode = div.querySelector<HTMLElement>(
        '[data-testid="tree-node-https://tunnel.example.com"]',
      )!;
      act(() => {
        ptNode.dispatchEvent(
          new MouseEvent("contextmenu", { bubbles: true, clientX: 160, clientY: 160 }),
        );
      });
      const ptMenu = document.body.querySelector<HTMLElement>(
        '[data-testid="tree-node-context-menu"]',
      )!;
      const ptExportBtn = Array.from(ptMenu.querySelectorAll("button")).find((b) =>
        b.textContent?.includes("Export Node as HAR"),
      )!;
      act(() => ptExportBtn.click());
      expect(exportHarSpy).not.toHaveBeenCalled();
      expect(showToastSpy).toHaveBeenCalledWith("info", expect.stringContaining("No exportable"));

      // F-05b: Node with > 5000 exportable flows slices latest 5000 and passes truncatedFromTotal
      const bigFlows: FlowSummary[] = Array.from({ length: 5005 }, (_, i) => ({
        ...makeFlow(5005 - i, `big-${5005 - i}`, "bulk.example.com"),
        path: `/batch/item-${i % 20}`,
      }));
      act(() => {
        useFlowStore.getState().setServerResults(bigFlows, 5005);
      });
      const bulkNode = div.querySelector<HTMLElement>(
        '[data-testid="tree-node-https://bulk.example.com"]',
      )!;
      act(() => {
        bulkNode.dispatchEvent(
          new MouseEvent("contextmenu", { bubbles: true, clientX: 160, clientY: 160 }),
        );
      });
      const bulkMenu = document.body.querySelector<HTMLElement>(
        '[data-testid="tree-node-context-menu"]',
      )!;
      const bulkExportBtn = Array.from(bulkMenu.querySelectorAll("button")).find((b) =>
        b.textContent?.includes("Export Node as HAR"),
      )!;
      act(() => bulkExportBtn.click());
      expect(exportHarSpy).toHaveBeenCalledTimes(1);
      const exportArg = exportHarSpy.mock.calls[0][0] as {
        flowIds: string[];
        truncatedFromTotal?: number;
      };
      expect(exportArg.flowIds).toHaveLength(5000);
      expect(exportArg.flowIds[0]).toBe("big-6");
      expect(exportArg.flowIds[4999]).toBe("big-5005");
      expect(exportArg.truncatedFromTotal).toBe(5005);
    } finally {
      act(() => root.unmount());
      div.remove();
    }
  });
});
