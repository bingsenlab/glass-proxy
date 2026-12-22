import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppShell } from "@/components/layout/AppShell";
import { makeDetail, makeFlow } from "@/store/__tests__/makeFlow";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import type { FlowSummary, FlowTimings } from "@/types/flow";
import {
  computeGroupSummaryStats,
  computePhaseTotalMs,
  computeThroughputBytesPerSec,
  effectiveFlowDurationMs,
  formatThroughput,
  nearestRankPercentile,
} from "@/utils/timings";
import { FlowSummaryPanel } from "../FlowSummaryPanel";
import { OverviewTab } from "../OverviewTab";
import { TimingBreakdown } from "../TimingBreakdown";

vi.mock("@/components/toolbar/TopToolbar", () => ({ TopToolbar: () => null }));
vi.mock("@/components/flows/FlowTable", () => ({ FlowTable: () => null }));
vi.mock("@/components/sidebar/FilterSidebar", () => ({ FilterSidebar: () => null }));
vi.mock("@/components/inspector/FlowInspector", () => ({
  FlowInspector: () => <div data-testid="mock-flow-inspector" />,
}));

// Mock @tanstack/react-virtual so jsdom (0px layout height) renders all waterfall rows cleanly
vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({ count, estimateSize }: { count: number; estimateSize: () => number }) => {
    const size = estimateSize();
    return {
      getTotalSize: () => count * size,
      getVirtualItems: () =>
        Array.from({ length: count }, (_, index) => ({
          index,
          key: index,
          start: index * size,
          size,
        })),
      measure: vi.fn(),
      scrollToIndex: vi.fn(),
    };
  },
}));

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

afterEach(() => {
  usePreferencesStore.setState({ locale: "en" });
  useFlowStore.getState().clearAll();
  useLayoutStore.setState({ summaryPanelOpen: false });
});

describe("timings utility calculations", () => {
  it("computes phase totals, throughput, and nearest-rank percentiles", () => {
    const timings: FlowTimings = {
      connect_ms: 24,
      tls_ms: 41,
      send_ms: 1,
      wait_ms: 88,
      receive_ms: 12,
      reused: false,
    };
    expect(computePhaseTotalMs(timings)).toBe(166);
    expect(computePhaseTotalMs(null)).toBeNull();

    // 1024 * 1024 bytes in 500 ms = 2.00 MB/s
    const bps = computeThroughputBytesPerSec(1024 * 1024, 500);
    expect(bps).toBe(2 * 1024 * 1024);
    expect(formatThroughput(bps!)).toBe("2.00 MB/s");
    expect(computeThroughputBytesPerSec(1024, 0)).toBeNull();
    expect(computeThroughputBytesPerSec(0, 50)).toBeNull();

    expect(nearestRankPercentile([], 0.5)).toBeNull();
    expect(nearestRankPercentile([10, 20, 30, 40, 100], 0.5)).toBe(30);
    expect(nearestRankPercentile([10, 20, 30, 40, 100], 0.95)).toBe(100);
    const twenty = Array.from({ length: 20 }, (_, i) => (i + 1) * 10);
    expect(nearestRankPercentile(twenty, 0.5)).toBe(100);
    expect(nearestRankPercentile(twenty, 0.95)).toBe(190);
  });

  it("computes group summary statistics across statuses, content types, bytes, and span", () => {
    const base = 1_700_000_000_000;
    const flows: FlowSummary[] = [
      {
        ...makeFlow(1, "f1", "api.example.com"),
        path: "/v1/a",
        started_at_ms: base,
        duration_ms: 40,
        status_code: 200,
        req_size_bytes: 100,
        res_size_bytes: 2000,
        res_content_type: "application/json",
      },
      {
        ...makeFlow(2, "f2", "api.example.com"),
        path: "/v1/b",
        started_at_ms: base + 50,
        duration_ms: 120,
        status_code: 304,
        req_size_bytes: 0,
        res_size_bytes: 0,
        res_content_type: "text/html",
      },
      {
        ...makeFlow(3, "f3", "api.example.com"),
        path: "/v1/c",
        started_at_ms: base + 100,
        duration_ms: 350,
        status_code: 502,
        req_size_bytes: 256,
        res_size_bytes: 512,
        res_content_type: "application/json",
      },
      {
        ...makeFlow(4, "f4", "cdn.example.com"),
        path: "/img.png",
        started_at_ms: base + 200,
        duration_ms: 80,
        status_code: 404,
        req_size_bytes: 0,
        res_size_bytes: 128,
        res_content_type: "image/png",
      },
      {
        ...makeFlow(5, "f5", "api.example.com"),
        path: "/v1/fail",
        started_at_ms: base + 220,
        duration_ms: 10,
        status_code: null,
        state: "error",
        req_size_bytes: 64,
        res_size_bytes: 0,
        res_content_type: null,
      },
    ];

    const stats = computeGroupSummaryStats(flows);
    expect(stats.count).toBe(5);
    expect(stats.multiHost).toBe(true);
    expect(stats.statusCounts).toEqual({
      s2xx: 1,
      s3xx: 1,
      s4xx: 1,
      s5xx: 1,
      error: 1,
      other: 0,
    });
    expect(stats.totalReqBytes).toBe(420);
    expect(stats.totalResBytes).toBe(2640);
    // Earliest start: base; latest end: base + 100 + 350 = base + 450 -> span = 450ms
    expect(stats.minStartMs).toBe(base);
    expect(stats.maxEndMs).toBe(base + 450);
    expect(stats.spanMs).toBe(450);
    // Durations sorted: [10, 40, 80, 120, 350] -> avg=120, p50=80, p95=350, max=350
    expect(stats.avgMs).toBe(120);
    expect(stats.p50Ms).toBe(80);
    expect(stats.p95Ms).toBe(350);
    expect(stats.maxMs).toBe(350);
    expect(stats.slowestFlow?.id).toBe("f3");
    expect(stats.contentTypes[0].label).toBe("JSON");
    expect(stats.contentTypes[0].count).toBe(2);
  });

  it("merges missing Content-Type and overflow into a single unique OTHER bucket without duplicate keys", () => {
    const types: (string | null)[] = [
      null, null, null, null, // 4x OTHER (highest count!)
      "application/json", "application/json", "application/json",
      "text/html", "text/html",
      "application/javascript", "application/javascript",
      "text/css", "text/css",
      "image/png", "image/png",
      "application/xml", // 6th named type -> folds into OTHER
      "text/plain",      // 7th named type -> folds into OTHER
    ];
    const flows = types.map((ct, idx) => ({
      ...makeFlow(idx + 1, `ct-${idx + 1}`),
      res_content_type: ct,
      res_size_bytes: 100,
    }));
    const stats = computeGroupSummaryStats(flows);
    const labels = stats.contentTypes.map((c) => c.label);
    // Labels must be strictly unique (no duplicate "OTHER")
    expect(new Set(labels).size).toBe(labels.length);
    const otherBucket = stats.contentTypes.find((c) => c.label === "OTHER");
    expect(otherBucket).toBeDefined();
    expect(otherBucket!.count).toBe(6); // 4 missing + 1 XML + 1 PLAIN
    expect(stats.contentTypes.reduce((sum, c) => sum + c.count, 0)).toBe(flows.length);
    expect(stats.contentTypes.reduce((sum, c) => sum + c.ratio, 0)).toBeCloseTo(1.0, 5);
  });

  it("uses max(duration_ms, phaseTotal) consistently for eager-CONNECT effective duration and span", () => {
    const base = 1_700_000_000_000;
    const flow: FlowSummary = {
      ...makeFlow(1, "eager-1"),
      started_at_ms: base,
      duration_ms: 101,
      timings: {
        connect_ms: 24,
        tls_ms: 41,
        send_ms: 1,
        wait_ms: 88,
        receive_ms: 12,
        reused: false,
      },
    };
    expect(effectiveFlowDurationMs(flow)).toBe(166);
    const stats = computeGroupSummaryStats([flow]);
    expect(stats.spanMs).toBe(166);
  });
});

describe("TimingBreakdown component", () => {
  it("renders 5-stage segmented bar, phase breakdown, and throughput for a new HTTPS flow", () => {
    usePreferencesStore.setState({ locale: "en" });
    const div = document.createElement("div");
    const root = createRoot(div);
    const timings: FlowTimings = {
      connect_ms: 24,
      tls_ms: 41,
      send_ms: 1,
      wait_ms: 88,
      receive_ms: 12,
      reused: false,
    };
    try {
      act(() =>
        root.render(
          <TimingBreakdown
            timings={timings}
            durationMs={166}
            decodedResBytes={120_000}
            state="completed"
          />,
        ),
      );
      expect(div.querySelector('[data-testid="timing-breakdown"]')).not.toBeNull();
      const segBar = div.querySelector('[data-testid="timing-segmented-bar"]')!;
      expect(segBar.querySelectorAll("[data-phase]")).toHaveLength(5);
      expect(div.textContent).toContain("24 ms");
      expect(div.textContent).toContain("41 ms");
      expect(div.textContent).toContain("88 ms");
      expect(div.textContent).toContain("12 ms");
      expect(div.textContent).not.toContain("Reused Connection");
      // 120,000 bytes / 12ms = 10,000,000 B/s = 9.54 MB/s
      const tp = div.querySelector('[data-testid="timing-throughput"]');
      expect(tp?.textContent).toBe("9.54 MB/s");

      // Missing or zero decodedResBytes hides throughput badge instead of falling back to compressed raw bytes
      act(() =>
        root.render(
          <TimingBreakdown timings={timings} durationMs={166} decodedResBytes={null} state="completed" />,
        ),
      );
      expect(div.querySelector('[data-testid="timing-throughput"]')).toBeNull();

      act(() =>
        root.render(
          <TimingBreakdown timings={timings} durationMs={166} decodedResBytes={0} state="completed" />,
        ),
      );
      expect(div.querySelector('[data-testid="timing-throughput"]')).toBeNull();
    } finally {
      act(() => root.unmount());
    }
  });

  it("renders Reused badge and hides handshake segments for reused connections", () => {
    usePreferencesStore.setState({ locale: "en" });
    const div = document.createElement("div");
    const root = createRoot(div);
    const timings: FlowTimings = {
      connect_ms: null,
      tls_ms: null,
      send_ms: 2,
      wait_ms: 50,
      receive_ms: 8,
      reused: true,
    };
    try {
      act(() =>
        root.render(<TimingBreakdown timings={timings} durationMs={60} state="completed" />),
      );
      expect(div.textContent).toContain("Reused Connection");
      const segBar = div.querySelector('[data-testid="timing-segmented-bar"]')!;
      expect(segBar.querySelectorAll("[data-phase]")).toHaveLength(3);
      expect(div.querySelector('[data-phase-row="connect"]')?.textContent).toContain("Reused");
      expect(div.querySelector('[data-phase-row="tls"]')?.textContent).toContain("Reused");
    } finally {
      act(() => root.unmount());
    }
  });

  it("renders missing/empty fallback when timings is null and integrates cleanly with OverviewTab", () => {
    usePreferencesStore.setState({ locale: "en" });
    const div = document.createElement("div");
    const root = createRoot(div);
    try {
      act(() => root.render(<TimingBreakdown timings={null} durationMs={45} state="completed" />));
      expect(div.querySelector('[data-testid="timing-breakdown-empty"]')).not.toBeNull();
      expect(div.textContent).toContain("No phase timing data available");

      // OverviewTab shows TimingBreakdown for normal flows and hides it for SSL passthrough
      const detail = {
        ...makeDetail(1, "d1"),
        timings: {
          connect_ms: 10,
          tls_ms: 20,
          send_ms: 1,
          wait_ms: 30,
          receive_ms: 5,
          reused: false,
        },
      };
      act(() => root.render(<OverviewTab detail={detail} />));
      expect(div.querySelector('[data-testid="timing-breakdown"]')).not.toBeNull();

      const passthroughDetail = { ...makeDetail(2, "d2"), state: "passthrough" as const, timings: null };
      act(() => root.render(<OverviewTab detail={passthroughDetail} />));
      expect(div.querySelector('[data-testid="timing-breakdown"]')).toBeNull();
      expect(div.querySelector('[data-testid="timing-breakdown-empty"]')).toBeNull();
    } finally {
      act(() => root.unmount());
    }
  });
});

describe("FlowSummaryPanel component", () => {
  it("displays P50/P95/status stats, switches to Waterfall tab, and calls onSelectFlow on click", () => {
    usePreferencesStore.setState({ locale: "en" });
    const div = document.createElement("div");
    const root = createRoot(div);
    const onSelectFlow = vi.fn();
    const onFilterByGroup = vi.fn();
    const onClose = vi.fn();

    const base = 1_700_000_000_000;
    const flows: FlowSummary[] = [
      {
        ...makeFlow(1, "flow-fast", "api.example.com"),
        path: "/v1/health",
        started_at_ms: base,
        duration_ms: 20,
        res_size_bytes: 128,
        timings: {
          connect_ms: 5,
          tls_ms: 8,
          send_ms: 1,
          wait_ms: 5,
          receive_ms: 1,
          reused: false,
        },
      },
      {
        ...makeFlow(2, "flow-mid", "api.example.com"),
        path: "/v1/users",
        started_at_ms: base + 30,
        duration_ms: 60,
        res_size_bytes: 512,
        timings: {
          connect_ms: null,
          tls_ms: null,
          send_ms: 1,
          wait_ms: 50,
          receive_ms: 9,
          reused: true,
        },
      },
      {
        ...makeFlow(3, "flow-slow", "api.example.com"),
        path: "/v1/report",
        started_at_ms: base + 40,
        duration_ms: 260,
        status_code: 500,
        res_size_bytes: 2048,
        timings: {
          connect_ms: null,
          tls_ms: null,
          send_ms: 2,
          wait_ms: 240,
          receive_ms: 18,
          reused: true,
        },
      },
    ];

    try {
      act(() =>
        root.render(
          <FlowSummaryPanel
            title="https://api.example.com/v1"
            flows={flows}
            onSelectFlow={onSelectFlow}
            onFilterByGroup={onFilterByGroup}
            onClose={onClose}
          />,
        ),
      );

      // Summary tab metrics
      expect(div.querySelector('[data-testid="summary-total-count"]')?.textContent).toBe("3");
      expect(div.querySelector('[data-testid="summary-p50"]')?.textContent).toBe("60 ms");
      expect(div.querySelector('[data-testid="summary-p95"]')?.textContent).toBe("260 ms");
      expect(div.querySelector('[data-testid="summary-span-ms"]')?.textContent).toBe("300 ms");

      // Clicking slowest request jumps directly to that flow
      act(() => {
        div.querySelector<HTMLButtonElement>('[data-testid="summary-slowest-btn"]')?.click();
      });
      expect(onSelectFlow).toHaveBeenCalledWith("flow-slow");

      // Switch to Waterfall tab
      const tabButtons = Array.from(div.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
      const chartTab = tabButtons.find((b) => b.textContent?.includes("Waterfall"));
      expect(chartTab).toBeDefined();
      act(() => chartTab!.click());

      // All 3 waterfall rows are rendered and clicking one selects that flow
      const midRow = div.querySelector<HTMLButtonElement>('[data-testid="waterfall-row-flow-mid"]');
      expect(midRow).not.toBeNull();
      act(() => {
        midRow!.dispatchEvent(new MouseEvent("mouseover", { bubbles: true }));
        midRow!.focus();
      });
      expect(div.querySelector('[data-testid="waterfall-hover-bar"]')?.textContent).toContain("50 ms");

      act(() => midRow!.click());
      expect(onSelectFlow).toHaveBeenCalledWith("flow-mid");

      // Filter button & close button work
      const filterBtn = Array.from(div.querySelectorAll("button")).find((b) =>
        b.textContent?.includes("Filter by Path"),
      );
      expect(filterBtn).toBeDefined();
      act(() => filterBtn!.click());
      expect(onFilterByGroup).toHaveBeenCalledTimes(1);

      const closeBtn = div.querySelector<HTMLButtonElement>('button[aria-label="Close summary panel"]');
      expect(closeBtn).not.toBeNull();
      act(() => closeBtn!.click());
      expect(onClose).toHaveBeenCalledTimes(1);
    } finally {
      act(() => root.unmount());
    }
  });

  it("shows explicit partial-window scope notice when totalMatched exceeds loaded flows", () => {
    usePreferencesStore.setState({ locale: "en" });
    const div = document.createElement("div");
    const root = createRoot(div);
    const flows = [makeFlow(1, "f1"), makeFlow(2, "f2")];
    try {
      act(() =>
        root.render(
          <FlowSummaryPanel
            title="All Captured Flows"
            flows={flows}
            totalMatched={2000}
            onSelectFlow={vi.fn()}
            onClose={vi.fn()}
          />,
        ),
      );
      expect(div.textContent).toContain("Loaded 2 / 2,000");
      expect(div.querySelector('[data-testid="summary-partial-notice"]')?.textContent).toContain("2,000");

      // Exact match hides partial notice
      act(() =>
        root.render(
          <FlowSummaryPanel
            title="All Captured Flows"
            flows={flows}
            totalMatched={2}
            onSelectFlow={vi.fn()}
            onClose={vi.fn()}
          />,
        ),
      );
      expect(div.querySelector('[data-testid="summary-partial-notice"]')).toBeNull();
    } finally {
      act(() => root.unmount());
    }
  });

  it("wires AppShell Sequence toggle -> FlowSummaryPanel -> Waterfall click -> real selectFlow & FlowInspector", () => {
    usePreferencesStore.setState({ locale: "en" });
    const f1 = makeFlow(1, "flow-1", "api.example.com");
    const f2 = makeFlow(2, "flow-2", "api.example.com");
    // Server returns newest-first; totalMatched > loaded items
    useFlowStore.getState().setServerResults([f2, f1], 1200);

    const div = document.createElement("div");
    const root = createRoot(div);
    try {
      act(() => root.render(<AppShell />));
      const toggleBtn = div.querySelector<HTMLButtonElement>('[data-testid="toggle-summary-panel-btn"]');
      expect(toggleBtn).not.toBeNull();
      expect(toggleBtn!.getAttribute("aria-pressed")).toBe("false");

      // Open summary panel from Sequence bar
      act(() => toggleBtn!.click());
      expect(useLayoutStore.getState().summaryPanelOpen).toBe(true);
      expect(div.querySelector('[data-testid="flow-summary-panel"]')).not.toBeNull();
      expect(div.querySelector('[data-testid="summary-partial-notice"]')).not.toBeNull();

      // Switch to Waterfall tab and click flow-2
      const chartTab = Array.from(div.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find((b) =>
        b.textContent?.includes("Waterfall"),
      );
      expect(chartTab).toBeDefined();
      act(() => chartTab!.click());

      const row2 = div.querySelector<HTMLButtonElement>('[data-testid="waterfall-row-flow-2"]');
      expect(row2).not.toBeNull();
      act(() => row2!.click());

      // Real store selectedFlowId updated, summary closed, FlowInspector mounted
      expect(useFlowStore.getState().selectedFlowId).toBe("flow-2");
      expect(useLayoutStore.getState().summaryPanelOpen).toBe(false);
      expect(div.querySelector('[data-testid="mock-flow-inspector"]')).not.toBeNull();
      expect(div.querySelector('[data-testid="flow-summary-panel"]')).toBeNull();
    } finally {
      act(() => root.unmount());
    }
  });
});
