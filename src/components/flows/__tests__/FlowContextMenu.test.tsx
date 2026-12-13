import { act } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it, vi } from "vitest";
import type { FlowSummary } from "@/types/flow";
import { FlowContextMenu } from "../FlowContextMenu";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const SAMPLE_FLOW: FlowSummary = {
  id: "flow-1",
  seq_id: 1,
  protocol: "https",
  http_version: "HTTP/2",
  method: "GET",
  scheme: "https",
  host: "api.example.com",
  port: 443,
  path: "/v1/items",
  url: "https://api.example.com/v1/items",
  status_code: 200,
  state: "completed",
  req_content_type: null,
  res_content_type: "application/json",
  req_size_bytes: 128,
  res_size_bytes: 512,
  started_at_ms: 1760000000000,
  duration_ms: 42,
  client_ip: "127.0.0.1",
  tls_error_category: null,
  is_req_streamed: false,
  is_res_streamed: false,
  event_count: 0,
  tags: [],
};

describe("FlowContextMenu", () => {
  it("portals directly to document.body so backdrop-filter + overflow-hidden panes never offset or clip it", () => {
    const pane = document.createElement("div");
    pane.className = "gp-shell-pane overflow-hidden";
    document.body.appendChild(pane);
    const root = createRoot(pane);

    const noop = vi.fn();
    const onCopyAgentContext = vi.fn();
    try {
      act(() => {
        root.render(
          <FlowContextMenu
            x={320}
            y={180}
            flow={SAMPLE_FLOW}
            isDecrypted={true}
            diffBaseSeqId={null}
            onClose={noop}
            onCopyUrl={noop}
            onCopyCurl={noop}
            onCopyAgentContext={onCopyAgentContext}
            onCopyCode={noop}
            onExportHar={noop}
            onFilterHost={noop}
            onToggleSsl={noop}
            onRepeat={noop}
            onCompose={noop}
            onAddBreakpoint={noop}
            onInspectPaused={noop}
            onMapLocal={noop}
            onMapRemote={noop}
            onSetDiffBase={noop}
            onCompareWithBase={noop}
            onClearSelection={noop}
          />,
        );
      });

      // Must NOT live inside the clipped/filtered pane
      expect(pane.querySelector(".gp-glass-floating")).toBeNull();
      // Must be portaled directly under document.body with clamped viewport coordinates
      const menu = document.body.querySelector<HTMLElement>(":scope > .gp-glass-floating");
      expect(menu).not.toBeNull();
      expect(menu?.style.left).toBe("320px");
      expect(menu?.style.top).toBe("180px");
      const agentCtxBtn = Array.from(menu?.querySelectorAll("button") ?? []).find((btn) =>
        btn.textContent?.includes("Agent"),
      );
      expect(agentCtxBtn).toBeDefined();
      act(() => {
        agentCtxBtn?.click();
      });
      expect(onCopyAgentContext).toHaveBeenCalledWith(SAMPLE_FLOW);
    } finally {
      act(() => {
        root.unmount();
      });
      pane.remove();
    }
  });
});
