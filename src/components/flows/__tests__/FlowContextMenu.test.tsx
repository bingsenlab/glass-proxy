import { act } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it, vi } from "vitest";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { FlowSummary } from "@/types/flow";
import { FlowContextMenu } from "../FlowContextMenu";
import { useFlowContextActions } from "../useFlowContextActions";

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

  it("triggers Focus Host, Exclude Host, and Exclude Path callbacks on flow leaves", () => {
    const pane = document.createElement("div");
    document.body.appendChild(pane);
    const root = createRoot(pane);
    const noop = vi.fn();
    const onToggleFocusHost = vi.fn();
    const onExcludeHost = vi.fn();
    const onExcludePath = vi.fn();
    const onRewrite = vi.fn();

    try {
      act(() => {
        root.render(
          <FlowContextMenu
            x={120}
            y={100}
            flow={SAMPLE_FLOW}
            isDecrypted={true}
            isFocusedHost={false}
            diffBaseSeqId={null}
            onClose={noop}
            onCopyUrl={noop}
            onCopyCurl={noop}
            onCopyAgentContext={noop}
            onCopyCode={noop}
            onExportHar={noop}
            onFilterHost={noop}
            onToggleFocusHost={onToggleFocusHost}
            onExcludeHost={onExcludeHost}
            onExcludePath={onExcludePath}
            onToggleSsl={noop}
            onRepeat={noop}
            onCompose={noop}
            onAddBreakpoint={noop}
            onInspectPaused={noop}
            onMapLocal={noop}
            onMapRemote={noop}
            onRewrite={onRewrite}
            onSetDiffBase={noop}
            onCompareWithBase={noop}
            onClearSelection={noop}
          />,
        );
      });

      const menu = document.body.querySelector<HTMLElement>(":scope > .gp-glass-floating")!;
      const findBtn = (label: string) =>
        Array.from(menu.querySelectorAll("button")).find((b) => b.textContent?.includes(label));

      act(() => findBtn("Rewrite Rule...")?.click());
      expect(onRewrite).toHaveBeenCalledWith(SAMPLE_FLOW);

      act(() => findBtn("Focus This Host")?.click());
      expect(onToggleFocusHost).toHaveBeenCalledWith(SAMPLE_FLOW);

      act(() => findBtn("Exclude (Hide) Host")?.click());
      expect(onExcludeHost).toHaveBeenCalledWith(SAMPLE_FLOW);

      act(() => findBtn("Exclude (Hide) Path")?.click());
      expect(onExcludePath).toHaveBeenCalledWith(SAMPLE_FLOW);
    } finally {
      act(() => root.unmount());
      pane.remove();
    }
  });

  it("prefills RulesModal with scheme + non-default port for onRewrite/onMapLocal/onMapRemote and clean host/path for default ports", () => {
    const pane = document.createElement("div");
    document.body.appendChild(pane);
    const root = createRoot(pane);
    let actionsRef: ReturnType<typeof useFlowContextActions> | null = null;

    function Harness() {
      actionsRef = useFlowContextActions();
      return null;
    }

    const customPortFlow: FlowSummary = {
      ...SAMPLE_FLOW,
      id: "flow-8443",
      method: "POST",
      scheme: "https",
      host: "api.example.com",
      port: 8443,
      path: "/v1/orders?page=2",
      url: "https://api.example.com:8443/v1/orders?page=2",
    };

    try {
      act(() => {
        root.render(<Harness />);
      });
      expect(actionsRef).not.toBeNull();

      act(() => actionsRef!.onRewrite(customPortFlow));
      expect(useLayoutStore.getState().rulesModalPrefill).toEqual({
        tab: "modify",
        urlPattern: "https://api.example.com:8443/v1/orders",
        name: "Rewrite https://api.example.com:8443/v1/orders",
        method: "POST",
      });

      act(() => actionsRef!.onMapLocal(SAMPLE_FLOW));
      expect(useLayoutStore.getState().rulesModalPrefill).toEqual({
        tab: "local",
        urlPattern: "api.example.com/v1/items",
        name: "Mock api.example.com/v1/items",
        method: "GET",
      });
    } finally {
      useLayoutStore.setState({ rulesModalOpen: false, rulesModalPrefill: null });
      act(() => root.unmount());
      pane.remove();
    }
  });
});
