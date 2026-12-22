import { useVirtualizer } from "@tanstack/react-virtual";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { type UiDensity, usePreferencesStore } from "@/store/usePreferencesStore";
import type { FlowSummary } from "@/types/flow";
import {
  buildHostScopePattern,
  getCompiledScopePatterns,
  matchesAnyCompiledScopePattern,
} from "@/utils/format";
import { isHostDecrypted } from "@/utils/sslRules";
import { FlowContextMenu } from "./FlowContextMenu";
import { FlowEmptyState } from "./FlowEmptyState";
import { FlowRow } from "./FlowRow";
import { useFlowContextActions } from "./useFlowContextActions";

const HEADER_HEIGHT = 28;

function rowHeightForDensity(density: UiDensity): number {
  if (density === "compact") return 26;
  if (density === "comfortable") return 36;
  return 30;
}

export function FlowTable() {
  const { t } = useT();
  const density = usePreferencesStore((s) => s.density);
  const focusEnabled = usePreferencesStore((s) => s.focusEnabled);
  const focusPatterns = usePreferencesStore((s) => s.focusPatterns);
  const sequenceFocusOnly = usePreferencesStore((s) => s.sequenceFocusOnly);
  const rowHeight = rowHeightForDensity(density);

  const items = useFlowStore((s) => s.items);
  const showEmpty = useFlowStore((s) => !s.items.length && s.queryStatus !== "loading");
  const selectedFlowId = useFlowStore((s) => s.selectedFlowId);
  const autoScroll = useFlowStore((s) => s.autoScroll);
  const selectFlow = useFlowStore((s) => s.selectFlow);
  const setAutoScroll = useFlowStore((s) => s.setAutoScroll);

  const sslRules = useAppStore((s) => s.sslRules);
  const diffBaseFlowId = useLayoutStore((s) => s.diffBaseFlowId);

  const flowActions = useFlowContextActions();

  const highlightFocusedRows = focusEnabled && !sequenceFocusOnly && focusPatterns.length > 0;
  const compiledFocus = useMemo(
    () => (highlightFocusedRows ? getCompiledScopePatterns(focusPatterns) : []),
    [highlightFocusedRows, focusPatterns],
  );

  const diffBaseFlow = diffBaseFlowId
    ? items.find((f) => f.id === diffBaseFlowId) ?? null
    : null;

  const parentRef = useRef<HTMLDivElement>(null);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; flow: FlowSummary } | null>(null);

  const rowVirtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => rowHeight,
    overscan: 20,
    scrollMargin: HEADER_HEIGHT,
    scrollPaddingStart: HEADER_HEIGHT,
  });

  const archive = useFlowStore((s) => s.viewingSessionId !== null);
  const viewRevision = useFlowStore((s) => s.viewRevision);
  const filter = useFlowStore((s) => s.appliedFilter);
  const scopeFilter = useFlowStore((s) => s.appliedScopeFilter);
  const anchor = useRef<{ index: number; id: string; seq: number; offset: number; height: number } | null>(null);
  const pausedByScroll = useRef(false);
  const lastId = items.at(-1)?.id;

  // The sticky header occupies the same space in the viewport and in the
  // document, so scrollTop is relative to the first unobscured row.
  const rememberPosition = useCallback((top: number) => {
    const index = Math.floor(Math.max(0, top) / rowHeight);
    const row = items[index];
    anchor.current = row
      ? { index, id: row.id, seq: row.seq_id, height: rowHeight, offset: Math.max(0, top) % rowHeight }
      : null;
  }, [items, rowHeight]);

  useLayoutEffect(() => {
    anchor.current = null;
    if (parentRef.current && !autoScroll) parentRef.current.scrollTop = 0;
  }, [viewRevision, filter, scopeFilter]);

  useLayoutEffect(() => {
    rowVirtualizer.measure();
  }, [rowHeight, rowVirtualizer]);

  useLayoutEffect(() => {
    if (autoScroll && !archive && lastId) {
      pausedByScroll.current = false;
      anchor.current = null;
      rowVirtualizer.scrollToIndex(items.length - 1, { align: "end" });
    }
  }, [lastId, items.length, autoScroll, archive, rowHeight, rowVirtualizer]);

  useLayoutEffect(() => {
    const el = parentRef.current;
    if (autoScroll || archive || !el) {
      anchor.current = null;
      return;
    }
    const saved = anchor.current;
    if (saved) {
      let index = saved.index;
      if (items[index]?.id === saved.id && saved.height === rowHeight) return;
      if (items[index]?.id !== saved.id) {
        let low = 0;
        let high = items.length;
        while (low < high) {
          const mid = Math.floor((low + high) / 2);
          if (items[mid].seq_id < saved.seq) low = mid + 1;
          else high = mid;
        }
        index = Math.min(low, items.length - 1);
      }
      const offset = items[index]?.id === saved.id ? Math.min(saved.offset, rowHeight - 1) : 0;
      const top = index * rowHeight + offset;
      // Reading scrollTop after replacing virtual rows forces synchronous
      // layout. If only the anchor identity changed, no scroll is needed.
      if (top === saved.index * saved.height + saved.offset) {
        rememberPosition(top);
        return;
      }
      el.scrollTop = top;
    }
    rememberPosition(el.scrollTop);
  }, [archive, autoScroll, items, rowHeight, rememberPosition, filter, scopeFilter, viewRevision]);

  const handleScroll = () => {
    const el = parentRef.current;
    if (!el || archive) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    if (autoScroll && distance > 60) {
      pausedByScroll.current = true;
      rememberPosition(el.scrollTop);
      setAutoScroll(false);
    } else if (!autoScroll) {
      const saved = anchor.current;
      if (saved && saved.index * rowHeight + saved.offset === el.scrollTop) return;
      rememberPosition(el.scrollTop);
      if (pausedByScroll.current && distance <= 12) setAutoScroll(true);
    }
  };

  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (items.length === 0) return;
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      e.preventDefault();
      const idx = items.findIndex((item) => item.id === selectedFlowId);
      const nextIdx =
        e.key === "ArrowDown"
          ? Math.min(items.length - 1, idx + 1)
          : Math.max(0, idx <= 0 ? 0 : idx - 1);
      selectFlow(items[nextIdx].id);
      rowVirtualizer.scrollToIndex(nextIdx, { align: "auto" });
    },
    [items, selectedFlowId, selectFlow, rowVirtualizer],
  );

  const handleContextMenu = useCallback((e: React.MouseEvent, flow: FlowSummary) => {
    e.preventDefault();
    setCtxMenu({ x: e.clientX, y: e.clientY, flow });
  }, []);

  const ctxHostPattern = ctxMenu
    ? buildHostScopePattern(
        ctxMenu.flow.host,
        ctxMenu.flow.port,
        ctxMenu.flow.scheme,
        ctxMenu.flow.protocol,
      )
    : "";

  return (
    <div
      data-empty={showEmpty}
      className="gp-table-container flex h-full w-full flex-col bg-canvas overflow-hidden outline-none"
      tabIndex={0}
      onKeyDown={handleKeyDown}
    >
      {showEmpty ? (
        <div className="flex flex-1 flex-col overflow-auto">
          {/* Header row stays visible and aligned */}
          <div className="gp-flow-grid gp-table-header h-7 shrink-0 items-center border-b border-border bg-surface/95 px-2.5 text-[11px] font-medium text-fg-muted select-none">
            <span>#</span>
            <span>{t("table.colMethod")}</span>
            <span>{t("table.colStatus")}</span>
            <span className="gp-col-proto">{t("table.colProto")}</span>
            <span>{t("table.colHost")}</span>
            <span>{t("table.colPath")}</span>
            <span className="gp-col-type">{t("table.colType")}</span>
            <span className="gp-col-size text-right pe-3.5">{t("table.colSize")}</span>
            <span className="gp-col-time ps-1">{t("table.colTime")}</span>
            <span className="text-right">{t("table.colDuration")}</span>
          </div>

          <FlowEmptyState />
        </div>
      ) : (
        <div
          ref={parentRef}
          onScroll={handleScroll}
          className="relative flex-1 overflow-auto [overflow-anchor:none]"
        >
          <div className="flex min-h-full w-full flex-col">
            <div className="gp-flow-grid gp-table-header sticky top-0 z-10 h-7 shrink-0 items-center border-b border-border bg-surface/95 px-2.5 text-[11px] font-medium text-fg-muted select-none backdrop-blur-xs">
              <span>#</span>
              <span>{t("table.colMethod")}</span>
              <span>{t("table.colStatus")}</span>
              <span className="gp-col-proto">{t("table.colProto")}</span>
              <span>{t("table.colHost")}</span>
              <span>{t("table.colPath")}</span>
              <span className="gp-col-type">{t("table.colType")}</span>
              <span className="gp-col-size text-right pe-3.5">{t("table.colSize")}</span>
              <span className="gp-col-time ps-1">{t("table.colTime")}</span>
              <span className="text-right">{t("table.colDuration")}</span>
            </div>

            <div
              role="table"
              style={{
                height: `${rowVirtualizer.getTotalSize()}px`,
                width: "100%",
                position: "relative",
              }}
            >
              {rowVirtualizer.getVirtualItems().map((vRow) => {
                const flow = items[vRow.index];
                if (!flow) return null;
                const rowFocused =
                  highlightFocusedRows &&
                  matchesAnyCompiledScopePattern(flow, compiledFocus);
                return (
                  <div
                    key={flow.id}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start - HEADER_HEIGHT}px)`,
                    }}
                  >
                    <FlowRow
                      flow={flow}
                      selected={flow.id === selectedFlowId}
                      isDiffBase={flow.id === diffBaseFlowId}
                      isFocused={rowFocused}
                      onSelect={selectFlow}
                      onContextMenu={handleContextMenu}
                    />
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {ctxMenu && (
        <FlowContextMenu
          x={ctxMenu.x}
          y={ctxMenu.y}
          flow={ctxMenu.flow}
          isDecrypted={isHostDecrypted(ctxMenu.flow.host, sslRules, ctxMenu.flow.port)}
          isFocusedHost={focusEnabled && focusPatterns.includes(ctxHostPattern)}
          diffBaseSeqId={
            diffBaseFlow && diffBaseFlow.id !== ctxMenu.flow.id ? diffBaseFlow.seq_id : null
          }
          onClose={() => setCtxMenu(null)}
          {...flowActions}
        />
      )}
    </div>
  );
}
