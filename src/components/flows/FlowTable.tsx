import { useVirtualizer } from "@tanstack/react-virtual";
import {
  CheckCircle2,
  FilterX,
  Globe,
  Radar,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { Button } from "@/components/ui";
import { useT } from "@/i18n";
import type { CodeExportLang } from "@/services/engineApi";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { type UiDensity, usePreferencesStore } from "@/store/usePreferencesStore";
import type { FlowSummary } from "@/types/flow";
import { isHostDecrypted } from "@/utils/sslRules";
import { FlowContextMenu } from "./FlowContextMenu";
import { FlowRow } from "./FlowRow";

const HEADER_HEIGHT = 28;

function rowHeightForDensity(density: UiDensity): number {
  if (density === "compact") return 26;
  if (density === "comfortable") return 36;
  return 30;
}

export function FlowTable() {
  const { t } = useT();
  const density = usePreferencesStore((s) => s.density);
  const rowHeight = rowHeightForDensity(density);

  const items = useFlowStore((s) => s.items);
  const showEmpty = useFlowStore((s) => !s.items.length && s.queryStatus !== "loading");
  const totalAll = useFlowStore((s) => s.facets.total);
  const selectedFlowId = useFlowStore((s) => s.selectedFlowId);
  const autoScroll = useFlowStore((s) => s.autoScroll);
  const selectFlow = useFlowStore((s) => s.selectFlow);
  const setHostFilter = useFlowStore((s) => s.setHostFilter);
  const setAutoScroll = useFlowStore((s) => s.setAutoScroll);
  const resetFilters = useFlowStore((s) => s.resetFilters);

  const api = useAppStore((s) => s.api);
  const sslRules = useAppStore((s) => s.sslRules);
  const caCert = useAppStore((s) => s.caCert);
  const systemProxy = useAppStore((s) => s.systemProxy);
  const localCapture = useAppStore((s) => s.localCapture);
  const busyProxy = useAppStore((s) => s.busyProxy);
  const busyLocalCapture = useAppStore((s) => s.busyLocalCapture);
  const toggleProxy = useAppStore((s) => s.toggleProxy);
  const setLocalCapture = useAppStore((s) => s.setLocalCapture);
  const toggleSslDomain = useAppStore((s) => s.toggleSslDomain);
  const repeatFlow = useAppStore((s) => s.repeatFlow);
  const addQuickBreakpoint = useAppStore((s) => s.addQuickBreakpoint);
  const exportHar = useAppStore((s) => s.exportHar);
  const showToast = useAppStore((s) => s.showToast);

  const openRulesModal = useLayoutStore((s) => s.openRulesModal);
  const openComposeModal = useLayoutStore((s) => s.openComposeModal);
  const setActivePausedFlowId = useLayoutStore((s) => s.setActivePausedFlowId);
  const diffBaseFlowId = useLayoutStore((s) => s.diffBaseFlowId);
  const setDiffBaseFlowId = useLayoutStore((s) => s.setDiffBaseFlowId);
  const openDiffModal = useLayoutStore((s) => s.openDiffModal);
  const setCertModalOpen = useLayoutStore((s) => s.setCertModalOpen);
  const setMobileModalOpen = useLayoutStore((s) => s.setMobileModalOpen);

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
  }, [viewRevision, filter]);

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
  }, [archive, autoScroll, items, rowHeight, rememberPosition, filter, viewRevision]);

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

  const handleCopyUrl = useCallback(
    async (flow: FlowSummary) => {
      const defaultPort = flow.scheme === "https" ? 443 : 80;
      const hostWithPort =
        flow.port && flow.port !== defaultPort ? `${flow.host}:${flow.port}` : flow.host;
      const url = flow.url ?? `${flow.scheme}://${hostWithPort}${flow.path}`;
      try {
        await navigator.clipboard.writeText(url);
        showToast("success", t("toast.copiedUrl"));
      } catch {
        showToast("error", t("toast.clipboardDenied"));
      }
    },
    [showToast, t],
  );

  const handleCopyCurl = useCallback(
    async (flow: FlowSummary) => {
      if (!api) return;
      try {
        const curl = await api.exportCurl(flow.id);
        await navigator.clipboard.writeText(curl);
        showToast("success", t("toast.copiedCurl"));
      } catch {
        showToast("error", t("toast.clipboardDenied"));
      }
    },
    [api, showToast, t],
  );

  const handleCopyAgentContext = useCallback(
    async (flow: FlowSummary) => {
      if (!api) return;
      try {
        const ctx = await api.getFlowDebugContext(flow.id);
        await navigator.clipboard.writeText(ctx.markdown);
        showToast("success", t("toast.copiedAgentContext"));
      } catch (err) {
        showToast("error", err instanceof Error ? err.message : t("toast.clipboardDenied"));
      }
    },
    [api, showToast, t],
  );

  const handleCopyCode = useCallback(
    async (flow: FlowSummary, lang: CodeExportLang, label: string) => {
      if (!api) return;
      try {
        const code = await api.exportCode(flow.id, lang);
        await navigator.clipboard.writeText(code);
        showToast("success", t("toast.copiedCode", { lang: label }));
      } catch (err) {
        showToast("error", err instanceof Error ? err.message : t("toast.clipboardDenied"));
      }
    },
    [api, showToast, t],
  );

  const certTrusted = caCert?.trusted ?? false;
  const captureRunning = Boolean(systemProxy?.enabled || localCapture);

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

          {/* Frosted Grid Empty State: 10px hairline grid paper + frosted glass task panes */}
          <div className="gp-grid-paper gp-empty-stage flex flex-1 flex-col items-center justify-center p-8 select-none">
            {totalAll > 0 ? (
              <div className="gp-glass-panel gp-empty-card flex max-w-sm flex-col items-center gap-3 p-6 text-center">
                <div className="gp-empty-icon flex h-10 w-10 items-center justify-center rounded-[10px] border border-border bg-field text-fg-muted">
                  <FilterX className="h-4.5 w-4.5" aria-hidden="true" />
                </div>
                <div className="space-y-1">
                  <h2 className="gp-empty-title text-[14px] font-medium text-fg">{t("table.emptyFilteredTitle")}</h2>
                  <p className="text-xs text-fg-muted leading-relaxed">
                    {t("table.emptyFilteredSubtitle")}
                  </p>
                </div>
                <Button variant="secondary" size="sm" onClick={resetFilters} className="mt-1">
                  {t("table.emptyResetFilters")}
                </Button>
              </div>
            ) : (
              <div className="flex w-full max-w-[660px] flex-col items-center gap-6">
                <div className="flex flex-col items-center gap-2 text-center">
                  <div className="gp-empty-icon flex h-10 w-10 items-center justify-center rounded-[10px] border border-border bg-field text-fg shadow-[var(--gp-shadow-low)]">
                    <Radio className={`h-4.5 w-4.5 ${captureRunning ? "text-success animate-pulse" : ""}`} aria-hidden="true" />
                  </div>
                  <h2 className="gp-paper-halo gp-empty-title text-[16px] font-medium tracking-[-0.01em] text-fg">
                    {t("table.emptyTitle")}
                  </h2>
                  <p className="gp-paper-halo max-w-md text-xs text-fg-muted leading-relaxed">
                    {t("table.emptySubtitle")}
                  </p>
                </div>

                {/* Frosted Grid task panes separated by a 16px grid gap */}
                <div className="grid w-full grid-cols-1 gap-4 sm:grid-cols-2">
                  <div className="gp-glass-panel gp-empty-card flex flex-col justify-between gap-4 p-5">
                    <div className="space-y-1.5">
                      <div className="flex items-center gap-2 text-[13px] font-medium text-fg">
                        {certTrusted ? (
                          <ShieldCheck className="h-4 w-4 text-success shrink-0" aria-hidden="true" />
                        ) : (
                          <ShieldAlert className="h-4 w-4 text-warning shrink-0" aria-hidden="true" />
                        )}
                        <span>{t("table.stepCaTitle")}</span>
                      </div>
                      <p className="text-xs leading-relaxed text-fg-muted">
                        {certTrusted
                          ? t("table.stepCaTrustedDesc")
                          : t("table.stepCaUntrustedDesc")}
                      </p>
                    </div>
                    <div className="border-t border-border-subtle pt-3">
                      {certTrusted ? (
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-success">
                            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>{t("toolbar.caTrusted")}</span>
                          </span>
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => setCertModalOpen(true)}
                          >
                            {t("table.stepCaManage")}
                          </Button>
                        </div>
                      ) : (
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => setCertModalOpen(true)}
                        >
                          {t("table.stepCaAction")}
                        </Button>
                      )}
                    </div>
                  </div>

                  <div className="gp-glass-panel gp-empty-card flex flex-col justify-between gap-4 p-5">
                    <div className="space-y-1.5">
                      <div className="flex items-center gap-2 text-[13px] font-medium text-fg">
                        <Globe
                          className={`h-4 w-4 shrink-0 ${captureRunning ? "text-success" : "text-fg-secondary"}`}
                          aria-hidden="true"
                        />
                        <span>{t("table.stepCaptureTitle")}</span>
                      </div>
                      <p className="text-xs leading-relaxed text-fg-muted">
                        {captureRunning
                          ? t("table.stepCaptureActiveDesc")
                          : t("table.stepCaptureIdleDesc")}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 border-t border-border-subtle pt-3">
                      {!systemProxy?.enabled && (
                        <Button
                          variant="primary"
                          size="sm"
                          loading={busyProxy}
                          onClick={() => void toggleProxy()}
                        >
                          <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{t("table.stepEnableSystemProxy")}</span>
                        </Button>
                      )}
                      {!localCapture && (
                        <Button
                          variant="secondary"
                          size="sm"
                          loading={busyLocalCapture}
                          onClick={() => void setLocalCapture(true)}
                        >
                          <Radar className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{t("table.stepEnableLocalCapture")}</span>
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setMobileModalOpen(true)}
                      >
                        <Smartphone className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{t("table.stepMobileAction")}</span>
                      </Button>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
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
          diffBaseSeqId={
            diffBaseFlow && diffBaseFlow.id !== ctxMenu.flow.id ? diffBaseFlow.seq_id : null
          }
          onClose={() => setCtxMenu(null)}
          onCopyUrl={(f) => void handleCopyUrl(f)}
          onCopyCurl={(f) => void handleCopyCurl(f)}
          onCopyAgentContext={(f) => void handleCopyAgentContext(f)}
          onCopyCode={(f, lang, label) => void handleCopyCode(f, lang, label)}
          onExportHar={(f) => void exportHar({ flowIds: [f.id] })}
          onFilterHost={(h) => setHostFilter(h)}
          onToggleSsl={(host, enable, wildcard, port) =>
            void toggleSslDomain(host, enable, wildcard, port)
          }
          onRepeat={(f) => void repeatFlow(f.id)}
          onCompose={(f) => openComposeModal(f.id)}
          onAddBreakpoint={(f) => {
            const cleanPath = (f.path || "/").split("?")[0];
            void addQuickBreakpoint({
              urlPattern: `${f.host}${cleanPath}`,
              name: `Break ${f.host}${cleanPath}`,
              breakRequest: true,
              breakResponse: true,
            });
          }}
          onInspectPaused={(f) => setActivePausedFlowId(f.id)}
          onMapLocal={(f) => {
            const cleanPath = (f.path || "/").split("?")[0];
            openRulesModal({
              tab: "local",
              urlPattern: `${f.host}${cleanPath}`,
              name: `Mock ${f.host}${cleanPath}`,
              method: f.method,
            });
          }}
          onMapRemote={(f) => {
            const cleanPath = (f.path || "/").split("?")[0];
            openRulesModal({
              tab: "remote",
              urlPattern: `${f.host}${cleanPath}`,
              name: `Redirect ${f.host}${cleanPath}`,
              method: f.method,
            });
          }}
          onSetDiffBase={(f) => {
            setDiffBaseFlowId(f.id);
            showToast("info", t("toast.diffBasePinned", { seq: f.seq_id }));
          }}
          onCompareWithBase={(f) => {
            if (diffBaseFlowId) {
              openDiffModal(diffBaseFlowId, f.id);
            }
          }}
          onClearSelection={() => selectFlow(null)}
        />
      )}
    </div>
  );
}
