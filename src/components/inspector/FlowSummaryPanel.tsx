import { useVirtualizer } from "@tanstack/react-virtual";
import {
  Activity,
  AlertCircle,
  ArrowDown,
  ArrowUp,
  BarChart3,
  Clock,
  Filter,
  GanttChart,
  Layers,
  Link2,
  X,
} from "lucide-react";
import { useId, useMemo, useRef, useState } from "react";
import { Badge, Button, getTabElementId, getTabPanelId, TabPanel, Tabs, type TabOption } from "@/components/ui";
import { formatLocalizedNumber, useT } from "@/i18n";
import type { FlowSummary } from "@/types/flow";
import {
  formatBytes,
  formatClockTime,
  formatDuration,
  methodBadgeClass,
  statusColorClass,
} from "@/utils/format";
import {
  computeGroupSummaryStats,
  computePhaseTotalMs,
  effectiveFlowDurationMs,
  hasAnyTimingPhase,
  TIMING_PHASES,
} from "@/utils/timings";

export interface FlowSummaryPanelProps {
  title: string;
  subtitle?: string;
  flows: readonly FlowSummary[];
  /** Total flows matched in storage when `flows` is a loaded page/window subset. */
  totalMatched?: number;
  onSelectFlow: (flowId: string) => void;
  onFilterByGroup?: () => void;
  filterActionLabel?: string;
  onClose: () => void;
}

type SummaryTab = "summary" | "chart";
const SUMMARY_TAB_ORDER = ["summary", "chart"] as const;
const WATERFALL_ROW_HEIGHT = 28;

const CONTENT_TYPE_BAR_COLORS = [
  "bg-cyan",
  "bg-success",
  "bg-violet",
  "bg-orange",
  "bg-warning",
  "bg-fg-muted/50",
] as const;

function buildFlowTimingTooltipText(
  flow: FlowSummary,
  offsetMs: number,
  labels: Record<string, string>,
): string {
  const lines = [
    `${flow.method} ${flow.host}${flow.path}`,
    `${labels.startOffset}: +${formatDuration(offsetMs)}`,
  ];
  const tm = flow.timings;
  if (tm) {
    if (tm.reused) {
      lines.push(labels.reused);
    }
    for (const p of TIMING_PHASES) {
      const val = tm[p.field];
      if (val != null) {
        lines.push(`${labels[p.key]}: ${formatDuration(val)}`);
      }
    }
  }
  lines.push(`${labels.total}: ${formatDuration(flow.duration_ms)}`);
  return lines.join("\n");
}

interface WaterfallChartViewProps {
  flows: readonly FlowSummary[];
  minStartMs: number;
  spanMs: number;
  multiHost: boolean;
  onSelectFlow: (flowId: string) => void;
}

function WaterfallChartView({
  flows,
  minStartMs,
  spanMs,
  multiHost,
  onSelectFlow,
}: WaterfallChartViewProps) {
  const { t } = useT();
  const [hoveredFlow, setHoveredFlow] = useState<{ flow: FlowSummary; offsetMs: number } | null>(null);
  const waterfallRef = useRef<HTMLDivElement>(null);

  const rowVirtualizer = useVirtualizer({
    count: flows.length,
    getScrollElement: () => waterfallRef.current,
    estimateSize: () => WATERFALL_ROW_HEIGHT,
    overscan: 16,
  });

  const safeSpan = Math.max(1, spanMs);
  const axisTicks = [0, 0.25, 0.5, 0.75, 1].map((r) => Math.round(spanMs * r));

  const tooltipLabels = useMemo(
    () => ({
      startOffset: t("summary.startOffset"),
      reused: t("timing.reusedBadge"),
      connect: t("timing.phaseConnect"),
      tls: t("timing.phaseTls"),
      send: t("timing.phaseSend"),
      wait: t("timing.phaseWait"),
      receive: t("timing.phaseReceive"),
      total: t("summary.totalDuration"),
    }),
    [t],
  );

  return (
    <div className="relative flex h-full flex-col overflow-hidden">
      {/* Legend & time axis header */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border-subtle bg-surface/60 px-3 py-1.5 text-[10px] text-fg-muted select-none">
        <div className="flex flex-wrap items-center gap-3">
          {TIMING_PHASES.map((p) => (
            <span key={p.key} className="inline-flex items-center gap-1">
              <span aria-hidden="true" className={`h-2 w-2 rounded-full ${p.bgClass}`} />
              <span>{t(p.labelKey)}</span>
            </span>
          ))}
        </div>
        <span className="font-mono-code">
          {t("summary.kpiSpan")}: {formatDuration(spanMs)}
        </span>
      </div>

      {/* Column Header + Axis Ticks */}
      <div className="flex h-6 shrink-0 items-center border-b border-border bg-surface/90 px-3 text-[10px] font-medium text-fg-muted select-none">
        <div className="w-[40%] min-w-[160px] max-w-[280px] shrink-0 pe-2.5 truncate">
          {t("summary.waterfallColRequest")}
        </div>
        <div className="relative flex flex-1 min-w-[120px] items-center justify-between font-mono-code text-[9px] tabular-nums">
          {axisTicks.map((tick, i) => (
            <span
              key={i}
              className={i === 0 ? "text-left" : i === axisTicks.length - 1 ? "text-right" : "hidden sm:inline"}
            >
              {tick === 0 ? "0 ms" : `+${formatDuration(tick)}`}
            </span>
          ))}
        </div>
        <div className="w-14 shrink-0 ps-2 text-right">
          {t("summary.waterfallColDuration")}
        </div>
      </div>

      {/* Virtualized Waterfall Rows */}
      <div
        ref={waterfallRef}
        data-testid="waterfall-scroll-container"
        onMouseLeave={() => setHoveredFlow(null)}
        className="relative flex-1 overflow-auto [overflow-anchor:none]"
      >
        <div
          role="list"
          style={{
            height: `${rowVirtualizer.getTotalSize()}px`,
            width: "100%",
            position: "relative",
          }}
        >
          {rowVirtualizer.getVirtualItems().map((vRow) => {
            const flow = flows[vRow.index];
            if (!flow) return null;
            const offsetMs = Math.max(0, flow.started_at_ms - minStartMs);
            const phaseTotal = computePhaseTotalMs(flow.timings);
            const barDuration = effectiveFlowDurationMs(flow);
            const leftPct = Math.min(99, (offsetMs / safeSpan) * 100);
            const rawWidthPct = (barDuration / safeSpan) * 100;
            const widthPct = Math.min(100 - leftPct, Math.max(rawWidthPct, 0.8));
            const hasPhases = hasAnyTimingPhase(flow.timings) && phaseTotal != null && phaseTotal > 0;
            const inProgress =
              flow.state === "pending" || flow.state === "streaming" || flow.state === "paused";
            const pathDisplay = multiHost ? `${flow.host}${flow.path}` : flow.path;
            const nativeTooltip = buildFlowTimingTooltipText(flow, offsetMs, tooltipLabels);

            return (
              <button
                key={flow.id}
                type="button"
                role="listitem"
                data-testid={`waterfall-row-${flow.id}`}
                onClick={() => onSelectFlow(flow.id)}
                onMouseEnter={() => setHoveredFlow({ flow, offsetMs })}
                onFocus={() => setHoveredFlow({ flow, offsetMs })}
                title={nativeTooltip}
                style={{
                  position: "absolute",
                  top: 0,
                  left: 0,
                  width: "100%",
                  height: `${vRow.size}px`,
                  transform: `translateY(${vRow.start}px)`,
                }}
                className="flex cursor-pointer items-center border-b border-border-subtle/60 px-3 text-left text-[11px] transition-colors hover:bg-surface-hover focus-visible:bg-surface-hover focus-visible:outline-none"
              >
                {/* Request identity column */}
                <div className="flex w-[40%] min-w-[160px] max-w-[280px] shrink-0 items-center gap-1.5 pe-2.5 font-mono-code">
                  <span
                    className={`shrink-0 rounded-[var(--gp-radius-badge)] border px-1 py-0 text-[9px] font-semibold leading-4 ${methodBadgeClass(flow.method)}`}
                  >
                    {flow.method}
                  </span>
                  <span
                    className={`w-7 shrink-0 text-right text-[10px] font-semibold tabular-nums ${statusColorClass(flow.status_code, flow.state, flow.tls_error_category)}`}
                  >
                    {flow.status_code ?? (flow.state === "error" ? "ERR" : "…")}
                  </span>
                  <span className="truncate text-fg-secondary">{pathDisplay}</span>
                </div>

                {/* Waterfall timeline track (aligned 1:1 with axis ticks) */}
                <div className="relative h-full flex-1 min-w-[120px]">
                  <span aria-hidden="true" className="pointer-events-none absolute inset-y-0 left-1/4 w-px bg-border-subtle/50" />
                  <span aria-hidden="true" className="pointer-events-none absolute inset-y-0 left-1/2 w-px bg-border-subtle/50" />
                  <span aria-hidden="true" className="pointer-events-none absolute inset-y-0 left-3/4 w-px bg-border-subtle/50" />

                  <div
                    style={{ left: `${leftPct}%`, width: `${widthPct}%` }}
                    className={`absolute top-1/2 flex h-3.5 min-w-[4px] -translate-y-1/2 overflow-hidden rounded-[3px] ${
                      inProgress ? "animate-pulse" : ""
                    }`}
                  >
                    {hasPhases && flow.timings ? (
                      TIMING_PHASES.map((p) => {
                        const val = flow.timings![p.field];
                        if (val == null || val <= 0) return null;
                        return (
                          <div
                            key={p.key}
                            style={{ width: `${(val / phaseTotal!) * 100}%` }}
                            className={`h-full min-w-[2px] ${p.bgClass}`}
                          />
                        );
                      })
                    ) : (
                      <div
                        className={`h-full w-full ${
                          flow.state === "error" || flow.tls_error_category
                            ? "bg-danger/75"
                            : "bg-accent/55"
                        }`}
                      />
                    )}
                  </div>
                </div>

                {/* Fixed duration column */}
                <span className="w-14 shrink-0 ps-2 text-right font-mono-code text-[10px] tabular-nums text-fg-muted">
                  {flow.duration_ms != null ? formatDuration(flow.duration_ms) : "…"}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Live Hover Timing Inspector Footer (fixed min-height prevents layout jump) */}
      <div
        data-testid="waterfall-hover-bar"
        className="flex min-h-[28px] shrink-0 flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-border bg-surface/95 px-3 py-1 font-mono-code text-[10px] text-fg-secondary"
      >
        {hoveredFlow ? (
          <>
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate font-medium text-fg">
                {hoveredFlow.flow.method} {hoveredFlow.flow.host}
                {hoveredFlow.flow.path}
              </span>
              <span className="shrink-0 text-fg-muted">
                +{formatDuration(hoveredFlow.offsetMs)}
              </span>
              {hoveredFlow.flow.timings?.reused && (
                <span className="inline-flex shrink-0 items-center gap-0.5 text-cyan">
                  <Link2 className="h-2.5 w-2.5" aria-hidden="true" />
                  <span>{t("timing.reusedShort")}</span>
                </span>
              )}
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-2.5 tabular-nums">
              {hoveredFlow.flow.timings ? (
                TIMING_PHASES.map((p) => {
                  const v = hoveredFlow.flow.timings![p.field];
                  if (v == null) return null;
                  return (
                    <span key={p.key} className="inline-flex items-center gap-1">
                      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${p.bgClass}`} />
                      <span className="text-fg-muted">{t(p.labelKey)}</span>
                      <span className="text-fg">{formatDuration(v)}</span>
                    </span>
                  );
                })
              ) : (
                <span className="text-fg-muted">{t("timing.unavailable")}</span>
              )}
              <span className="font-semibold text-fg">
                = {formatDuration(hoveredFlow.flow.duration_ms)}
              </span>
            </div>
          </>
        ) : (
          <span className="font-sans text-fg-muted">{t("summary.waterfallHoverHint")}</span>
        )}
      </div>
    </div>
  );
}

export function FlowSummaryPanel({
  title,
  subtitle,
  flows,
  totalMatched,
  onSelectFlow,
  onFilterByGroup,
  filterActionLabel,
  onClose,
}: FlowSummaryPanelProps) {
  const { t, locale } = useT();
  const tabsId = useId();
  const panelPrefix = useId();
  const [activeTab, setActiveTab] = useState<SummaryTab>("summary");

  const stats = useMemo(() => computeGroupSummaryStats(flows), [flows]);
  const isPartialWindow = totalMatched != null && totalMatched > stats.count;

  const sortedFlows = useMemo(
    () =>
      [...flows].sort(
        (a, b) => a.started_at_ms - b.started_at_ms || a.seq_id - b.seq_id,
      ),
    [flows],
  );

  const tabs: TabOption<SummaryTab>[] = [
    {
      id: "summary",
      label: (
        <span className="inline-flex items-center gap-1.5">
          <BarChart3 className="h-3 w-3" aria-hidden="true" />
          <span>{t("summary.tabSummary")}</span>
        </span>
      ),
    },
    {
      id: "chart",
      label: (
        <span className="inline-flex items-center gap-1.5">
          <GanttChart className="h-3 w-3" aria-hidden="true" />
          <span>{t("summary.tabChart")}</span>
        </span>
      ),
      badge: sortedFlows.length,
    },
  ];

  const statusBuckets = [
    { key: "2xx", label: "2xx", count: stats.statusCounts.s2xx, bgClass: "bg-success", textClass: "text-success" },
    { key: "3xx", label: "3xx", count: stats.statusCounts.s3xx, bgClass: "bg-warning", textClass: "text-warning" },
    { key: "4xx", label: "4xx", count: stats.statusCounts.s4xx, bgClass: "bg-orange", textClass: "text-orange" },
    { key: "5xx", label: "5xx", count: stats.statusCounts.s5xx, bgClass: "bg-danger", textClass: "text-danger" },
    { key: "error", label: t("summary.statusError"), count: stats.statusCounts.error, bgClass: "bg-danger/70", textClass: "text-danger" },
    { key: "other", label: t("summary.statusOther"), count: stats.statusCounts.other, bgClass: "bg-fg-muted/45", textClass: "text-fg-muted" },
  ];

  return (
    <div
      data-testid="flow-summary-panel"
      className="gp-inspector-container flex h-full flex-col bg-canvas overflow-hidden"
    >
      {/* Header matching FlowInspector chrome */}
      <div className="gp-inspector-header flex h-9.5 shrink-0 items-center justify-between gap-2 border-b border-border bg-surface px-3">
        <div className="flex min-w-0 items-center gap-2 text-xs">
          <Activity className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
          <span className="truncate font-medium text-fg select-text" title={title}>
            {title}
          </span>
          <Badge tone={isPartialWindow ? "warning" : "neutral"} className="shrink-0 font-mono-code">
            {isPartialWindow
              ? t("summary.partialBadge", {
                  loaded: formatLocalizedNumber(stats.count, locale),
                  total: formatLocalizedNumber(totalMatched!, locale),
                })
              : t("summary.requestCountBadge", {
                  count: formatLocalizedNumber(stats.count, locale),
                })}
          </Badge>
          {subtitle && (
            <span className="hidden md:inline truncate text-[11px] text-fg-muted" title={subtitle}>
              · {subtitle}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-1">
          {onFilterByGroup && (
            <Button
              variant="subtle"
              size="xs"
              onClick={onFilterByGroup}
              title={filterActionLabel ?? t("summary.filterByGroup")}
            >
              <Filter className="h-3 w-3" aria-hidden="true" />
              <span className="gp-inspector-action-label">
                {filterActionLabel ?? t("summary.filterByGroup")}
              </span>
            </Button>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label={t("summary.close")}
            title={t("summary.close")}
            className="flex h-6.5 w-6.5 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] text-fg-muted hover:bg-surface-hover hover:text-fg"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Tabs bar */}
      <div className="flex min-h-[36px] shrink-0 items-center justify-between gap-2 border-b border-border bg-surface px-2.5 py-1 select-none">
        <Tabs<SummaryTab>
          variant="ghost"
          size="sm"
          idPrefix={tabsId}
          getPanelId={(id) => getTabPanelId(panelPrefix, id)}
          ariaLabel={t("summary.tabSummary")}
          activeId={activeTab}
          onChange={setActiveTab}
          items={tabs}
        />

        {stats.count > 0 && (
          <div className="hidden sm:flex items-center gap-2 font-mono-code text-[10px] text-fg-muted">
            <span>
              {formatClockTime(stats.minStartMs)} → {formatClockTime(stats.maxEndMs)}
            </span>
          </div>
        )}
      </div>

      {/* Partial-window honesty banner when loaded flows < totalMatched */}
      {isPartialWindow && stats.count > 0 && (
        <div
          data-testid="summary-partial-notice"
          className="flex shrink-0 items-center gap-2 border-b border-warning/30 bg-warning-soft px-3 py-1.5 text-[11px] text-warning"
        >
          <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>
            {t("summary.partialNotice", {
              loaded: formatLocalizedNumber(stats.count, locale),
              total: formatLocalizedNumber(totalMatched!, locale),
            })}
          </span>
        </div>
      )}

      {/* Viewport */}
      {stats.count === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 bg-canvas px-6 text-center text-xs text-fg-muted select-none">
          <BarChart3 className="h-6 w-6 opacity-50" aria-hidden="true" />
          <span>{t("summary.empty")}</span>
        </div>
      ) : (
        <div className="flex-1 min-h-0 overflow-hidden bg-canvas">
          <TabPanel
            activeKey={activeTab}
            order={SUMMARY_TAB_ORDER}
            panelId={getTabPanelId(panelPrefix, activeTab)}
            labelledBy={getTabElementId(tabsId, activeTab)}
            className="h-full"
          >
            {activeTab === "summary" ? (
              <div className="h-full overflow-auto p-3.5 space-y-3 text-xs">
                {/* KPI Cards Grid */}
                <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-4">
                  {/* Requests */}
                  <div className="rounded-[10px] border border-border bg-surface p-3 space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-fg-muted">
                      <span>{t("summary.kpiRequests")}</span>
                      <Layers className="h-3.5 w-3.5 opacity-70" aria-hidden="true" />
                    </div>
                    <div
                      data-testid="summary-total-count"
                      className="font-mono-code text-base font-semibold text-fg tabular-nums"
                    >
                      {formatLocalizedNumber(stats.count, locale)}
                    </div>
                    <div className="text-[10px] text-fg-muted">
                      {stats.statusCounts.error + stats.statusCounts.s5xx > 0 ? (
                        <span className="inline-flex items-center gap-1 text-danger">
                          <AlertCircle className="h-3 w-3" aria-hidden="true" />
                          <span>
                            {t("summary.errorsCount", {
                              count: stats.statusCounts.error + stats.statusCounts.s5xx,
                            })}
                          </span>
                        </span>
                      ) : (
                        <span className="text-success">{t("summary.allHealthy")}</span>
                      )}
                    </div>
                  </div>

                  {/* Transfer Bytes */}
                  <div className="rounded-[10px] border border-border bg-surface p-3 space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-fg-muted">
                      <span>{t("summary.kpiTransfer")}</span>
                      <span className="font-mono-code text-[10px] text-fg-secondary">
                        {formatBytes(stats.totalReqBytes + stats.totalResBytes)}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 font-mono-code text-[11px] text-fg pt-0.5">
                      <span className="inline-flex items-center gap-0.5 text-fg-secondary" title={t("summary.uplink")}>
                        <ArrowUp className="h-3 w-3 text-orange" aria-hidden="true" />
                        <span data-testid="summary-req-bytes">{formatBytes(stats.totalReqBytes)}</span>
                      </span>
                      <span className="inline-flex items-center gap-0.5 text-fg" title={t("summary.downlink")}>
                        <ArrowDown className="h-3 w-3 text-cyan" aria-hidden="true" />
                        <span data-testid="summary-res-bytes">{formatBytes(stats.totalResBytes)}</span>
                      </span>
                    </div>
                    <div className="text-[10px] text-fg-muted">
                      {t("summary.uplinkDownlinkHint")}
                    </div>
                  </div>

                  {/* Time Span */}
                  <div className="rounded-[10px] border border-border bg-surface p-3 space-y-1">
                    <div className="flex items-center justify-between text-[11px] text-fg-muted">
                      <span>{t("summary.kpiSpan")}</span>
                      <Clock className="h-3.5 w-3.5 opacity-70" aria-hidden="true" />
                    </div>
                    <div
                      data-testid="summary-span-ms"
                      className="font-mono-code text-base font-semibold text-fg tabular-nums"
                    >
                      {formatDuration(stats.spanMs)}
                    </div>
                    <div className="truncate font-mono-code text-[10px] text-fg-muted">
                      {t("summary.avgLabel")}: {formatDuration(stats.avgMs)}
                    </div>
                  </div>

                  {/* Latency Percentiles */}
                  <div className="rounded-[10px] border border-border bg-surface p-3 space-y-1">
                    <div className="text-[11px] text-fg-muted">{t("summary.kpiLatency")}</div>
                    <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 font-mono-code text-[11px] tabular-nums">
                      <span>
                        <span className="text-fg-muted">P50 </span>
                        <span data-testid="summary-p50" className="font-semibold text-fg">
                          {formatDuration(stats.p50Ms)}
                        </span>
                      </span>
                      <span>
                        <span className="text-fg-muted">P95 </span>
                        <span data-testid="summary-p95" className="font-semibold text-fg">
                          {formatDuration(stats.p95Ms)}
                        </span>
                      </span>
                    </div>
                    {stats.slowestFlow && (
                      <button
                        type="button"
                        data-testid="summary-slowest-btn"
                        onClick={() => onSelectFlow(stats.slowestFlow!.id)}
                        title={`${stats.slowestFlow.method} ${stats.slowestFlow.host}${stats.slowestFlow.path}`}
                        className="block max-w-full cursor-pointer truncate text-left font-mono-code text-[10px] text-cyan hover:underline"
                      >
                        {t("summary.slowestLabel")}: {formatDuration(stats.maxMs)} · {stats.slowestFlow.path}
                      </button>
                    )}
                  </div>
                </div>

                {/* Status Code Distribution Card */}
                <div className="rounded-[10px] border border-border bg-surface p-3.5 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-fg">{t("summary.statusDistTitle")}</span>
                    <span className="font-mono-code text-[11px] text-fg-muted">
                      {formatLocalizedNumber(stats.count, locale)}
                    </span>
                  </div>
                  <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-surface-subtle ring-1 ring-inset ring-border-subtle">
                    {statusBuckets
                      .filter((b) => b.count > 0)
                      .map((b) => (
                        <div
                          key={b.key}
                          style={{ width: `${(b.count / stats.count) * 100}%` }}
                          title={`${b.label}: ${b.count} (${Math.round((b.count / stats.count) * 100)}%)`}
                          className={`h-full min-w-[3px] ${b.bgClass}`}
                        />
                      ))}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px]">
                    {statusBuckets
                      .filter((b) => b.count > 0 || b.key !== "other")
                      .map((b) => (
                        <div key={b.key} className="inline-flex items-center gap-1.5">
                          <span aria-hidden="true" className={`h-2 w-2 rounded-full ${b.bgClass}`} />
                          <span className="text-fg-secondary">{b.label}</span>
                          <span className={`font-mono-code font-medium tabular-nums ${b.count > 0 ? b.textClass : "text-fg-muted"}`}>
                            {b.count}
                          </span>
                        </div>
                      ))}
                  </div>
                </div>

                {/* Content-Type Distribution Card */}
                <div className="rounded-[10px] border border-border bg-surface p-3.5 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-fg">{t("summary.contentTypeTitle")}</span>
                    <span className="font-mono-code text-[11px] text-fg-muted">
                      {formatBytes(stats.totalResBytes)}
                    </span>
                  </div>
                  <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-surface-subtle ring-1 ring-inset ring-border-subtle">
                    {stats.contentTypes.map((ct, idx) => (
                      <div
                        key={ct.label}
                        style={{ width: `${ct.ratio * 100}%` }}
                        title={`${ct.label}: ${ct.count} (${Math.round(ct.ratio * 100)}%)`}
                        className={`h-full min-w-[3px] ${CONTENT_TYPE_BAR_COLORS[idx % CONTENT_TYPE_BAR_COLORS.length]}`}
                      />
                    ))}
                  </div>
                  <div className="divide-y divide-border-subtle/70 rounded-[8px] border border-border-subtle bg-field/40">
                    {stats.contentTypes.map((ct, idx) => (
                      <div
                        key={ct.label}
                        className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-[11px]"
                      >
                        <span className="inline-flex items-center gap-2 min-w-0">
                          <span
                            aria-hidden="true"
                            className={`h-2 w-2 shrink-0 rounded-full ${CONTENT_TYPE_BAR_COLORS[idx % CONTENT_TYPE_BAR_COLORS.length]}`}
                          />
                          <span className="truncate font-mono-code font-medium text-fg">{ct.label}</span>
                        </span>
                        <span className="flex shrink-0 items-center gap-3 font-mono-code tabular-nums text-fg-secondary">
                          <span>{t("summary.ctRequestsCount", { count: ct.count })}</span>
                          <span className="w-16 text-right text-fg-muted">{formatBytes(ct.bytes)}</span>
                          <span className="w-9 text-right text-[10px] text-fg-muted">
                            {Math.round(ct.ratio * 100)}%
                          </span>
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              <WaterfallChartView
                flows={sortedFlows}
                minStartMs={stats.minStartMs}
                spanMs={stats.spanMs}
                multiHost={stats.multiHost}
                onSelectFlow={onSelectFlow}
              />
            )}
          </TabPanel>
        </div>
      )}
    </div>
  );
}
