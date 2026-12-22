import { Clock, Gauge, Link2 } from "lucide-react";
import { Badge } from "@/components/ui";
import { useT } from "@/i18n";
import type { FlowState, FlowTimings } from "@/types/flow";
import { formatDuration } from "@/utils/format";
import {
  computePhaseTotalMs,
  computeThroughputBytesPerSec,
  formatThroughput,
  hasAnyTimingPhase,
  TIMING_PHASES,
} from "@/utils/timings";

export interface TimingBreakdownProps {
  timings?: FlowTimings | null;
  durationMs: number | null;
  decodedResBytes?: number | null;
  state?: FlowState;
}

export function TimingBreakdown({
  timings,
  durationMs,
  decodedResBytes,
  state,
}: TimingBreakdownProps) {
  const { t } = useT();

  const hasPhases = hasAnyTimingPhase(timings);
  const phaseTotalMs = computePhaseTotalMs(timings);
  const throughput = computeThroughputBytesPerSec(decodedResBytes, timings?.receive_ms);

  if (!timings || (!hasPhases && !timings.reused)) {
    return (
      <div
        data-testid="timing-breakdown-empty"
        className="flex items-center justify-between gap-2 rounded-[10px] border border-border bg-surface px-3.5 py-2.5 text-[11px] text-fg-muted"
      >
        <span className="flex items-center gap-1.5 font-medium text-fg-secondary">
          <Clock className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
          <span>{t("timing.title")}</span>
        </span>
        <span>{t("timing.unavailable")}</span>
      </div>
    );
  }

  const denominator = phaseTotalMs && phaseTotalMs > 0 ? phaseTotalMs : 0;
  const headerTotalMs = durationMs ?? phaseTotalMs;

  // Compute cumulative offset for waterfall-style micro-bars in the detail rows
  let runningOffset = 0;
  const rowLayout = TIMING_PHASES.map((phase) => {
    const ms = timings[phase.field];
    const startPct = denominator > 0 ? (runningOffset / denominator) * 100 : 0;
    const widthPct = ms != null && denominator > 0 ? (ms / denominator) * 100 : 0;
    if (ms != null && ms > 0) {
      runningOffset += ms;
    }
    const pct = ms != null && denominator > 0 ? Math.round((ms / denominator) * 100) : null;
    return { phase, ms, startPct, widthPct, pct };
  });

  const nonZeroSegments = rowLayout.filter((r) => r.ms != null && r.ms > 0);
  const inProgress = state === "pending" || state === "streaming" || state === "paused";

  return (
    <section
      data-testid="timing-breakdown"
      aria-label={t("timing.title")}
      className="rounded-[10px] border border-border bg-surface p-3.5 space-y-3"
    >
      {/* Header: title, Reused badge, throughput & total duration */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Clock className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
          <span className="text-xs font-medium text-fg">{t("timing.title")}</span>
          {timings.reused && (
            <Badge tone="cyan" className="gap-1">
              <Link2 className="h-2.5 w-2.5" aria-hidden="true" />
              <span>{t("timing.reusedBadge")}</span>
            </Badge>
          )}
          {inProgress && <Badge tone="accent">{t("timing.inProgress")}</Badge>}
        </div>

        <div className="flex items-center gap-2 font-mono-code text-[11px]">
          {throughput != null && (
            <span
              data-testid="timing-throughput"
              title={t("timing.throughputTip")}
              className="inline-flex items-center gap-1 rounded-[var(--gp-radius-badge)] border border-border-subtle bg-surface-subtle/80 px-1.5 py-0.5 text-[10px] text-fg-secondary"
            >
              <Gauge className="h-3 w-3 text-cyan" aria-hidden="true" />
              <span>{formatThroughput(throughput)}</span>
            </span>
          )}
          <span className="font-semibold text-fg">{formatDuration(headerTotalMs)}</span>
        </div>
      </div>

      {/* 5-color horizontal segmented progress bar */}
      <div
        data-testid="timing-segmented-bar"
        className="flex h-2.5 w-full overflow-hidden rounded-full bg-surface-subtle ring-1 ring-inset ring-border-subtle"
      >
        {nonZeroSegments.length > 0 ? (
          nonZeroSegments.map(({ phase, ms, widthPct, pct }) => (
            <div
              key={phase.key}
              data-phase={phase.key}
              style={{ width: `${widthPct}%` }}
              title={`${t(phase.labelKey)}: ${formatDuration(ms)}${pct != null ? ` (${pct}%)` : ""}`}
              className={`h-full min-w-[3px] first:rounded-s-full last:rounded-e-full transition-[width] duration-200 ${phase.bgClass}`}
            />
          ))
        ) : (
          <div className="h-full w-full bg-border-strong/40" />
        )}
      </div>

      {/* Phase breakdown table */}
      <div className="overflow-hidden rounded-[8px] border border-border-subtle bg-field/40">
        <table className="w-full border-collapse text-[11px]">
          <tbody>
            {rowLayout.map(({ phase, ms, startPct, widthPct, pct }) => {
              const isReusedHandshake =
                timings.reused && (phase.key === "connect" || phase.key === "tls") && ms == null;
              return (
                <tr
                  key={phase.key}
                  data-phase-row={phase.key}
                  className="border-b border-border-subtle/80 last:border-b-0"
                >
                  <td className="w-36 px-2.5 py-1.5 text-fg-secondary">
                    <span className="inline-flex items-center gap-2">
                      <span
                        aria-hidden="true"
                        className={`h-2 w-2 shrink-0 rounded-full ${phase.bgClass} ${
                          ms == null ? "opacity-30" : ""
                        }`}
                      />
                      <span className="truncate font-medium">{t(phase.labelKey)}</span>
                    </span>
                  </td>
                  <td className="px-2 py-1.5">
                    <div className="relative h-2 w-full overflow-hidden rounded-full bg-surface-subtle/90">
                      {ms != null && (
                        <div
                          style={{
                            left: `${Math.min(100, startPct)}%`,
                            width: `${ms > 0 ? Math.max(widthPct, 1.5) : 1}%`,
                          }}
                          className={`absolute top-0 h-full rounded-full ${phase.bgClass}`}
                        />
                      )}
                    </div>
                  </td>
                  <td className="w-24 px-2.5 py-1.5 text-right font-mono-code tabular-nums">
                    {isReusedHandshake ? (
                      <span className="text-[10px] text-cyan">{t("timing.reusedShort")}</span>
                    ) : ms != null ? (
                      <span className="text-fg">{formatDuration(ms)}</span>
                    ) : (
                      <span className="text-fg-muted">—</span>
                    )}
                  </td>
                  <td className="w-12 pe-2.5 py-1.5 text-right font-mono-code text-[10px] tabular-nums text-fg-muted">
                    {pct != null ? `${pct}%` : ""}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
