import type { FlowSummary, FlowTimings } from "@/types/flow";
import { shortContentType } from "@/utils/format";

export type TimingPhaseKey = "connect" | "tls" | "send" | "wait" | "receive";

export interface TimingPhaseDescriptor {
  key: TimingPhaseKey;
  field: keyof Omit<FlowTimings, "reused">;
  bgClass: string;
  textClass: string;
  labelKey:
    | "timing.phaseConnect"
    | "timing.phaseTls"
    | "timing.phaseSend"
    | "timing.phaseWait"
    | "timing.phaseReceive";
}

export const TIMING_PHASES: readonly TimingPhaseDescriptor[] = [
  {
    key: "connect",
    field: "connect_ms",
    bgClass: "bg-orange",
    textClass: "text-orange",
    labelKey: "timing.phaseConnect",
  },
  {
    key: "tls",
    field: "tls_ms",
    bgClass: "bg-violet",
    textClass: "text-violet",
    labelKey: "timing.phaseTls",
  },
  {
    key: "send",
    field: "send_ms",
    bgClass: "bg-warning",
    textClass: "text-warning",
    labelKey: "timing.phaseSend",
  },
  {
    key: "wait",
    field: "wait_ms",
    bgClass: "bg-success",
    textClass: "text-success",
    labelKey: "timing.phaseWait",
  },
  {
    key: "receive",
    field: "receive_ms",
    bgClass: "bg-cyan",
    textClass: "text-cyan",
    labelKey: "timing.phaseReceive",
  },
] as const;

export function hasAnyTimingPhase(timings: FlowTimings | null | undefined): boolean {
  if (!timings) return false;
  return (
    timings.connect_ms != null ||
    timings.tls_ms != null ||
    timings.send_ms != null ||
    timings.wait_ms != null ||
    timings.receive_ms != null
  );
}

export function computePhaseTotalMs(timings: FlowTimings | null | undefined): number | null {
  if (!timings) return null;
  let sum = 0;
  let seen = false;
  for (const phase of TIMING_PHASES) {
    const v = timings[phase.field];
    if (v != null && Number.isFinite(v) && v >= 0) {
      sum += v;
      seen = true;
    }
  }
  return seen ? sum : null;
}

export function effectiveFlowDurationMs(flow: FlowSummary): number {
  const dur = flow.duration_ms != null && flow.duration_ms >= 0 ? flow.duration_ms : 0;
  const phaseTotal = computePhaseTotalMs(flow.timings) ?? 0;
  return Math.max(dur, phaseTotal);
}

export function computeThroughputBytesPerSec(
  decodedBytes: number | null | undefined,
  receiveMs: number | null | undefined,
): number | null {
  if (
    decodedBytes == null ||
    receiveMs == null ||
    !Number.isFinite(decodedBytes) ||
    !Number.isFinite(receiveMs) ||
    decodedBytes <= 0 ||
    receiveMs <= 0
  ) {
    return null;
  }
  return (decodedBytes * 1000) / receiveMs;
}

export function formatThroughput(bytesPerSec: number): string {
  if (bytesPerSec < 1024) return `${Math.round(bytesPerSec)} B/s`;
  if (bytesPerSec < 1024 * 1024) return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
  if (bytesPerSec < 1024 * 1024 * 1024) return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
  return `${(bytesPerSec / (1024 * 1024 * 1024)).toFixed(2)} GB/s`;
}

export function nearestRankPercentile(sortedAsc: readonly number[], p: number): number | null {
  const n = sortedAsc.length;
  if (n === 0) return null;
  const idx = Math.min(n - 1, Math.max(0, Math.ceil(p * n) - 1));
  return sortedAsc[idx];
}

export interface ContentTypeSlice {
  label: string;
  count: number;
  bytes: number;
  ratio: number;
}

export interface GroupStatusCounts {
  s2xx: number;
  s3xx: number;
  s4xx: number;
  s5xx: number;
  error: number;
  other: number;
}

export interface GroupSummaryStats {
  count: number;
  statusCounts: GroupStatusCounts;
  totalReqBytes: number;
  totalResBytes: number;
  minStartMs: number;
  maxEndMs: number;
  spanMs: number;
  avgMs: number | null;
  p50Ms: number | null;
  p95Ms: number | null;
  maxMs: number | null;
  slowestFlow: FlowSummary | null;
  contentTypes: ContentTypeSlice[];
  multiHost: boolean;
}

export function computeGroupSummaryStats(flows: readonly FlowSummary[]): GroupSummaryStats {
  const statusCounts: GroupStatusCounts = {
    s2xx: 0,
    s3xx: 0,
    s4xx: 0,
    s5xx: 0,
    error: 0,
    other: 0,
  };

  if (flows.length === 0) {
    return {
      count: 0,
      statusCounts,
      totalReqBytes: 0,
      totalResBytes: 0,
      minStartMs: 0,
      maxEndMs: 0,
      spanMs: 0,
      avgMs: null,
      p50Ms: null,
      p95Ms: null,
      maxMs: null,
      slowestFlow: null,
      contentTypes: [],
      multiHost: false,
    };
  }

  let totalReqBytes = 0;
  let totalResBytes = 0;
  let minStartMs = Number.POSITIVE_INFINITY;
  let maxEndMs = Number.NEGATIVE_INFINITY;
  let durationSum = 0;
  const durations: number[] = [];
  let slowestFlow: FlowSummary | null = null;
  let slowestDuration = -1;
  const ctMap = new Map<string, { count: number; bytes: number }>();
  const firstHost = flows[0].host;
  let multiHost = false;

  for (const flow of flows) {
    if (!multiHost && flow.host !== firstHost) {
      multiHost = true;
    }

    totalReqBytes += Math.max(0, flow.req_size_bytes || 0);
    totalResBytes += Math.max(0, flow.res_size_bytes || 0);

    const start = flow.started_at_ms;
    const dur = flow.duration_ms != null && flow.duration_ms >= 0 ? flow.duration_ms : null;
    const effectiveDur = effectiveFlowDurationMs(flow);

    if (start < minStartMs) minStartMs = start;
    const end = start + effectiveDur;
    if (end > maxEndMs) maxEndMs = end;

    if (dur != null) {
      durations.push(dur);
      durationSum += dur;
      if (dur > slowestDuration) {
        slowestDuration = dur;
        slowestFlow = flow;
      }
    }

    const st = flow.status_code;
    if (flow.state === "error" || flow.tls_error_category != null) {
      statusCounts.error += 1;
    } else if (st == null) {
      statusCounts.other += 1;
    } else if (st >= 200 && st < 300) {
      statusCounts.s2xx += 1;
    } else if (st >= 300 && st < 400) {
      statusCounts.s3xx += 1;
    } else if (st >= 400 && st < 500) {
      statusCounts.s4xx += 1;
    } else if (st >= 500) {
      statusCounts.s5xx += 1;
    } else {
      statusCounts.other += 1;
    }

    const ctLabel = flow.res_content_type ? shortContentType(flow.res_content_type) : "OTHER";
    const entry = ctMap.get(ctLabel);
    if (entry) {
      entry.count += 1;
      entry.bytes += Math.max(0, flow.res_size_bytes || 0);
    } else {
      ctMap.set(ctLabel, { count: 1, bytes: Math.max(0, flow.res_size_bytes || 0) });
    }
  }

  durations.sort((a, b) => a - b);
  const avgMs = durations.length > 0 ? Math.round(durationSum / durations.length) : null;
  const p50Ms = nearestRankPercentile(durations, 0.5);
  const p95Ms = nearestRankPercentile(durations, 0.95);
  const maxMs = durations.length > 0 ? durations[durations.length - 1] : null;

  const existingOther = ctMap.get("OTHER");
  const namedCt = Array.from(ctMap.entries())
    .filter(([label]) => label !== "OTHER")
    .sort((a, b) => b[1].count - a[1].count || b[1].bytes - a[1].bytes);
  const maxNamedBuckets = 5;
  const contentTypes: ContentTypeSlice[] = [];

  if (namedCt.length <= maxNamedBuckets) {
    for (const [label, info] of namedCt) {
      contentTypes.push({
        label,
        count: info.count,
        bytes: info.bytes,
        ratio: info.count / flows.length,
      });
    }
    if (existingOther) {
      contentTypes.push({
        label: "OTHER",
        count: existingOther.count,
        bytes: existingOther.bytes,
        ratio: existingOther.count / flows.length,
      });
    }
    contentTypes.sort((a, b) => b.count - a.count || b.bytes - a.bytes);
  } else {
    for (const [label, info] of namedCt.slice(0, maxNamedBuckets)) {
      contentTypes.push({
        label,
        count: info.count,
        bytes: info.bytes,
        ratio: info.count / flows.length,
      });
    }
    let otherCount = existingOther?.count ?? 0;
    let otherBytes = existingOther?.bytes ?? 0;
    for (const [, info] of namedCt.slice(maxNamedBuckets)) {
      otherCount += info.count;
      otherBytes += info.bytes;
    }
    if (otherCount > 0) {
      contentTypes.push({
        label: "OTHER",
        count: otherCount,
        bytes: otherBytes,
        ratio: otherCount / flows.length,
      });
    }
  }

  return {
    count: flows.length,
    statusCounts,
    totalReqBytes,
    totalResBytes,
    minStartMs: Number.isFinite(minStartMs) ? minStartMs : 0,
    maxEndMs: Number.isFinite(maxEndMs) ? maxEndMs : 0,
    spanMs: Number.isFinite(minStartMs) && Number.isFinite(maxEndMs) ? Math.max(0, maxEndMs - minStartMs) : 0,
    avgMs,
    p50Ms,
    p95Ms,
    maxMs,
    slowestFlow,
    contentTypes,
    multiHost,
  };
}
