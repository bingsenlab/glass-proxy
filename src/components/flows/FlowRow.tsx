import { Crosshair, Lock } from "lucide-react";
import { memo } from "react";
import { useT } from "@/i18n";
import type { FlowSummary } from "@/types/flow";
import {
  formatBytes,
  formatClockTime,
  formatDuration,
  methodBadgeClass,
  shortContentType,
  statusColorClass,
} from "@/utils/format";

interface FlowRowProps {
  flow: FlowSummary;
  selected: boolean;
  isDiffBase?: boolean;
  isFocused?: boolean;
  onSelect: (id: string) => void;
  onContextMenu: (e: React.MouseEvent, flow: FlowSummary) => void;
}

export const FlowRow = memo(function FlowRow({
  flow,
  selected,
  isDiffBase = false,
  isFocused = false,
  onSelect,
  onContextMenu,
}: FlowRowProps) {
  const { t } = useT();
  const isPassthrough = flow.state === "passthrough";
  const isPaused = flow.state === "paused";
  const tags = flow.tags ?? [];
  const tlsLabel =
    flow.tls_error_category === "untrusted_ca"
      ? t("flow.tlsUntrustedCa")
      : flow.tls_error_category === "ssl_pinning"
        ? t("flow.tlsSslPinning")
        : t("flow.tlsProtocolError");
  const statusText = isPassthrough
    ? t("flow.tunnel")
    : isPaused
      ? t("flow.paused")
      : flow.tls_error_category
        ? tlsLabel
        : flow.state === "error"
          ? "ERR"
          : flow.status_code != null
            ? String(flow.status_code)
            : flow.state === "streaming"
              ? t("flow.live")
              : "...";

  const protoLabel = flow.protocol.toUpperCase();
  const isLive = flow.state === "streaming";

  return (
    <div
      role="row"
      tabIndex={-1}
      aria-selected={selected}
      onClick={() => onSelect(flow.id)}
      onContextMenu={(e) => onContextMenu(e, flow)}
      className={`gp-flow-grid gp-flow-row h-[var(--gp-row-height)] w-full cursor-pointer items-center border-b border-border-subtle px-2.5 text-xs font-mono-code transition-colors select-none ${
        selected
          ? "bg-surface-active text-fg shadow-[inset_2px_0_0_var(--gp-accent)]"
          : isPaused
            ? "bg-warning-soft text-warning hover:opacity-95"
            : flow.state === "error" || flow.tls_error_category
              ? "bg-danger-soft/55 text-fg hover:bg-danger-soft/80"
              : isFocused
                ? "bg-cyan-soft/25 text-fg hover:bg-cyan-soft/45"
                : isPassthrough
                  ? "text-fg-muted hover:bg-surface-hover"
                  : "text-fg-secondary hover:bg-surface-hover"
      }`}
    >
      {/* # Seq */}
      <span className="truncate text-[11px] text-fg-muted">{flow.seq_id}</span>

      {/* Method */}
      <span className="pe-1">
        <span
          className={`gp-method-badge inline-block rounded-[var(--gp-radius-badge)] border px-1.5 py-0.2 text-[10px] font-medium tracking-tight ${methodBadgeClass(flow.method)}`}
        >
          {flow.method}
        </span>
      </span>

      {/* Status */}
      <span
        className={`flex items-center gap-1 truncate text-[11px] font-medium ${statusColorClass(flow.status_code, flow.state, flow.tls_error_category)}`}
      >
        {isPassthrough && <Lock className="h-2.5 w-2.5 shrink-0 text-fg-muted" aria-hidden="true" />}
        <span className="truncate">{statusText}</span>
      </span>

      {/* Protocol */}
      <span className="gp-col-proto flex items-center gap-1 truncate text-[10px]">
        <span
          className={`rounded px-1 py-0.2 font-medium ${
            flow.protocol === "sse"
              ? "bg-violet-soft text-violet"
              : flow.protocol === "ws" || flow.protocol === "wss"
                ? "bg-cyan-soft text-cyan"
                : flow.protocol === "https"
                  ? isPassthrough
                    ? "bg-surface-subtle text-fg-muted"
                    : "bg-success-soft text-success"
                  : "bg-surface-subtle text-fg-muted"
          }`}
        >
          {protoLabel}
        </span>
        {isLive && <span className="h-1.5 w-1.5 rounded-full bg-accent animate-pulse" aria-hidden="true" />}
      </span>

      {/* Host */}
      <span className="flex items-center gap-1 truncate pe-2 text-fg font-medium" title={flow.host}>
        {isFocused && (
          <Crosshair
            aria-label={t("scope.focusedBadge")}
            className="h-3 w-3 shrink-0 text-cyan"
          />
        )}
        <span className="truncate">{flow.host}</span>
      </span>

      {/* Path + inline tags */}
      <span className="flex items-center gap-1.5 truncate pe-2 text-fg-secondary" title={flow.path}>
        <span className="truncate">
          {isPassthrough ? t("flow.encryptedTunnel") : flow.path}
        </span>
        {isDiffBase && (
          <span className="shrink-0 rounded bg-accent-soft px-1 text-[9px] font-semibold text-accent">
            BASE
          </span>
        )}
        {tags.includes("map_local") && (
          <span className="shrink-0 rounded bg-violet-soft px-1 text-[9px] font-semibold text-violet">
            LOCAL
          </span>
        )}
        {tags.includes("map_remote") && (
          <span className="shrink-0 rounded bg-cyan-soft px-1 text-[9px] font-semibold text-cyan">
            REMOTE
          </span>
        )}
        {tags.includes("rewritten") && (
          <span className="shrink-0 rounded bg-orange-soft px-1 text-[9px] font-semibold text-orange">
            REWRITE
          </span>
        )}
        {tags.includes("no-cache") && (
          <span className="shrink-0 rounded bg-cyan-soft px-1 text-[9px] font-semibold text-cyan">
            NO-CACHE
          </span>
        )}
        {tags.includes("host_mapped") && (
          <span className="shrink-0 rounded bg-cyan-soft px-1 text-[9px] font-semibold text-cyan">
            HOST
          </span>
        )}
        {tags.includes("throttled") && (
          <span className="shrink-0 rounded bg-warning-soft px-1 text-[9px] font-semibold text-warning">
            SLOW
          </span>
        )}
        {tags.includes("chaos") && (
          <span className="shrink-0 rounded bg-danger-soft px-1 text-[9px] font-semibold text-danger">
            CHAOS
          </span>
        )}
        {tags.includes("modified") && (
          <span className="shrink-0 rounded bg-warning-soft px-1 text-[9px] font-semibold text-warning">
            MOD
          </span>
        )}
        {tags.includes("agent") && (
          <span className="shrink-0 rounded bg-accent-soft px-1 text-[9px] font-semibold text-accent">
            AGENT
          </span>
        )}
        {tags.includes("replay") && (
          <span className="shrink-0 rounded bg-success-soft px-1 text-[9px] font-semibold text-success">
            REPLAY
          </span>
        )}
        {flow.event_count > 0 && (
          <span className="shrink-0 rounded bg-accent-soft px-1 text-[10px] text-accent">
            {t("flow.evtCount", { count: flow.event_count })}
          </span>
        )}
        {(flow.is_res_streamed || flow.is_req_streamed) && (
          <span className="shrink-0 rounded bg-warning-soft px-1 text-[10px] text-warning">
            STREAM
          </span>
        )}
      </span>

      {/* Content-Type */}
      <span className="gp-col-type truncate text-[11px] text-fg-muted">
        {shortContentType(flow.res_content_type)}
      </span>

      {/* Size */}
      <span className="gp-col-size truncate text-right pe-3.5 text-[11px] text-fg-secondary">
        {formatBytes(flow.res_size_bytes)}
      </span>

      {/* Start Time */}
      <span className="gp-col-time truncate ps-1 text-[11px] text-fg-muted">
        {formatClockTime(flow.started_at_ms)}
      </span>

      {/* Duration */}
      <span className="truncate text-right text-[11px] text-fg-secondary">
        {formatDuration(flow.duration_ms)}
      </span>
    </div>
  );
});
