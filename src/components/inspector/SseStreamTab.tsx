import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowDownToLine, Check, Copy, Download, Radio } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Input } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import type { FlowEvent } from "@/types/flow";
import { prettyFormatJsonLossless } from "@/utils/diff";
import {
  fetchCompleteEventText,
  isEventPayloadIncomplete,
  MAX_FULL_EVENT_TEXT_BYTES,
  PayloadBudgetError,
} from "@/utils/eventPayload";
import { formatBytes, formatClockTime } from "@/utils/format";

interface SseStreamTabProps {
  events: FlowEvent[];
  isStreaming: boolean;
}

const SSE_ESTIMATED_CARD_HEIGHT = 96;
const SSE_CARD_GAP = 8;
const AUTO_FOLLOW_PAUSE_THRESHOLD = 48;
const AUTO_FOLLOW_RESUME_THRESHOLD = 12;
const MAX_COPY_ALL_BYTES = 32 * 1024 * 1024;
const MAX_LOADED_CACHE_ENTRIES = 32;
const MAX_LOADED_CACHE_CHARS = 16 * 1024 * 1024;
const COPY_FETCH_CONCURRENCY = 16;

function tryPrettyJson(text: string): string {
  const trimmed = text.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return text;
  return prettyFormatJsonLossless(trimmed) ?? text;
}

export function SseStreamTab({ events, isStreaming }: SseStreamTabProps) {
  const { t } = useT();
  const api = useAppStore((s) => s.api);
  const showToast = useAppStore((s) => s.showToast);
  const [filter, setFilter] = useState("");
  const [pretty, setPretty] = useState(true);
  const [autoFollow, setAutoFollow] = useState(true);
  const [copiedAll, setCopiedAll] = useState(false);
  const [loadedPayloads, setLoadedPayloads] = useState<Record<number, string>>({});
  const [loadingId, setLoadingId] = useState<number | null>(null);

  const listParentRef = useRef<HTMLDivElement>(null);
  const pausedByScrollRef = useRef(false);
  const prevLastSeqRef = useRef<number | null>(null);

  const flowId = events[0]?.flow_id ?? null;
  const prevFlowIdRef = useRef<string | null>(flowId);
  useEffect(() => {
    if (prevFlowIdRef.current === flowId) return;
    prevFlowIdRef.current = flowId;
    setLoadedPayloads({});
    setLoadingId(null);
    setAutoFollow(true);
    pausedByScrollRef.current = false;
    prevLastSeqRef.current = null;
  }, [flowId]);

  const putLoadedPayload = useCallback((eventId: number, text: string) => {
    setLoadedPayloads((prev) => {
      const next: Record<number, string> = {};
      for (const [k, v] of Object.entries(prev)) {
        if (Number(k) !== eventId) next[Number(k)] = v;
      }
      next[eventId] = text;

      const keys = Object.keys(next).map(Number);
      let totalChars = 0;
      for (const k of keys) totalChars += next[k].length;
      let idx = 0;
      while (
        keys.length - idx > 1 &&
        (keys.length - idx > MAX_LOADED_CACHE_ENTRIES || totalChars > MAX_LOADED_CACHE_CHARS)
      ) {
        const oldest = keys[idx++];
        totalChars -= next[oldest].length;
        delete next[oldest];
      }
      return next;
    });
  }, []);

  const allSseEvents = useMemo(() => events.filter((e) => e.kind === "sse"), [events]);

  const sseEvents = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return allSseEvents;
    return allSseEvents.filter((e) => {
      const text = e.id != null && loadedPayloads[e.id] != null ? loadedPayloads[e.id] : e.payload_text;
      return (
        text.toLowerCase().includes(q) ||
        (e.sse_event ?? "").toLowerCase().includes(q) ||
        (e.sse_id ?? "").toLowerCase().includes(q)
      );
    });
  }, [allSseEvents, filter, loadedPayloads]);

  const isFiltered = filter.trim().length > 0;

  const rowVirtualizer = useVirtualizer({
    count: sseEvents.length,
    getScrollElement: () => listParentRef.current,
    estimateSize: () => SSE_ESTIMATED_CARD_HEIGHT,
    overscan: 8,
    gap: SSE_CARD_GAP,
    getItemKey: (index) => {
      const evt = sseEvents[index];
      if (!evt) return index;
      return evt.id ?? `${evt.flow_id}:${evt.seq}`;
    },
    initialRect: { width: 640, height: 480 },
  });

  const prevMeasureKeyRef = useRef<{
    flowId: string | null;
    pretty: boolean;
    loadedPayloads: Record<number, string>;
  }>({
    flowId,
    pretty,
    loadedPayloads,
  });

  useLayoutEffect(() => {
    const prev = prevMeasureKeyRef.current;
    const flowChanged = prev.flowId !== flowId;
    const prettyChanged = prev.pretty !== pretty;
    const payloadsChanged = prev.loadedPayloads !== loadedPayloads;
    if (!flowChanged && !prettyChanged && !payloadsChanged) {
      return;
    }
    prevMeasureKeyRef.current = { flowId, pretty, loadedPayloads };
    if (flowChanged || prettyChanged) {
      rowVirtualizer.measure();
      // Trigger measurement cache recomputation to estimated heights via public getTotalSize()
      // before re-measuring mounted nodes, otherwise virtual-core's resizeItem compares against
      // stale item.size and skips rows whose height did not change.
      rowVirtualizer.getTotalSize();
    }
    const container = listParentRef.current;
    if (container) {
      for (const node of container.querySelectorAll<HTMLElement>("[data-sse-row]")) {
        rowVirtualizer.measureElement(node);
      }
    }
  }, [flowId, pretty, loadedPayloads, rowVirtualizer]);

  const lastFilteredSeq = sseEvents.length > 0 ? sseEvents[sseEvents.length - 1].seq : null;

  useLayoutEffect(() => {
    if (!autoFollow || sseEvents.length === 0) {
      prevLastSeqRef.current = lastFilteredSeq;
      return;
    }
    if (prevLastSeqRef.current !== lastFilteredSeq) {
      prevLastSeqRef.current = lastFilteredSeq;
      rowVirtualizer.scrollToIndex(sseEvents.length - 1, { align: "end" });
    }
  }, [autoFollow, lastFilteredSeq, sseEvents.length, rowVirtualizer]);

  const handleScroll = useCallback(() => {
    const el = listParentRef.current;
    if (!el) return;
    if (el.scrollHeight <= el.clientHeight) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    if (autoFollow && distance > AUTO_FOLLOW_PAUSE_THRESHOLD) {
      pausedByScrollRef.current = true;
      setAutoFollow(false);
    } else if (!autoFollow && pausedByScrollRef.current && distance <= AUTO_FOLLOW_RESUME_THRESHOLD) {
      pausedByScrollRef.current = false;
      setAutoFollow(true);
    }
  }, [autoFollow]);

  const toggleAutoFollow = useCallback(() => {
    setAutoFollow((prev) => {
      const next = !prev;
      pausedByScrollRef.current = false;
      if (next && sseEvents.length > 0) {
        rowVirtualizer.scrollToIndex(sseEvents.length - 1, { align: "end" });
      }
      return next;
    });
  }, [sseEvents.length, rowVirtualizer]);

  const handleLoadFull = async (evt: FlowEvent) => {
    const eventId = evt.id;
    if (!api || eventId == null || loadingId === eventId) return;
    setLoadingId(eventId);
    try {
      const content = await fetchCompleteEventText(api, evt, MAX_FULL_EVENT_TEXT_BYTES);
      putLoadedPayload(eventId, content);
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : t("sse.loadFullFailed"));
    } finally {
      setLoadingId((cur) => (cur === eventId ? null : cur));
    }
  };

  const copyCombined = async () => {
    let estimatedTotalBytes = 0;
    for (const evt of sseEvents) {
      estimatedTotalBytes += Math.max(evt.size_bytes, evt.payload_text.length);
      if (estimatedTotalBytes > MAX_COPY_ALL_BYTES) {
        showToast("error", t("sse.copyTooLargeError", { limit: formatBytes(MAX_COPY_ALL_BYTES) }));
        return;
      }
    }

    if (sseEvents.some((e) => e.is_truncated)) {
      showToast("error", t("sse.copyIncompleteError"));
      return;
    }

    const incomplete = sseEvents.filter(
      (e) => isEventPayloadIncomplete(e) && !(e.id != null && loadedPayloads[e.id] !== undefined),
    );
    if (incomplete.some((e) => e.id == null || !api)) {
      showToast("error", t("sse.copyIncompleteError"));
      return;
    }

    const fetched = new Map<number, string>();
    let accumulatedBytes = 0;
    for (const evt of sseEvents) {
      if (evt.id != null && loadedPayloads[evt.id] !== undefined) {
        accumulatedBytes += loadedPayloads[evt.id].length;
      } else if (!isEventPayloadIncomplete(evt)) {
        accumulatedBytes += evt.payload_text.length;
      }
    }

    if (api && incomplete.length > 0) {
      for (let i = 0; i < incomplete.length; i += COPY_FETCH_CONCURRENCY) {
        const batch = incomplete.slice(i, i + COPY_FETCH_CONCURRENCY);
        try {
          const results = await Promise.all(
            batch.map(async (e) => {
              const content = await fetchCompleteEventText(api, e, MAX_FULL_EVENT_TEXT_BYTES);
              return [e.id!, content] as const;
            }),
          );
          for (const [id, content] of results) {
            accumulatedBytes += content.length;
            if (accumulatedBytes > MAX_COPY_ALL_BYTES) {
              showToast(
                "error",
                t("sse.copyTooLargeError", { limit: formatBytes(MAX_COPY_ALL_BYTES) }),
              );
              return;
            }
            fetched.set(id, content);
          }
        } catch (err) {
          if (err instanceof PayloadBudgetError) {
            showToast(
              "error",
              t("sse.copyTooLargeError", { limit: formatBytes(MAX_COPY_ALL_BYTES) }),
            );
          } else {
            showToast("error", t("sse.copyIncompleteError"));
          }
          return;
        }
      }
    }

    const joined = sseEvents
      .map((e) => {
        if (e.id != null) {
          if (loadedPayloads[e.id] !== undefined) return loadedPayloads[e.id];
          const fetchedVal = fetched.get(e.id);
          if (fetchedVal !== undefined) return fetchedVal;
        }
        return e.payload_text;
      })
      .join("\n");
    try {
      await navigator.clipboard.writeText(joined);
      setCopiedAll(true);
      window.setTimeout(() => setCopiedAll(false), 1500);
    } catch {
      // Ignore clipboard rejection
    }
  };

  return (
    <div className="flex h-full flex-col overflow-hidden bg-canvas">
      <div className="flex min-h-[34px] shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-subtle/60 px-3 py-1 text-[11px]">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="flex shrink-0 items-center gap-1.5 font-medium text-violet">
            <Radio className={`h-3.5 w-3.5 ${isStreaming ? "animate-pulse" : ""}`} aria-hidden="true" />
            {isStreaming ? t("sse.streaming") : t("sse.title")}
          </span>
          <span className="shrink-0 font-mono-code text-fg-muted">
            {isFiltered
              ? t("sse.eventsCountFiltered", { filtered: sseEvents.length, total: allSseEvents.length })
              : t("sse.eventsCount", { count: allSseEvents.length })}
          </span>
          <Input
            type="search"
            technical
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={t("sse.filterPlaceholder")}
            aria-label={t("sse.filterPlaceholder")}
            className="h-6 w-44 font-sans text-[11px]"
          />
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <Button
            variant="ghost"
            size="xs"
            pressed={pretty}
            onClick={() => setPretty(!pretty)}
          >
            {t("sse.formatJson")}
          </Button>
          <Button
            variant="ghost"
            size="xs"
            pressed={autoFollow}
            onClick={toggleAutoFollow}
            title={t("sse.autoFollowTip")}
          >
            <ArrowDownToLine className="h-3 w-3" aria-hidden="true" />
            <span>{t("sse.autoFollow")}</span>
          </Button>
          <Button
            variant="subtle"
            size="xs"
            onClick={() => void copyCombined()}
            disabled={sseEvents.length === 0}
          >
            {copiedAll ? (
              <Check className="h-3 w-3 text-success" aria-hidden="true" />
            ) : (
              <Copy className="h-3 w-3" aria-hidden="true" />
            )}
            <span>{t("sse.copyAllData")}</span>
          </Button>
        </div>
      </div>

      {sseEvents.length === 0 ? (
        <div className="flex flex-1 items-center justify-center px-4 text-center text-xs text-fg-muted">
          {allSseEvents.length > 0 && isFiltered
            ? t("sse.noMatches")
            : isStreaming
              ? t("sse.waiting")
              : t("sse.empty")}
        </div>
      ) : (
        <div
          ref={listParentRef}
          onScroll={handleScroll}
          data-testid="sse-event-list"
          className="relative flex-1 overflow-auto p-3 [overflow-anchor:none]"
        >
          <div
            style={{
              height: `${rowVirtualizer.getTotalSize()}px`,
              width: "100%",
              position: "relative",
            }}
          >
            {rowVirtualizer.getVirtualItems().map((vRow) => {
              const evt = sseEvents[vRow.index];
              if (!evt) return null;
              const loadedText = evt.id != null ? loadedPayloads[evt.id] : undefined;
              const rawText = loadedText ?? evt.payload_text;
              const canLoadFull = Boolean(
                api && evt.id != null && loadedText === undefined && !evt.is_truncated && isEventPayloadIncomplete(evt),
              );
              return (
                <div
                  key={vRow.key}
                  ref={rowVirtualizer.measureElement}
                  data-index={vRow.index}
                  data-sse-row={evt.seq}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    transform: `translateY(${vRow.start}px)`,
                  }}
                >
                  <div className="overflow-hidden rounded-[10px] border border-border bg-surface">
                    <div className="flex items-center justify-between border-b border-border-subtle bg-surface-subtle/60 px-3 py-1.5 text-[10px] font-mono-code text-fg-muted">
                      <div className="flex items-center gap-2">
                        <span>#{evt.seq}</span>
                        <Badge tone="violet">{evt.sse_event || "message"}</Badge>
                        {evt.sse_id && <span className="text-fg-secondary">id: {evt.sse_id}</span>}
                        {evt.is_truncated && (
                          <Badge tone="warning">{t("sse.truncated")}</Badge>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        {canLoadFull && evt.id != null && (
                          <Button
                            variant="secondary"
                            size="xs"
                            loading={loadingId === evt.id}
                            onClick={() => void handleLoadFull(evt)}
                            className="min-h-0 px-2 py-0.5 text-[10px]"
                          >
                            {loadingId !== evt.id && (
                              <Download className="h-2.5 w-2.5" aria-hidden="true" />
                            )}
                            <span>{t("sse.loadFull")}</span>
                          </Button>
                        )}
                        <span>{formatBytes(evt.size_bytes)}</span>
                        <span>{formatClockTime(evt.timestamp_ms)}</span>
                      </div>
                    </div>
                    <pre className="overflow-x-auto whitespace-pre-wrap break-words p-2.5 font-mono-code text-[11px] leading-relaxed text-fg select-text">
                      {pretty ? tryPrettyJson(rawText) : rawText}
                    </pre>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
