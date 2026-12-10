import { Check, Copy, Download, Radio } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Input } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import type { FlowEvent } from "@/types/flow";
import { prettyFormatJsonLossless } from "@/utils/diff";
import { formatBytes, formatClockTime } from "@/utils/format";

interface SseStreamTabProps {
  events: FlowEvent[];
  isStreaming: boolean;
}

function tryPrettyJson(text: string): string {
  const t = text.trim();
  if (!t.startsWith("{") && !t.startsWith("[")) return text;
  return prettyFormatJsonLossless(t) ?? text;
}

export function SseStreamTab({ events, isStreaming }: SseStreamTabProps) {
  const { t } = useT();
  const api = useAppStore((s) => s.api);
  const [filter, setFilter] = useState("");
  const [pretty, setPretty] = useState(true);
  const [copiedAll, setCopiedAll] = useState(false);
  const [loadedPayloads, setLoadedPayloads] = useState<Record<number, string>>({});
  const [loadingId, setLoadingId] = useState<number | null>(null);

  const flowId = events[0]?.flow_id ?? null;
  useEffect(() => {
    setLoadedPayloads({});
    setLoadingId(null);
  }, [flowId]);

  const sseEvents = useMemo(() => {
    const onlySse = events.filter((e) => e.kind === "sse");
    const q = filter.trim().toLowerCase();
    if (!q) return onlySse;
    return onlySse.filter((e) => {
      const text = e.id != null && loadedPayloads[e.id] != null ? loadedPayloads[e.id] : e.payload_text;
      return (
        text.toLowerCase().includes(q) ||
        (e.sse_event ?? "").toLowerCase().includes(q) ||
        (e.sse_id ?? "").toLowerCase().includes(q)
      );
    });
  }, [events, filter, loadedPayloads]);

  const handleLoadFull = async (eventId: number) => {
    if (!api || loadingId === eventId) return;
    setLoadingId(eventId);
    try {
      const res = await api.getEventPayload(eventId, { offset: 0, limit: 2 * 1024 * 1024 });
      setLoadedPayloads((prev) => ({ ...prev, [eventId]: res.content }));
    } catch {
      // Keep preview text
    } finally {
      setLoadingId((cur) => (cur === eventId ? null : cur));
    }
  };

  const copyCombined = async () => {
    const missing = sseEvents.filter(
      (e) => e.id != null && (e.is_preview || e.is_blob) && loadedPayloads[e.id] === undefined,
    );
    const merged: Record<number, string> = { ...loadedPayloads };
    if (api && missing.length > 0) {
      const results = await Promise.all(
        missing.map(async (e) => {
          try {
            const res = await api.getEventPayload(e.id!, { offset: 0, limit: 2 * 1024 * 1024 });
            return [e.id!, res.content] as const;
          } catch {
            return null;
          }
        }),
      );
      for (const pair of results) {
        if (pair) merged[pair[0]] = pair[1];
      }
      setLoadedPayloads(merged);
    }
    const joined = sseEvents
      .map((e) => (e.id != null && merged[e.id] != null ? merged[e.id] : e.payload_text))
      .join("\n");
    try {
      await navigator.clipboard.writeText(joined);
      setCopiedAll(true);
      window.setTimeout(() => setCopiedAll(false), 1500);
    } catch {
      // Ignore
    }
  };

  return (
    <div className="flex h-full flex-col overflow-hidden bg-canvas">
      <div className="flex h-8 shrink-0 items-center justify-between border-b border-border bg-surface-subtle/60 px-3 text-[11px]">
        <div className="flex items-center gap-2">
          <span className="flex items-center gap-1.5 text-violet font-medium">
            <Radio className={`h-3.5 w-3.5 ${isStreaming ? "animate-pulse" : ""}`} aria-hidden="true" />
            {isStreaming ? t("sse.streaming") : t("sse.title")}
          </span>
          <span className="font-mono-code text-fg-muted">
            {t("sse.eventsCount", { count: sseEvents.length })}
          </span>
          <Input
            type="search"
            technical
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={t("sse.filterPlaceholder")}
            className="h-6 w-44 font-sans text-[11px]"
          />
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="ghost"
            size="xs"
            pressed={pretty}
            onClick={() => setPretty(!pretty)}
          >
            {t("sse.formatJson")}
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

      <div className="flex-1 overflow-auto p-3 space-y-2">
        {sseEvents.length === 0 ? (
          <div className="flex h-full items-center justify-center text-xs text-fg-muted">
            {isStreaming ? t("sse.waiting") : t("sse.empty")}
          </div>
        ) : (
          sseEvents.map((evt) => {
            const loadedText = evt.id != null ? loadedPayloads[evt.id] : undefined;
            const rawText = loadedText ?? evt.payload_text;
            const canLoadFull = Boolean(
              api && evt.id != null && loadedText === undefined && (evt.is_preview || evt.is_blob),
            );
            return (
              <div
                key={evt.seq}
                className="rounded-[10px] border border-border bg-surface overflow-hidden"
              >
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
                        onClick={() => void handleLoadFull(evt.id!)}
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
            );
          })
        )}
      </div>
    </div>
  );
}
