import { ArrowDownLeft, ArrowUpRight, Copy, Download, Loader2, Send, Wifi } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Button, Select } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import type { FlowEvent } from "@/types/flow";
import { formatBytes, formatClockTime } from "@/utils/format";

interface WsMessagesTabProps {
  flowId?: string;
  events: FlowEvent[];
  isStreaming: boolean;
}

interface LoadedEventPayload {
  content: string;
  hasMore: boolean;
  totalBytes: number;
}

export function WsMessagesTab({ flowId: explicitFlowId, events, isStreaming }: WsMessagesTabProps) {
  const { t } = useT();
  const api = useAppStore((s) => s.api);
  const showToast = useAppStore((s) => s.showToast);
  const [dirFilter, setDirFilter] = useState<"all" | "out" | "in">("all");
  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);
  const [loadedPayloads, setLoadedPayloads] = useState<Record<number, LoadedEventPayload>>({});
  const [loadingEventId, setLoadingEventId] = useState<number | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Active WS Frame Injection composer state
  const [sendDir, setSendDir] = useState<"to_server" | "to_client">("to_server");
  const [sendOpcode, setSendOpcode] = useState<"text" | "binary">("text");
  const [sendText, setSendText] = useState("");
  const [sending, setSending] = useState(false);

  const flowId = explicitFlowId ?? events[0]?.flow_id ?? null;
  useEffect(() => {
    setSelectedSeq(null);
    setLoadedPayloads({});
    setLoadingEventId(null);
    setLoadError(null);
    setSendText("");
  }, [flowId]);

  const handleSendFrame = async () => {
    if (!api || !flowId || !isStreaming || sending) return;
    setSending(true);
    try {
      await api.sendWsMessage(flowId, {
        direction: sendDir,
        opcode: sendOpcode,
        ...(sendOpcode === "binary" ? { base64: sendText } : { text: sendText }),
      });
      setSendText("");
      showToast(
        "success",
        t("ws.injectedToast", {
          opcode: sendOpcode === "binary" ? t("ws.opcodeBinary") : t("ws.opcodeText"),
          dir: sendDir === "to_server" ? t("ws.dirToServer") : t("ws.dirToClient"),
        }),
      );
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : t("ws.sendFailed"));
    } finally {
      setSending(false);
    }
  };

  const wsEvents = useMemo(() => {
    const onlyWs = events.filter((e) => e.kind === "ws");
    if (dirFilter === "all") return onlyWs;
    return onlyWs.filter((e) => e.direction === dirFilter);
  }, [events, dirFilter]);

  const activeEvent = wsEvents.find((e) => e.seq === selectedSeq) ?? wsEvents[wsEvents.length - 1] ?? null;
  const activeLoaded = activeEvent?.id != null ? loadedPayloads[activeEvent.id] : undefined;
  const canLoadFull = Boolean(
    api &&
      activeEvent?.id != null &&
      !activeLoaded &&
      (activeEvent.is_preview || activeEvent.is_blob),
  );

  const handleLoadFull = async (eventId: number) => {
    if (!api || loadingEventId === eventId) return;
    setLoadingEventId(eventId);
    setLoadError(null);
    try {
      const res = await api.getEventPayload(eventId, { offset: 0, limit: 2 * 1024 * 1024 });
      setLoadedPayloads((prev) => ({
        ...prev,
        [eventId]: {
          content: res.content,
          hasMore: res.has_more,
          totalBytes: res.total_bytes,
        },
      }));
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : t("ws.loadFullFailed"));
    } finally {
      setLoadingEventId((cur) => (cur === eventId ? null : cur));
    }
  };

  return (
    <div className="flex h-full flex-col overflow-hidden bg-canvas">
      <div className="flex h-8 shrink-0 items-center justify-between border-b border-border bg-surface-subtle/60 px-3 text-[11px]">
        <div className="flex items-center gap-2">
          <span className="flex items-center gap-1.5 text-cyan font-medium">
            <Wifi className={`h-3.5 w-3.5 ${isStreaming ? "animate-pulse" : ""}`} aria-hidden="true" />
            {t("ws.title")}
          </span>
          <span className="font-mono-code text-fg-muted">
            {t("ws.framesCount", { count: wsEvents.length })}
          </span>
        </div>
        <div className="flex items-center gap-1">
          {(["all", "out", "in"] as const).map((d) => (
            <button
              key={d}
              type="button"
              aria-pressed={dirFilter === d}
              onClick={() => setDirFilter(d)}
              className="cursor-pointer rounded-[6px] px-2 py-0.5 text-fg-muted hover:bg-surface-hover aria-pressed:bg-accent-soft aria-pressed:text-fg aria-pressed:font-medium"
            >
              {d === "all"
                ? t("ws.filterAll")
                : d === "out"
                  ? t("ws.filterOut")
                  : t("ws.filterIn")}
            </button>
          ))}
        </div>
      </div>

      {wsEvents.length === 0 ? (
        <div className="flex flex-1 items-center justify-center text-xs text-fg-muted">
          {isStreaming ? t("ws.waiting") : t("ws.empty")}
        </div>
      ) : (
        <div className="flex flex-1 min-h-0 divide-x divide-border">
          <div className="w-1/2 overflow-auto">
            {wsEvents.map((evt) => {
              const isOut = evt.direction === "out";
              const selected = activeEvent?.seq === evt.seq;
              return (
                <div
                  key={evt.seq}
                  onClick={() => {
                    setSelectedSeq(evt.seq);
                    setLoadError(null);
                  }}
                  className={`flex cursor-pointer items-center gap-2 border-b border-border-subtle px-2.5 py-1.5 text-[11px] font-mono-code ${
                    selected
                      ? "bg-surface-active text-fg shadow-[inset_2px_0_0_var(--gp-accent)]"
                      : "text-fg-secondary hover:bg-surface-hover"
                  }`}
                >
                  {isOut ? (
                    <ArrowUpRight className="h-3.5 w-3.5 shrink-0 text-success" aria-hidden="true" />
                  ) : (
                    <ArrowDownLeft className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
                  )}
                  <span className="truncate flex-1">{evt.payload_text || "<empty>"}</span>
                  <span className="shrink-0 text-[10px] text-fg-muted">
                    {formatBytes(evt.size_bytes)}
                  </span>
                  <span className="shrink-0 text-[10px] text-fg-muted">
                    {formatClockTime(evt.timestamp_ms)}
                  </span>
                </div>
              );
            })}
          </div>

          <div className="flex w-1/2 flex-col overflow-hidden bg-surface">
            {activeEvent && (
              <>
                <div className="flex items-center justify-between gap-2 border-b border-border-subtle px-3 py-1.5 text-[10px] font-mono-code text-fg-muted">
                  <span className="truncate">
                    {t("ws.frameMeta", {
                      seq: activeEvent.seq,
                      dir: activeEvent.direction === "out" ? t("ws.dirToServer") : t("ws.dirToClient"),
                      opcode: activeEvent.ws_opcode ?? "text",
                    })}
                  </span>
                  <div className="flex shrink-0 items-center gap-2">
                    {activeEvent.is_truncated && (
                      <span className="rounded-[5px] bg-warning-soft px-1.5 py-0.5 text-warning">
                        {t("sse.truncated")}
                      </span>
                    )}
                    {canLoadFull && activeEvent.id != null && (
                      <button
                        type="button"
                        disabled={loadingEventId === activeEvent.id}
                        onClick={() => void handleLoadFull(activeEvent.id!)}
                        className="flex cursor-pointer items-center gap-1 rounded-[5px] border border-field-border bg-field px-1.5 py-0.5 text-fg hover:bg-surface-hover disabled:opacity-50"
                      >
                        {loadingEventId === activeEvent.id ? (
                          <Loader2 className="h-2.5 w-2.5 animate-spin" aria-hidden="true" />
                        ) : (
                          <Download className="h-2.5 w-2.5" aria-hidden="true" />
                        )}
                        <span>{t("sse.loadFull")}</span>
                      </button>
                    )}
                    <span>{formatBytes(activeEvent.size_bytes)}</span>
                  </div>
                </div>
                {loadError && (
                  <div className="border-b border-danger/30 bg-danger-soft px-3 py-1 text-[10px] text-danger">
                    {loadError}
                  </div>
                )}
                {activeLoaded?.hasMore && (
                  <div className="border-b border-warning/30 bg-warning-soft px-3 py-1 text-[10px] text-warning">
                    {t("ws.showingFirst2Mb", { total: formatBytes(activeLoaded.totalBytes) })}
                  </div>
                )}
                <pre className="flex-1 overflow-auto whitespace-pre-wrap break-words p-3 font-mono-code text-xs text-fg select-text">
                  {activeLoaded ? activeLoaded.content : activeEvent.payload_text}
                </pre>
              </>
            )}
          </div>
        </div>
      )}

      {/* Active WebSocket Frame Injection Composer */}
      {isStreaming && flowId && (
        <div className="shrink-0 border-t border-border bg-surface-subtle p-2 space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <div className="flex items-center gap-1.5">
              <Select
                value={sendDir}
                onChange={(e) => setSendDir(e.target.value as "to_server" | "to_client")}
                className="h-6.5 w-36 text-[11px]"
              >
                <option value="to_server">{t("ws.dirToServer")}</option>
                <option value="to_client">{t("ws.dirToClient")}</option>
              </Select>
              <Select
                value={sendOpcode}
                onChange={(e) => setSendOpcode(e.target.value as "text" | "binary")}
                className="h-6.5 w-32 text-[11px]"
              >
                <option value="text">{t("ws.opcodeText")}</option>
                <option value="binary">{t("ws.opcodeBinary")}</option>
              </Select>
              {activeEvent && !activeEvent.is_binary && (
                <Button
                  variant="ghost"
                  size="xs"
                  onClick={() => {
                    setSendOpcode("text");
                    setSendText(activeLoaded ? activeLoaded.content : activeEvent.payload_text);
                  }}
                >
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>{t("ws.cloneSelected")}</span>
                </Button>
              )}
            </div>
            <Button
              variant="primary"
              size="xs"
              loading={sending}
              disabled={!sendText}
              onClick={() => void handleSendFrame()}
            >
              <Send className="h-3 w-3" aria-hidden="true" />
              <span>{t("ws.sendFrame")}</span>
            </Button>
          </div>
          <textarea
            rows={2}
            value={sendText}
            onChange={(e) => setSendText(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && sendText) {
                e.preventDefault();
                void handleSendFrame();
              }
            }}
            placeholder={
              sendOpcode === "binary" ? t("ws.placeholderBinary") : t("ws.placeholderText")
            }
            spellCheck={false}
            className="w-full resize-none rounded-[6px] border border-field-border bg-field px-2.5 py-1.5 font-mono-code text-xs text-fg placeholder:text-fg-muted focus:border-accent focus:outline-none"
          />
        </div>
      )}
    </div>
  );
}
