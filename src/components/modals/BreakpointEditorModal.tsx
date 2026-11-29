import {
  AlertTriangle,
  FastForward,
  Loader2,
  OctagonPause,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  Wand2,
  XOctagon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { CodeEditorView, type CodeLanguage } from "@/components/inspector/CodeEditorView";
import { Badge, Button, ModalDialog } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { BreakpointModifications, PausedBreakpointDetail } from "@/types/ipc";
import { prettyFormatJsonLossless } from "@/utils/diff";

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

function guessLang(ct: string | null, body: string): CodeLanguage {
  const low = (ct ?? "").toLowerCase();
  if (low.includes("json")) return "json";
  if (low.includes("html")) return "html";
  if (low.includes("xml")) return "xml";
  if (low.includes("javascript")) return "javascript";
  if (low.includes("css")) return "css";
  const t = body.trimStart();
  if (t.startsWith("{") || t.startsWith("[")) return "json";
  return "plain";
}

export function BreakpointEditorModal() {
  const { t } = useT();
  const activeFlowId = useLayoutStore((s) => s.activePausedFlowId);
  const setActivePausedFlowId = useLayoutStore((s) => s.setActivePausedFlowId);

  const api = useAppStore((s) => s.api);
  const pausedList = useAppStore((s) => s.pausedBreakpoints);
  const resolvePausedBreakpoint = useAppStore((s) => s.resolvePausedBreakpoint);
  const showToast = useAppStore((s) => s.showToast);

  const [detail, setDetail] = useState<PausedBreakpointDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [tab, setTab] = useState<"body" | "headers">("body");

  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState("");
  const [statusCode, setStatusCode] = useState(200);
  const [reason, setReason] = useState("OK");
  const [headers, setHeaders] = useState<[string, string][]>([]);
  const [bodyText, setBodyText] = useState("");
  const [bodyDirty, setBodyDirty] = useState(false);

  const activeSummary = activeFlowId
    ? pausedList.find((p) => p.flow_id === activeFlowId) ?? null
    : null;
  const activePauseKey = activeSummary?.pause_id ?? activeSummary?.phase ?? "";

  useEffect(() => {
    if (!activeFlowId || !api) {
      setDetail(null);
      setLoadError(null);
      setBodyDirty(false);
      return;
    }
    let cancelled = false;
    setDetail(null);
    setLoadError(null);
    setBodyDirty(false);
    setLoading(true);
    api
      .getPausedBreakpoint(activeFlowId)
      .then((res) => {
        if (cancelled) return;
        setDetail(res);
        setMethod(res.method);
        setUrl(res.url);
        setStatusCode(res.status_code ?? 200);
        setReason(res.reason ?? "");
        setHeaders(res.headers.map(([k, v]) => [k, v]));
        setBodyText(res.body_text);
        setBodyDirty(false);
        setTab(res.body_text || res.body_is_binary ? "body" : "headers");
        setLoading(false);
      })
      .catch(async (err) => {
        if (cancelled) return;
        const msg = err instanceof Error ? err.message : t("bpEditor.loadFailed");
        const isNotFound = msg.includes("Engine API 404");
        if (isNotFound) {
          try {
            const refreshed = await api.getBreakpoints();
            if (cancelled) return;
            useAppStore.setState({ pausedBreakpoints: refreshed.paused });
            setLoading(false);
            setActivePausedFlowId(refreshed.paused[0]?.flow_id ?? null);
            return;
          } catch (refreshErr) {
            if (cancelled) return;
            setLoading(false);
            setLoadError(
              refreshErr instanceof Error ? refreshErr.message : msg,
            );
            return;
          }
        }
        // Network or 5xx error: stop auto-switching to avoid infinite request loops
        setLoading(false);
        setLoadError(msg);
      });
    return () => {
      cancelled = true;
    };
  }, [activeFlowId, activePauseKey, reloadNonce, api, setActivePausedFlowId]);

  // If the active paused flow was resumed externally (even when other flows remain queued), advance or close
  useEffect(() => {
    if (!activeFlowId || loading || submitting || loadError !== null) return;
    const stillPaused = pausedList.some((p) => p.flow_id === activeFlowId);
    if (!stillPaused) {
      setActivePausedFlowId(pausedList[0]?.flow_id ?? null);
    }
  }, [activeFlowId, pausedList, loading, submitting, loadError, setActivePausedFlowId]);

  const open = activeFlowId !== null;

  const advanceToNext = (resolvedPauseId?: string) => {
    const remaining = useAppStore.getState().pausedBreakpoints.filter((p) =>
      resolvedPauseId && p.pause_id ? p.pause_id !== resolvedPauseId : p.flow_id !== activeFlowId,
    );
    setActivePausedFlowId(remaining[0]?.flow_id ?? null);
  };

  const handleExecuteWithEdits = async () => {
    if (!detail || submitting) return;
    setSubmitting(true);
    try {
      const cleanHeaders = headers.filter(([k]) => k.trim() !== "");
      const canEditBody = !detail.body_is_binary && !detail.body_is_truncated;
      const mods: BreakpointModifications =
        detail.phase === "request"
          ? {
              method,
              url,
              headers: cleanHeaders,
              ...(bodyDirty && canEditBody ? { body_text: bodyText } : {}),
            }
          : {
              status_code: statusCode,
              reason,
              headers: cleanHeaders,
              ...(bodyDirty && canEditBody ? { body_text: bodyText } : {}),
            };
      const ok = await resolvePausedBreakpoint(detail.flow_id, "resume", mods, detail.pause_id);
      if (ok) advanceToNext(detail.pause_id);
    } finally {
      setSubmitting(false);
    }
  };

  const handleResumeUnmodified = async () => {
    if (!detail || submitting) return;
    setSubmitting(true);
    try {
      const ok = await resolvePausedBreakpoint(detail.flow_id, "resume", null, detail.pause_id);
      if (ok) advanceToNext(detail.pause_id);
    } finally {
      setSubmitting(false);
    }
  };

  const handleAbort = async () => {
    if (!detail || submitting) return;
    setSubmitting(true);
    try {
      const ok = await resolvePausedBreakpoint(detail.flow_id, "abort", null, detail.pause_id);
      if (ok) advanceToNext(detail.pause_id);
    } finally {
      setSubmitting(false);
    }
  };

  const formatJson = () => {
    const formatted = prettyFormatJsonLossless(bodyText);
    if (formatted !== null) {
      setBodyText(formatted);
      setBodyDirty(true);
    } else {
      showToast("warn", t("bpEditor.invalidJsonToast"));
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setActivePausedFlowId(null)}
      size="xl"
      title={detail?.phase === "response" ? t("bpEditor.responseTitle") : t("modal.breakpointEditorTitle")}
      icon={<OctagonPause className="h-4 w-4 text-warning animate-pulse" aria-hidden="true" />}
      headerExtra={
        detail ? (
          <Badge tone="warning">
            #{detail.seq_id} · {detail.rule_name}
          </Badge>
        ) : undefined
      }
      bodyClassName="p-0 flex flex-col h-[72vh]"
      footer={
        <>
          <Button
            variant="danger"
            size="sm"
            disabled={submitting || !detail}
            onClick={() => void handleAbort()}
          >
            <XOctagon className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("bpEditor.abortBtn")}</span>
          </Button>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              disabled={submitting || !detail}
              onClick={() => void handleResumeUnmodified()}
            >
              <FastForward className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("bpEditor.resumeUnmodified")}</span>
            </Button>
            <Button
              variant="primary"
              size="sm"
              loading={submitting}
              disabled={!detail}
              onClick={() => void handleExecuteWithEdits()}
            >
              {!submitting && <Play className="h-3.5 w-3.5" aria-hidden="true" />}
              <span>{t("bpEditor.executeResume")}</span>
            </Button>
          </div>
        </>
      }
    >
      <div className="flex flex-1 min-h-0 flex-col overflow-hidden">

        {/* Queue switcher when multiple flows are paused */}
        {pausedList.length > 1 && (
          <div className="flex shrink-0 items-center gap-1.5 overflow-x-auto border-b border-border bg-surface-subtle px-4 py-2 text-[11px]">
            <span className="shrink-0 font-medium text-fg-muted">
              {t("bpEditor.queueLabel", { count: pausedList.length })}
            </span>
            {pausedList.map((item) => (
              <button
                key={item.pause_id ?? item.flow_id}
                type="button"
                onClick={() => setActivePausedFlowId(item.flow_id)}
                className={`flex shrink-0 cursor-pointer items-center gap-1.5 rounded-[6px] border px-2 py-0.5 font-mono-code transition-colors ${
                  item.flow_id === activeFlowId
                    ? "border-warning/35 bg-warning-soft text-warning font-medium"
                    : "border-field-border bg-field text-fg-muted hover:text-fg"
                }`}
              >
                <span className="text-[10px] uppercase">
                  {item.phase === "request" ? t("bp.phaseReqShort") : t("bp.phaseResShort")}
                </span>
                <span>{item.method}</span>
                <span className="max-w-36 truncate">{item.path}</span>
              </button>
            ))}
          </div>
        )}

        {loading ? (
          <div className="flex flex-1 items-center justify-center gap-2 text-xs text-fg-muted">
            <Loader2 className="h-4 w-4 animate-spin text-warning" />
            <span>{t("bpEditor.loadingFlow")}</span>
          </div>
        ) : loadError || !detail ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center text-xs">
            <AlertTriangle className="h-6 w-6 text-danger" />
            <div className="space-y-1">
              <p className="font-medium text-danger">{t("bpEditor.loadFailed")}</p>
              <p className="max-w-md font-mono-code text-[11px] text-fg-muted">
                {loadError ?? t("bpEditor.unavailableFallback")}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setReloadNonce((n) => n + 1)}
              className="flex cursor-pointer items-center gap-1.5 rounded-[6px] border border-field-border bg-field px-3 py-1.5 font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t("bpEditor.retry")}</span>
            </button>
          </div>
        ) : (
          <div className="flex flex-1 flex-col min-h-0 overflow-hidden">
            {/* Top request/response line editor */}
            <div className="flex shrink-0 items-center gap-2 border-b border-border bg-surface-subtle px-4 py-2.5 text-xs">
              {detail.phase === "request" ? (
                <>
                  <select
                    value={method}
                    onChange={(e) => setMethod(e.target.value)}
                    className="h-8 rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-xs font-medium text-cyan focus:border-accent focus:outline-none"
                  >
                    {METHODS.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    className="h-8 flex-1 rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-xs text-fg focus:border-accent focus:outline-none"
                  />
                </>
              ) : (
                <>
                  <span className="font-mono-code text-[11px] text-fg-muted truncate">
                    {detail.method} {detail.url}
                  </span>
                  <div className="ml-auto flex shrink-0 items-center gap-2">
                    <label className="text-[11px] text-fg-muted">{t("bpEditor.statusLabel")}</label>
                    <input
                      type="number"
                      min={100}
                      max={599}
                      value={statusCode}
                      onChange={(e) => setStatusCode(Number(e.target.value) || 200)}
                      className="h-7 w-20 rounded-[6px] border border-field-border bg-field px-2 font-mono-code text-xs font-medium text-success focus:border-accent focus:outline-none"
                    />
                    <input
                      type="text"
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                      placeholder="OK"
                      className="h-7 w-28 rounded-[6px] border border-field-border bg-field px-2 font-mono-code text-xs text-fg focus:border-accent focus:outline-none"
                    />
                  </div>
                </>
              )}
            </div>

            {/* Sub-tabs */}
            <div className="flex h-9 shrink-0 items-center justify-between border-b border-border px-4 text-xs">
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setTab("body")}
                  className={`cursor-pointer rounded-[6px] px-2.5 py-1 font-medium transition-colors ${
                    tab === "body"
                      ? "bg-accent-soft text-fg"
                      : "text-fg-muted hover:bg-surface-hover hover:text-fg"
                  }`}
                >
                  {t("bpEditor.tabBody")}
                </button>
                <button
                  type="button"
                  onClick={() => setTab("headers")}
                  className={`cursor-pointer rounded-[6px] px-2.5 py-1 font-medium transition-colors ${
                    tab === "headers"
                      ? "bg-accent-soft text-fg"
                      : "text-fg-muted hover:bg-surface-hover hover:text-fg"
                  }`}
                >
                  {t("bpEditor.tabHeaders", { count: headers.length })}
                </button>
              </div>
              {tab === "body" && !detail.body_is_binary && !detail.body_is_truncated && (
                <button
                  type="button"
                  onClick={formatJson}
                  className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2 py-0.5 text-[11px] font-medium text-fg-secondary hover:bg-surface-hover hover:text-fg"
                >
                  <Wand2 className="h-3 w-3 text-cyan" />
                  <span>{t("sse.formatJson")}</span>
                </button>
              )}
            </div>

            {/* Content */}
            <div className="flex-1 min-h-0 overflow-hidden bg-canvas">
              {tab === "body" ? (
                detail.body_is_binary ? (
                  <div className="flex h-full flex-col items-center justify-center gap-2 p-6 text-xs text-fg-muted">
                    <p className="font-medium text-fg">{t("bpEditor.binaryTitle")}</p>
                    <p className="text-[11px] text-fg-muted">
                      {t("bpEditor.binaryDesc")}
                    </p>
                  </div>
                ) : detail.body_is_truncated ? (
                  <div className="flex h-full flex-col overflow-hidden">
                    <div className="flex shrink-0 items-center gap-2 border-b border-warning/30 bg-warning-soft px-3.5 py-1.5 text-[11px] text-warning">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-warning" />
                      <span>
                        {t("bpEditor.truncatedBanner")}
                      </span>
                    </div>
                    <div className="flex-1 min-h-0 overflow-hidden">
                      <CodeEditorView
                        value={bodyText}
                        language={guessLang(detail.content_type, bodyText)}
                        readOnly={true}
                      />
                    </div>
                  </div>
                ) : (
                  <CodeEditorView
                    value={bodyText}
                    language={guessLang(detail.content_type, bodyText)}
                    readOnly={false}
                    onChange={(next) => {
                      setBodyText(next);
                      setBodyDirty(true);
                    }}
                  />
                )
              ) : (
                <div className="h-full overflow-y-auto p-4 space-y-2 text-xs">
                  {headers.map(([k, v], idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <input
                        type="text"
                        value={k}
                        onChange={(e) =>
                          setHeaders((prev) =>
                            prev.map((pair, i) => (i === idx ? [e.target.value, pair[1]] : pair)),
                          )
                        }
                        placeholder={t("bpEditor.headerNamePlaceholder")}
                        className="h-7 w-56 rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-[11px] text-cyan focus:border-accent focus:outline-none"
                      />
                      <input
                        type="text"
                        value={v}
                        onChange={(e) =>
                          setHeaders((prev) =>
                            prev.map((pair, i) => (i === idx ? [pair[0], e.target.value] : pair)),
                          )
                        }
                        placeholder={t("bpEditor.headerValuePlaceholder")}
                        className="h-7 flex-1 rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-[11px] text-fg focus:border-accent focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setHeaders((prev) => prev.filter((_, i) => i !== idx))}
                        className="rounded-[6px] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                  <button
                    type="button"
                    onClick={() => setHeaders((prev) => [...prev, ["", ""]])}
                    className="mt-2 flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2.5 py-1 text-[11px] font-medium text-fg-secondary hover:bg-surface-hover hover:text-fg"
                  >
                    <Plus className="h-3 w-3" />
                    <span>{t("bpEditor.addHeader")}</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </ModalDialog>
  );
}
