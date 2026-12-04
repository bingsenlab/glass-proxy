import {
  ExternalLink,
  Loader2,
  Plus,
  RefreshCw,
  Send,
  Trash2,
  Wand2,
} from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { CodeEditorView, type CodeLanguage } from "@/components/inspector/CodeEditorView";
import { KeyValueTable } from "@/components/inspector/HeadersTab";
import { Badge, ModalDialog, TabPanel, Tabs } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { ComposeResponseResult } from "@/types/ipc";
import { prettyFormatJsonLossless } from "@/utils/diff";
import { formatBytes, formatDuration } from "@/utils/format";

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const COMPOSE_REQ_TAB_ORDER = ["headers", "body"] as const;
const COMPOSE_RES_TAB_ORDER = ["body", "headers"] as const;

const SKIP_LOAD_HEADERS = new Set([
  "host",
  "content-length",
  "content-encoding",
  "transfer-encoding",
  "proxy-authorization",
  ":authority",
  ":method",
  ":path",
  ":scheme",
]);

function detectLang(ct: string | null, content: string): CodeLanguage {
  const low = (ct ?? "").toLowerCase();
  if (low.includes("json")) return "json";
  if (low.includes("html")) return "html";
  if (low.includes("xml")) return "xml";
  if (low.includes("javascript")) return "javascript";
  if (low.includes("css")) return "css";
  const t = content.trimStart();
  if (t.startsWith("{") || t.startsWith("[")) return "json";
  return "plain";
}

export function ComposeModal() {
  const { t } = useT();
  const reqTabsId = useId();
  const resTabsId = useId();
  const open = useLayoutStore((s) => s.composeModalOpen);
  const sourceFlowId = useLayoutStore((s) => s.composeSourceFlowId);
  const closeComposeModal = useLayoutStore((s) => s.closeComposeModal);

  const api = useAppStore((s) => s.api);
  const showToast = useAppStore((s) => s.showToast);
  const selectFlow = useFlowStore((s) => s.selectFlow);

  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState("https://httpbin.org/get");
  const [headers, setHeaders] = useState<[string, string][]>([
    ["Accept", "application/json"],
    ["User-Agent", "GlassProxy-Composer/1.0"],
  ]);
  const [bodyText, setBodyText] = useState("");
  const [followRedirects, setFollowRedirects] = useState(false);
  const [insecureSsl, setInsecureSsl] = useState(false);
  const [reqTab, setReqTab] = useState<"headers" | "body">("body");
  const [resTab, setResTab] = useState<"body" | "headers">("body");
  const [loadingSource, setLoadingSource] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);
  const [bodyWarning, setBodyWarning] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [result, setResult] = useState<ComposeResponseResult | null>(null);
  const sendSeqRef = useRef(0);

  useEffect(() => {
    sendSeqRef.current += 1;
    setSending(false);
    if (!open) return;
    setResult(null);
    setLoadError(null);
    setBodyWarning(null);
    // Always reset per-draft transport toggles so insecure_ssl never leaks across drafts
    setFollowRedirects(false);
    setInsecureSsl(false);
    if (!sourceFlowId || !api) {
      setMethod("GET");
      setUrl("https://httpbin.org/get");
      setHeaders([
        ["Accept", "application/json"],
        ["User-Agent", "GlassProxy-Composer/1.0"],
      ]);
      setBodyText("");
      setReqTab("headers");
      setLoadingSource(false);
      return;
    }

    // Immediately clear previous draft before loading new source flow
    setMethod("GET");
    setUrl("");
    setHeaders([]);
    setBodyText("");

    let cancelled = false;
    setLoadingSource(true);
    (async () => {
      const detail = await api.getFlowDetail(sourceFlowId);
      if (cancelled) return;
      const expectReqBody =
        !detail.is_req_streamed &&
        (detail.req_size_bytes > 0 ||
          (detail.request_body_meta != null &&
            (detail.request_body_meta.size_bytes > 0 ||
              detail.request_body_meta.decoded_size_bytes > 0)));
      const body = expectReqBody
        ? await api.getFlowBody(sourceFlowId, "request", { view: "raw" })
        : null;
      if (cancelled) return;
      setMethod(detail.method);
      setUrl(detail.url);
      const filtered = detail.req_headers.filter(
        ([k]) => !SKIP_LOAD_HEADERS.has(k.toLowerCase()),
      );
      setHeaders(filtered.length > 0 ? filtered : [["Accept", "*/*"]]);
      if (detail.is_req_streamed) {
        setBodyText("");
        setBodyWarning(t("compose.warnStreamed"));
      } else if (body?.is_binary) {
        setBodyText("");
        setBodyWarning(t("compose.warnBinary"));
      } else if (body?.is_truncated || body?.has_more) {
        setBodyText(body.content);
        setBodyWarning(
          t("compose.warnTruncated", {
            total: formatBytes(body.decoded_size_bytes),
            returned: formatBytes(body.returned_bytes),
          }),
        );
      } else {
        setBodyText(body?.content ?? "");
      }
      setReqTab(body && !body.is_binary && body.content ? "body" : "headers");
      setLoadingSource(false);
    })().catch((err) => {
      if (!cancelled) {
        setLoadingSource(false);
        setLoadError(err instanceof Error ? err.message : t("compose.loadSourceFailed"));
      }
    });

    return () => {
      cancelled = true;
    };
  }, [open, sourceFlowId, reloadNonce, api, t]);

  const handleSend = async () => {
    if (!api || !url.trim() || sending || loadingSource || loadError !== null) return;
    const seq = ++sendSeqRef.current;
    setSending(true);
    try {
      const cleanHeaders = headers.filter(([k]) => k.trim() !== "");
      const res = await api.composeRequest({
        method,
        url: url.trim(),
        headers: cleanHeaders,
        body_text: bodyText.length > 0 ? bodyText : undefined,
        follow_redirects: followRedirects,
        insecure_ssl: insecureSsl,
      });
      if (seq !== sendSeqRef.current) return;
      setResult(res);
      setResTab("body");
      if (res.error) {
        showToast("error", t("compose.sendFailedToast", { error: res.error }));
      } else {
        showToast(
          "success",
          t("compose.sentToast", {
            seq: res.seq_id,
            status: res.status_code ?? "?",
            ms: res.duration_ms,
          }),
        );
      }
    } catch (err) {
      if (seq !== sendSeqRef.current) return;
      showToast("error", err instanceof Error ? err.message : t("compose.sendErrorFallback"));
    } finally {
      if (seq === sendSeqRef.current) {
        setSending(false);
      }
    }
  };

  const formatReqJson = () => {
    const formatted = prettyFormatJsonLossless(bodyText);
    if (formatted !== null) {
      setBodyText(formatted);
    } else {
      showToast("warn", t("compose.invalidJsonToast"));
    }
  };

  const formattedResBody = (() => {
    if (!result || !result.body_text) return "";
    const lang = detectLang(result.res_content_type, result.body_text);
    if (lang === "json" && !result.is_binary) {
      return prettyFormatJsonLossless(result.body_text) ?? result.body_text;
    }
    return result.body_text;
  })();

  const reqCt =
    headers.find(([k]) => k.toLowerCase() === "content-type")?.[1] ?? null;

  return (
    <ModalDialog
      open={open}
      onClose={closeComposeModal}
      size="2xl"
      title={t("modal.composeTitle")}
      icon={<Send className="h-4 w-4 text-cyan" aria-hidden="true" />}
      headerExtra={sourceFlowId ? <Badge tone="neutral">{t("compose.clonedBadge")}</Badge> : undefined}
      bodyClassName="p-0 flex flex-col h-[76vh]"
    >
      <div className="flex flex-1 min-h-0 flex-col overflow-hidden">

        {/* URL bar */}
        <div className="flex shrink-0 items-center gap-2 border-b border-border bg-surface-subtle px-4 py-3 text-xs">
          <select
            value={method}
            onChange={(e) => setMethod(e.target.value)}
            className="h-8 rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code font-medium text-cyan focus:border-accent focus:outline-none"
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
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                e.preventDefault();
                void handleSend();
              }
            }}
            placeholder="https://api.example.com/v1/resource"
            className="h-8 flex-1 rounded-[6px] border border-field-border bg-field px-3 font-mono-code text-xs text-fg focus:border-accent focus:outline-none"
          />
          <label className="flex shrink-0 cursor-pointer items-center gap-1.5 text-[11px] text-fg-muted">
            <input
              type="checkbox"
              checked={followRedirects}
              onChange={(e) => setFollowRedirects(e.target.checked)}
              className="accent-accent"
            />
            <span>{t("compose.redirectsLabel")}</span>
          </label>
          <label
            className="flex shrink-0 cursor-pointer items-center gap-1.5 text-[11px] text-fg-muted"
            title={t("compose.skipTlsTitle")}
          >
            <input
              type="checkbox"
              checked={insecureSsl}
              onChange={(e) => setInsecureSsl(e.target.checked)}
              className="accent-accent"
            />
            <span>{t("compose.skipTlsLabel")}</span>
          </label>
          <button
            type="button"
            disabled={sending || loadingSource || loadError !== null || !url.trim()}
            onClick={() => void handleSend()}
            className="flex h-8 shrink-0 cursor-pointer items-center gap-1.5 rounded-[6px] bg-accent px-4 font-medium text-accent-fg hover:bg-accent-hover disabled:border disabled:border-border disabled:bg-surface-hover disabled:text-fg-muted"
          >
            {sending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
            <span>{sending ? t("compose.sending") : t("compose.send")}</span>
          </button>
        </div>

        {(loadError || bodyWarning) && (
          <div
            className={`flex shrink-0 items-center justify-between gap-2 border-b px-4 py-1.5 text-[11px] ${
              loadError
                ? "border-danger/30 bg-danger-soft text-danger"
                : "border-warning/30 bg-warning-soft text-warning"
            }`}
          >
            <span>
              {loadError ? t("compose.loadSourceBanner", { error: loadError }) : bodyWarning}
            </span>
            {loadError && sourceFlowId && (
              <button
                type="button"
                onClick={() => setReloadNonce((n) => n + 1)}
                className="flex shrink-0 cursor-pointer items-center gap-1 rounded-[5px] border border-danger/30 bg-field px-2 py-0.5 text-[10px] font-medium text-danger hover:bg-surface-hover"
              >
                <RefreshCw className="h-3 w-3" />
                <span>{t("bpEditor.retry")}</span>
              </button>
            )}
          </div>
        )}

        {/* Split Request (left) & Response (right) */}
        <div className="grid flex-1 min-h-0 grid-cols-2 divide-x divide-border overflow-hidden">
          {/* Request Editor */}
          <div className="flex min-h-0 flex-col overflow-hidden">
            <div className="flex h-9 shrink-0 items-center justify-between border-b border-border bg-canvas px-3.5 text-xs">
              <div className="flex items-center gap-1">
                <span className="mr-2 text-[11px] font-medium text-fg-muted">
                  {t("compose.requestSection")}
                </span>
                <Tabs<"headers" | "body">
                  variant="ghost"
                  size="xs"
                  idPrefix={reqTabsId}
                  ariaLabel={t("compose.requestSection")}
                  activeId={reqTab}
                  onChange={setReqTab}
                  items={[
                    { id: "headers", label: t("bpEditor.tabHeaders", { count: headers.length }) },
                    { id: "body", label: t("bpEditor.tabBody") },
                  ]}
                />
              </div>
              {reqTab === "body" && (
                <button
                  type="button"
                  onClick={formatReqJson}
                  className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2 py-0.5 text-[10px] font-medium text-fg-secondary hover:bg-surface-hover hover:text-fg"
                >
                  <Wand2 className="h-3 w-3 text-cyan" />
                  <span>{t("sse.formatJson")}</span>
                </button>
              )}
            </div>

            <div className="flex-1 min-h-0 overflow-hidden">
              {loadingSource ? (
                <div className="flex h-full items-center justify-center gap-2 text-xs text-fg-muted">
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>{t("compose.loadingSource")}</span>
                </div>
              ) : (
                <TabPanel
                  activeKey={reqTab}
                  order={COMPOSE_REQ_TAB_ORDER}
                  idPrefix={reqTabsId}
                  className="h-full"
                >
                  {reqTab === "headers" ? (
                    <div className="h-full overflow-y-auto p-3.5 space-y-2">
                      {headers.map(([k, v], idx) => (
                        <div key={idx} className="flex items-center gap-1.5">
                          <input
                            type="text"
                            value={k}
                            onChange={(e) =>
                              setHeaders((prev) =>
                                prev.map((pair, i) => (i === idx ? [e.target.value, pair[1]] : pair)),
                              )
                            }
                            placeholder={t("compose.headerPlaceholder")}
                            className="h-7 w-40 rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-[11px] text-cyan focus:border-accent focus:outline-none"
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
                  ) : (
                    <CodeEditorView
                      value={bodyText}
                      language={detectLang(reqCt, bodyText)}
                      readOnly={false}
                      onChange={setBodyText}
                    />
                  )}
                </TabPanel>
              )}
            </div>
          </div>

          {/* Live Response Viewer */}
          <div className="flex min-h-0 flex-col overflow-hidden">
            <div className="flex h-9 shrink-0 items-center justify-between border-b border-border bg-canvas px-3.5 text-xs">
              <div className="flex items-center gap-2">
                <span className="text-[11px] font-medium text-fg-muted">
                  {t("compose.responseSection")}
                </span>
                {result && (
                  <>
                    <span
                      className={`font-mono-code text-[11px] font-medium ${
                        result.error
                          ? "text-danger"
                          : (result.status_code ?? 0) < 400
                            ? "text-success"
                            : "text-orange"
                      }`}
                    >
                      {result.error
                        ? t("compose.errorBadge")
                        : `${result.status_code} ${result.reason ?? ""}`}
                    </span>
                    <span className="font-mono-code text-[10px] text-fg-muted">
                      {formatDuration(result.duration_ms)} · {formatBytes(result.res_size_bytes)}
                    </span>
                  </>
                )}
              </div>

              {result && (
                <div className="flex items-center gap-1.5">
                  <Tabs<"body" | "headers">
                    variant="ghost"
                    size="xs"
                    idPrefix={resTabsId}
                    ariaLabel={t("compose.responseSection")}
                    activeId={resTab}
                    onChange={setResTab}
                    items={[
                      { id: "body", label: t("bpEditor.tabBody") },
                      {
                        id: "headers",
                        label: t("bpEditor.tabHeaders", { count: result.res_headers.length }),
                      },
                    ]}
                  />
                  <button
                    type="button"
                    onClick={() => {
                      selectFlow(result.flow_id);
                      closeComposeModal();
                    }}
                    className="ml-1 flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2 py-0.5 text-[10px] font-medium text-fg hover:bg-surface-hover"
                  >
                    <ExternalLink className="h-3 w-3 text-cyan" />
                    <span>{t("compose.inspectFlow", { seq: result.seq_id })}</span>
                  </button>
                </div>
              )}
            </div>

            <div className="flex-1 min-h-0 overflow-hidden bg-canvas">
              {!result ? (
                <div className="flex h-full flex-col items-center justify-center gap-1.5 p-6 text-center text-xs text-fg-muted">
                  <Send className="h-6 w-6 text-fg-muted" />
                  <p>{t("compose.emptyHint1")}</p>
                  <p className="text-[11px] text-fg-muted">
                    {t("compose.emptyHint2")}
                  </p>
                </div>
              ) : result.error ? (
                <div className="p-4 font-mono-code text-xs text-danger">{result.error}</div>
              ) : (
                <TabPanel
                  activeKey={resTab}
                  order={COMPOSE_RES_TAB_ORDER}
                  idPrefix={resTabsId}
                  className="h-full"
                >
                  {resTab === "headers" ? (
                    <KeyValueTable
                      entries={result.res_headers}
                      emptyLabel={t("compose.noResHeaders")}
                    />
                  ) : (
                    <CodeEditorView
                      value={formattedResBody}
                      language={detectLang(result.res_content_type, formattedResBody)}
                      readOnly={true}
                    />
                  )}
                </TabPanel>
              )}
            </div>
          </div>
        </div>
      </div>
    </ModalDialog>
  );
}
