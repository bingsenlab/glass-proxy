import { Bot, Check, ChevronDown, Code2, OctagonPause, RotateCw, Send, X } from "lucide-react";
import { useEffect, useId, useState } from "react";
import {
  Button,
  getTabElementId,
  PopoverPanel,
  TabPanel,
  Tabs,
  type TabOption,
} from "@/components/ui";
import { useSelectedFlowDetail } from "@/hooks/useFlowDetail";
import { useT } from "@/i18n";
import type { CodeExportLang } from "@/services/engineApi";
import { useAppStore } from "@/store/useAppStore";

const CODE_EXPORT_LANGS: { id: CodeExportLang; label: string }[] = [
  { id: "curl", label: "cURL" },
  { id: "fetch", label: "JavaScript fetch" },
  { id: "axios", label: "JavaScript axios" },
  { id: "python_requests", label: "Python requests" },
  { id: "dart_dio", label: "Dart Dio" },
  { id: "go_http", label: "Go net/http" },
  { id: "httpie", label: "HTTPie" },
];
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { methodBadgeClass, statusColorClass } from "@/utils/format";
import { BodyViewer } from "./BodyViewer";
import { KeyValueTable } from "./HeadersTab";
import { OverviewTab } from "./OverviewTab";
import { SseStreamTab } from "./SseStreamTab";
import { WsMessagesTab } from "./WsMessagesTab";

type MainTab = "overview" | "request" | "response" | "sse" | "ws";
type ReqSubTab = "headers" | "query" | "body";
type ResSubTab = "headers" | "body";

const INSPECTOR_VIEW_ORDER = [
  "overview",
  "request:headers",
  "request:query",
  "request:body",
  "response:headers",
  "response:body",
  "sse",
  "ws",
] as const;

export function FlowInspector() {
  const { t } = useT();
  const mainTabsId = useId();
  const reqTabsId = useId();
  const resTabsId = useId();
  const inspectorPanelPrefix = useId();
  const selectedFlowId = useFlowStore((s) => s.selectedFlowId);
  const selectFlow = useFlowStore((s) => s.selectFlow);
  const liveEvents = useFlowStore((s) => s.liveEvents);
  const api = useAppStore((s) => s.api);
  const repeatFlow = useAppStore((s) => s.repeatFlow);
  const showToast = useAppStore((s) => s.showToast);
  const openComposeModal = useLayoutStore((s) => s.openComposeModal);
  const setActivePausedFlowId = useLayoutStore((s) => s.setActivePausedFlowId);

  const { detail, loading, error } = useSelectedFlowDetail();

  const [mainTab, setMainTab] = useState<MainTab>("response");
  const [reqSubTab, setReqSubTab] = useState<ReqSubTab>("body");
  const [resSubTab, setResSubTab] = useState<ResSubTab>("body");
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [copiedAgentCtx, setCopiedAgentCtx] = useState(false);
  const [repeating, setRepeating] = useState(false);

  useEffect(() => {
    if (!detail) return;
    if (detail.protocol === "sse") {
      setMainTab("sse");
    } else if (detail.protocol === "ws" || detail.protocol === "wss") {
      setMainTab("ws");
    } else if (
      detail.state === "passthrough" ||
      detail.state === "error" ||
      detail.tls_error_category
    ) {
      setMainTab("overview");
    } else if (mainTab === "sse" || mainTab === "ws") {
      setMainTab("response");
    }
    // Only auto-switch when selected flow changes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [detail?.id]);

  if (!selectedFlowId) {
    return (
      <div className="flex h-full items-center justify-center bg-canvas px-4 text-center text-xs text-fg-muted select-none">
        {t("inspector.empty")}
      </div>
    );
  }

  if (loading && !detail) {
    return (
      <div className="flex h-full items-center justify-center bg-canvas text-xs text-fg-muted">
        {t("inspector.loading")}
      </div>
    );
  }

  if (error || !detail) {
    return (
      <div className="flex h-full items-center justify-center bg-canvas text-xs text-danger">
        {error ?? t("inspector.unavailable")}
      </div>
    );
  }

  const isSse = detail.protocol === "sse";
  const isWs = detail.protocol === "ws" || detail.protocol === "wss";

  const copyCode = async (lang: CodeExportLang, label: string) => {
    if (!api) return;
    try {
      const code = await api.exportCode(detail.id, lang);
      await navigator.clipboard.writeText(code);
      setCopiedCurl(true);
      showToast("success", t("toast.copiedCode", { lang: label }));
      window.setTimeout(() => setCopiedCurl(false), 1400);
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : t("toast.clipboardDenied"));
    }
  };

  const copyAgentContext = async () => {
    if (!api) return;
    try {
      const ctx = await api.getFlowDebugContext(detail.id);
      await navigator.clipboard.writeText(ctx.markdown);
      setCopiedAgentCtx(true);
      showToast("success", t("toast.copiedAgentContext"));
      window.setTimeout(() => setCopiedAgentCtx(false), 1400);
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : t("toast.clipboardDenied"));
    }
  };

  const tabs: TabOption<MainTab>[] = [
    { id: "overview", label: t("inspector.tabOverview") },
    { id: "request", label: t("inspector.tabRequest") },
    { id: "response", label: t("inspector.tabResponse") },
    ...(isSse
      ? [{ id: "sse" as const, label: t("inspector.tabSse"), badge: liveEvents.length || detail.event_count }]
      : []),
    ...(isWs
      ? [{ id: "ws" as const, label: t("inspector.tabWs"), badge: liveEvents.length || detail.event_count }]
      : []),
  ];

  const panelKey =
    mainTab === "request"
      ? `request:${reqSubTab}`
      : mainTab === "response"
        ? `response:${resSubTab}`
        : mainTab;

  const activePanelId = `${inspectorPanelPrefix}-panel-${panelKey}`;
  const activePanelLabelledBy =
    mainTab === "request"
      ? `${getTabElementId(mainTabsId, "request")} ${getTabElementId(reqTabsId, reqSubTab)}`
      : mainTab === "response"
        ? `${getTabElementId(mainTabsId, "response")} ${getTabElementId(resTabsId, resSubTab)}`
        : getTabElementId(mainTabsId, mainTab);

  return (
    <div className="gp-inspector-container flex h-full flex-col bg-canvas overflow-hidden">
      {/* Inspector header */}
      <div className="gp-inspector-header flex h-9.5 shrink-0 items-center justify-between gap-2 border-b border-border bg-surface px-3">
        <div className="flex min-w-0 items-center gap-2 font-mono-code text-xs">
          <span
            className={`shrink-0 rounded-[var(--gp-radius-badge)] border px-1.5 py-0.2 text-[10px] font-semibold ${methodBadgeClass(detail.method)}`}
          >
            {detail.method}
          </span>
          <span
            className={`shrink-0 text-[11px] font-semibold ${statusColorClass(detail.status_code, detail.state, detail.tls_error_category)}`}
          >
            {detail.status_code ?? detail.state.toUpperCase()}
          </span>
          <span className="truncate text-fg select-text" title={detail.url}>
            {detail.url}
          </span>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          {detail.state === "paused" && (
            <Button
              variant="secondary"
              size="xs"
              onClick={() => setActivePausedFlowId(detail.id)}
              className="border-warning/50 bg-warning-soft text-warning animate-pulse"
            >
              <OctagonPause className="h-3 w-3" aria-hidden="true" />
              <span className="gp-inspector-action-label">{t("inspector.editBreakpoint")}</span>
            </Button>
          )}
          {detail.state !== "passthrough" && (
            <>
              <Button
                variant="subtle"
                size="xs"
                disabled={repeating}
                onClick={async () => {
                  setRepeating(true);
                  try {
                    await repeatFlow(detail.id);
                  } finally {
                    setRepeating(false);
                  }
                }}
                title={t("ctx.repeat")}
              >
                <RotateCw className={`h-3 w-3 ${repeating ? "animate-spin" : ""}`} aria-hidden="true" />
                <span className="gp-inspector-action-label">{t("inspector.repeat")}</span>
              </Button>
              <Button
                variant="subtle"
                size="xs"
                onClick={() => openComposeModal(detail.id)}
                title={t("ctx.compose")}
                className="text-accent"
              >
                <Send className="h-3 w-3" aria-hidden="true" />
                <span className="gp-inspector-action-label">{t("inspector.compose")}</span>
              </Button>
              <Button
                variant="subtle"
                size="xs"
                onClick={() => void copyAgentContext()}
                title={t("inspector.copyAgentContextTip")}
              >
                {copiedAgentCtx ? (
                  <Check className="h-3 w-3 text-success" aria-hidden="true" />
                ) : (
                  <Bot className="h-3 w-3 text-cyan" aria-hidden="true" />
                )}
                <span className="gp-inspector-action-label">{t("inspector.copyAgentContext")}</span>
              </Button>
            </>
          )}
          <PopoverPanel
            align="end"
            className="w-48 p-1.5"
            renderTrigger={({ popoverId, open, triggerRef }) => (
              <Button
                ref={triggerRef}
                variant="subtle"
                size="xs"
                popoverTarget={popoverId}
                aria-expanded={open}
                title={t("ctx.copyAs")}
              >
                {copiedCurl ? (
                  <Check className="h-3 w-3 text-success" aria-hidden="true" />
                ) : (
                  <Code2 className="h-3 w-3" aria-hidden="true" />
                )}
                <span className="gp-inspector-action-label">{t("inspector.copyCode")}</span>
                <ChevronDown
                  className={`h-2.5 w-2.5 opacity-70 transition-transform duration-200 ${open ? "rotate-180" : ""}`}
                  aria-hidden="true"
                />
              </Button>
            )}
          >
            {({ close }) => (
              <div className="space-y-0.5">
                {CODE_EXPORT_LANGS.map((lang) => (
                  <button
                    key={lang.id}
                    type="button"
                    onClick={() => {
                      close();
                      void copyCode(lang.id, lang.label);
                    }}
                    className="flex w-full cursor-pointer items-center rounded-[6px] px-2.5 py-1.5 text-xs text-fg transition-colors hover:bg-surface-hover"
                  >
                    {lang.label}
                  </button>
                ))}
              </div>
            )}
          </PopoverPanel>
          <button
            type="button"
            onClick={() => selectFlow(null)}
            aria-label={t("inspector.close")}
            title={t("inspector.close")}
            className="flex h-6.5 w-6.5 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] text-fg-muted hover:bg-surface-hover hover:text-fg"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Main tabs bar */}
      <div className="flex min-h-[36px] shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-surface px-2.5 py-1 select-none">
        <Tabs<MainTab>
          variant="ghost"
          size="sm"
          idPrefix={mainTabsId}
          getPanelId={(id) =>
            id === "request"
              ? `${inspectorPanelPrefix}-panel-request:${reqSubTab}`
              : id === "response"
                ? `${inspectorPanelPrefix}-panel-response:${resSubTab}`
                : `${inspectorPanelPrefix}-panel-${id}`
          }
          ariaLabel={t("inspector.tabOverview")}
          activeId={mainTab}
          onChange={setMainTab}
          items={tabs}
        />

        {/* Contextual sub-tabs */}
        {mainTab === "request" && (
          <Tabs<ReqSubTab>
            key="req-sub"
            variant="ghost"
            size="xs"
            idPrefix={reqTabsId}
            getPanelId={(id) => `${inspectorPanelPrefix}-panel-request:${id}`}
            ariaLabel={t("inspector.tabRequest")}
            activeId={reqSubTab}
            onChange={setReqSubTab}
            items={[
              { id: "headers", label: t("inspector.subHeaders", { count: detail.req_headers.length }) },
              { id: "query", label: t("inspector.subQuery", { count: detail.query_params.length }) },
              { id: "body", label: t("inspector.subBody") },
            ]}
          />
        )}

        {mainTab === "response" && (
          <Tabs<ResSubTab>
            key="res-sub"
            variant="ghost"
            size="xs"
            idPrefix={resTabsId}
            getPanelId={(id) => `${inspectorPanelPrefix}-panel-response:${id}`}
            ariaLabel={t("inspector.tabResponse")}
            activeId={resSubTab}
            onChange={setResSubTab}
            items={[
              { id: "headers", label: t("inspector.subHeaders", { count: detail.res_headers.length }) },
              { id: "body", label: t("inspector.subBody") },
            ]}
          />
        )}
      </div>

      {/* Content viewport */}
      <div className="flex-1 min-h-0 overflow-hidden bg-canvas">
        <TabPanel
          activeKey={panelKey}
          order={INSPECTOR_VIEW_ORDER}
          panelId={activePanelId}
          labelledBy={activePanelLabelledBy}
          className="h-full"
        >
          {mainTab === "overview" && <OverviewTab detail={detail} />}

          {mainTab === "request" && reqSubTab === "headers" && (
            <KeyValueTable entries={detail.req_headers} emptyLabel={t("inspector.noReqHeaders")} />
          )}
          {mainTab === "request" && reqSubTab === "query" && (
            <KeyValueTable entries={detail.query_params} emptyLabel={t("inspector.noQueryParams")} />
          )}
          {mainTab === "request" && reqSubTab === "body" && (
            <BodyViewer
              flowId={detail.id}
              side="request"
              meta={detail.request_body_meta}
              headers={detail.req_headers}
              isStreamed={detail.is_req_streamed}
            />
          )}

          {mainTab === "response" && resSubTab === "headers" && (
            <KeyValueTable entries={detail.res_headers} emptyLabel={t("inspector.noResHeaders")} />
          )}
          {mainTab === "response" && resSubTab === "body" && (
            <BodyViewer
              flowId={detail.id}
              side="response"
              meta={detail.response_body_meta}
              headers={detail.res_headers}
              isStreamed={detail.is_res_streamed}
            />
          )}

          {mainTab === "sse" && (
            <SseStreamTab key={detail.id} events={liveEvents} isStreaming={detail.state === "streaming"} />
          )}

          {mainTab === "ws" && (
            <WsMessagesTab
              key={detail.id}
              flowId={detail.id}
              events={liveEvents}
              isStreaming={detail.state === "streaming"}
            />
          )}
        </TabPanel>
      </div>
    </div>
  );
}
