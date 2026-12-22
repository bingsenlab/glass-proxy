import { useCallback } from "react";
import { useT } from "@/i18n";
import type { CodeExportLang } from "@/services/engineApi";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import type { FlowSummary } from "@/types/flow";
import { buildHostScopePattern, buildPathScopePattern, MAX_SCOPE_PATTERNS } from "@/utils/format";

function buildRulePatternForFlow(flow: FlowSummary): string {
  const cleanPath = (flow.path || "/").split("?")[0] || "/";
  const scheme =
    flow.scheme === "https" || flow.protocol === "https" || flow.protocol === "wss"
      ? "https"
      : "http";
  const defaultPort = scheme === "https" ? 443 : 80;
  const isNonDefaultPort = Boolean(flow.port) && flow.port !== defaultPort;
  if (isNonDefaultPort) {
    const formattedHost =
      flow.host.includes(":") && !flow.host.startsWith("[") ? `[${flow.host}]` : flow.host;
    return `${scheme}://${formattedHost}:${flow.port}${cleanPath}`;
  }
  return `${flow.host}${cleanPath}`;
}

/** Shared action handlers for `FlowContextMenu` across Sequence and Structure views. */
export function useFlowContextActions() {
  const { t } = useT();
  const api = useAppStore((s) => s.api);
  const toggleSslDomain = useAppStore((s) => s.toggleSslDomain);
  const repeatFlow = useAppStore((s) => s.repeatFlow);
  const addQuickBreakpoint = useAppStore((s) => s.addQuickBreakpoint);
  const exportHar = useAppStore((s) => s.exportHar);
  const showToast = useAppStore((s) => s.showToast);

  const selectFlow = useFlowStore((s) => s.selectFlow);
  const setHostFilter = useFlowStore((s) => s.setHostFilter);

  const openRulesModal = useLayoutStore((s) => s.openRulesModal);
  const openComposeModal = useLayoutStore((s) => s.openComposeModal);
  const setActivePausedFlowId = useLayoutStore((s) => s.setActivePausedFlowId);
  const diffBaseFlowId = useLayoutStore((s) => s.diffBaseFlowId);
  const setDiffBaseFlowId = useLayoutStore((s) => s.setDiffBaseFlowId);
  const openDiffModal = useLayoutStore((s) => s.openDiffModal);

  const toggleFocusPattern = usePreferencesStore((s) => s.toggleFocusPattern);
  const addExcludePattern = usePreferencesStore((s) => s.addExcludePattern);

  const onCopyUrl = useCallback(
    async (flow: FlowSummary) => {
      const defaultPort = flow.scheme === "https" ? 443 : 80;
      const hostWithPort =
        flow.port && flow.port !== defaultPort ? `${flow.host}:${flow.port}` : flow.host;
      const url = flow.url ?? `${flow.scheme}://${hostWithPort}${flow.path}`;
      try {
        await navigator.clipboard.writeText(url);
        showToast("success", t("toast.copiedUrl"));
      } catch {
        showToast("error", t("toast.clipboardDenied"));
      }
    },
    [showToast, t],
  );

  const onCopyCurl = useCallback(
    async (flow: FlowSummary) => {
      if (!api) return;
      try {
        const curl = await api.exportCurl(flow.id);
        await navigator.clipboard.writeText(curl);
        showToast("success", t("toast.copiedCurl"));
      } catch {
        showToast("error", t("toast.clipboardDenied"));
      }
    },
    [api, showToast, t],
  );

  const onCopyAgentContext = useCallback(
    async (flow: FlowSummary) => {
      if (!api) return;
      try {
        const ctx = await api.getFlowDebugContext(flow.id);
        await navigator.clipboard.writeText(ctx.markdown);
        showToast("success", t("toast.copiedAgentContext"));
      } catch (err) {
        showToast("error", err instanceof Error ? err.message : t("toast.clipboardDenied"));
      }
    },
    [api, showToast, t],
  );

  const onCopyCode = useCallback(
    async (flow: FlowSummary, lang: CodeExportLang, label: string) => {
      if (!api) return;
      try {
        const code = await api.exportCode(flow.id, lang);
        await navigator.clipboard.writeText(code);
        showToast("success", t("toast.copiedCode", { lang: label }));
      } catch (err) {
        showToast("error", err instanceof Error ? err.message : t("toast.clipboardDenied"));
      }
    },
    [api, showToast, t],
  );

  const onExportHar = useCallback(
    (flow: FlowSummary) => {
      void exportHar({ flowIds: [flow.id] });
    },
    [exportHar],
  );

  const onFilterHost = useCallback(
    (host: string) => {
      setHostFilter(host);
    },
    [setHostFilter],
  );

  const onToggleFocusHost = useCallback(
    (flow: FlowSummary) => {
      const pattern = buildHostScopePattern(flow.host, flow.port, flow.scheme, flow.protocol);
      if (!pattern) return;
      const before = usePreferencesStore.getState();
      const wasActiveMatch = before.focusEnabled && before.focusPatterns.includes(pattern);
      const added = toggleFocusPattern(pattern);
      if (!added && !wasActiveMatch) {
        showToast("warn", t("toast.scopeLimitReached", { max: MAX_SCOPE_PATTERNS }));
        return;
      }
      showToast(
        "info",
        added
          ? t("toast.focusAdded", { pattern })
          : t("toast.focusRemoved", { pattern }),
      );
    },
    [toggleFocusPattern, showToast, t],
  );

  const onExcludeHost = useCallback(
    (flow: FlowSummary) => {
      const pattern = buildHostScopePattern(flow.host, flow.port, flow.scheme, flow.protocol);
      const added = addExcludePattern(pattern);
      if (!added) {
        showToast("warn", t("toast.scopeLimitReached", { max: MAX_SCOPE_PATTERNS }));
        return;
      }
      showToast("info", t("toast.excludeAdded", { pattern: added }));
    },
    [addExcludePattern, showToast, t],
  );

  const onExcludePath = useCallback(
    (flow: FlowSummary) => {
      const pattern = buildPathScopePattern(
        flow.host,
        flow.path,
        flow.port,
        flow.scheme,
        flow.protocol,
      );
      const added = addExcludePattern(pattern);
      if (!added) {
        showToast("warn", t("toast.scopeLimitReached", { max: MAX_SCOPE_PATTERNS }));
        return;
      }
      showToast("info", t("toast.excludeAdded", { pattern: added }));
    },
    [addExcludePattern, showToast, t],
  );

  const onToggleSsl = useCallback(
    (host: string, enable: boolean, wildcard?: boolean, port?: number) => {
      void toggleSslDomain(host, enable, wildcard, port);
    },
    [toggleSslDomain],
  );

  const onRepeat = useCallback(
    (flow: FlowSummary) => {
      void repeatFlow(flow.id);
    },
    [repeatFlow],
  );

  const onCompose = useCallback(
    (flow: FlowSummary) => {
      openComposeModal(flow.id);
    },
    [openComposeModal],
  );

  const onAddBreakpoint = useCallback(
    (flow: FlowSummary) => {
      const cleanPath = (flow.path || "/").split("?")[0];
      void addQuickBreakpoint({
        urlPattern: `${flow.host}${cleanPath}`,
        name: `Break ${flow.host}${cleanPath}`,
        breakRequest: true,
        breakResponse: true,
      });
    },
    [addQuickBreakpoint],
  );

  const onInspectPaused = useCallback(
    (flow: FlowSummary) => {
      setActivePausedFlowId(flow.id);
    },
    [setActivePausedFlowId],
  );

  const onMapLocal = useCallback(
    (flow: FlowSummary) => {
      const pattern = buildRulePatternForFlow(flow);
      openRulesModal({
        tab: "local",
        urlPattern: pattern,
        name: `Mock ${pattern}`,
        method: flow.method,
      });
    },
    [openRulesModal],
  );

  const onMapRemote = useCallback(
    (flow: FlowSummary) => {
      const pattern = buildRulePatternForFlow(flow);
      openRulesModal({
        tab: "remote",
        urlPattern: pattern,
        name: `Redirect ${pattern}`,
        method: flow.method,
      });
    },
    [openRulesModal],
  );

  const onRewrite = useCallback(
    (flow: FlowSummary) => {
      const pattern = buildRulePatternForFlow(flow);
      openRulesModal({
        tab: "modify",
        urlPattern: pattern,
        name: `Rewrite ${pattern}`,
        method: flow.method,
      });
    },
    [openRulesModal],
  );

  const onSetDiffBase = useCallback(
    (flow: FlowSummary) => {
      setDiffBaseFlowId(flow.id);
      showToast("info", t("toast.diffBasePinned", { seq: flow.seq_id }));
    },
    [setDiffBaseFlowId, showToast, t],
  );

  const onCompareWithBase = useCallback(
    (flow: FlowSummary) => {
      if (diffBaseFlowId) {
        openDiffModal(diffBaseFlowId, flow.id);
      }
    },
    [diffBaseFlowId, openDiffModal],
  );

  const onClearSelection = useCallback(() => {
    selectFlow(null);
  }, [selectFlow]);

  return {
    onCopyUrl,
    onCopyCurl,
    onCopyAgentContext,
    onCopyCode,
    onExportHar,
    onFilterHost,
    onToggleFocusHost,
    onExcludeHost,
    onExcludePath,
    onToggleSsl,
    onRepeat,
    onCompose,
    onAddBreakpoint,
    onInspectPaused,
    onMapLocal,
    onMapRemote,
    onRewrite,
    onSetDiffBase,
    onCompareWithBase,
    onClearSelection,
  };
}
