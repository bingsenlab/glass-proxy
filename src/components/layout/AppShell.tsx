import {
  AlertCircle,
  AlertTriangle,
  Archive,
  BarChart3,
  CheckCircle2,
  ChevronsDownUp,
  ChevronsUpDown,
  FolderTree,
  Gauge,
  GitCompare,
  Info,
  List,
  OctagonPause,
  Play,
  Radar,
  RefreshCw,
  Upload,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { FlowStructureTree } from "@/components/flows/FlowStructureTree";
import { FlowTable } from "@/components/flows/FlowTable";
import { FocusExcludePopover } from "@/components/flows/FocusExcludePopover";
import { FlowInspector } from "@/components/inspector/FlowInspector";
import { FlowSummaryPanel } from "@/components/inspector/FlowSummaryPanel";
import { AgentHubModal } from "@/components/modals/AgentHubModal";
import { BreakpointEditorModal } from "@/components/modals/BreakpointEditorModal";
import { BreakpointsModal } from "@/components/modals/BreakpointsModal";
import { CaCertModal } from "@/components/modals/CaCertModal";
import { ComposeModal } from "@/components/modals/ComposeModal";
import { DecryptHooksModal } from "@/components/modals/DecryptHooksModal";
import { DiffModal } from "@/components/modals/DiffModal";
import { HostMappingModal } from "@/components/modals/HostMappingModal";
import { LocalCaptureModal } from "@/components/modals/LocalCaptureModal";
import { MobileConnectModal } from "@/components/modals/MobileConnectModal";
import { NetworkConditionModal } from "@/components/modals/NetworkConditionModal";
import { ProtoSchemasModal } from "@/components/modals/ProtoSchemasModal";
import { RulesBundleModal } from "@/components/modals/RulesBundleModal";
import { RulesModal } from "@/components/modals/RulesModal";
import { SessionsModal } from "@/components/modals/SessionsModal";
import { SettingsModal } from "@/components/modals/SettingsModal";
import { SslRulesModal } from "@/components/modals/SslRulesModal";
import { UpdateModal } from "@/components/modals/UpdateModal";
import { UpstreamProxyModal } from "@/components/modals/UpstreamProxyModal";
import { FilterSidebar } from "@/components/sidebar/FilterSidebar";
import { TopToolbar } from "@/components/toolbar/TopToolbar";
import { Badge, Button } from "@/components/ui";
import { useT } from "@/i18n";
import { syncTrayState } from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import type { FlowFilterState } from "@/types/filter";
import {
  collectExpandableNodeKeys,
  collectNodeFlows,
  getCachedStructureTree,
  OTHER_HOSTS_NODE_KEY,
} from "@/utils/flowTree";
import { upsertQueryToken } from "@/utils/format";
import { StatusBar } from "./StatusBar";

function describeFlowScope(
  appliedFilter: FlowFilterState,
  t: ReturnType<typeof useT>["t"],
): { title: string; subtitle: string | undefined } {
  const parts: string[] = [];
  if (appliedFilter.protocol !== "all") parts.push(appliedFilter.protocol.toUpperCase());
  if (appliedFilter.statusGroup !== "all") parts.push(appliedFilter.statusGroup);
  if (appliedFilter.host) parts.push(appliedFilter.host);
  if (appliedFilter.clientIp) parts.push(appliedFilter.clientIp);
  if (appliedFilter.query.trim()) parts.push(appliedFilter.query.trim());

  if (parts.length === 0) {
    return { title: t("summary.allFlowsTitle"), subtitle: undefined };
  }
  if (parts.length === 1 && appliedFilter.host) {
    return { title: appliedFilter.host, subtitle: undefined };
  }
  return {
    title: t("summary.filteredFlowsTitle"),
    subtitle: parts.join(" · "),
  };
}

/** Leaf subscriber using primitive boolean selectors so live flow batches never re-render AppShell or this bar. */
function FlowWorkspaceBar() {
  const { t } = useT();
  const hasItems = useFlowStore((s) => s.items.length > 0);
  const appliedFilter = useFlowStore((s) => s.appliedFilter);
  const hasSelectedFlow = useFlowStore((s) => s.selectedFlowId !== null);
  const selectFlow = useFlowStore((s) => s.selectFlow);

  const flowViewMode = usePreferencesStore((s) => s.flowViewMode);
  const setFlowViewMode = usePreferencesStore((s) => s.setFlowViewMode);

  const summaryPanelOpen = useLayoutStore((s) => s.summaryPanelOpen);
  const hasSelectedTreeNode = useLayoutStore((s) => s.selectedTreeNodeKey !== null);
  const setSummaryPanelOpen = useLayoutStore((s) => s.setSummaryPanelOpen);
  const setSelectedTreeNodeKey = useLayoutStore((s) => s.setSelectedTreeNodeKey);
  const setTreeExpandedKeys = useLayoutStore((s) => s.setTreeExpandedKeys);
  const clearTreeExpandedKeys = useLayoutStore((s) => s.clearTreeExpandedKeys);

  const showingTreeSummary = flowViewMode === "structure" && hasSelectedTreeNode && !hasSelectedFlow;
  const showingSummary = (summaryPanelOpen || showingTreeSummary) && !hasSelectedFlow;
  const { title, subtitle } = useMemo(() => describeFlowScope(appliedFilter, t), [appliedFilter, t]);

  const handleToggleSummary = () => {
    if (showingSummary) {
      setSummaryPanelOpen(false);
      setSelectedTreeNodeKey(null);
    } else {
      selectFlow(null);
      setSelectedTreeNodeKey(null);
      setSummaryPanelOpen(true);
    }
  };

  const handleSwitchMode = (mode: "sequence" | "structure") => {
    if (mode === flowViewMode) return;
    setFlowViewMode(mode);
    if (mode === "sequence") {
      setSelectedTreeNodeKey(null);
    } else {
      setSummaryPanelOpen(false);
    }
  };

  const handleExpandAll = () => {
    const items = useFlowStore.getState().items;
    const { focusEnabled, focusPatterns } = usePreferencesStore.getState();
    const tree = getCachedStructureTree(items, focusEnabled, focusPatterns);
    setTreeExpandedKeys(collectExpandableNodeKeys(tree));
  };

  return (
    <div className="gp-table-header flex h-8 shrink-0 items-center justify-between gap-2 border-b border-border bg-surface/90 px-2.5 text-[11px] select-none">
      <div className="flex min-w-0 items-center gap-2 text-fg-muted">
        {/* Sequence / Structure segmented view switcher */}
        <div
          role="group"
          aria-label={t("structure.viewModeAria")}
          className="gp-view-switch inline-flex h-6 shrink-0 items-center rounded-[var(--gp-radius-control)] border border-border bg-field/85 p-0.5"
        >
          <button
            type="button"
            data-testid="view-mode-sequence"
            aria-pressed={flowViewMode === "sequence"}
            onClick={() => handleSwitchMode("sequence")}
            title={t("structure.modeSequenceTip")}
            className={`flex h-full cursor-pointer items-center gap-1 rounded-[4px] px-2 text-[11px] font-medium transition-colors ${
              flowViewMode === "sequence"
                ? "bg-accent-soft text-fg shadow-[var(--gp-shadow-low)]"
                : "text-fg-muted hover:text-fg"
            }`}
          >
            <List className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{t("structure.modeSequence")}</span>
          </button>
          <button
            type="button"
            data-testid="view-mode-structure"
            aria-pressed={flowViewMode === "structure"}
            onClick={() => handleSwitchMode("structure")}
            title={t("structure.modeStructureTip")}
            className={`flex h-full cursor-pointer items-center gap-1 rounded-[4px] px-2 text-[11px] font-medium transition-colors ${
              flowViewMode === "structure"
                ? "bg-accent-soft text-fg shadow-[var(--gp-shadow-low)]"
                : "text-fg-muted hover:text-fg"
            }`}
          >
            <FolderTree className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{t("structure.modeStructure")}</span>
          </button>
        </div>

        <span className="hidden md:inline truncate font-medium text-fg-secondary">{title}</span>
        {subtitle && (
          <span className="hidden lg:inline truncate font-mono-code text-[10px] text-fg-muted">
            {subtitle}
          </span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        {flowViewMode === "structure" && hasItems && (
          <div className="flex items-center gap-0.5">
            <button
              type="button"
              data-testid="tree-expand-all-btn"
              onClick={handleExpandAll}
              title={t("structure.expandAll")}
              aria-label={t("structure.expandAll")}
              className="flex h-6 w-6 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] border border-border bg-field text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg"
            >
              <ChevronsUpDown className="h-3 w-3" aria-hidden="true" />
            </button>
            <button
              type="button"
              data-testid="tree-collapse-all-btn"
              onClick={clearTreeExpandedKeys}
              title={t("structure.collapseAll")}
              aria-label={t("structure.collapseAll")}
              className="flex h-6 w-6 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] border border-border bg-field text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg"
            >
              <ChevronsDownUp className="h-3 w-3" aria-hidden="true" />
            </button>
          </div>
        )}

        <FocusExcludePopover />

        <button
          type="button"
          data-testid="toggle-summary-panel-btn"
          aria-pressed={showingSummary}
          disabled={!hasItems && !showingSummary}
          onClick={handleToggleSummary}
          title={t("summary.toggleTip")}
          className={`flex h-6 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border px-2 text-[11px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
            showingSummary
              ? "border-border-strong bg-accent-soft text-fg"
              : "border-border bg-field text-fg-secondary hover:bg-surface-hover hover:text-fg"
          }`}
        >
          <BarChart3 className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span className="hidden sm:inline">{t("summary.toggleBtn")}</span>
        </button>
      </div>
    </div>
  );
}

/** Mounted only when a Structure tree node is selected so normal browsing never subscribes to `items`. */
function TreeNodeSummaryPane({ nodeKey }: { nodeKey: string }) {
  const { t } = useT();
  const items = useFlowStore((s) => s.items);
  const queryStatus = useFlowStore((s) => s.queryStatus);
  const selectFlow = useFlowStore((s) => s.selectFlow);
  const setHostFilter = useFlowStore((s) => s.setHostFilter);
  const setQuery = useFlowStore((s) => s.setQuery);
  const focusEnabled = usePreferencesStore((s) => s.focusEnabled);
  const focusPatterns = usePreferencesStore((s) => s.focusPatterns);
  const setSelectedTreeNodeKey = useLayoutStore((s) => s.setSelectedTreeNodeKey);
  const setSummaryPanelOpen = useLayoutStore((s) => s.setSummaryPanelOpen);

  const tree = useMemo(
    () => getCachedStructureTree(items, focusEnabled, focusPatterns),
    [items, focusEnabled, focusPatterns],
  );
  const node = tree.nodeMap.get(nodeKey) ?? null;
  const flows = useMemo(() => (node ? collectNodeFlows(node) : []), [node]);

  useEffect(() => {
    if (queryStatus === "idle" && !node) {
      setSelectedTreeNodeKey(null);
    }
  }, [queryStatus, node, setSelectedTreeNodeKey]);

  if (!node && queryStatus === "idle") {
    return null;
  }

  const title = !node
    ? nodeKey === OTHER_HOSTS_NODE_KEY
      ? t("structure.otherHosts", { count: 0 })
      : nodeKey.replace("|", "")
    : node.kind === "other_group"
      ? t("structure.otherHosts", { count: node.children.length })
      : node.kind === "directory"
        ? `${node.originKey}${node.fullPath}`
        : node.originKey;

  const subtitle =
    node?.kind === "other_group" ? t("structure.otherHostsSummarySub") : undefined;

  const onFilterByGroup =
    node && node.kind !== "other_group" && node.host
      ? () => {
          setHostFilter(node.host);
          if (node.kind === "directory" && node.fullPath) {
            const curQuery = useFlowStore.getState().filter.query;
            setQuery(upsertQueryToken(curQuery, "path:", node.fullPath));
          }
        }
      : undefined;

  const filterActionLabel =
    node?.kind === "origin" ? t("summary.filterByHost") : t("summary.filterByGroup");

  return (
    <FlowSummaryPanel
      title={title}
      subtitle={subtitle}
      flows={flows}
      onSelectFlow={(id) => {
        setSelectedTreeNodeKey(null);
        setSummaryPanelOpen(false);
        selectFlow(id);
      }}
      onFilterByGroup={onFilterByGroup}
      filterActionLabel={filterActionLabel}
      onClose={() => setSelectedTreeNodeKey(null)}
    />
  );
}

/** Mounted only when Summary/Chart is open so closed Summary never subscribes to `items`. */
function FilteredFlowSummaryPane() {
  const { t } = useT();
  const items = useFlowStore((s) => s.items);
  const totalMatched = useFlowStore((s) => s.totalMatched);
  const appliedFilter = useFlowStore((s) => s.appliedFilter);
  const selectFlow = useFlowStore((s) => s.selectFlow);
  const setSummaryPanelOpen = useLayoutStore((s) => s.setSummaryPanelOpen);
  const { title, subtitle } = useMemo(() => describeFlowScope(appliedFilter, t), [appliedFilter, t]);

  return (
    <FlowSummaryPanel
      title={title}
      subtitle={subtitle}
      flows={items}
      totalMatched={totalMatched}
      onSelectFlow={(id) => {
        setSummaryPanelOpen(false);
        selectFlow(id);
      }}
      onClose={() => setSummaryPanelOpen(false)}
    />
  );
}

export function AppShell() {
  const { t, locale } = useT();
  const overlayTitlebar = usePreferencesStore((s) => s.platformInfo.overlayTitlebar);
  const flowViewMode = usePreferencesStore((s) => s.flowViewMode);
  const sidebarOpen = useLayoutStore((s) => s.sidebarOpen);
  const sidebarWidth = useLayoutStore((s) => s.sidebarWidth);
  const splitDirection = useLayoutStore((s) => s.splitDirection);
  const inspectorRatio = useLayoutStore((s) => s.inspectorRatio);
  const summaryPanelOpen = useLayoutStore((s) => s.summaryPanelOpen);
  const selectedTreeNodeKey = useLayoutStore((s) => s.selectedTreeNodeKey);
  const setSidebarWidth = useLayoutStore((s) => s.setSidebarWidth);
  const setInspectorRatio = useLayoutStore((s) => s.setInspectorRatio);
  const setSummaryPanelOpen = useLayoutStore((s) => s.setSummaryPanelOpen);
  const setSelectedTreeNodeKey = useLayoutStore((s) => s.setSelectedTreeNodeKey);
  const setActivePausedFlowId = useLayoutStore((s) => s.setActivePausedFlowId);
  const diffBaseFlowId = useLayoutStore((s) => s.diffBaseFlowId);
  const diffModalOpen = useLayoutStore((s) => s.diffModalOpen);
  const setDiffBaseFlowId = useLayoutStore((s) => s.setDiffBaseFlowId);
  const openDiffModal = useLayoutStore((s) => s.openDiffModal);

  const selectedFlowId = useFlowStore((s) => s.selectedFlowId);
  const viewingSessionId = useFlowStore((s) => s.viewingSessionId);
  const sessions = useAppStore((s) => s.sessions);
  const openSession = useAppStore((s) => s.openSession);
  const importHarFile = useAppStore((s) => s.importHarFile);
  const systemProxy = useAppStore((s) => s.systemProxy);
  const localCapture = useAppStore((s) => s.localCapture);
  const recording = useAppStore((s) => s.recording);
  const networkProfile = useAppStore((s) => s.networkProfile);
  const disableNetworkCondition = useAppStore((s) => s.disableNetworkCondition);
  const busyLocalCapture = useAppStore((s) => s.busyLocalCapture);
  const busyEngine = useAppStore((s) => s.busyEngine);
  const engineCrash = useAppStore((s) => s.engineCrash);
  const pausedBreakpoints = useAppStore((s) => s.pausedBreakpoints);
  const resolvePausedBreakpoint = useAppStore((s) => s.resolvePausedBreakpoint);
  const resumeAllBreakpoints = useAppStore((s) => s.resumeAllBreakpoints);
  const refreshProxyStatus = useAppStore((s) => s.refreshProxyStatus);

  const diffBaseFlow = useFlowStore((s) =>
    diffBaseFlowId ? s.items.find((f) => f.id === diffBaseFlowId) ?? null : null,
  );
  const recoverFromCrash = useAppStore((s) => s.recoverFromCrash);
  const switchToLocalCaptureFromConflict = useAppStore((s) => s.switchToLocalCaptureFromConflict);
  const toast = useAppStore((s) => s.toast);
  const dismissToast = useAppStore((s) => s.dismissToast);

  const workspaceRef = useRef<HTMLDivElement>(null);
  const sidebarInnerRef = useRef<HTMLDivElement>(null);
  const resizeCleanupRef = useRef<(() => void) | null>(null);
  const [sidebarMounted, setSidebarMounted] = useState(sidebarOpen);
  const [resizingSidebar, setResizingSidebar] = useState(false);
  const [recheckingProxy, setRecheckingProxy] = useState(false);
  const [harDragActive, setHarDragActive] = useState(false);

  if (sidebarOpen && !sidebarMounted) {
    setSidebarMounted(true);
  }

  useEffect(() => {
    const el = sidebarInnerRef.current;
    if (el) {
      el.inert = !sidebarOpen;
      el.toggleAttribute("inert", !sidebarOpen);
      if (
        !sidebarOpen &&
        el.contains(document.activeElement) &&
        document.activeElement instanceof HTMLElement
      ) {
        document.activeElement.blur();
      }
    }
    if (sidebarOpen) return;
    const timer = window.setTimeout(() => {
      setSidebarMounted(false);
    }, 260);
    return () => window.clearTimeout(timer);
  }, [sidebarOpen]);

  useEffect(() => {
    return () => {
      resizeCleanupRef.current?.();
      resizeCleanupRef.current = null;
    };
  }, []);

  const viewingSession = viewingSessionId
    ? sessions.find((s) => s.id === viewingSessionId) ?? null
    : null;

  const handleDragOver = useCallback((e: React.DragEvent) => {
    if (e.defaultPrevented) return;
    if (e.dataTransfer?.types?.includes("Files")) {
      e.preventDefault();
      if (document.querySelector("dialog[open]")) {
        e.dataTransfer.dropEffect = "none";
        setHarDragActive(false);
        return;
      }
      e.dataTransfer.dropEffect = "copy";
      setHarDragActive(true);
    }
  }, []);

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    if (e.currentTarget === e.target) {
      setHarDragActive(false);
    }
  }, []);

  const handleDrop = useCallback(
    (e: React.DragEvent) => {
      if (e.defaultPrevented) return;
      e.preventDefault();
      setHarDragActive(false);
      if (document.querySelector("dialog[open]")) {
        return;
      }
      const files = Array.from(e.dataTransfer?.files ?? []);
      const harFile = files.find((f) => /\.(har|json)$/i.test(f.name));
      if (harFile) {
        void importHarFile(harFile);
      }
    },
    [importHarFile],
  );

  const handleManualRecheck = useCallback(async () => {
    if (recheckingProxy) return;
    setRecheckingProxy(true);
    try {
      await Promise.all([
        refreshProxyStatus({ notify: true }),
        new Promise((resolve) => window.setTimeout(resolve, 350)),
      ]);
    } finally {
      setRecheckingProxy(false);
    }
  }, [recheckingProxy, refreshProxyStatus]);

  const hasProxyConflict =
    !localCapture &&
    Boolean(systemProxy?.enabled) &&
    systemProxy?.diagnostic != null &&
    !systemProxy.diagnostic.effectiveGlobally;

  useEffect(() => {
    void syncTrayState({
      systemProxy: Boolean(systemProxy?.enabled),
      localCapture,
      recording,
      labels: {
        show: t("tray.show"),
        systemProxy: t("tray.systemProxy"),
        localCapture: t("tray.localCapture"),
        recording: t("tray.recording"),
        quit: t("tray.quit"),
      },
    });
  }, [systemProxy?.enabled, localCapture, recording, locale, t]);

  useEffect(() => {
    if (!hasProxyConflict) return;
    const timer = window.setInterval(() => {
      void refreshProxyStatus();
    }, 4000);
    return () => window.clearInterval(timer);
  }, [hasProxyConflict, refreshProxyStatus]);

  const startSidebarResize = useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      resizeCleanupRef.current?.();
      setResizingSidebar(true);
      const startX = e.clientX;
      const startWidth = sidebarWidth;
      const onMove = (ev: MouseEvent) => {
        setSidebarWidth(startWidth + (ev.clientX - startX));
      };
      const cleanup = () => {
        setResizingSidebar(false);
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", cleanup);
        window.removeEventListener("blur", cleanup);
        if (resizeCleanupRef.current === cleanup) {
          resizeCleanupRef.current = null;
        }
      };
      resizeCleanupRef.current = cleanup;
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", cleanup);
      window.addEventListener("blur", cleanup);
    },
    [sidebarWidth, setSidebarWidth],
  );

  const startSplitResize = useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      const container = workspaceRef.current;
      if (!container) return;
      resizeCleanupRef.current?.();
      const rect = container.getBoundingClientRect();

      const onMove = (ev: MouseEvent) => {
        if (splitDirection === "vertical") {
          const fromBottom = rect.bottom - ev.clientY;
          setInspectorRatio(fromBottom / rect.height);
        } else {
          const fromRight = rect.right - ev.clientX;
          setInspectorRatio(fromRight / rect.width);
        }
      };
      const cleanup = () => {
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", cleanup);
        window.removeEventListener("blur", cleanup);
        if (resizeCleanupRef.current === cleanup) {
          resizeCleanupRef.current = null;
        }
      };
      resizeCleanupRef.current = cleanup;
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", cleanup);
      window.addEventListener("blur", cleanup);
    },
    [splitDirection, setInspectorRatio],
  );

  useEffect(() => {
    if (selectedFlowId && (summaryPanelOpen || selectedTreeNodeKey !== null)) {
      setSummaryPanelOpen(false);
      setSelectedTreeNodeKey(null);
    }
  }, [selectedFlowId, summaryPanelOpen, selectedTreeNodeKey, setSummaryPanelOpen, setSelectedTreeNodeKey]);

  const showingTreeSummary =
    flowViewMode === "structure" && selectedTreeNodeKey !== null && !selectedFlowId;
  const showingSummary = summaryPanelOpen && !selectedFlowId && !showingTreeSummary;
  const showRightPane = Boolean(selectedFlowId) || showingTreeSummary || showingSummary;

  const inspectorPercent = `${Math.round(inspectorRatio * 100)}%`;

  return (
    <div
      data-overlay-titlebar={overlayTitlebar}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      className="gp-shell relative flex h-screen w-screen flex-col bg-canvas text-fg overflow-hidden"
    >
      {/* Cover the margins around the floating macOS toolbar, behind its controls. */}
      {overlayTitlebar && <div data-tauri-drag-region className="absolute inset-x-0 top-0 h-12" />}
      <TopToolbar />

      {/* Screen reader status live region (always mounted) */}
      <p role="status" aria-live="polite" className="sr-only">
        {toast?.message ?? ""}
      </p>

      {/* Archived / HAR Read-only Viewing Banner */}
      {viewingSessionId && (
        <div className="gp-panel-enter gp-shell-banner flex shrink-0 items-center justify-between gap-3 border-b border-violet/35 bg-violet-soft px-3 py-1.5 text-xs text-violet">
          <div className="flex min-w-0 items-center gap-2">
            <Archive className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="truncate font-medium">
              {t("banner.archiveViewing", { name: viewingSession?.name ?? viewingSessionId.slice(0, 8) })}
            </span>
          </div>
          <Button variant="secondary" size="xs" onClick={() => openSession(null)}>
            {t("banner.backToLive")}
          </Button>
        </div>
      )}

      {/* Active Network Throttling / Chaos Warning Banner */}
      {networkProfile?.active && (
        <div className="gp-panel-enter gp-shell-banner flex shrink-0 items-center justify-between gap-3 border-b border-warning/40 bg-warning-soft px-3 py-1 text-xs text-warning">
          <div className="flex min-w-0 items-center gap-2">
            <Gauge className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="font-semibold">{t("banner.throttlingActive")}</span>
            <span className="truncate font-mono-code text-[11px] text-fg">
              {networkProfile.throttle_enabled
                ? networkProfile.offline
                  ? "OFFLINE"
                  : `${networkProfile.preset} (${networkProfile.latency_ms}ms${networkProfile.down_kbps ? `, ↓${networkProfile.down_kbps}kbps` : ""})`
                : ""}
              {networkProfile.chaos_enabled &&
              networkProfile.chaos_rules.some((r) => r.enabled)
                ? `${networkProfile.throttle_enabled ? " · " : ""}${t("banner.chaosRulesCount", {
                    count: networkProfile.chaos_rules.filter((r) => r.enabled).length,
                  })}`
                : ""}
            </span>
          </div>
          <Button variant="secondary" size="xs" onClick={() => void disableNetworkCondition()}>
            {t("banner.disableThrottling")}
          </Button>
        </div>
      )}

      {/* Sidecar Unexpected Crash Recovery Banner */}
      {engineCrash && (
        <div className="gp-panel-enter gp-shell-banner flex shrink-0 items-center justify-between gap-3 border-b border-danger/40 bg-danger-soft px-3 py-2 text-xs text-danger">
          <div className="flex min-w-0 items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0 leading-snug">
              <span className="font-semibold">{t("banner.crashTitle")} </span>
              <span>{engineCrash.message}</span>
              {engineCrash.proxyRestored && (
                <span className="ms-1.5 font-medium text-success">
                  {t("banner.crashProxyRestored")}
                </span>
              )}
            </div>
          </div>
          <Button
            variant="danger"
            size="xs"
            loading={busyEngine}
            onClick={() => void recoverFromCrash()}
          >
            {!busyEngine && <RefreshCw className="h-3 w-3" aria-hidden="true" />}
            <span>{busyEngine ? t("banner.restarting") : t("banner.restartEngine")}</span>
          </Button>
        </div>
      )}

      {/* Live Paused Breakpoints Banner */}
      {pausedBreakpoints.length > 0 && (
        <div className="gp-panel-enter gp-shell-banner flex shrink-0 items-center justify-between gap-3 border-b border-warning/40 bg-warning-soft px-3 py-1.5 text-xs text-warning">
          <div className="flex min-w-0 items-center gap-2">
            <OctagonPause className="h-4 w-4 shrink-0 animate-pulse" aria-hidden="true" />
            <span className="shrink-0 font-semibold">
              {t("banner.pausedTitle", { count: pausedBreakpoints.length })}
            </span>
            <Badge tone="warning" className="shrink-0 uppercase">
              {pausedBreakpoints[0].phase}
            </Badge>
            <span className="truncate font-mono-code text-[11px] text-fg">
              {pausedBreakpoints[0].method} {pausedBreakpoints[0].host}
              {pausedBreakpoints[0].path}
            </span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              variant="primary"
              size="xs"
              onClick={() => setActivePausedFlowId(pausedBreakpoints[0].flow_id)}
            >
              {t("banner.inspectEdit")}
            </Button>
            <Button
              variant="secondary"
              size="xs"
              onClick={() =>
                void resolvePausedBreakpoint(
                  pausedBreakpoints[0].flow_id,
                  "resume",
                  null,
                  pausedBreakpoints[0].pause_id,
                )
              }
            >
              <Play className="h-3 w-3" aria-hidden="true" />
              <span>{t("banner.resume")}</span>
            </Button>
            {pausedBreakpoints.length > 1 && (
              <Button
                variant="secondary"
                size="xs"
                onClick={() => void resumeAllBreakpoints("resume")}
              >
                {t("banner.resumeAll", { count: pausedBreakpoints.length })}
              </Button>
            )}
          </div>
        </div>
      )}

      {/* Pinned Diff Base Banner */}
      {diffBaseFlow && !diffModalOpen && (
        <div className="gp-panel-enter gp-shell-banner flex shrink-0 items-center justify-between gap-3 border-b border-cyan/25 bg-cyan-soft px-3.5 py-1.5 text-[11px] text-cyan">
          <div className="flex min-w-0 items-center gap-2">
            <GitCompare className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="font-medium">
              {t("banner.diffBase", { seq: diffBaseFlow.seq_id })}
            </span>
            <span className="truncate font-mono-code text-fg">
              {diffBaseFlow.method} {diffBaseFlow.host}
              {diffBaseFlow.path}
            </span>
            <span className="hidden md:inline text-fg-muted">— {t("banner.diffHint")}</span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button variant="secondary" size="xs" onClick={() => openDiffModal(diffBaseFlow.id)}>
              {t("banner.openDiff")}
            </Button>
            <button
              type="button"
              onClick={() => setDiffBaseFlowId(null)}
              aria-label={t("banner.clearDiffBase")}
              title={t("banner.clearDiffBase")}
              className="rounded-[var(--gp-radius-control)] p-0.5 text-fg-muted hover:bg-surface-hover hover:text-fg"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      {/* Live TUN / System Proxy Conflict Diagnostic Banner */}
      {hasProxyConflict && systemProxy?.diagnostic && (
        <div className="gp-panel-enter gp-shell-banner flex shrink-0 items-center justify-between gap-3 border-b border-warning/25 bg-warning-soft px-3.5 py-1.5 text-xs text-warning">
          <div className="flex min-w-0 items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0 leading-snug text-fg">
              <span className="font-medium text-warning">{t("banner.proxyConflictTitle")} </span>
              <span>{systemProxy.diagnostic.summary}</span>
              {systemProxy.diagnostic.suggestion && (
                <span className="ms-1.5 text-fg-secondary">{systemProxy.diagnostic.suggestion}</span>
              )}
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              variant="primary"
              size="xs"
              loading={busyLocalCapture}
              onClick={() => void switchToLocalCaptureFromConflict()}
            >
              {!busyLocalCapture && <Radar className="h-3 w-3" aria-hidden="true" />}
              <span>{t("banner.useLocalCapture")}</span>
            </Button>
            <Button
              variant="secondary"
              size="xs"
              disabled={recheckingProxy}
              onClick={() => void handleManualRecheck()}
            >
              <RefreshCw className={`h-3 w-3 ${recheckingProxy ? "animate-spin" : ""}`} aria-hidden="true" />
              <span>{recheckingProxy ? t("banner.checking") : t("banner.recheck")}</span>
            </Button>
          </div>
        </div>
      )}

      <div className="gp-shell-body flex flex-1 min-h-0 overflow-hidden">
        {/* Left Filter Sidebar (continuous width + translate transition; unmounts after collapse) */}
        <div
          data-open={sidebarOpen}
          data-resizing={resizingSidebar}
          aria-hidden={!sidebarOpen}
          onTransitionEnd={(e) => {
            if (e.target === e.currentTarget && e.propertyName === "width" && !sidebarOpen) {
              setSidebarMounted(false);
            }
          }}
          style={{ width: sidebarOpen ? sidebarWidth : 0 }}
          className="gp-sidebar-shell gp-shell-sidebar h-full shrink-0 overflow-hidden"
        >
          <div
            ref={sidebarInnerRef}
            style={{ width: sidebarWidth }}
            className="gp-sidebar-inner h-full"
          >
            {sidebarMounted && <FilterSidebar />}
          </div>
        </div>
        <div
          onMouseDown={sidebarOpen ? startSidebarResize : undefined}
          aria-hidden={!sidebarOpen}
          className={`gp-resizer shrink-0 transition-[width,opacity,background-color] duration-200 ${
            sidebarOpen
              ? "w-1 cursor-col-resize bg-transparent opacity-100 hover:bg-border-strong"
              : "pointer-events-none w-0 opacity-0"
          }`}
        />

        {/* Main Split Workspace: Virtual Flow Table + Inspector */}
        <main
          ref={workspaceRef}
          className={`gp-shell-main flex flex-1 min-w-0 min-h-0 overflow-hidden ${
            splitDirection === "vertical" ? "flex-col" : "flex-row"
          }`}
        >
          <div className="gp-shell-pane gp-shell-table-pane flex flex-1 flex-col min-w-0 min-h-0 overflow-hidden">
            <FlowWorkspaceBar />
            <div className="flex-1 min-h-0 overflow-hidden">
              {flowViewMode === "structure" ? <FlowStructureTree /> : <FlowTable />}
            </div>
          </div>

          {showRightPane && (
            <>
              <div
                onMouseDown={startSplitResize}
                className={`gp-resizer shrink-0 bg-border hover:bg-border-strong transition-colors ${
                  splitDirection === "vertical"
                    ? "h-1 w-full cursor-row-resize"
                    : "w-1 h-full cursor-col-resize"
                }`}
              />
              <div
                style={
                  splitDirection === "vertical"
                    ? { height: inspectorPercent }
                    : { width: inspectorPercent }
                }
                className="gp-panel-enter gp-shell-pane gp-shell-inspector-pane shrink-0 min-w-0 min-h-0 overflow-hidden"
              >
                {selectedFlowId ? (
                  <FlowInspector />
                ) : showingTreeSummary && selectedTreeNodeKey ? (
                  <TreeNodeSummaryPane nodeKey={selectedTreeNodeKey} />
                ) : (
                  <FilteredFlowSummaryPane />
                )}
              </div>
            </>
          )}
        </main>
      </div>

      <StatusBar />

      {/* Modals */}
      <AgentHubModal />
      <CaCertModal />
      <MobileConnectModal />
      <UpstreamProxyModal />
      <LocalCaptureModal />
      <SslRulesModal />
      <RulesModal />
      <BreakpointsModal />
      <BreakpointEditorModal />
      <ComposeModal />
      <DiffModal />
      <ProtoSchemasModal />
      <DecryptHooksModal />
      <HostMappingModal />
      <NetworkConditionModal />
      <RulesBundleModal />
      <SessionsModal />
      <SettingsModal />
      <UpdateModal />

      {/* HAR Drag-and-Drop Overlay */}
      {harDragActive && (
        <div
          onDragLeave={() => setHarDragActive(false)}
          className="gp-grid-paper pointer-events-none fixed inset-0 z-50 flex items-center justify-center opacity-95 backdrop-blur-xs"
        >
          <div className="gp-glass-panel flex flex-col items-center gap-2.5 rounded-[18px] border-dashed border-border-strong px-10 py-8">
            <Upload className="h-7 w-7 text-fg" aria-hidden="true" />
            <p className="text-sm font-medium text-fg">{t("sessions.importHar")}</p>
            <p className="text-xs text-fg-muted">{t("sessions.dropHarHint")}</p>
          </div>
        </div>
      )}

      {/* Floating Frosted Glass Toast Notification */}
      {toast && (
        <div
          key={toast.id}
          className={`gp-glass-floating gp-toast-enter fixed bottom-10 end-4 z-50 flex max-w-md items-center gap-2.5 rounded-[12px] px-3.5 py-2.5 text-xs ${
            toast.tone === "error"
              ? "border-danger/35 text-danger"
              : toast.tone === "warn"
                ? "border-warning/35 text-warning"
                : toast.tone === "success"
                  ? "border-success/35 text-success"
                  : "text-fg"
          }`}
        >
          {toast.tone === "error" || toast.tone === "warn" ? (
            <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          ) : toast.tone === "success" ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          ) : (
            <Info className="h-4 w-4 shrink-0 text-fg-secondary" aria-hidden="true" />
          )}
          <span className="leading-snug text-fg">{toast.message}</span>
          <button
            type="button"
            onClick={dismissToast}
            aria-label={t("common.close")}
            className="ms-1 rounded-[5px] p-0.5 text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
}
