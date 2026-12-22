import { useVirtualizer } from "@tanstack/react-virtual";
import {
  ChevronRight,
  Crosshair,
  Folder,
  FolderOpen,
  Globe,
  Layers,
  Lock,
  Wifi,
} from "lucide-react";
import { memo, useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import { formatLocalizedNumber, useT } from "@/i18n";
import { MAX_HAR_EXPORT_ENTRIES } from "@/services/engineApi";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { type UiDensity, usePreferencesStore } from "@/store/usePreferencesStore";
import type { FlowSummary } from "@/types/flow";
import {
  buildRulePatternForNode,
  collectNodeFlows,
  type FlatTreeRow,
  flattenStructureTree,
  getCachedStructureTree,
  type StructureLeafItem,
  type StructureTreeNode,
} from "@/utils/flowTree";
import {
  buildHostScopePattern,
  formatBytes,
  formatDuration,
  MAX_SCOPE_PATTERNS,
  methodBadgeClass,
  statusColorClass,
  upsertQueryToken,
} from "@/utils/format";
import { isHostDecrypted } from "@/utils/sslRules";
import { FlowContextMenu } from "./FlowContextMenu";
import { FlowEmptyState } from "./FlowEmptyState";
import { TreeNodeContextMenu } from "./TreeNodeContextMenu";
import { useFlowContextActions } from "./useFlowContextActions";

const HEADER_HEIGHT = 28;
const INDENT_STEP_PX = 16;

function rowHeightForDensity(density: UiDensity): number {
  if (density === "compact") return 26;
  if (density === "comfortable") return 36;
  return 30;
}

interface TreeGroupRowProps {
  node: StructureTreeNode;
  depth: number;
  expanded: boolean;
  hasChildren: boolean;
  selected: boolean;
  focusActive: boolean;
  locale: "en" | "zh-CN";
  onToggleExpand: (key: string) => void;
  onSelect: (key: string) => void;
  onContextMenu: (e: React.MouseEvent, node: StructureTreeNode) => void;
}

const TreeGroupRow = memo(function TreeGroupRow({
  node,
  depth,
  expanded,
  hasChildren,
  selected,
  focusActive,
  locale,
  onToggleExpand,
  onSelect,
  onContextMenu,
}: TreeGroupRowProps) {
  const { t } = useT();
  const isOrigin = node.kind === "origin";
  const isOther = node.kind === "other_group";
  const isWs = node.originScheme === "ws" || node.originScheme === "wss";
  const isHttps = node.originScheme === "https";
  const showFocusHighlight = focusActive && node.hasFocusedFlow && !isOther;

  const displayLabel = isOther
    ? t("structure.otherHosts", { count: node.children.length })
    : node.label;

  return (
    <div
      role="treeitem"
      aria-expanded={hasChildren ? expanded : undefined}
      aria-selected={selected}
      aria-level={depth + 1}
      data-testid={`tree-node-${node.key}`}
      data-node-kind={node.kind}
      onClick={() => onSelect(node.key)}
      onDoubleClick={() => {
        if (hasChildren) onToggleExpand(node.key);
      }}
      onContextMenu={(e) => onContextMenu(e, node)}
      style={{ paddingInlineStart: `${8 + depth * INDENT_STEP_PX}px` }}
      className={`gp-flow-row flex h-[var(--gp-row-height)] w-full cursor-pointer items-center justify-between gap-2 border-b border-border-subtle/75 pe-2.5 text-xs transition-colors select-none ${
        selected
          ? "bg-surface-active text-fg shadow-[inset_2px_0_0_var(--gp-accent)]"
          : isOther
            ? "bg-surface-subtle/40 text-fg-muted hover:bg-surface-hover"
            : showFocusHighlight
              ? "bg-cyan-soft/30 text-fg hover:bg-cyan-soft/50"
              : "text-fg-secondary hover:bg-surface-hover hover:text-fg"
      }`}
    >
      <div className="flex min-w-0 flex-1 items-center gap-1.5">
        <button
          type="button"
          tabIndex={-1}
          aria-label={expanded ? t("structure.collapseNode") : t("structure.expandNode")}
          data-testid={`tree-chevron-${node.key}`}
          onClick={(e) => {
            e.stopPropagation();
            if (hasChildren) onToggleExpand(node.key);
          }}
          className={`flex h-5 w-5 shrink-0 cursor-pointer items-center justify-center rounded-[4px] text-fg-muted hover:bg-surface-hover hover:text-fg ${
            hasChildren ? "" : "invisible pointer-events-none"
          }`}
        >
          <ChevronRight
            aria-hidden="true"
            className={`h-3.5 w-3.5 transition-transform duration-150 ${expanded ? "rotate-90" : ""}`}
          />
        </button>

        {isOther ? (
          <Layers className="h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
        ) : isOrigin ? (
          isWs ? (
            <Wifi className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
          ) : isHttps ? (
            <Lock className="h-3.5 w-3.5 shrink-0 text-success" aria-hidden="true" />
          ) : (
            <Globe className="h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
          )
        ) : expanded ? (
          <FolderOpen
            className={`h-3.5 w-3.5 shrink-0 ${showFocusHighlight ? "text-cyan" : "text-fg-muted"}`}
            aria-hidden="true"
          />
        ) : (
          <Folder
            className={`h-3.5 w-3.5 shrink-0 ${showFocusHighlight ? "text-cyan" : "text-fg-muted"}`}
            aria-hidden="true"
          />
        )}

        <span
          title={isOrigin ? node.originKey : isOther ? displayLabel : `${node.originKey}${node.fullPath}`}
          className={`truncate font-mono-code ${
            isOrigin
              ? "font-medium text-fg"
              : isOther
                ? "font-sans font-medium italic text-fg-muted"
                : showFocusHighlight || selected
                  ? "font-medium text-fg"
                  : "text-fg-secondary"
          }`}
        >
          {displayLabel}
        </span>

        {showFocusHighlight && (
          <Crosshair
            aria-label={t("scope.focusedBadge")}
            className="h-3 w-3 shrink-0 text-cyan"
          />
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5 font-mono-code text-[10px]">
        {node.activeCount > 0 && (
          <span
            title={t("structure.activeFlowsTip", { count: node.activeCount })}
            className="h-1.5 w-1.5 rounded-full bg-accent animate-pulse"
          />
        )}
        {node.errorCount > 0 && (
          <span
            data-testid={`tree-node-errors-${node.key}`}
            className="rounded-[4px] bg-danger-soft px-1.5 py-0.5 font-medium text-danger tabular-nums"
          >
            {t("structure.errorCountShort", { count: node.errorCount })}
          </span>
        )}
        <span
          data-testid={`tree-node-count-${node.key}`}
          className="min-w-[24px] rounded-[4px] bg-surface-subtle px-1.5 py-0.5 text-center text-fg-muted tabular-nums"
        >
          {formatLocalizedNumber(node.count, locale)}
        </span>
      </div>
    </div>
  );
});

interface TreeLeafRowProps {
  leaf: StructureLeafItem;
  depth: number;
  selected: boolean;
  isDiffBase: boolean;
  focusActive: boolean;
  onSelect: (flowId: string) => void;
  onContextMenu: (e: React.MouseEvent, flow: FlowSummary) => void;
}

const TreeLeafRow = memo(function TreeLeafRow({
  leaf,
  depth,
  selected,
  isDiffBase,
  focusActive,
  onSelect,
  onContextMenu,
}: TreeLeafRowProps) {
  const { t } = useT();
  const { flow } = leaf;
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

  return (
    <div
      role="treeitem"
      aria-selected={selected}
      aria-level={depth + 1}
      data-testid={`tree-leaf-${flow.id}`}
      onClick={() => onSelect(flow.id)}
      onContextMenu={(e) => onContextMenu(e, flow)}
      style={{ paddingInlineStart: `${8 + depth * INDENT_STEP_PX}px` }}
      className={`gp-flow-row flex h-[var(--gp-row-height)] w-full cursor-pointer items-center justify-between gap-2 border-b border-border-subtle/75 pe-2.5 text-xs font-mono-code transition-colors select-none ${
        selected
          ? "bg-surface-active text-fg shadow-[inset_2px_0_0_var(--gp-accent)]"
          : isPaused
            ? "bg-warning-soft text-warning hover:opacity-95"
            : flow.state === "error" || flow.tls_error_category
              ? "bg-danger-soft/55 text-fg hover:bg-danger-soft/80"
              : focusActive && leaf.isFocused
                ? "bg-cyan-soft/20 text-fg-secondary hover:bg-cyan-soft/40"
                : isPassthrough
                  ? "text-fg-muted hover:bg-surface-hover"
                  : "text-fg-secondary hover:bg-surface-hover"
      }`}
    >
      <div className="flex min-w-0 flex-1 items-center gap-1.5">
        <span className="inline-block w-5 shrink-0" aria-hidden="true" />
        <span
          className={`gp-method-badge shrink-0 rounded-[var(--gp-radius-badge)] border px-1.5 py-0.2 text-[10px] font-medium tracking-tight ${methodBadgeClass(flow.method)}`}
        >
          {flow.method}
        </span>
        <span
          className={`w-10 shrink-0 truncate text-[11px] font-medium tabular-nums ${statusColorClass(flow.status_code, flow.state, flow.tls_error_category)}`}
        >
          {statusText}
        </span>
        <span
          title={flow.path}
          className="truncate text-fg-secondary"
        >
          {isPassthrough ? t("flow.encryptedTunnel") : leaf.label}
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
        {flow.event_count > 0 && (
          <span className="shrink-0 rounded bg-accent-soft px-1 text-[10px] text-accent">
            {t("flow.evtCount", { count: flow.event_count })}
          </span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-3 text-[11px] tabular-nums text-fg-muted">
        <span className="hidden sm:inline w-16 text-right">{formatBytes(flow.res_size_bytes)}</span>
        <span className="w-14 text-right text-fg-secondary">{formatDuration(flow.duration_ms)}</span>
      </div>
    </div>
  );
});

export function FlowStructureTree() {
  const { t, locale } = useT();
  const density = usePreferencesStore((s) => s.density);
  const focusEnabled = usePreferencesStore((s) => s.focusEnabled);
  const focusPatterns = usePreferencesStore((s) => s.focusPatterns);
  const toggleFocusPattern = usePreferencesStore((s) => s.toggleFocusPattern);
  const setFocusEnabled = usePreferencesStore((s) => s.setFocusEnabled);
  const addExcludePattern = usePreferencesStore((s) => s.addExcludePattern);
  const rowHeight = rowHeightForDensity(density);

  const items = useFlowStore((s) => s.items);
  const showEmpty = useFlowStore((s) => !s.items.length && s.queryStatus !== "loading");
  const selectedFlowId = useFlowStore((s) => s.selectedFlowId);
  const selectFlow = useFlowStore((s) => s.selectFlow);
  const setHostFilter = useFlowStore((s) => s.setHostFilter);
  const setQuery = useFlowStore((s) => s.setQuery);

  const sslRules = useAppStore((s) => s.sslRules);
  const toggleSslDomain = useAppStore((s) => s.toggleSslDomain);
  const addQuickBreakpoint = useAppStore((s) => s.addQuickBreakpoint);
  const exportHar = useAppStore((s) => s.exportHar);
  const showToast = useAppStore((s) => s.showToast);

  const selectedTreeNodeKey = useLayoutStore((s) => s.selectedTreeNodeKey);
  const treeExpandedKeys = useLayoutStore((s) => s.treeExpandedKeys);
  const setSelectedTreeNodeKey = useLayoutStore((s) => s.setSelectedTreeNodeKey);
  const toggleTreeNodeExpanded = useLayoutStore((s) => s.toggleTreeNodeExpanded);
  const setTreeNodeExpanded = useLayoutStore((s) => s.setTreeNodeExpanded);
  const setSummaryPanelOpen = useLayoutStore((s) => s.setSummaryPanelOpen);
  const openRulesModal = useLayoutStore((s) => s.openRulesModal);
  const diffBaseFlowId = useLayoutStore((s) => s.diffBaseFlowId);

  const flowActions = useFlowContextActions();

  const parentRef = useRef<HTMLDivElement>(null);
  const [nodeCtxMenu, setNodeCtxMenu] = useState<{
    x: number;
    y: number;
    node: StructureTreeNode;
  } | null>(null);
  const [leafCtxMenu, setLeafCtxMenu] = useState<{
    x: number;
    y: number;
    flow: FlowSummary;
  } | null>(null);

  const tree = useMemo(
    () => getCachedStructureTree(items, focusEnabled, focusPatterns),
    [items, focusEnabled, focusPatterns],
  );

  const flatRows: FlatTreeRow[] = useMemo(
    () => flattenStructureTree(tree, treeExpandedKeys),
    [tree, treeExpandedKeys],
  );

  const rowVirtualizer = useVirtualizer({
    count: flatRows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => rowHeight,
    overscan: 20,
    scrollMargin: HEADER_HEIGHT,
    scrollPaddingStart: HEADER_HEIGHT,
  });

  useLayoutEffect(() => {
    rowVirtualizer.measure();
  }, [rowHeight, rowVirtualizer]);

  const diffBaseFlow = diffBaseFlowId
    ? items.find((f) => f.id === diffBaseFlowId) ?? null
    : null;

  const handleSelectNode = useCallback(
    (key: string) => {
      selectFlow(null);
      setSummaryPanelOpen(false);
      setSelectedTreeNodeKey(key);
    },
    [selectFlow, setSummaryPanelOpen, setSelectedTreeNodeKey],
  );

  const handleSelectLeaf = useCallback(
    (flowId: string) => {
      setSelectedTreeNodeKey(null);
      setSummaryPanelOpen(false);
      selectFlow(flowId);
    },
    [selectFlow, setSummaryPanelOpen, setSelectedTreeNodeKey],
  );

  const handleNodeContextMenu = useCallback((e: React.MouseEvent, node: StructureTreeNode) => {
    e.preventDefault();
    setLeafCtxMenu(null);
    setNodeCtxMenu({ x: e.clientX, y: e.clientY, node });
  }, []);

  const handleLeafContextMenu = useCallback((e: React.MouseEvent, flow: FlowSummary) => {
    e.preventDefault();
    setNodeCtxMenu(null);
    setLeafCtxMenu({ x: e.clientX, y: e.clientY, flow });
  }, []);

  const activeRowKey = selectedFlowId ? `leaf:${selectedFlowId}` : selectedTreeNodeKey;

  const selectRowByIndex = useCallback(
    (idx: number) => {
      const target = flatRows[idx];
      if (!target) return;
      if (target.rowType === "node") {
        handleSelectNode(target.key);
      } else {
        handleSelectLeaf(target.leaf.flow.id);
      }
      rowVirtualizer.scrollToIndex(idx, { align: "auto" });
    },
    [flatRows, handleSelectLeaf, handleSelectNode, rowVirtualizer],
  );

  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (flatRows.length === 0) return;
      const curIdx = activeRowKey ? flatRows.findIndex((r) => r.key === activeRowKey) : -1;

      if (e.key === "ArrowDown") {
        e.preventDefault();
        const nextIdx = curIdx < 0 ? 0 : Math.min(flatRows.length - 1, curIdx + 1);
        selectRowByIndex(nextIdx);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        const prevIdx = curIdx <= 0 ? 0 : curIdx - 1;
        selectRowByIndex(prevIdx);
        return;
      }
      if (e.key === "ArrowRight") {
        if (curIdx < 0) return;
        const cur = flatRows[curIdx];
        if (cur.rowType === "node" && cur.hasChildren) {
          e.preventDefault();
          if (!cur.expanded) {
            setTreeNodeExpanded(cur.key, true);
          } else if (curIdx + 1 < flatRows.length) {
            selectRowByIndex(curIdx + 1);
          }
        }
        return;
      }
      if (e.key === "ArrowLeft") {
        if (curIdx < 0) return;
        const cur = flatRows[curIdx];
        e.preventDefault();
        if (cur.rowType === "node" && cur.expanded) {
          setTreeNodeExpanded(cur.key, false);
          return;
        }
        const parentKey =
          cur.rowType === "leaf" ? cur.parentKey : (tree.parentMap.get(cur.key) ?? null);
        if (parentKey) {
          const parentIdx = flatRows.findIndex((r) => r.key === parentKey);
          if (parentIdx >= 0) selectRowByIndex(parentIdx);
        }
        return;
      }
      if (e.key === "Enter" || e.key === " ") {
        if (curIdx < 0) return;
        const cur = flatRows[curIdx];
        if (cur.rowType === "node" && cur.hasChildren) {
          e.preventDefault();
          toggleTreeNodeExpanded(cur.key);
        }
      }
    },
    [
      activeRowKey,
      flatRows,
      selectRowByIndex,
      setTreeNodeExpanded,
      toggleTreeNodeExpanded,
      tree.parentMap,
    ],
  );

  const handleToggleNodeFocus = useCallback(
    (node: StructureTreeNode) => {
      if (!node.scopePattern) return;
      const before = usePreferencesStore.getState();
      const wasActiveMatch = before.focusEnabled && before.focusPatterns.includes(node.scopePattern);
      const added = toggleFocusPattern(node.scopePattern);
      if (!added && !wasActiveMatch) {
        showToast("warn", t("toast.scopeLimitReached", { max: MAX_SCOPE_PATTERNS }));
        return;
      }
      showToast(
        "info",
        added
          ? t("toast.focusAdded", { pattern: node.scopePattern })
          : t("toast.focusRemoved", { pattern: node.scopePattern }),
      );
    },
    [toggleFocusPattern, showToast, t],
  );

  const handleExcludeNode = useCallback(
    (node: StructureTreeNode) => {
      if (!node.scopePattern) return;
      const added = addExcludePattern(node.scopePattern);
      if (!added) {
        showToast("warn", t("toast.scopeLimitReached", { max: MAX_SCOPE_PATTERNS }));
        return;
      }
      if (
        selectedTreeNodeKey === node.key ||
        selectedTreeNodeKey?.startsWith(`${node.key}|`) ||
        selectedTreeNodeKey?.startsWith(`${node.key}/`)
      ) {
        setSelectedTreeNodeKey(null);
      }
      showToast("info", t("toast.excludeAdded", { pattern: added }));
    },
    [addExcludePattern, selectedTreeNodeKey, setSelectedTreeNodeKey, showToast, t],
  );

  const handleFilterNode = useCallback(
    (node: StructureTreeNode) => {
      if (!node.host) return;
      setHostFilter(node.host);
      if (node.kind === "directory" && node.fullPath) {
        const curQuery = useFlowStore.getState().filter.query;
        setQuery(upsertQueryToken(curQuery, "path:", node.fullPath));
      }
    },
    [setHostFilter, setQuery],
  );

  const handleNodeMapLocal = useCallback(
    (node: StructureTreeNode) => {
      const pattern = buildRulePatternForNode(node);
      openRulesModal({
        tab: "local",
        urlPattern: pattern,
        name: `Mock ${pattern}`,
      });
    },
    [openRulesModal],
  );

  const handleNodeMapRemote = useCallback(
    (node: StructureTreeNode) => {
      const pattern = buildRulePatternForNode(node);
      openRulesModal({
        tab: "remote",
        urlPattern: pattern,
        name: `Redirect ${pattern}`,
      });
    },
    [openRulesModal],
  );

  const handleNodeRewrite = useCallback(
    (node: StructureTreeNode) => {
      const pattern = buildRulePatternForNode(node);
      openRulesModal({
        tab: "modify",
        urlPattern: pattern,
        name: `Rewrite ${pattern}`,
      });
    },
    [openRulesModal],
  );

  const handleNodeAddBreakpoint = useCallback(
    (node: StructureTreeNode) => {
      const pattern = buildRulePatternForNode(node);
      void addQuickBreakpoint({
        urlPattern: pattern,
        name: `Break ${pattern}`,
        breakRequest: true,
        breakResponse: true,
      });
    },
    [addQuickBreakpoint],
  );

  const handleNodeExportHar = useCallback(
    (node: StructureTreeNode) => {
      const nodeFlows = collectNodeFlows(node);
      const exportable = nodeFlows.filter((f) => f.state !== "passthrough");
      if (exportable.length === 0) {
        showToast("info", t("toast.exportHarEmptyNode"));
        return;
      }
      const truncated = exportable.length > MAX_HAR_EXPORT_ENTRIES;
      const selected = truncated ? exportable.slice(-MAX_HAR_EXPORT_ENTRIES) : exportable;
      void exportHar({
        flowIds: selected.map((f) => f.id),
        ...(truncated ? { truncatedFromTotal: exportable.length } : {}),
      });
    },
    [exportHar, showToast, t],
  );

  const leafHostPattern = leafCtxMenu
    ? buildHostScopePattern(
        leafCtxMenu.flow.host,
        leafCtxMenu.flow.port,
        leafCtxMenu.flow.scheme,
        leafCtxMenu.flow.protocol,
      )
    : "";

  return (
    <div
      data-empty={showEmpty}
      data-testid="flow-structure-tree"
      className="gp-table-container flex h-full w-full flex-col bg-canvas overflow-hidden outline-none"
      tabIndex={0}
      onKeyDown={handleKeyDown}
    >
      {showEmpty ? (
        <div className="flex flex-1 flex-col overflow-auto">
          <div className="gp-table-header flex h-7 shrink-0 items-center justify-between border-b border-border bg-surface/95 px-2.5 text-[11px] font-medium text-fg-muted select-none">
            <span>{t("structure.colResource")}</span>
            <div className="flex items-center gap-3">
              <span className="hidden sm:inline w-16 text-right">{t("table.colSize")}</span>
              <span className="w-14 text-right">{t("table.colDuration")}</span>
            </div>
          </div>
          <FlowEmptyState />
        </div>
      ) : (
        <div
          ref={parentRef}
          className="relative flex-1 overflow-auto [overflow-anchor:none]"
        >
          <div className="flex min-h-full w-full flex-col">
            <div className="gp-table-header sticky top-0 z-10 flex h-7 shrink-0 items-center justify-between border-b border-border bg-surface/95 px-2.5 text-[11px] font-medium text-fg-muted select-none backdrop-blur-xs">
              <span>{t("structure.colResource")}</span>
              <div className="flex items-center gap-3">
                <span className="hidden sm:inline w-16 text-right">{t("table.colSize")}</span>
                <span className="w-14 text-right">{t("table.colDuration")}</span>
              </div>
            </div>

            <div
              role="tree"
              aria-label={t("structure.treeAriaLabel")}
              style={{
                height: `${rowVirtualizer.getTotalSize()}px`,
                width: "100%",
                position: "relative",
              }}
            >
              {rowVirtualizer.getVirtualItems().map((vRow) => {
                const row = flatRows[vRow.index];
                if (!row) return null;
                return (
                  <div
                    key={row.key}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start - HEADER_HEIGHT}px)`,
                    }}
                  >
                    {row.rowType === "node" ? (
                      <TreeGroupRow
                        node={row.node}
                        depth={row.depth}
                        expanded={row.expanded}
                        hasChildren={row.hasChildren}
                        selected={row.key === selectedTreeNodeKey && selectedFlowId === null}
                        focusActive={tree.focusActive}
                        locale={locale}
                        onToggleExpand={toggleTreeNodeExpanded}
                        onSelect={handleSelectNode}
                        onContextMenu={handleNodeContextMenu}
                      />
                    ) : (
                      <TreeLeafRow
                        leaf={row.leaf}
                        depth={row.depth}
                        selected={row.leaf.flow.id === selectedFlowId}
                        isDiffBase={row.leaf.flow.id === diffBaseFlowId}
                        focusActive={tree.focusActive}
                        onSelect={handleSelectLeaf}
                        onContextMenu={handleLeafContextMenu}
                      />
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {nodeCtxMenu && (
        <TreeNodeContextMenu
          x={nodeCtxMenu.x}
          y={nodeCtxMenu.y}
          node={nodeCtxMenu.node}
          isDecrypted={
            nodeCtxMenu.node.kind === "origin"
              ? isHostDecrypted(
                  nodeCtxMenu.node.host,
                  sslRules,
                  nodeCtxMenu.node.port ?? 443,
                )
              : false
          }
          isFocused={
            focusEnabled &&
            Boolean(nodeCtxMenu.node.scopePattern) &&
            focusPatterns.includes(nodeCtxMenu.node.scopePattern)
          }
          onClose={() => setNodeCtxMenu(null)}
          onShowSummary={(n) => handleSelectNode(n.key)}
          onToggleFocus={handleToggleNodeFocus}
          onDisableFocus={() => setFocusEnabled(false)}
          onExclude={handleExcludeNode}
          onFilterNode={handleFilterNode}
          onToggleSsl={(host, enable, wildcard, port) =>
            void toggleSslDomain(host, enable, wildcard, port)
          }
          onMapLocal={handleNodeMapLocal}
          onMapRemote={handleNodeMapRemote}
          onRewrite={handleNodeRewrite}
          onAddBreakpoint={handleNodeAddBreakpoint}
          onExportHar={handleNodeExportHar}
        />
      )}

      {leafCtxMenu && (
        <FlowContextMenu
          x={leafCtxMenu.x}
          y={leafCtxMenu.y}
          flow={leafCtxMenu.flow}
          isDecrypted={isHostDecrypted(
            leafCtxMenu.flow.host,
            sslRules,
            leafCtxMenu.flow.port,
          )}
          isFocusedHost={focusEnabled && focusPatterns.includes(leafHostPattern)}
          diffBaseSeqId={
            diffBaseFlow && diffBaseFlow.id !== leafCtxMenu.flow.id ? diffBaseFlow.seq_id : null
          }
          onClose={() => setLeafCtxMenu(null)}
          {...flowActions}
        />
      )}
    </div>
  );
}
