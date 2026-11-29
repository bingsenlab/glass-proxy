import {
  AlertTriangle,
  ArrowRightLeft,
  Binary,
  ChevronDown,
  ChevronRight,
  Columns2,
  Download,
  FileCode2,
  FolderArchive,
  Gauge,
  GitCompare,
  Globe,
  KeyRound,
  Lock,
  LockOpen,
  Network,
  OctagonPause,
  Package,
  PanelLeft,
  Pause,
  Play,
  Radar,
  Rows2,
  Send,
  Settings,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  Trash2,
  Upload,
  Wrench,
} from "lucide-react";
import { useEffect, useRef } from "react";
import { Badge, PopoverPanel, Switch } from "@/components/ui";
import { useT } from "@/i18n";
import { toggleWindowMaximize } from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import { SearchBar } from "./SearchBar";

function shortUpstreamLabel(url: string): string {
  try {
    const u = new URL(url);
    return `${u.hostname}:${u.port}`;
  } catch {
    return url;
  }
}

export function TopToolbar() {
  const { t } = useT();
  const toolbarRef = useRef<HTMLDivElement>(null);

  const platformInfo = usePreferencesStore((s) => s.platformInfo);

  const recording = useAppStore((s) => s.recording);
  const localCapture = useAppStore((s) => s.localCapture);
  const localCaptureFilter = useAppStore((s) => s.localCaptureFilter);
  const wireguardEnabled = useAppStore((s) => s.wireguardEnabled);
  const wireguardPort = useAppStore((s) => s.wireguardPort);
  const sslRules = useAppStore((s) => s.sslRules);
  const rewriteRules = useAppStore((s) => s.rewriteRules);
  const breakpoints = useAppStore((s) => s.breakpoints);
  const pausedBreakpoints = useAppStore((s) => s.pausedBreakpoints);
  const protoSchemas = useAppStore((s) => s.protoSchemas);
  const decryptHooks = useAppStore((s) => s.decryptHooks);
  const hostMapping = useAppStore((s) => s.hostMapping);
  const networkProfile = useAppStore((s) => s.networkProfile);
  const systemProxy = useAppStore((s) => s.systemProxy);
  const caCert = useAppStore((s) => s.caCert);
  const connection = useAppStore((s) => s.connection);
  const busyProxy = useAppStore((s) => s.busyProxy);
  const busyLocalCapture = useAppStore((s) => s.busyLocalCapture);
  const toggleRecording = useAppStore((s) => s.toggleRecording);
  const setLocalCapture = useAppStore((s) => s.setLocalCapture);
  const clearSession = useAppStore((s) => s.clearSession);
  const toggleProxy = useAppStore((s) => s.toggleProxy);

  const sidebarOpen = useLayoutStore((s) => s.sidebarOpen);
  const splitDirection = useLayoutStore((s) => s.splitDirection);
  const toggleSidebar = useLayoutStore((s) => s.toggleSidebar);
  const toggleSplitDirection = useLayoutStore((s) => s.toggleSplitDirection);
  const setCertModalOpen = useLayoutStore((s) => s.setCertModalOpen);
  const setMobileModalOpen = useLayoutStore((s) => s.setMobileModalOpen);
  const setUpstreamModalOpen = useLayoutStore((s) => s.setUpstreamModalOpen);
  const setLocalCaptureModalOpen = useLayoutStore((s) => s.setLocalCaptureModalOpen);
  const setSslRulesModalOpen = useLayoutStore((s) => s.setSslRulesModalOpen);
  const openRulesModal = useLayoutStore((s) => s.openRulesModal);
  const setBreakpointsModalOpen = useLayoutStore((s) => s.setBreakpointsModalOpen);
  const setActivePausedFlowId = useLayoutStore((s) => s.setActivePausedFlowId);
  const openComposeModal = useLayoutStore((s) => s.openComposeModal);
  const openDiffModal = useLayoutStore((s) => s.openDiffModal);
  const setProtoModalOpen = useLayoutStore((s) => s.setProtoModalOpen);
  const setHooksModalOpen = useLayoutStore((s) => s.setHooksModalOpen);
  const setSettingsModalOpen = useLayoutStore((s) => s.setSettingsModalOpen);
  const setSessionsModalOpen = useLayoutStore((s) => s.setSessionsModalOpen);
  const setHostMappingModalOpen = useLayoutStore((s) => s.setHostMappingModalOpen);
  const setNetworkModalOpen = useLayoutStore((s) => s.setNetworkModalOpen);
  const setRulesBundleModalOpen = useLayoutStore((s) => s.setRulesBundleModalOpen);

  // Roving tabindex fallback only when native `focusgroup` is unsupported
  useEffect(() => {
    const bar = toolbarRef.current;
    if (!bar || (typeof HTMLElement !== "undefined" && "focusGroup" in HTMLElement.prototype)) {
      return;
    }
    const getItems = () =>
      Array.from(bar.querySelectorAll<HTMLButtonElement>("button[data-toolbar-item='true']"));

    const syncInitial = () => {
      const items = getItems();
      if (items.length > 0 && !items.some((el) => el.tabIndex === 0)) {
        items.forEach((b, i) => {
          b.tabIndex = i === 0 ? 0 : -1;
        });
      }
    };
    syncInitial();

    const onFocusIn = (e: FocusEvent) => {
      const target = e.target as HTMLButtonElement | null;
      const items = getItems();
      if (target && items.includes(target)) {
        items.forEach((b) => {
          b.tabIndex = b === target ? 0 : -1;
        });
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement) return;
      const items = getItems();
      const idx = items.indexOf(document.activeElement as HTMLButtonElement);
      if (idx === -1) return;
      const rtl = getComputedStyle(bar).direction === "rtl";
      let next = -1;
      if (e.key === "ArrowRight") next = (idx + (rtl ? -1 : 1) + items.length) % items.length;
      else if (e.key === "ArrowLeft") next = (idx + (rtl ? 1 : -1) + items.length) % items.length;
      else if (e.key === "Home") next = 0;
      else if (e.key === "End") next = items.length - 1;
      if (next >= 0) {
        e.preventDefault();
        items[next]?.focus();
      }
    };

    bar.addEventListener("focusin", onFocusIn);
    bar.addEventListener("keydown", onKeyDown);
    return () => {
      bar.removeEventListener("focusin", onFocusIn);
      bar.removeEventListener("keydown", onKeyDown);
    };
  }, []);

  const activeRewriteCount =
    (rewriteRules?.map_local_enabled
      ? rewriteRules.map_local_rules.filter((r) => r.enabled).length
      : 0) +
    (rewriteRules?.map_remote_enabled
      ? rewriteRules.map_remote_rules.filter((r) => r.enabled).length
      : 0);
  const activeBpCount = breakpoints?.enabled
    ? breakpoints.rules.filter((r) => r.enabled).length
    : 0;
  const pausedCount = pausedBreakpoints.length;
  const activeHooksCount = decryptHooks?.enabled
    ? decryptHooks.hooks.filter((h) => h.enabled).length
    : 0;
  const activeHostMapCount = hostMapping?.enabled
    ? hostMapping.rules.filter((r) => r.enabled).length
    : 0;
  const networkConditionActive = Boolean(networkProfile?.active);
  const schemaCount = protoSchemas?.schemas.length ?? 0;
  const sslEnabledCount = sslRules?.include_rules.filter((r) => r.enabled).length ?? 0;
  const sslMode = sslRules?.mode ?? "allowlist";
  const totalToolsBadge =
    activeRewriteCount +
    activeBpCount +
    activeHooksCount +
    activeHostMapCount +
    (networkConditionActive ? 1 : 0);

  const proxyEnabled = systemProxy?.enabled ?? false;
  const proxyShadowed =
    proxyEnabled &&
    !localCapture &&
    systemProxy?.diagnostic != null &&
    !systemProxy.diagnostic.effectiveGlobally;
  const certTrusted = caCert?.trusted ?? false;
  const upstreamUrl = connection?.upstreamProxy ?? null;
  const listenLan = connection?.listenLan ?? false;

  // Primary Capture badge summary
  const captureActive = localCapture || proxyEnabled || wireguardEnabled || listenLan;
  const captureNeedsAttention = proxyShadowed || (caCert != null && !certTrusted);
  const captureSummaryLabel = proxyShadowed
    ? t("toolbar.captureModeConflict")
    : localCapture
      ? t("toolbar.captureModeLocal")
      : proxyEnabled
        ? t("toolbar.captureModeSystem")
        : wireguardEnabled
          ? `WireGuard :${wireguardPort}`
          : listenLan
            ? `LAN :${connection?.proxyPort ?? 8888}`
            : t("toolbar.captureModeIdle");

  const handleTitlebarDoubleClick = (e: React.MouseEvent<HTMLElement>) => {
    const target = e.target as HTMLElement;
    if (target.closest("button, input, a, [popover]")) return;
    void toggleWindowMaximize();
  };

  return (
    <header
      data-tauri-drag-region
      onDoubleClick={handleTitlebarDoubleClick}
      className={`flex h-11 shrink-0 items-center gap-2 border-b border-border bg-surface/92 pe-3 backdrop-blur-md shadow-[var(--gp-highlight)] select-none ${
        platformInfo.overlayTitlebar ? "ps-[86px]" : "ps-3"
      }`}
    >
      <div
        ref={toolbarRef}
        role="toolbar"
        aria-label={t("toolbar.ariaLabel")}
        data-tauri-drag-region
        className="flex flex-1 min-w-0 items-center gap-2"
        {...({ focusgroup: "toolbar wrap" } as Record<string, string>)}
      >
        {/* Group 1: Navigation & Recording */}
        <div role="group" aria-label={t("toolbar.recording")} className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            data-toolbar-item="true"
            aria-pressed={sidebarOpen}
            aria-label={t("toolbar.toggleSidebar")}
            title={t("toolbar.toggleSidebar")}
            onClick={toggleSidebar}
            className="flex h-7 w-7 cursor-pointer items-center justify-center rounded-[6px] border border-transparent text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg"
          >
            <PanelLeft className="h-3.5 w-3.5" aria-hidden="true" />
          </button>

          <button
            type="button"
            data-toolbar-item="true"
            aria-pressed={recording}
            aria-label={recording ? t("toolbar.pauseRecordingTip") : t("toolbar.resumeRecordingTip")}
            title={recording ? t("toolbar.pauseRecordingTip") : t("toolbar.resumeRecordingTip")}
            onClick={() => void toggleRecording()}
            className={`flex h-7 cursor-pointer items-center gap-1.5 rounded-[6px] border px-2.5 text-xs font-medium transition-colors ${
              recording
                ? "border-danger/25 bg-danger-soft text-danger hover:border-danger/45"
                : "border-border bg-field text-fg-secondary shadow-[var(--gp-shadow-low)] hover:bg-surface-hover hover:text-fg"
            }`}
          >
            {recording ? (
              <>
                <span className="h-1.5 w-1.5 rounded-full bg-danger animate-pulse" aria-hidden="true" />
                <Pause className="h-3 w-3" aria-hidden="true" />
                <span className="hidden lg:inline">{t("toolbar.recording")}</span>
              </>
            ) : (
              <>
                <Play className="h-3 w-3 text-success" aria-hidden="true" />
                <span className="hidden lg:inline">{t("toolbar.paused")}</span>
              </>
            )}
          </button>

          <button
            type="button"
            data-toolbar-item="true"
            aria-label={t("toolbar.clearSessionTip")}
            title={t("toolbar.clearSessionTip")}
            onClick={() => void clearSession()}
            className="flex h-7 w-7 cursor-pointer items-center justify-center rounded-[6px] border border-transparent text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        <span role="separator" aria-orientation="vertical" className="h-4 w-px shrink-0 bg-border-subtle" />

        {/* Group 2: Capture Center (Frosted Glass Progressive Disclosure Popover) */}
        <div role="group" aria-label={t("toolbar.captureCenter")} className="flex shrink-0 items-center">
          <PopoverPanel
            align="start"
            className="w-[360px] p-0"
            renderTrigger={({ popoverId, open, triggerRef }) => (
              <button
                ref={triggerRef}
                type="button"
                data-toolbar-item="true"
                popoverTarget={popoverId}
                aria-expanded={open}
                title={t("toolbar.captureCenterTip")}
                className={`relative flex h-7 cursor-pointer items-center gap-1.5 rounded-[6px] border px-2.5 text-xs font-medium transition-colors ${
                  proxyShadowed
                    ? "border-warning/35 bg-warning-soft text-warning"
                    : localCapture
                      ? "border-violet/30 bg-violet-soft text-violet"
                      : captureActive
                        ? "border-success/30 bg-success-soft text-success"
                        : open
                          ? "border-border-strong bg-accent-soft text-fg"
                          : "border-border bg-field text-fg-secondary shadow-[var(--gp-shadow-low)] hover:bg-surface-hover hover:text-fg"
                }`}
              >
                {proxyShadowed ? (
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                ) : localCapture ? (
                  <Radar className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                ) : (
                  <Globe className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                )}
                <span className="max-w-[120px] truncate">{captureSummaryLabel}</span>
                {captureNeedsAttention && !proxyShadowed && (
                  <span
                    aria-hidden="true"
                    className="h-1.5 w-1.5 rounded-full bg-warning"
                    title={t("toolbar.caUntrusted")}
                  />
                )}
                <ChevronDown className="h-3 w-3 opacity-65" aria-hidden="true" />
              </button>
            )}
          >
            {({ close }) => (
              <div className="text-xs">
                {/* Section 1: Capture Modes (Hairline-divided rows inside frosted glass — no nested cards) */}
                <div className="px-4 pt-3.5 pb-3">
                  <div className="mb-1.5 text-[11px] font-medium text-fg-muted">
                    {t("toolbar.captureSectionSources")}
                  </div>

                  <div className="divide-y divide-border-subtle">
                    <div className="py-2.5">
                      <Switch
                        checked={proxyEnabled}
                        disabled={busyProxy || !connection}
                        onChange={() => void toggleProxy()}
                        label={
                          <span className="flex items-center gap-1.5">
                            <Globe className="h-3.5 w-3.5 text-success shrink-0" aria-hidden="true" />
                            <span>{t("toolbar.systemProxy")}</span>
                            {proxyShadowed && <Badge tone="warning">{t("common.conflict")}</Badge>}
                          </span>
                        }
                        description={t("toolbar.systemProxyDesc")}
                      />
                    </div>

                    <div className="pt-2.5 pb-1">
                      <Switch
                        checked={localCapture}
                        disabled={busyLocalCapture || !connection}
                        onChange={(next) => void setLocalCapture(next)}
                        label={
                          <span className="flex items-center gap-1.5">
                            <Radar className="h-3.5 w-3.5 text-violet shrink-0" aria-hidden="true" />
                            <span>{t("toolbar.localCapture")}</span>
                          </span>
                        }
                        description={t("toolbar.localCaptureDesc")}
                      />
                      <div className="mt-2.5 flex items-center justify-between gap-2 rounded-[6px] border border-border-subtle bg-field/70 px-2.5 py-1.5">
                        <span className="truncate font-mono-code text-[11px] text-fg-muted">
                          {localCaptureFilter || t("toolbar.localCaptureFilter")}
                        </span>
                        <button
                          type="button"
                          onClick={() => {
                            close();
                            setLocalCaptureModalOpen(true);
                          }}
                          className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-[5px] px-2 py-0.5 text-[11px] font-medium text-fg hover:bg-accent-soft transition-colors"
                        >
                          <SlidersHorizontal className="h-3 w-3 text-fg-secondary" aria-hidden="true" />
                          <span>{t("common.configure")}</span>
                        </button>
                      </div>
                    </div>
                  </div>
                </div>

                <div className="h-px bg-border" />

                {/* Section 2: Network Chain & Devices */}
                <div className="px-2 pt-3 pb-2.5">
                  <div className="mb-1 px-2 text-[11px] font-medium text-fg-muted">
                    {t("toolbar.captureSectionNetwork")}
                  </div>
                  <div className="space-y-0.5">
                    <button
                      type="button"
                      onClick={() => {
                        close();
                        setCertModalOpen(true);
                      }}
                      className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2 py-2 text-left transition-colors hover:bg-surface-hover"
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        {certTrusted ? (
                          <ShieldCheck className="h-4 w-4 shrink-0 text-success" aria-hidden="true" />
                        ) : (
                          <ShieldAlert className="h-4 w-4 shrink-0 text-warning" aria-hidden="true" />
                        )}
                        <span className="truncate font-medium text-fg">{t("toolbar.rootCa")}</span>
                      </span>
                      <span className="flex items-center gap-1.5 shrink-0">
                        <Badge tone={certTrusted ? "success" : "warning"}>
                          {certTrusted ? t("toolbar.caTrusted") : t("toolbar.caUntrusted")}
                        </Badge>
                        <ChevronRight className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
                      </span>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        close();
                        setUpstreamModalOpen(true);
                      }}
                      className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2 py-2 text-left transition-colors hover:bg-surface-hover"
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <ArrowRightLeft className="h-4 w-4 shrink-0 text-cyan" aria-hidden="true" />
                        <span className="truncate font-medium text-fg">{t("toolbar.upstreamProxy")}</span>
                      </span>
                      <span className="flex items-center gap-1.5 shrink-0">
                        <span className="max-w-[132px] truncate font-mono-code text-[11px] text-fg-muted">
                          {upstreamUrl ? shortUpstreamLabel(upstreamUrl) : t("toolbar.upstreamProxyNone")}
                        </span>
                        <ChevronRight className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
                      </span>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        close();
                        setMobileModalOpen(true);
                      }}
                      className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2 py-2 text-left transition-colors hover:bg-surface-hover"
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Smartphone className="h-4 w-4 shrink-0 text-cyan" aria-hidden="true" />
                        <span className="min-w-0">
                          <span className="block truncate font-medium text-fg">
                            {t("toolbar.mobileConnect")}
                          </span>
                          <span className="mt-0.5 block truncate text-[11px] text-fg-muted">
                            {t("toolbar.mobileConnectDesc")}
                          </span>
                        </span>
                      </span>
                      <span className="flex items-center gap-1 shrink-0">
                        {wireguardEnabled && <Badge tone="success">WG</Badge>}
                        {listenLan && <Badge tone="accent">LAN</Badge>}
                        <ChevronRight className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
                      </span>
                    </button>
                  </div>
                </div>
              </div>
            )}
          </PopoverPanel>
        </div>

        {/* Group 3: Primary Search / Filter (Center Focus) */}
        <div className="flex flex-1 min-w-0 items-center justify-center px-1" data-tauri-drag-region>
          <SearchBar />
        </div>

        {/* Group 4: Live Paused Pill (conditional), Debug Tools Popover, Split & Settings */}
        <div role="group" aria-label={t("toolbar.debugTools")} className="flex shrink-0 items-center gap-1.5">
          {pausedCount > 0 && (
            <button
              type="button"
              data-toolbar-item="true"
              onClick={() => setActivePausedFlowId(pausedBreakpoints[0].flow_id)}
              className="flex h-7 cursor-pointer items-center gap-1.5 rounded-[6px] border border-warning/40 bg-warning-soft px-2.5 text-xs font-medium text-warning animate-pulse"
            >
              <OctagonPause className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("toolbar.pausedBadge", { count: pausedCount })}</span>
            </button>
          )}

          <PopoverPanel
            align="end"
            className="w-[292px] p-2"
            renderTrigger={({ popoverId, open, triggerRef }) => (
              <button
                ref={triggerRef}
                type="button"
                data-toolbar-item="true"
                popoverTarget={popoverId}
                aria-expanded={open}
                title={t("toolbar.debugToolsTip")}
                className={`flex h-7 cursor-pointer items-center gap-1.5 rounded-[6px] border px-2.5 text-xs font-medium transition-colors ${
                  open || totalToolsBadge > 0
                    ? "border-border-strong bg-accent-soft text-fg"
                    : "border-border bg-field text-fg-secondary shadow-[var(--gp-shadow-low)] hover:bg-surface-hover hover:text-fg"
                }`}
              >
                <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                <span className="hidden md:inline">{t("toolbar.debugTools")}</span>
                {totalToolsBadge > 0 && (
                  <span className="rounded-[4px] bg-accent px-1.5 py-0.2 font-mono-code text-[10px] font-medium text-accent-fg">
                    {totalToolsBadge}
                  </span>
                )}
                <ChevronDown className="h-3 w-3 opacity-65" aria-hidden="true" />
              </button>
            )}
          >
            {({ close }) => (
              <div className="space-y-1 text-xs">
                <div className="space-y-0.5">
                  <div className="px-2.5 pt-1 pb-1 text-[11px] font-medium text-fg-muted">
                    {t("toolbar.toolsGroupIntercept")}
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      close();
                      setSslRulesModalOpen(true);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      {sslMode === "all" || sslEnabledCount > 0 ? (
                        <LockOpen className="h-3.5 w-3.5 shrink-0 text-success" aria-hidden="true" />
                      ) : (
                        <Lock className="h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
                      )}
                      <span className="truncate">{t("toolbar.sslRules")}</span>
                    </span>
                    <Badge tone={sslMode === "all" ? "warning" : sslEnabledCount > 0 ? "success" : "neutral"}>
                      {sslMode === "all"
                        ? t("toolbar.sslModeAll")
                        : t("toolbar.sslModeAllowlist", { count: sslEnabledCount })}
                    </Badge>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      close();
                      openRulesModal(null);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <FileCode2 className="h-3.5 w-3.5 shrink-0 text-violet" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.rewriteRules")}</span>
                    </span>
                    {activeRewriteCount > 0 && <Badge tone="violet">{activeRewriteCount}</Badge>}
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      close();
                      setBreakpointsModalOpen(true);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <OctagonPause className="h-3.5 w-3.5 shrink-0 text-warning" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.breakpoints")}</span>
                    </span>
                    {activeBpCount > 0 && <Badge tone="warning">{activeBpCount}</Badge>}
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      close();
                      setHostMappingModalOpen(true);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Network className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.hostMapping")}</span>
                    </span>
                    {activeHostMapCount > 0 && <Badge tone="cyan">{activeHostMapCount}</Badge>}
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      close();
                      setNetworkModalOpen(true);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Gauge className="h-3.5 w-3.5 shrink-0 text-warning" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.networkCondition")}</span>
                    </span>
                    {networkConditionActive && (
                      <Badge tone="warning">{networkProfile?.preset ?? "ON"}</Badge>
                    )}
                  </button>
                </div>

                <div className="my-1.5 mx-2 h-px bg-border-subtle" />

                <div className="space-y-0.5">
                  <div className="px-2.5 pt-1 pb-1 text-[11px] font-medium text-fg-muted">
                    {t("toolbar.toolsGroupDebug")}
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      close();
                      openComposeModal(null);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Send className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.composeNew")}</span>
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      close();
                      openDiffModal();
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <GitCompare className="h-3.5 w-3.5 shrink-0 text-fg-secondary" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.diffFlows")}</span>
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      close();
                      setProtoModalOpen(true);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Binary className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.protoSchemas")}</span>
                    </span>
                    {schemaCount > 0 && <Badge tone="cyan">{schemaCount}</Badge>}
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      close();
                      setHooksModalOpen(true);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <KeyRound className="h-3.5 w-3.5 shrink-0 text-success" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.decryptHooks")}</span>
                    </span>
                    {activeHooksCount > 0 && <Badge tone="success">{activeHooksCount}</Badge>}
                  </button>
                </div>

                <div className="my-1.5 mx-2 h-px bg-border-subtle" />

                <div className="space-y-0.5">
                  <div className="px-2.5 pt-1 pb-1 text-[11px] font-medium text-fg-muted">
                    {t("toolbar.toolsGroupData")}
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      close();
                      setSessionsModalOpen(true);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <FolderArchive className="h-3.5 w-3.5 shrink-0 text-fg-secondary" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.sessionsHistory")}</span>
                    </span>
                    <span className="flex items-center gap-1 text-fg-muted shrink-0">
                      <Upload className="h-3 w-3" aria-hidden="true" />
                      <Download className="h-3 w-3" aria-hidden="true" />
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      close();
                      setRulesBundleModalOpen(true);
                    }}
                    className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-[6px] px-2.5 py-[7px] text-fg transition-colors hover:bg-surface-hover"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Package className="h-3.5 w-3.5 shrink-0 text-violet" aria-hidden="true" />
                      <span className="truncate">{t("toolbar.rulesBundle")}</span>
                    </span>
                  </button>
                </div>
              </div>
            )}
          </PopoverPanel>

          <button
            type="button"
            data-toolbar-item="true"
            onClick={toggleSplitDirection}
            aria-label={
              splitDirection === "vertical"
                ? t("toolbar.splitVertical")
                : t("toolbar.splitHorizontal")
            }
            title={
              splitDirection === "vertical"
                ? t("toolbar.splitVertical")
                : t("toolbar.splitHorizontal")
            }
            className="flex h-7 w-7 cursor-pointer items-center justify-center rounded-[6px] border border-transparent text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg"
          >
            {splitDirection === "vertical" ? (
              <Columns2 className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Rows2 className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>

          <button
            type="button"
            data-toolbar-item="true"
            onClick={() => setSettingsModalOpen(true)}
            aria-label={t("toolbar.settingsTip")}
            title={t("toolbar.settingsTip")}
            className="flex h-7 w-7 cursor-pointer items-center justify-center rounded-[6px] border border-transparent text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg"
          >
            <Settings className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>
    </header>
  );
}
