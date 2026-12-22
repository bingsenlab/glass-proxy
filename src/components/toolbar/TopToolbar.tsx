import {
  AlertTriangle,
  ArrowRightLeft,
  Ban,
  Binary,
  Bot,
  ChevronDown,
  ChevronRight,
  Columns2,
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
  QrCode,
  Radar,
  RefreshCw,
  Rows2,
  Send,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  Trash2,
  Usb,
  Wrench,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Badge, Button, PopoverPanel, Switch, Textarea } from "@/components/ui";
import { useT } from "@/i18n";
import { isTauriRuntime } from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import { useUpdaterStore } from "@/store/useUpdaterStore";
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
  const skippedUpdateVersion = usePreferencesStore((s) => s.skippedUpdateVersion);
  const updateInfo = useUpdaterStore((s) => s.updateInfo);
  const hasVisibleUpdate = Boolean(
    updateInfo?.available &&
      updateInfo.version &&
      updateInfo.version !== skippedUpdateVersion,
  );

  const recording = useAppStore((s) => s.recording);
  const localCapture = useAppStore((s) => s.localCapture);
  const localCaptureFilter = useAppStore((s) => s.localCaptureFilter);
  const wireguardEnabled = useAppStore((s) => s.wireguardEnabled);
  const wireguardPort = useAppStore((s) => s.wireguardPort);
  const wireguardRestoreState = useAppStore((s) => s.wireguardRestoreState);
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
  const appSettings = useAppStore((s) => s.appSettings);
  const mcpLanStatus = useAppStore((s) => s.mcpLanStatus);
  const adbDevices = useAppStore((s) => s.adbDevices);
  const busyProxy = useAppStore((s) => s.busyProxy);
  const busyLocalCapture = useAppStore((s) => s.busyLocalCapture);
  const busyWireguard = useAppStore((s) => s.busyWireguard);
  const busyAdbSerial = useAppStore((s) => s.busyAdbSerial);
  const toggleRecording = useAppStore((s) => s.toggleRecording);
  const setLocalCapture = useAppStore((s) => s.setLocalCapture);
  const setWireGuard = useAppStore((s) => s.setWireGuard);
  const refreshAdbDevices = useAppStore((s) => s.refreshAdbDevices);
  const engineCrash = useAppStore((s) => s.engineCrash);
  const disableWireGuardAutoStart = useAppStore((s) => s.disableWireGuardAutoStart);
  const setAdbAutoReverse = useAppStore((s) => s.setAdbAutoReverse);
  const adbSetUsbCapture = useAppStore((s) => s.adbSetUsbCapture);
  const adbToggleDeviceReverse = useAppStore((s) => s.adbToggleDeviceReverse);
  const adbDisconnect = useAppStore((s) => s.adbDisconnect);
  const adbPushCaCert = useAppStore((s) => s.adbPushCaCert);
  const clearSession = useAppStore((s) => s.clearSession);
  const toggleProxy = useAppStore((s) => s.toggleProxy);
  const updateNoCaching = useAppStore((s) => s.updateNoCaching);

  const [noCachingScopeOpen, setNoCachingScopeOpen] = useState(false);
  const [noCachingScopeDraft, setNoCachingScopeDraft] = useState<"all" | "patterns">("all");
  const [noCachingDraftPatterns, setNoCachingDraftPatterns] = useState("");
  const [busyNoCaching, setBusyNoCaching] = useState(false);

  const sidebarOpen = useLayoutStore((s) => s.sidebarOpen);
  const splitDirection = useLayoutStore((s) => s.splitDirection);
  const toggleSidebar = useLayoutStore((s) => s.toggleSidebar);
  const toggleSplitDirection = useLayoutStore((s) => s.toggleSplitDirection);
  const setCertModalOpen = useLayoutStore((s) => s.setCertModalOpen);
  const openMobileModal = useLayoutStore((s) => s.openMobileModal);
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
  const openAgentHubModal = useLayoutStore((s) => s.openAgentHubModal);

  // Roving tabindex fallback only when native `focusgroup` is unsupported
  useEffect(() => {
    const bar = toolbarRef.current;
    if (!bar || (typeof HTMLElement !== "undefined" && "focusGroup" in HTMLElement.prototype)) {
      return;
    }
    const getItems = () =>
      Array.from(bar.querySelectorAll<HTMLButtonElement>("button[data-toolbar-item='true']"));

    const syncRovingTabIndex = () => {
      const items = getItems();
      if (items.length === 0) return;
      const active = items.find((el) => el.tabIndex === 0) ?? items[0];
      items.forEach((b) => {
        b.tabIndex = b === active ? 0 : -1;
      });
    };
    syncRovingTabIndex();

    // Keep a valid `tabIndex=0` entry point whenever conditional toolbar buttons (e.g. ADB device
    // pill) mount or unmount so Tab navigation never skips the toolbar after the last device leaves.
    const observer = new MutationObserver(() => {
      syncRovingTabIndex();
    });
    observer.observe(bar, { childList: true, subtree: true });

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
      observer.disconnect();
      bar.removeEventListener("focusin", onFocusIn);
      bar.removeEventListener("keydown", onKeyDown);
    };
  }, []);

  const activeRewriteCount =
    (rewriteRules?.map_local_rules.filter(
      (r) => r.enabled && (Boolean(r.ephemeral) || Boolean(rewriteRules.map_local_enabled)),
    ).length ?? 0) +
    (rewriteRules?.map_remote_rules.filter(
      (r) => r.enabled && (Boolean(r.ephemeral) || Boolean(rewriteRules.map_remote_enabled)),
    ).length ?? 0) +
    ((rewriteRules?.modify_enabled ?? true)
      ? (rewriteRules?.modify_rules ?? []).filter((r) => r.enabled).length
      : 0);
  const noCaching = rewriteRules?.no_caching ?? {
    enabled: false,
    scope: "all" as const,
    patterns: [] as string[],
  };
  const noCachingEnabled = Boolean(noCaching.enabled);
  const noCachingPatternsKey = noCaching.patterns.join("\n");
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
    (noCachingEnabled ? 1 : 0) +
    activeBpCount +
    activeHooksCount +
    activeHostMapCount +
    (networkConditionActive ? 1 : 0);

  useEffect(() => {
    setNoCachingScopeDraft(noCaching.scope);
  }, [noCaching.scope]);

  useEffect(() => {
    setNoCachingDraftPatterns(noCachingPatternsKey);
  }, [noCachingPatternsKey]);

  const parseNoCachingPatterns = () =>
    noCachingDraftPatterns
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);

  const handleToggleNoCaching = async (nextEnabled: boolean) => {
    setBusyNoCaching(true);
    try {
      // Only toggle `enabled`; backend preserves committed scope/patterns so uncommitted drafts
      // in the inline scope panel never overwrite saved config or block turning No Caching off.
      await updateNoCaching({ enabled: nextEnabled });
    } finally {
      setBusyNoCaching(false);
    }
  };

  const handleSelectNoCachingScope = async (nextScope: "all" | "patterns") => {
    setNoCachingScopeDraft(nextScope);
    if (nextScope === "patterns") {
      return;
    }
    setBusyNoCaching(true);
    try {
      await updateNoCaching({
        enabled: noCachingEnabled,
        scope: "all",
        patterns: noCaching.patterns,
      });
    } finally {
      setBusyNoCaching(false);
    }
  };

  const handleApplyNoCachingPatterns = async () => {
    setBusyNoCaching(true);
    try {
      await updateNoCaching({
        enabled: noCachingEnabled,
        scope: "patterns",
        patterns: parseNoCachingPatterns(),
      });
    } finally {
      setBusyNoCaching(false);
    }
  };

  const agentAccessMode = appSettings?.agentAccessMode ?? "debug";
  const mcpLanRunning = Boolean(mcpLanStatus?.running && mcpLanStatus.port);
  const mcpLanSessionCount = mcpLanStatus?.activeSessions.length ?? 0;
  const ephemeralAgentRuleCount =
    (rewriteRules?.ephemeral_count ?? 0) + (sslRules?.ephemeral_rules?.length ?? 0);

  const proxyEnabled = systemProxy?.enabled ?? false;
  const proxyShadowed =
    proxyEnabled &&
    !localCapture &&
    systemProxy?.diagnostic != null &&
    !systemProxy.diagnostic.effectiveGlobally;
  const certTrusted = caCert?.trusted ?? false;
  const upstreamUrl = connection?.upstreamProxy ?? null;
  const listenLan = connection?.listenLan ?? false;
  const engineRunning = Boolean(connection) && !engineCrash;
  const wgAutoStartPending =
    engineRunning &&
    Boolean(appSettings?.wireguardEnabled) &&
    !wireguardEnabled &&
    wireguardRestoreState !== "restoring";
  const proxyPort = connection?.proxyPort ?? 8888;
  const adbAutoReverse = appSettings?.adbAutoReverse ?? false;
  const adbBinaryMissing = adbDevices?.available === false;
  const adbHasTransientError = Boolean(adbDevices?.available && adbDevices.error);
  const connectedAdbDevices = adbDevices?.available ? adbDevices.devices : [];
  const expectedUsbProxy = `127.0.0.1:${proxyPort}`;
  // Only highlight as active capture when an ADB reverse tunnel is actually present;
  // a leftover 127.0.0.1:<port> proxy without reverse is a broken route that needs repair
  // ONLY when reverse probing succeeded (`!d.reverseUnknown`) and confirmed no mapping exists.
  const hasActiveAdbCapture = connectedAdbDevices.some(
    (d) => d.state === "device" && d.reversePorts.includes(proxyPort),
  );
  const hasBrokenAdbProxy = connectedAdbDevices.some(
    (d) =>
      d.state === "device" &&
      !d.reverseUnknown &&
      d.currentProxy === expectedUsbProxy &&
      !d.reversePorts.includes(proxyPort) &&
      !(d.externalReversePorts?.includes(proxyPort) ?? false),
  );
  const adbPillLabel =
    connectedAdbDevices.length === 1
      ? connectedAdbDevices[0].model ?? connectedAdbDevices[0].device ?? connectedAdbDevices[0].serial
      : t("toolbar.adbDevicesCount", { count: connectedAdbDevices.length });

  // Passive initial discovery & window-focus/visibility refresh for ADB devices.
  // Passes `{ passive: true }` so background polling does NOT restart a stopped ADB daemon
  // after `adb kill-server` unless auto-reverse or proxy recovery is active; explicit refresh
  // buttons in the popover / Mobile Connect modal still pass `passive: false`.
  useEffect(() => {
    if (!isTauriRuntime() || !connection) return;
    if (!adbBinaryMissing) {
      void refreshAdbDevices({ passive: true });
    }

    const onVisibleOrFocus = () => {
      if (!adbBinaryMissing && document.visibilityState === "visible") {
        void refreshAdbDevices({ passive: true });
      }
    };
    window.addEventListener("focus", onVisibleOrFocus);
    document.addEventListener("visibilitychange", onVisibleOrFocus);
    return () => {
      window.removeEventListener("focus", onVisibleOrFocus);
      document.removeEventListener("visibilitychange", onVisibleOrFocus);
    };
  }, [connection, adbBinaryMissing, refreshAdbDevices]);

  // Periodic visibility-aware passive ADB poll: 5s normal, 15s backoff on transient daemon/timeout error.
  // Stops ONLY when `adb` binary is genuinely absent; tray auto-reverse runs in Rust.
  useEffect(() => {
    if (!isTauriRuntime() || !connection || adbBinaryMissing) return;
    const intervalMs = adbHasTransientError ? 15000 : 5000;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void refreshAdbDevices({ passive: true });
      }
    }, intervalMs);
    return () => {
      window.clearInterval(timer);
    };
  }, [connection, adbBinaryMissing, adbHasTransientError, refreshAdbDevices]);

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

  return (
    <header
      data-tauri-drag-region="deep"
      data-overlay-titlebar={platformInfo.overlayTitlebar}
      className={`gp-toolbar relative flex shrink-0 items-center gap-2 border-b border-border bg-surface/92 pe-3 backdrop-blur-md shadow-[var(--gp-highlight)] select-none ${
        platformInfo.overlayTitlebar ? "h-12 ps-[86px]" : "h-11 ps-3"
      }`}
    >
      <div
        ref={toolbarRef}
        role="toolbar"
        aria-label={t("toolbar.ariaLabel")}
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
            className="gp-toolbar-icon-btn flex h-7 w-7 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] border border-transparent text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg"
          >
            <PanelLeft className="h-3.5 w-3.5" aria-hidden="true" />
          </button>

          <button
            type="button"
            data-toolbar-item="true"
            data-recording={recording}
            aria-pressed={recording}
            aria-label={recording ? t("toolbar.pauseRecordingTip") : t("toolbar.resumeRecordingTip")}
            title={recording ? t("toolbar.pauseRecordingTip") : t("toolbar.resumeRecordingTip")}
            onClick={() => void toggleRecording()}
            className={`gp-toolbar-pill gp-live-pill flex h-7 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border px-2.5 text-xs font-medium transition-colors ${
              recording
                ? "border-danger/25 bg-danger-soft text-danger hover:border-danger/45"
                : "border-border bg-field text-fg-secondary shadow-[var(--gp-shadow-low)] hover:bg-surface-hover hover:text-fg"
            }`}
          >
            {recording ? (
              <>
                <span className="gp-live-dot h-1.5 w-1.5 rounded-full bg-danger animate-pulse" aria-hidden="true" />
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
            className="gp-toolbar-icon-btn flex h-7 w-7 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] border border-transparent text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg"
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
                data-capture-active={captureActive}
                data-capture-conflict={proxyShadowed}
                popoverTarget={popoverId}
                aria-expanded={open}
                title={t("toolbar.captureCenterTip")}
                className={`gp-toolbar-pill gp-capture-pill relative flex h-7 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border px-2.5 text-xs font-medium transition-colors ${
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
                <ChevronDown
                  className={`h-3 w-3 opacity-65 transition-transform duration-200 ${open ? "rotate-180" : ""}`}
                  aria-hidden="true"
                />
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

                    <div className="py-2.5">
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
                      <div className="mt-2.5 flex items-center justify-between gap-2 rounded-[var(--gp-radius-control)] border border-border-subtle bg-field/70 px-3 py-1">
                        <span className="truncate font-mono-code text-[11px] text-fg-muted">
                          {localCaptureFilter || t("toolbar.localCaptureFilter")}
                        </span>
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => {
                            close();
                            setLocalCaptureModalOpen(true);
                          }}
                          className="min-h-0 shrink-0 px-2 py-0.5 text-[11px] text-fg"
                        >
                          <SlidersHorizontal className="h-3 w-3 text-fg-secondary" aria-hidden="true" />
                          <span>{t("common.configure")}</span>
                        </Button>
                      </div>
                    </div>

                    <div className="pt-2.5 pb-1">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <Switch
                            checked={wireguardEnabled}
                            disabled={busyWireguard || !engineRunning}
                            onChange={(next) => void setWireGuard(next, wireguardPort)}
                            label={
                              <span className="flex items-center gap-1.5">
                                <Shield className="h-3.5 w-3.5 text-success shrink-0" aria-hidden="true" />
                                <span>{t("toolbar.wireguardTunnel")}</span>
                                {wireguardEnabled && (
                                  <Badge tone="success">:{wireguardPort}</Badge>
                                )}
                              </span>
                            }
                            description={t("toolbar.wireguardTunnelDesc", { port: wireguardPort })}
                          />
                        </div>
                        <Button
                          variant="secondary"
                          size="xs"
                          onClick={() => {
                            close();
                            openMobileModal("wireguard");
                          }}
                          className="mt-0.5 shrink-0"
                        >
                          <QrCode className="h-3 w-3 text-fg-secondary" aria-hidden="true" />
                          <span>{t("toolbar.wireguardQr")}</span>
                        </Button>
                      </div>
                      {wgAutoStartPending && (
                        <div className="mt-2 flex items-center justify-between gap-2 rounded-[8px] border border-warning/30 bg-warning-soft px-2.5 py-1.5 text-[11px] text-warning">
                          <span className="leading-snug">{t("mobile.wgAutoStartFailedHint")}</span>
                          <Button
                            variant="secondary"
                            size="xs"
                            disabled={busyWireguard}
                            onClick={() => void disableWireGuardAutoStart()}
                            className="min-h-0 shrink-0 border-warning/40 px-2 py-0.5 text-[10px] text-warning"
                          >
                            {t("mobile.wgDisableAutoStart")}
                          </Button>
                        </div>
                      )}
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
                        openMobileModal("wifi");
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

          {/* First-class Android ADB Device Pill (visible whenever >= 1 ADB device is connected) */}
          {connectedAdbDevices.length > 0 && (
            <PopoverPanel
              align="start"
              className="w-[350px] p-0"
              renderTrigger={({ popoverId, open, triggerRef }) => (
                <button
                  ref={triggerRef}
                  type="button"
                  data-toolbar-item="true"
                  popoverTarget={popoverId}
                  aria-expanded={open}
                  title={t("toolbar.adbDevicesTip")}
                  className={`gp-toolbar-pill ml-1.5 flex h-7 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border px-2.5 text-xs font-medium transition-colors ${
                    hasBrokenAdbProxy
                      ? "border-warning/40 bg-warning-soft text-warning"
                      : hasActiveAdbCapture
                        ? "border-cyan/35 bg-cyan-soft text-cyan"
                        : open
                          ? "border-border-strong bg-accent-soft text-fg"
                          : "border-border bg-field text-fg-secondary shadow-[var(--gp-shadow-low)] hover:bg-surface-hover hover:text-fg"
                  }`}
                >
                  <Usb className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span className="max-w-[116px] truncate">{adbPillLabel}</span>
                  <ChevronDown
                    className={`h-3 w-3 opacity-65 transition-transform duration-200 ${open ? "rotate-180" : ""}`}
                    aria-hidden="true"
                  />
                </button>
              )}
            >
              {({ close }) => (
                <div className="text-xs">
                  <div className="flex items-center justify-between border-b border-border-subtle px-4 py-2.5">
                    <span className="flex items-center gap-1.5 font-medium text-fg">
                      <Usb className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />
                      <span>{t("toolbar.adbDevicesHeader")}</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => void refreshAdbDevices()}
                      title={t("common.refresh")}
                      className="flex h-6 w-6 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] text-fg-muted hover:bg-surface-hover hover:text-fg"
                    >
                      <RefreshCw className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>

                  <div className="border-b border-border-subtle px-4 py-2.5">
                    <Switch
                      checked={adbAutoReverse}
                      onChange={(next) => void setAdbAutoReverse(next)}
                      label={t("toolbar.adbAutoReverse", { port: proxyPort })}
                      description={t("toolbar.adbAutoReverseDesc", { port: proxyPort })}
                    />
                  </div>

                  <div className="max-h-[260px] divide-y divide-border-subtle overflow-y-auto px-4">
                    {connectedAdbDevices.map((dev) => {
                      const ready = dev.state === "device";
                      const hasReverse = dev.reversePorts.includes(proxyPort);
                      const ownsReverse = dev.ownedReversePorts?.includes(proxyPort) ?? false;
                      const hasExternalReverse =
                        !hasReverse && (dev.externalReversePorts?.includes(proxyPort) ?? false);
                      const isUsbTakeover = dev.currentProxy === expectedUsbProxy;
                      const isBrokenUsbProxy =
                        isUsbTakeover &&
                        !dev.reverseUnknown &&
                        !hasReverse &&
                        !hasExternalReverse;
                      const isUsbReady = isUsbTakeover && hasReverse;
                      const hasOtherProxy = Boolean(dev.currentProxy && !isUsbTakeover);
                      const canDisconnect = Boolean(dev.managedByGlass);
                      const rowBusy = busyAdbSerial === dev.serial;
                      const anyBusy = busyAdbSerial !== null;
                      const externalHint =
                        !dev.autoReverseError && hasExternalReverse
                          ? t("mobile.adbExternalReverseHint", { port: proxyPort })
                          : null;
                      return (
                        <div key={dev.serial} className="space-y-2 py-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <div className="min-w-0 flex items-center gap-1.5">
                              <span
                                className={`h-2 w-2 shrink-0 rounded-full ${
                                  ready ? "bg-success" : "bg-warning"
                                }`}
                              />
                              <div className="min-w-0">
                                <div className="truncate font-medium text-fg">
                                  {dev.model ?? dev.device ?? dev.serial}
                                </div>
                                {(dev.model || dev.device) && (
                                  <div
                                    title={dev.serial}
                                    className="truncate font-mono-code text-[10px] text-fg-subtle"
                                  >
                                    {dev.serial}
                                  </div>
                                )}
                              </div>
                            </div>
                            <div className="flex shrink-0 items-center gap-1 font-mono-code text-[10px]">
                              {hasReverse && <Badge tone="accent">:{proxyPort}</Badge>}
                              {hasExternalReverse && (
                                <Badge tone="warning">
                                  {t("toolbar.adbExternalReverseBadge")}
                                </Badge>
                              )}
                              {isUsbReady && (
                                <Badge tone="success">{t("toolbar.adbProxyActiveBadge")}</Badge>
                              )}
                              {isBrokenUsbProxy && (
                                <Badge tone="warning">{t("toolbar.adbMissingReverseBadge")}</Badge>
                              )}
                              {hasOtherProxy && (
                                <Badge tone="warning" className="max-w-[110px] truncate">
                                  <span title={dev.currentProxy ?? undefined}>{dev.currentProxy}</span>
                                </Badge>
                              )}
                              {dev.proxyUnknown && (
                                <Badge tone="warning">
                                  <span
                                    title={
                                      dev.lastKnownProxy
                                        ? t("mobile.adbProxyLastKnownHint", {
                                            proxy: dev.lastKnownProxy,
                                          })
                                        : undefined
                                    }
                                  >
                                    {t("toolbar.adbProxyUnknownBadge")}
                                  </span>
                                </Badge>
                              )}
                              {!ready && <Badge tone="warning">{dev.state}</Badge>}
                            </div>
                          </div>

                          {(dev.autoReverseError || externalHint) && (
                            <div className="rounded-[5px] border border-warning/30 bg-warning-soft px-2 py-1 text-[10px] leading-snug text-warning">
                              {dev.autoReverseError ?? externalHint}
                            </div>
                          )}

                          {ready && (
                            <div className="flex flex-wrap items-center gap-1.5">
                              {!isUsbReady && !hasExternalReverse && (
                                <Button
                                  variant="primary"
                                  size="xs"
                                  loading={rowBusy}
                                  disabled={anyBusy || !engineRunning}
                                  onClick={() =>
                                    void (isBrokenUsbProxy
                                      ? adbToggleDeviceReverse(dev.serial, true)
                                      : adbSetUsbCapture(dev.serial, hasReverse))
                                  }
                                >
                                  <span>
                                    {isBrokenUsbProxy
                                      ? t("toolbar.adbQuickRepair")
                                      : t("toolbar.adbQuickTakeover")}
                                  </span>
                                </Button>
                              )}

                              {canDisconnect && (
                                <Button
                                  variant="danger"
                                  size="xs"
                                  loading={rowBusy}
                                  disabled={anyBusy}
                                  onClick={() => void adbDisconnect(dev.serial)}
                                >
                                  <span>{t("toolbar.adbQuickDisconnect")}</span>
                                </Button>
                              )}

                              {!hasExternalReverse && (!hasReverse || ownsReverse) && (
                                <Button
                                  variant="secondary"
                                  size="xs"
                                  pressed={hasReverse}
                                  disabled={anyBusy || (!hasReverse && !engineRunning)}
                                  onClick={() =>
                                    void adbToggleDeviceReverse(dev.serial, !hasReverse)
                                  }
                                  className={
                                    hasReverse
                                      ? "!border-cyan/35 !bg-cyan-soft !text-cyan"
                                      : undefined
                                  }
                                >
                                  <span>{t("toolbar.adbQuickReverse")}</span>
                                </Button>
                              )}

                              <Button
                                variant="secondary"
                                size="xs"
                                disabled={anyBusy}
                                onClick={() => void adbPushCaCert(dev.serial)}
                              >
                                <ShieldCheck className="h-3 w-3 text-cyan" aria-hidden="true" />
                                <span>{t("toolbar.adbQuickPushCert")}</span>
                              </Button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>

                  <div className="border-t border-border-subtle px-2 py-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        close();
                        openMobileModal("devtools");
                      }}
                      className="flex w-full cursor-pointer items-center justify-between rounded-[6px] px-2 py-1.5 text-[11px] font-medium text-fg-secondary hover:bg-surface-hover hover:text-fg"
                    >
                      <span>{t("toolbar.adbOpenToolkit")}</span>
                      <ChevronRight className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              )}
            </PopoverPanel>
          )}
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
              className="gp-toolbar-pill flex h-7 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border border-warning/40 bg-warning-soft px-2.5 text-xs font-medium text-warning animate-pulse"
            >
              <OctagonPause className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("toolbar.pausedBadge", { count: pausedCount })}</span>
            </button>
          )}

          {/* Agent & MCP Collaboration Hub pill */}
          <button
            type="button"
            data-toolbar-item="true"
            onClick={() => openAgentHubModal(mcpLanRunning ? "mcp" : "overview")}
            aria-label={t("toolbar.agentHubTip")}
            title={t("toolbar.agentHubTip")}
            className={`gp-toolbar-pill flex h-7 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border px-2.5 text-xs font-medium transition-colors ${
              agentAccessMode === "off"
                ? "border-border bg-field text-fg-muted shadow-[var(--gp-shadow-low)] hover:bg-surface-hover hover:text-fg"
                : mcpLanRunning
                  ? "border-cyan/35 bg-cyan-soft text-cyan hover:border-cyan/50"
                  : ephemeralAgentRuleCount > 0
                    ? "border-accent/35 bg-accent-soft text-accent hover:border-accent/50"
                    : "border-border bg-field text-fg-secondary shadow-[var(--gp-shadow-low)] hover:bg-surface-hover hover:text-fg"
            }`}
          >
            <Bot className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden lg:inline">
              {agentAccessMode === "off"
                ? t("toolbar.agentOff")
                : mcpLanRunning && mcpLanStatus?.port
                  ? t("toolbar.agentLanBadge", { port: mcpLanStatus.port })
                  : agentAccessMode === "read"
                    ? t("toolbar.agentRead")
                    : t("toolbar.agentHub")}
            </span>
            {mcpLanRunning && (
              <span
                aria-hidden="true"
                className="h-1.5 w-1.5 rounded-full bg-cyan"
              />
            )}
            {mcpLanSessionCount > 0 && (
              <span className="rounded-[var(--gp-radius-badge)] bg-cyan px-1.5 py-0.2 font-mono-code text-[10px] font-medium text-canvas">
                {mcpLanSessionCount}
              </span>
            )}
            {mcpLanSessionCount === 0 && ephemeralAgentRuleCount > 0 && (
              <span className="rounded-[var(--gp-radius-badge)] bg-accent px-1.5 py-0.2 font-mono-code text-[10px] font-medium text-accent-fg">
                {ephemeralAgentRuleCount}
              </span>
            )}
          </button>

          <PopoverPanel
            align="end"
            className="w-[292px] p-2"
            renderTrigger={({ popoverId, open, triggerRef }) => (
              <button
                ref={triggerRef}
                type="button"
                data-toolbar-item="true"
                data-testid="debug-tools-trigger"
                popoverTarget={popoverId}
                aria-expanded={open}
                title={t("toolbar.debugToolsTip")}
                className={`gp-toolbar-pill flex h-7 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border px-2.5 text-xs font-medium transition-colors ${
                  open || totalToolsBadge > 0
                    ? "border-border-strong bg-accent-soft text-fg"
                    : "border-border bg-field text-fg-secondary shadow-[var(--gp-shadow-low)] hover:bg-surface-hover hover:text-fg"
                }`}
              >
                <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                <span className="hidden md:inline">{t("toolbar.debugTools")}</span>
                {totalToolsBadge > 0 && (
                  <span className="rounded-[var(--gp-radius-badge)] bg-accent px-1.5 py-0.2 font-mono-code text-[10px] font-medium text-accent-fg">
                    {totalToolsBadge}
                  </span>
                )}
                <ChevronDown
                  className={`h-3 w-3 opacity-65 transition-transform duration-200 ${open ? "rotate-180" : ""}`}
                  aria-hidden="true"
                />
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

                  {/* One-click No Caching toggle + compact inline scope panel */}
                  <div className="rounded-[6px] px-2.5 py-[7px] transition-colors hover:bg-surface-hover/60">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <Ban
                          className={`h-3.5 w-3.5 shrink-0 ${
                            noCachingEnabled ? "text-orange" : "text-fg-muted"
                          }`}
                          aria-hidden="true"
                        />
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-fg">{t("toolbar.noCaching")}</span>
                            {noCachingEnabled && (
                              <Badge tone="orange">
                                {noCaching.scope === "patterns"
                                  ? t("toolbar.noCachingPatternsBadge", {
                                      count: noCaching.patterns.length,
                                    })
                                  : t("toolbar.noCachingAllBadge")}
                              </Badge>
                            )}
                          </div>
                          <div className="truncate text-[10px] text-fg-muted">
                            {t("toolbar.noCachingDesc")}
                          </div>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <button
                          type="button"
                          data-testid="no-caching-scope-btn"
                          aria-expanded={noCachingScopeOpen}
                          title={t("toolbar.noCachingScopeBtn")}
                          onClick={() => setNoCachingScopeOpen((v) => !v)}
                          className={`cursor-pointer rounded-[var(--gp-radius-control)] px-1.5 py-0.5 text-[10px] font-medium transition-colors ${
                            noCachingScopeOpen
                              ? "bg-accent-soft text-fg"
                              : "text-fg-muted hover:bg-surface-hover hover:text-fg"
                          }`}
                        >
                          {t("toolbar.noCachingScopeBtn")}
                        </button>
                        <Switch
                          checked={noCachingEnabled}
                          disabled={busyNoCaching}
                          ariaLabel={t("toolbar.noCaching")}
                          onChange={(val) => void handleToggleNoCaching(val)}
                        />
                      </div>
                    </div>

                    {noCachingScopeOpen && (
                      <div
                        data-testid="no-caching-scope-panel"
                        className="mt-2 space-y-2 rounded-[8px] border border-border bg-surface-subtle p-2.5"
                      >
                        <div className="grid grid-cols-2 gap-1 rounded-[var(--gp-radius-control)] border border-border bg-surface p-0.5">
                          <button
                            type="button"
                            data-testid="no-caching-scope-all"
                            disabled={busyNoCaching}
                            onClick={() => void handleSelectNoCachingScope("all")}
                            className={`cursor-pointer rounded-[5px] px-2 py-1 text-[11px] font-medium transition-colors ${
                              noCachingScopeDraft === "all"
                                ? "bg-accent-soft text-fg"
                                : "text-fg-muted hover:text-fg"
                            }`}
                          >
                            {t("toolbar.noCachingScopeAll")}
                          </button>
                          <button
                            type="button"
                            data-testid="no-caching-scope-patterns"
                            disabled={busyNoCaching}
                            onClick={() => void handleSelectNoCachingScope("patterns")}
                            className={`cursor-pointer rounded-[5px] px-2 py-1 text-[11px] font-medium transition-colors ${
                              noCachingScopeDraft === "patterns"
                                ? "bg-accent-soft text-fg"
                                : "text-fg-muted hover:text-fg"
                            }`}
                          >
                            {t("toolbar.noCachingScopePatterns")}
                          </button>
                        </div>
                        {noCachingScopeDraft === "patterns" && (
                          <div className="space-y-1.5">
                            <Textarea
                              technical
                              rows={3}
                              data-testid="no-caching-patterns-input"
                              value={noCachingDraftPatterns}
                              onChange={(e) => setNoCachingDraftPatterns(e.target.value)}
                              placeholder={t("toolbar.noCachingPatternsPlaceholder")}
                              className="text-[11px]"
                            />
                            <div className="flex justify-end">
                              <Button
                                variant="primary"
                                size="xs"
                                data-testid="no-caching-apply-scope-btn"
                                loading={busyNoCaching}
                                onClick={() => void handleApplyNoCachingPatterns()}
                              >
                                {t("toolbar.noCachingApplyScope")}
                              </Button>
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>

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
            className="gp-toolbar-icon-btn flex h-7 w-7 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] border border-transparent text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg"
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
            aria-label={
              hasVisibleUpdate && updateInfo?.version
                ? t("updater.settingsUpdateTip", { version: updateInfo.version })
                : t("toolbar.settingsTip")
            }
            title={
              hasVisibleUpdate && updateInfo?.version
                ? t("updater.settingsUpdateTip", { version: updateInfo.version })
                : t("toolbar.settingsTip")
            }
            className="gp-toolbar-icon-btn relative flex h-7 w-7 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] border border-transparent text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg"
          >
            <Settings className="h-3.5 w-3.5" aria-hidden="true" />
            {hasVisibleUpdate && (
              <span
                aria-hidden="true"
                className="absolute top-1 end-1 h-1.5 w-1.5 rounded-full bg-success"
              />
            )}
          </button>
        </div>
      </div>
    </header>
  );
}
