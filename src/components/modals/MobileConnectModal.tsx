import {
  AlertCircle,
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  Download,
  FolderOpen,
  Loader2,
  QrCode,
  RefreshCw,
  Shield,
  ShieldCheck,
  Smartphone,
  Terminal,
  Upload,
  Usb,
  Wifi,
} from "lucide-react";
import { useCallback, useEffect, useId, useMemo, useState } from "react";
import { QrCodeBox } from "@/components/common/QrCodeBox";
import { Collapsible, ModalDialog, Switch, TabPanel, Tabs } from "@/components/ui";
import { useT } from "@/i18n";
import { EngineApiError } from "@/services/engineApi";
import {
  exportAndroidSystemCert,
  installCertToIosSimulator,
  isTauriRuntime,
  listIosSimulators,
} from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type {
  IosSimulatorList,
  WireGuardClientConfig,
} from "@/types/ipc";

type WizardTab = "wifi" | "wireguard" | "devtools";
const MOBILE_TAB_ORDER: readonly WizardTab[] = ["wifi", "wireguard", "devtools"];

const ANDROID_NSC_SNIPPET = `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <debug-overrides>
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </debug-overrides>
</network-security-config>`;

export function MobileConnectModal() {
  const { t } = useT();
  const tabsId = useId();
  const open = useLayoutStore((s) => s.mobileModalOpen);
  const tab = useLayoutStore((s) => s.mobileModalTab);
  const setTab = useLayoutStore((s) => s.setMobileModalTab);
  const setOpen = useLayoutStore((s) => s.setMobileModalOpen);

  const api = useAppStore((s) => s.api);
  const connection = useAppStore((s) => s.connection);
  const engineCrash = useAppStore((s) => s.engineCrash);
  const appSettings = useAppStore((s) => s.appSettings);
  const caFingerprint = useAppStore((s) => s.caCert?.fingerprintSha256 ?? null);
  const lanInterfaces = useAppStore((s) => s.lanInterfaces);
  const wireguardEnabled = useAppStore((s) => s.wireguardEnabled);
  const wireguardPort = useAppStore((s) => s.wireguardPort);
  const wireguardRestoreState = useAppStore((s) => s.wireguardRestoreState);
  const wireguardKeysVersion = useAppStore((s) => s.wireguardKeysVersion);
  const certPortalPort = useAppStore((s) => s.certPortalPort);
  const adbList = useAppStore((s) => s.adbDevices);
  const busyEngine = useAppStore((s) => s.busyEngine);
  const busyWireguard = useAppStore((s) => s.busyWireguard);
  const busyWgKeyTransfer = useAppStore((s) => s.busyWgKeyTransfer);
  const busyAdbSerial = useAppStore((s) => s.busyAdbSerial);
  const setListenLan = useAppStore((s) => s.setListenLan);
  const setWireGuard = useAppStore((s) => s.setWireGuard);
  const disableWireGuardAutoStart = useAppStore((s) => s.disableWireGuardAutoStart);
  const exportWgKeys = useAppStore((s) => s.exportWgKeys);
  const importWgKeys = useAppStore((s) => s.importWgKeys);
  const refreshAdbDevices = useAppStore((s) => s.refreshAdbDevices);
  const setAdbAutoReverse = useAppStore((s) => s.setAdbAutoReverse);
  const adbToggleDeviceReverse = useAppStore((s) => s.adbToggleDeviceReverse);
  const adbSetUsbCapture = useAppStore((s) => s.adbSetUsbCapture);
  const adbSetLanProxy = useAppStore((s) => s.adbSetLanProxy);
  const adbRestoreProxy = useAppStore((s) => s.adbRestoreProxy);
  const adbClearProxy = useAppStore((s) => s.adbClearProxy);
  const adbDisconnect = useAppStore((s) => s.adbDisconnect);
  const adbPushCaCert = useAppStore((s) => s.adbPushCaCert);
  const setCertPortal = useAppStore((s) => s.setCertPortal);
  const refreshPlatformState = useAppStore((s) => s.refreshPlatformState);
  const showToast = useAppStore((s) => s.showToast);

  const [selectedIp, setSelectedIp] = useState<string>("");
  const [wgPortInput, setWgPortInput] = useState<string>(String(wireguardPort || 51820));
  const [wgConfig, setWgConfig] = useState<WireGuardClientConfig | null>(null);
  const [wgConfigError, setWgConfigError] = useState<string | null>(null);
  const [loadingWgConfig, setLoadingWgConfig] = useState(false);

  const [showAndroidNsc, setShowAndroidNsc] = useState(false);
  const [androidCertHash, setAndroidCertHash] = useState<{
    hash: string;
    filename: string;
  } | null>(null);
  const [exportingAndroidCert, setExportingAndroidCert] = useState(false);

  const [simList, setSimList] = useState<IosSimulatorList | null>(null);
  const [loadingSims, setLoadingSims] = useState(false);
  const [injectingUdid, setInjectingUdid] = useState<string | null>(null);
  const [injectedUdids, setInjectedUdids] = useState<Record<string, boolean>>({});
  const [showShutdownSims, setShowShutdownSims] = useState(false);

  const [loadingAdb, setLoadingAdb] = useState(false);

  const listenLan = connection?.listenLan ?? false;
  const proxyPort = connection?.proxyPort ?? 8888;
  const adbAutoReverse = appSettings?.adbAutoReverse ?? false;

  const primaryIface = useMemo(
    () => lanInterfaces.find((i) => i.isPrimary) ?? lanInterfaces[0] ?? null,
    [lanInterfaces],
  );

  // Keep selectedIp synced with detected physical LAN interfaces (clear if all removed)
  useEffect(() => {
    if (!open) return;
    if (selectedIp && lanInterfaces.some((i) => i.ip === selectedIp)) return;
    setSelectedIp(primaryIface?.ip ?? "");
  }, [open, lanInterfaces, primaryIface, selectedIp]);

  useEffect(() => {
    setWgPortInput(String(wireguardPort || 51820));
  }, [wireguardPort]);

  // Invalidate per-simulator CA injection markers whenever the active desktop CA changes.
  useEffect(() => {
    setInjectedUdids({});
    setAndroidCertHash(null);
  }, [caFingerprint]);

  // Start isolated read-only CertPortalServer while modal is open; stop on close
  useEffect(() => {
    if (!open || !api) return;
    const scopedApi = api;
    void refreshPlatformState();
    void setCertPortal(true, scopedApi);

    return () => {
      void setCertPortal(false, scopedApi);
    };
  }, [open, api, refreshPlatformState, setCertPortal]);

  // Refresh Android subject hash whenever modal opens or the active CA fingerprint changes
  useEffect(() => {
    if (!open || !api) return;
    let active = true;
    void api
      .getAndroidCertHash()
      .then((res) => {
        if (active) setAndroidCertHash({ hash: res.hash, filename: res.filename });
      })
      .catch(() => {
        if (active) setAndroidCertHash(null);
      });
    return () => {
      active = false;
    };
  }, [open, api, caFingerprint]);

  // Load WireGuard client config whenever WireGuard tab is open or IP/port changes
  const wgConfigMatches = (a: WireGuardClientConfig | null, b: WireGuardClientConfig): boolean =>
    Boolean(
      a &&
        a.client_config === b.client_config &&
        a.server_public_key === b.server_public_key &&
        a.client_public_key === b.client_public_key &&
        a.port === b.port &&
        a.enabled === b.enabled,
    );

  // Fetch WireGuard client config & QR whenever WireGuard tab is visible, AND silently re-check
  // live disk keys on window focus / visibility return or while WireGuard is stopped (when another
  // GlassProxy instance can legally import replacement keys into the shared data directory).
  useEffect(() => {
    if (!open || tab !== "wireguard" || !api || !selectedIp) {
      setWgConfig(null);
      setWgConfigError(null);
      setLoadingWgConfig(false);
      return;
    }
    let cancelled = false;
    let inflight = false;

    const fetchConfig = (showLoading: boolean) => {
      if (inflight) return;
      inflight = true;
      if (showLoading) {
        setWgConfig(null);
        setLoadingWgConfig(true);
        setWgConfigError(null);
      }
      void api
        .getWireGuardConfig(selectedIp)
        .then((cfg) => {
          if (!cancelled) {
            setWgConfig((prev) => (wgConfigMatches(prev, cfg) ? prev : cfg));
            setWgConfigError(null);
          }
        })
        .catch((err) => {
          if (cancelled) return;
          const isTransientBusy =
            err instanceof EngineApiError &&
            (err.code === "mode_busy" || err.code === "key_in_use");
          const isDefiniteKeyError =
            err instanceof EngineApiError && !isTransientBusy && err.status >= 400 && err.status < 500;
          if (showLoading || isDefiniteKeyError) {
            setWgConfig(null);
            setWgConfigError(
              err instanceof EngineApiError
                ? err.detail || err.message
                : err instanceof Error
                  ? err.message
                  : String(err),
            );
          }
        })
        .finally(() => {
          inflight = false;
          if (!cancelled && showLoading) setLoadingWgConfig(false);
        });
    };

    fetchConfig(true);

    const onFocusOrVisible = () => {
      if (document.visibilityState === "visible") {
        fetchConfig(false);
      }
    };
    window.addEventListener("focus", onFocusOrVisible);
    document.addEventListener("visibilitychange", onFocusOrVisible);

    // Only poll periodically while WireGuard is OFF (unlocked on disk so another instance could
    // replace shared keys without notifying this instance's WebSocket hub).
    const timer = !wireguardEnabled
      ? window.setInterval(() => {
          if (document.visibilityState === "visible") {
            fetchConfig(false);
          }
        }, 3000)
      : null;

    return () => {
      cancelled = true;
      window.removeEventListener("focus", onFocusOrVisible);
      document.removeEventListener("visibilitychange", onFocusOrVisible);
      if (timer !== null) window.clearInterval(timer);
    };
  }, [open, tab, api, selectedIp, wireguardEnabled, wireguardPort, wireguardKeysVersion]);

  const refreshDevTools = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setLoadingSims(true);
    setLoadingAdb(true);
    const [simRes] = await Promise.allSettled([
      listIosSimulators(),
      refreshAdbDevices(),
    ]);
    if (simRes.status === "fulfilled") setSimList(simRes.value);
    setLoadingSims(false);
    setLoadingAdb(false);
  }, [refreshAdbDevices]);

  useEffect(() => {
    if (!open || tab !== "devtools") return;
    void refreshDevTools();
  }, [open, tab, refreshDevTools]);

  const activeIp = selectedIp || primaryIface?.ip || "";
  const certPortalUrl =
    activeIp && certPortalPort > 0 ? `http://${activeIp}:${certPortalPort}/` : "";

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast("success", t("mobile.copiedToast", { label }));
    } catch {
      showToast("error", t("mobile.clipboardFailedToast"));
    }
  };

  const handleToggleWireGuard = async () => {
    const parsed = Number.parseInt(wgPortInput.trim(), 10);
    const port = Number.isFinite(parsed) && parsed >= 1024 && parsed <= 65535 ? parsed : 51820;
    await setWireGuard(!wireguardEnabled, port);
  };

  const fetchLatestWgConfigForAction = async (
    targetIp: string,
    silent = false,
  ): Promise<WireGuardClientConfig | null> => {
    if (!api || !targetIp) return null;
    try {
      // Return fresh config strictly for this copy/download action without mutating shared
      // display state, so switching LAN interfaces mid-flight can never overwrite the new NIC.
      return await api.getWireGuardConfig(targetIp);
    } catch (err) {
      if (!silent) {
        const msg =
          err instanceof EngineApiError
            ? err.detail || err.message
            : err instanceof Error
              ? err.message
              : String(err);
        showToast("error", msg);
      }
      return null;
    }
  };

  const handleCopyWgConf = async () => {
    const targetIp = selectedIp;
    const fetchConfText = async (): Promise<string> => {
      const latest = await fetchLatestWgConfigForAction(targetIp, true);
      if (!latest) {
        throw new Error(t("mobile.clipboardFailedToast"));
      }
      return latest.client_config;
    };

    try {
      if (typeof ClipboardItem !== "undefined" && typeof navigator.clipboard?.write === "function") {
        // Initiate `navigator.clipboard.write` synchronously inside the user click handler and
        // pass the live-key fetch Promise into `ClipboardItem` so macOS WKWebView preserves user
        // activation across the HTTP request while never copying stale keys.
        const textBlobPromise = fetchConfText().then(
          (text) => new Blob([text], { type: "text/plain" }),
        );
        await navigator.clipboard.write([new ClipboardItem({ "text/plain": textBlobPromise })]);
        showToast("success", t("mobile.copiedToast", { label: "WireGuard .conf" }));
        return;
      }
      const text = await fetchConfText();
      await copyText(text, "WireGuard .conf");
    } catch {
      showToast("error", t("mobile.clipboardFailedToast"));
    }
  };

  const handleDownloadWgConf = async () => {
    const targetIp = selectedIp;
    const latest = await fetchLatestWgConfigForAction(targetIp);
    if (!latest) return;
    const blob = new Blob([`${latest.client_config}\n`], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "glassproxy-wireguard.conf";
    a.click();
    URL.revokeObjectURL(url);
    showToast("success", t("mobile.wgDownloadedToast"));
  };

  const handleInjectSimCert = async (udid: string, name: string) => {
    const targetFp = caFingerprint;
    setInjectingUdid(udid);
    try {
      await installCertToIosSimulator(udid);
      if ((useAppStore.getState().caCert?.fingerprintSha256 ?? null) === targetFp) {
        setInjectedUdids((prev) => ({ ...prev, [udid]: true }));
      }
      showToast("success", t("mobile.simInjectedToast", { name }));
    } catch (err) {
      const msg =
        err && typeof err === "object" && "message" in err
          ? String((err as { message: unknown }).message)
          : String(err);
      showToast("error", msg);
    } finally {
      setInjectingUdid(null);
    }
  };

  const handleExportAndroidSystemCert = async () => {
    if (!androidCertHash || exportingAndroidCert) return;
    setExportingAndroidCert(true);
    try {
      const res = await exportAndroidSystemCert(androidCertHash.hash, true);
      showToast("success", t("mobile.androidCertExportedToast", { filename: res.filename }));
    } catch (err) {
      const msg =
        err && typeof err === "object" && "message" in err
          ? String((err as { message: unknown }).message)
          : String(err);
      showToast("error", msg);
    } finally {
      setExportingAndroidCert(false);
    }
  };

  const bootedSims = simList?.devices.filter((d) => d.isBooted) ?? [];
  const shutdownSims = simList?.devices.filter((d) => !d.isBooted) ?? [];

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      size="lg"
      title={t("modal.mobileTitle")}
      icon={<Smartphone className="h-4 w-4 text-cyan" aria-hidden="true" />}
      bodyClassName="p-0 flex flex-col h-[min(640px,78vh)]"
    >
      <div className="flex flex-1 min-h-0 flex-col overflow-hidden">
        {/* Mode Tabs */}
        <Tabs<WizardTab>
          variant="underline"
          idPrefix={tabsId}
          ariaLabel={t("modal.mobileTitle")}
          activeId={tab}
          onChange={setTab}
          className="shrink-0 border-b border-border bg-surface-subtle px-5 pt-2"
          items={[
            {
              id: "wifi",
              icon: <Wifi className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />,
              label: t("mobile.tabWifi"),
              tone: "default",
              badge: listenLan ? (
                <span className="rounded-[5px] bg-accent-soft px-1.5 py-0.5 text-[10px] font-mono-code text-fg">
                  {t("mobile.onBadge")}
                </span>
              ) : undefined,
            },
            {
              id: "wireguard",
              icon: <Shield className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("mobile.tabWireguard"),
              tone: "success",
              badge: wireguardEnabled ? (
                <span className="rounded-[5px] bg-success-soft px-1.5 py-0.5 text-[10px] font-mono-code text-success">
                  :{wireguardPort}
                </span>
              ) : undefined,
            },
            {
              id: "devtools",
              icon: <Terminal className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("mobile.tabDevtools"),
              tone: "violet",
            },
          ]}
        />

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 text-xs text-fg-secondary">
          {/* Shared Physical LAN Interface Selector (for Wi-Fi & WireGuard tabs) */}
          <Collapsible open={tab !== "devtools"}>
            <div className="space-y-2 pb-4">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-fg-muted">
                  {t("mobile.lanHeader")}
                </span>
                <button
                  type="button"
                  onClick={() => void refreshPlatformState()}
                  className="flex cursor-pointer items-center gap-1 text-[11px] text-fg-muted hover:text-fg"
                >
                  <RefreshCw className="h-3 w-3" />
                  {t("common.refresh")}
                </button>
              </div>
              {lanInterfaces.length === 0 ? (
                <div className="rounded-[10px] border border-warning/30 bg-warning-soft px-3.5 py-2.5 text-[11px] text-warning">
                  {t("mobile.noLan")}
                </div>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {lanInterfaces.map((iface) => {
                    const selected = activeIp === iface.ip;
                    return (
                      <button
                        key={`${iface.name}-${iface.ip}`}
                        type="button"
                        onClick={() => setSelectedIp(iface.ip)}
                        className={`flex cursor-pointer items-center gap-1.5 rounded-[6px] border px-2.5 py-1.5 font-mono-code text-[11px] transition-colors ${
                          selected
                            ? "border-border-strong bg-accent-soft text-fg font-medium"
                            : "border-field-border bg-field text-fg-muted hover:border-border-strong hover:text-fg"
                        }`}
                      >
                        <Wifi className="h-3 w-3 text-cyan" />
                        <span>{iface.ip}</span>
                        <span className="rounded-[4px] bg-surface-subtle px-1 text-[10px] text-fg-muted">
                          {iface.name}
                        </span>
                        {iface.isPrimary && (
                          <span className="rounded-[4px] bg-success-soft px-1 text-[10px] text-success">
                            {t("mobile.primaryBadge")}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </Collapsible>

          <TabPanel activeKey={tab} order={MOBILE_TAB_ORDER} idPrefix={tabsId}>
          {/* TAB 1: Wi-Fi HTTP Proxy & CA Setup */}
          {tab === "wifi" && (
            <div className="space-y-4">
              {/* Step 1: Enable LAN Binding */}
              <div className="flex items-center justify-between gap-4 rounded-[10px] border border-border bg-surface-subtle p-4">
                <div className="space-y-0.5">
                  <div className="font-medium text-fg">
                    {t("mobile.step1Title")}
                  </div>
                  <div className="text-[11px] leading-relaxed text-fg-muted">
                    {t("mobile.step1Desc", { port: proxyPort })}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busyEngine || !connection}
                  onClick={() => void setListenLan(!listenLan)}
                  className={`flex h-7 shrink-0 cursor-pointer items-center gap-1.5 rounded-[6px] px-3 text-xs font-medium transition-colors disabled:opacity-50 ${
                    listenLan
                      ? "bg-accent text-accent-fg hover:bg-accent-hover"
                      : "border border-field-border bg-field text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover"
                  }`}
                >
                  {busyEngine && <Loader2 className="h-3 w-3 animate-spin" />}
                  <span>
                    {busyEngine
                      ? t("mobile.restarting")
                      : listenLan
                        ? t("mobile.enabled")
                        : t("mobile.enableLan")}
                  </span>
                </button>
              </div>

              {/* Step 2: Wi-Fi Manual Proxy Card + QR Cert Portal */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-[1fr_auto] rounded-[10px] border border-border bg-surface-subtle p-4">
                <div className="space-y-3 min-w-0">
                  <div>
                    <div className="font-medium text-fg mb-1">
                      {t("mobile.step2Title")}
                    </div>
                    <p className="text-[11px] leading-relaxed text-fg-muted">
                      {t("mobile.step2Desc")}
                    </p>
                  </div>

                  {/* Proxy Address Copy Bar */}
                  <div className="rounded-[8px] border border-field-border bg-field px-3 py-2.5 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[10px] font-medium text-fg-muted">
                        {t("mobile.manualProxyLabel")}
                      </div>
                      <div className="font-mono-code text-xs text-fg truncate mt-0.5">
                        {activeIp ? `${activeIp}  :  ${proxyPort}` : `127.0.0.1 : ${proxyPort}`}
                      </div>
                    </div>
                    {activeIp && (
                      <button
                        type="button"
                        onClick={() =>
                          void copyText(`${activeIp}:${proxyPort}`, t("mobile.copyProxyTarget"))
                        }
                        className="flex shrink-0 cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-surface-subtle px-2.5 py-1 text-[11px] font-medium text-fg hover:bg-surface-hover"
                      >
                        <Copy className="h-3 w-3" />
                        {t("common.copy")}
                      </button>
                    )}
                  </div>

                  {/* iOS Two-Step Trust Reminder */}
                  <div className="rounded-[8px] border border-warning/25 bg-warning-soft px-3 py-2.5 text-[11px] leading-relaxed text-warning space-y-1">
                    <div className="font-medium text-warning">
                      {t("mobile.iosTrustTitle")}
                    </div>
                    <div>{t("mobile.iosTrustStep1")}</div>
                    <div>{t("mobile.iosTrustStep2")}</div>
                  </div>
                </div>

                {/* Offline QR Box for Cert Portal */}
                <div className="flex flex-col items-center justify-center gap-2 border-t md:border-t-0 md:border-l border-border-subtle pt-3 md:pt-0 md:pl-4">
                  {busyEngine ? (
                    <div className="flex h-[148px] w-[148px] flex-col items-center justify-center rounded-[10px] border border-dashed border-border-strong text-center text-[11px] text-fg-muted p-3">
                      <Loader2 className="h-4 w-4 animate-spin mb-1.5" />
                      <span>{t("mobile.restartingEngine")}</span>
                    </div>
                  ) : certPortalUrl ? (
                    <>
                      <QrCodeBox value={certPortalUrl} size={148} alt={t("mobile.certQrAlt")} />
                      <div className="flex items-center gap-1 text-[10px] font-mono-code text-fg-muted">
                        <QrCode className="h-3 w-3 text-cyan" />
                        <span>{certPortalUrl}</span>
                      </div>
                    </>
                  ) : (
                    <div className="flex h-[148px] w-[148px] flex-col items-center justify-center rounded-[10px] border border-dashed border-border-strong text-center text-[11px] text-fg-muted p-3">
                      {activeIp ? (
                        <>
                          <Loader2 className="h-4 w-4 animate-spin mb-1.5" />
                          <span>{t("mobile.startingCertPortal")}</span>
                        </>
                      ) : (
                        <span>{t("mobile.connectWifiQr")}</span>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {/* Collapsible Android network_security_config.xml */}
              <div className="rounded-[10px] border border-border bg-surface-subtle overflow-hidden">
                <button
                  type="button"
                  aria-expanded={showAndroidNsc}
                  onClick={() => setShowAndroidNsc((v) => !v)}
                  className="flex w-full cursor-pointer items-center justify-between px-4 py-2.5 text-left text-[11px] font-medium text-fg hover:bg-surface-hover transition-colors"
                >
                  <span className="flex items-center gap-1.5">
                    <ChevronRight
                      className={`h-3.5 w-3.5 text-fg-muted transition-transform duration-200 ${
                        showAndroidNsc ? "rotate-90" : ""
                      }`}
                      aria-hidden="true"
                    />
                    <span>{t("mobile.androidNscTitle")}</span>
                  </span>
                  <span className="text-[10px] text-fg-muted">{t("mobile.androidNscBadge")}</span>
                </button>
                <Collapsible open={showAndroidNsc} lazy>
                  <div className="border-t border-border-subtle p-4 space-y-2.5">
                    <p className="text-[11px] leading-relaxed text-fg-muted">
                      {t("mobile.androidNscDesc")}
                    </p>
                    <div className="relative">
                      <pre className="overflow-x-auto rounded-[8px] border border-border bg-field p-3 font-mono-code text-[11px] text-success">
                        {ANDROID_NSC_SNIPPET}
                      </pre>
                      <button
                        type="button"
                        onClick={() =>
                          void copyText(ANDROID_NSC_SNIPPET, "network_security_config.xml")
                        }
                        className="absolute top-2 right-2 flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-surface-subtle px-2 py-0.5 text-[10px] font-medium text-fg hover:bg-surface-hover"
                      >
                        <Copy className="h-3 w-3" />
                        {t("mobile.copyXml")}
                      </button>
                    </div>
                  </div>
                </Collapsible>
              </div>
            </div>
          )}

          {/* TAB 2: WireGuard Tunnel (Flutter / All Apps) */}
          {tab === "wireguard" && (
            <div className="space-y-4">
              {/* Toggle Header */}
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-success/25 bg-success-soft p-4">
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex items-center gap-2 font-medium text-fg">
                    <span>{t("mobile.wgTitle")}</span>
                    <span className="rounded-[5px] border border-success/20 bg-surface/80 px-1.5 py-0.5 text-[10px] font-medium text-success">
                      {t("mobile.wgBadge")}
                    </span>
                  </div>
                  <div className="text-[11px] leading-relaxed text-fg-secondary">
                    {t("mobile.wgDesc")}
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <div className="flex h-7 items-center gap-1.5 rounded-[6px] border border-field-border bg-field px-2.5">
                    <span className="text-[10px] font-mono-code text-fg-muted">UDP</span>
                    <input
                      type="text"
                      value={wgPortInput}
                      disabled={wireguardEnabled || busyWireguard}
                      onChange={(e) => setWgPortInput(e.target.value.replace(/[^0-9]/g, ""))}
                      className="w-12 bg-transparent font-mono-code text-xs text-fg focus:outline-none disabled:text-fg-muted"
                    />
                  </div>
                  <button
                    type="button"
                    disabled={busyWireguard || !connection || Boolean(engineCrash)}
                    onClick={() => void handleToggleWireGuard()}
                    className={`flex h-7 cursor-pointer items-center gap-1.5 rounded-[6px] px-3 text-xs font-medium transition-colors disabled:opacity-50 ${
                      wireguardEnabled
                        ? "bg-accent text-accent-fg hover:bg-accent-hover"
                        : "border border-field-border bg-field text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover"
                    }`}
                  >
                    {busyWireguard && <Loader2 className="h-3 w-3 animate-spin" />}
                    <span>
                      {busyWireguard
                        ? t("mobile.wgApplying")
                        : wireguardEnabled
                          ? t("mobile.wgActiveStop")
                          : t("mobile.wgStart")}
                    </span>
                  </button>
                </div>
              </div>

              {Boolean(connection) &&
                !engineCrash &&
                Boolean(appSettings?.wireguardEnabled) &&
                !wireguardEnabled &&
                wireguardRestoreState !== "restoring" && (
                <div className="flex items-center justify-between gap-2 rounded-[8px] border border-warning/30 bg-warning-soft px-3 py-2 text-[11px] text-warning">
                  <div className="flex items-center gap-2 min-w-0">
                    <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                    <span>{t("mobile.wgAutoStartFailedHint")}</span>
                  </div>
                  <button
                    type="button"
                    disabled={busyWireguard}
                    onClick={() => void disableWireGuardAutoStart()}
                    className="shrink-0 cursor-pointer rounded-[5px] border border-warning/40 bg-surface px-2 py-0.5 text-[11px] font-medium text-warning hover:opacity-90 disabled:opacity-50"
                  >
                    {t("mobile.wgDisableAutoStart")}
                  </button>
                </div>
              )}

              {/* WireGuard QR & Config Card */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-[auto_1fr] rounded-[10px] border border-border bg-surface-subtle p-4">
                <div className="flex flex-col items-center justify-center gap-2">
                  {loadingWgConfig ? (
                    <div className="flex h-[220px] w-[220px] items-center justify-center rounded-[10px] border border-border bg-field">
                      <Loader2 className="h-5 w-5 animate-spin text-success" />
                    </div>
                  ) : wgConfig ? (
                    <QrCodeBox
                      value={wgConfig.client_config}
                      size={220}
                      errorCorrectionLevel="L"
                      alt={t("mobile.wgQrAlt")}
                    />
                  ) : wgConfigError ? (
                    <div className="flex h-[220px] w-[220px] items-center justify-center rounded-[10px] border border-warning/40 bg-warning-soft p-3 text-center text-[11px] text-warning">
                      {wgConfigError}
                    </div>
                  ) : (
                    <div className="flex h-[220px] w-[220px] items-center justify-center rounded-[10px] border border-dashed border-border-strong p-3 text-center text-[11px] text-fg-muted">
                      {t("mobile.wgSelectLanQr")}
                    </div>
                  )}
                  <span className="text-[10px] text-fg-muted">
                    {t("mobile.wgScanHint")}
                  </span>
                </div>

                <div className="flex flex-col justify-between space-y-3 min-w-0">
                  <div className="space-y-1.5">
                    <div className="font-medium text-fg">{t("mobile.wgHowToTitle")}</div>
                    <ol className="list-decimal pl-4 space-y-1 text-[11px] leading-relaxed text-fg-muted">
                      <li>{t("mobile.wgStep1", { port: wireguardPort })}</li>
                      <li>{t("mobile.wgStep2")}</li>
                      <li>{t("mobile.wgStep3")}</li>
                      <li>{t("mobile.wgStep4")}</li>
                    </ol>
                    <p className="text-[11px] text-success/90">
                      {t("mobile.wgPersistHint")}
                    </p>
                  </div>

                  <div className="space-y-2">
                    {!loadingWgConfig && wgConfig && (
                      <pre className="max-h-28 overflow-auto rounded-[8px] border border-border bg-field p-2.5 font-mono-code text-[10px] leading-relaxed text-fg-secondary">
                        {wgConfig.client_config}
                      </pre>
                    )}
                    <div className="flex flex-wrap items-center gap-2">
                      {!loadingWgConfig && wgConfig && (
                        <>
                          <button
                            type="button"
                            onClick={() => void handleCopyWgConf()}
                            className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2.5 py-1 text-[11px] font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover"
                          >
                            <Copy className="h-3 w-3" />
                            {t("mobile.wgCopyConf")}
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDownloadWgConf()}
                            className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2.5 py-1 text-[11px] font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover"
                          >
                            <Download className="h-3 w-3" />
                            {t("mobile.wgDownloadConf")}
                          </button>
                        </>
                      )}
                      {isTauriRuntime() && (
                        <>
                          <button
                            type="button"
                            disabled={busyWgKeyTransfer}
                            onClick={() => void exportWgKeys()}
                            className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2.5 py-1 text-[11px] font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover disabled:opacity-50"
                          >
                            {busyWgKeyTransfer ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <Download className="h-3 w-3 text-cyan" />
                            )}
                            {t("mobile.wgExportKeys")}
                          </button>
                          <button
                            type="button"
                            disabled={busyWgKeyTransfer}
                            onClick={() => void importWgKeys()}
                            className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2.5 py-1 text-[11px] font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover disabled:opacity-50"
                          >
                            {busyWgKeyTransfer ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <Upload className="h-3 w-3 text-success" />
                            )}
                            {t("mobile.wgImportKeys")}
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: Developer Tools (iOS Simulators & Android ADB) */}
          {tab === "devtools" && (
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-[11px] text-fg-muted">
                  {t("mobile.devtoolsIntro")}
                </span>
                <button
                  type="button"
                  disabled={loadingSims || loadingAdb}
                  onClick={() => void refreshDevTools()}
                  className="flex cursor-pointer items-center gap-1.5 rounded-[6px] border border-field-border bg-field px-2.5 py-1 text-[11px] font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover disabled:opacity-50"
                >
                  <RefreshCw
                    className={`h-3 w-3 ${loadingSims || loadingAdb ? "animate-spin" : ""}`}
                  />
                  {t("mobile.refreshDevices")}
                </button>
              </div>

              {/* Section A: iOS Simulators */}
              <div className="rounded-[10px] border border-border bg-surface-subtle p-4 space-y-2.5">
                <div className="flex items-center justify-between">
                  <div className="font-medium text-fg flex items-center gap-2">
                    <Smartphone className="h-3.5 w-3.5 text-violet" />
                    <span>{t("mobile.simTitle")}</span>
                  </div>
                  {simList?.supported && simList.available && (
                    <span className="text-[11px] font-mono-code text-fg-muted">
                      {t("mobile.simStats", {
                        booted: bootedSims.length,
                        total: simList.devices.length,
                      })}
                    </span>
                  )}
                </div>

                {loadingSims && !simList ? (
                  <div className="flex items-center gap-2 py-2 text-fg-muted">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    <span>{t("mobile.simScanning")}</span>
                  </div>
                ) : !simList?.supported ? (
                  <div className="text-[11px] text-fg-muted">
                    {t("mobile.simMacOnly")}
                  </div>
                ) : !simList.available ? (
                  <div className="flex items-start gap-2 rounded-[8px] border border-warning/30 bg-warning-soft p-2.5 text-[11px] text-warning">
                    <AlertCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                    <span>{simList.error ?? t("mobile.simUnavailable")}</span>
                  </div>
                ) : (
                  <div className="space-y-2">
                    <p className="text-[11px] leading-relaxed text-fg-muted">
                      {t("mobile.simDesc")}
                    </p>

                    {bootedSims.length === 0 ? (
                      <div className="rounded-[8px] border border-border-subtle bg-field px-3 py-2.5 text-[11px] text-fg-muted">
                        {t("mobile.simNoneBooted")}
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        {bootedSims.map((sim) => {
                          const busy = injectingUdid === sim.udid;
                          const done = Boolean(injectedUdids[sim.udid]);
                          return (
                            <div
                              key={sim.udid}
                              className="flex items-center justify-between rounded-[8px] border border-border bg-field px-3 py-2"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span className="h-2 w-2 rounded-full bg-success" />
                                  <span className="font-medium text-fg">{sim.name}</span>
                                  <span className="rounded-[5px] bg-surface-subtle px-1.5 py-0.5 text-[10px] text-fg-secondary">
                                    {sim.runtime}
                                  </span>
                                </div>
                                <div className="font-mono-code text-[10px] text-fg-muted mt-0.5">
                                  {sim.udid}
                                </div>
                              </div>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => void handleInjectSimCert(sim.udid, sim.name)}
                                className={`flex shrink-0 cursor-pointer items-center gap-1.5 rounded-[6px] px-2.5 py-1 text-[11px] font-medium transition-colors disabled:opacity-50 ${
                                  done
                                    ? "border border-success/25 bg-success-soft text-success"
                                    : "bg-accent text-accent-fg hover:bg-accent-hover"
                                }`}
                              >
                                {busy ? (
                                  <Loader2 className="h-3 w-3 animate-spin" />
                                ) : done ? (
                                  <Check className="h-3 w-3" />
                                ) : (
                                  <Shield className="h-3 w-3" />
                                )}
                                <span>
                                  {busy
                                    ? t("mobile.simInjecting")
                                    : done
                                      ? t("mobile.simInjected")
                                      : t("mobile.simInjectBtn")}
                                </span>
                              </button>
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {shutdownSims.length > 0 && (
                      <div>
                        <button
                          type="button"
                          aria-expanded={showShutdownSims}
                          onClick={() => setShowShutdownSims((v) => !v)}
                          className="flex cursor-pointer items-center gap-1 text-[11px] text-fg-muted hover:text-fg-secondary transition-colors"
                        >
                          <ChevronRight
                            className={`h-3 w-3 transition-transform duration-200 ${
                              showShutdownSims ? "rotate-90" : ""
                            }`}
                            aria-hidden="true"
                          />
                          <span>
                            {showShutdownSims
                              ? t("mobile.simHideShutdown", { count: shutdownSims.length })
                              : t("mobile.simShowShutdown", { count: shutdownSims.length })}
                          </span>
                        </button>
                        <Collapsible open={showShutdownSims} lazy>
                          <div className="pt-1.5 max-h-32 overflow-y-auto space-y-1">
                            {shutdownSims.map((sim) => (
                              <div
                                key={sim.udid}
                                className="flex items-center justify-between rounded-[6px] border border-border-subtle bg-field px-2.5 py-1 text-[11px] text-fg-muted"
                              >
                                <span>
                                  {sim.name}{" "}
                                  <span className="text-fg-muted">({sim.runtime})</span>
                                </span>
                                <span className="text-[10px]">{t("mobile.simShutdownBadge")}</span>
                              </div>
                            ))}
                          </div>
                        </Collapsible>
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Section B: Android ADB Toolkit */}
              <div className="rounded-[10px] border border-border bg-surface-subtle p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="font-medium text-fg flex items-center gap-2">
                    <Usb className="h-3.5 w-3.5 text-success" />
                    <span>{t("mobile.adbTitle")}</span>
                  </div>
                  {adbList?.available && (
                    <span className="text-[11px] font-mono-code text-fg-muted">
                      {t("mobile.adbConnectedCount", { count: adbList.devices.length })}
                    </span>
                  )}
                </div>

                {(adbList?.available || adbAutoReverse) && (
                  <div className="rounded-[8px] border border-border bg-field px-3 py-2.5">
                    <Switch
                      checked={adbAutoReverse}
                      disabled={!adbList?.available && !adbAutoReverse}
                      onChange={(next) => void setAdbAutoReverse(next)}
                      label={t("mobile.adbAutoReverseTitle", { port: proxyPort })}
                      description={t("mobile.adbAutoReverseDesc", { port: proxyPort })}
                    />
                  </div>
                )}

                {loadingAdb && !adbList ? (
                  <div className="flex items-center gap-2 py-2 text-fg-muted">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    <span>{t("mobile.adbQuerying")}</span>
                  </div>
                ) : !adbList?.available ? (
                  <div className="flex items-start gap-2 rounded-[8px] border border-border-subtle bg-field p-2.5 text-[11px] text-fg-muted">
                    <AlertCircle className="h-3.5 w-3.5 shrink-0 mt-0.5 text-fg-muted" />
                    <span>{adbList?.error ?? t("mobile.adbNotFound")}</span>
                  </div>
                ) : adbList.error ? (
                  <div className="flex items-start gap-2 rounded-[8px] border border-warning/30 bg-warning-soft p-2.5 text-[11px] text-warning">
                    <AlertCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                    <span>{adbList.error}</span>
                  </div>
                ) : adbList.devices.length === 0 ? (
                  <div className="rounded-[8px] border border-border-subtle bg-field px-3 py-2.5 text-[11px] text-fg-muted">
                    {t("mobile.adbNone")}
                  </div>
                ) : (
                  <div className="space-y-2">
                    {adbList.devices.map((dev) => {
                      const ready = dev.state === "device";
                      const hasReverse = dev.reversePorts.includes(proxyPort);
                      const ownsReverse = dev.ownedReversePorts?.includes(proxyPort) ?? false;
                      const hasExternalReverse =
                        !hasReverse && (dev.externalReversePorts?.includes(proxyPort) ?? false);
                      const externalHint =
                        !dev.autoReverseError && hasExternalReverse
                          ? t("mobile.adbExternalReverseHint", { port: proxyPort })
                          : null;
                      const rowBusy = busyAdbSerial === dev.serial;
                      const anyBusy = busyAdbSerial !== null;
                      return (
                        <div
                          key={dev.serial}
                          className="rounded-[8px] border border-border bg-field p-3 space-y-2.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span
                                className={`h-2 w-2 rounded-full ${
                                  ready ? "bg-success" : "bg-warning"
                                }`}
                              />
                              <span className="font-medium text-fg">
                                {dev.model ?? dev.device ?? dev.serial}
                              </span>
                              <span className="font-mono-code text-[10px] text-fg-muted">
                                {dev.serial}
                              </span>
                              {!ready && (
                                <span className="rounded-[5px] bg-warning-soft px-1.5 py-0.5 text-[10px] text-warning">
                                  {dev.state}
                                </span>
                              )}
                            </div>
                            <div className="flex items-center gap-1.5 text-[10px] font-mono-code">
                              {hasReverse && (
                                <span className="rounded-[5px] bg-cyan-soft px-1.5 py-0.5 text-cyan">
                                  reverse :{proxyPort}
                                </span>
                              )}
                              {hasExternalReverse && (
                                <span className="rounded-[5px] bg-warning-soft px-1.5 py-0.5 text-warning">
                                  {t("mobile.adbExternalReverseBadge", { port: proxyPort })}
                                </span>
                              )}
                              {dev.proxyUnknown ? (
                                <span
                                  title={
                                    dev.lastKnownProxy
                                      ? t("mobile.adbProxyLastKnownHint", {
                                          proxy: dev.lastKnownProxy,
                                        })
                                      : undefined
                                  }
                                  className="rounded-[5px] bg-warning-soft px-1.5 py-0.5 text-warning"
                                >
                                  {t("mobile.adbProxyUnknown")}
                                </span>
                              ) : dev.currentProxy ? (
                                <span className="rounded-[5px] bg-success-soft px-1.5 py-0.5 text-success">
                                  {t("mobile.adbProxySet", { proxy: dev.currentProxy })}
                                </span>
                              ) : (
                                <span className="rounded-[5px] bg-surface-subtle px-1.5 py-0.5 text-fg-muted">
                                  {t("mobile.adbProxyNone")}
                                </span>
                              )}
                            </div>
                          </div>

                          {(dev.autoReverseError || externalHint) && (
                            <div className="flex items-start gap-1.5 rounded-[6px] border border-warning/30 bg-warning-soft px-2.5 py-1.5 text-[11px] text-warning">
                              <AlertCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                              <span>{dev.autoReverseError ?? externalHint}</span>
                            </div>
                          )}

                          {ready && (
                            <div className="flex flex-wrap items-center gap-1.5">
                              <button
                                type="button"
                                disabled={
                                  anyBusy ||
                                  hasExternalReverse ||
                                  !connection ||
                                  Boolean(engineCrash)
                                }
                                title={externalHint ?? undefined}
                                onClick={() => void adbSetUsbCapture(dev.serial, hasReverse)}
                                className="flex cursor-pointer items-center gap-1 rounded-[6px] bg-accent px-2.5 py-1 text-[11px] font-medium text-accent-fg hover:bg-accent-hover disabled:cursor-not-allowed disabled:opacity-50"
                              >
                                {rowBusy ? (
                                  <Loader2 className="h-3 w-3 animate-spin" />
                                ) : (
                                  <Usb className="h-3 w-3" />
                                )}
                                <span>{t("mobile.adbRouteUsb", { port: proxyPort })}</span>
                              </button>

                              {!hasExternalReverse && (!hasReverse || ownsReverse) && (
                                <button
                                  type="button"
                                  disabled={
                                    anyBusy || (!hasReverse && (!connection || Boolean(engineCrash)))
                                  }
                                  onClick={() => void adbToggleDeviceReverse(dev.serial, !hasReverse)}
                                  className="cursor-pointer rounded-[6px] border border-field-border bg-surface-subtle px-2.5 py-1 text-[11px] font-medium text-fg hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-50"
                                >
                                  {hasReverse
                                    ? t("mobile.adbRemoveReverse")
                                    : t("mobile.adbAddReverse", { port: proxyPort })}
                                </button>
                              )}

                              <button
                                type="button"
                                disabled={anyBusy}
                                onClick={() => void adbPushCaCert(dev.serial)}
                                className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-surface-subtle px-2.5 py-1 text-[11px] font-medium text-fg hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-50"
                              >
                                <ShieldCheck className="h-3 w-3 text-cyan" />
                                <span>{t("mobile.adbPushCertBtn")}</span>
                              </button>

                              {activeIp && (
                                <button
                                  type="button"
                                  disabled={anyBusy || !listenLan || !connection || Boolean(engineCrash)}
                                  title={
                                    listenLan
                                      ? t("mobile.adbSetWifiTitle", { ip: activeIp, port: proxyPort })
                                      : t("mobile.adbEnableLanHint")
                                  }
                                  onClick={() => void adbSetLanProxy(dev.serial, activeIp)}
                                  className="cursor-pointer rounded-[6px] border border-field-border bg-surface-subtle px-2.5 py-1 text-[11px] font-medium text-fg hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-50"
                                >
                                  {t("mobile.adbSetWifiBtn", { ip: activeIp, port: proxyPort })}
                                  {!listenLan ? t("mobile.adbEnableLanFirstSuffix") : ""}
                                </button>
                              )}

                              {dev.managedByGlass && (
                                <button
                                  type="button"
                                  disabled={anyBusy}
                                  onClick={() => void adbDisconnect(dev.serial)}
                                  className="cursor-pointer rounded-[6px] border border-danger/25 bg-danger-soft px-2.5 py-1 text-[11px] font-medium text-danger hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                                >
                                  {t("mobile.adbDisconnectBtn")}
                                </button>
                              )}

                              {(dev.currentProxy || dev.proxyUnknown || dev.proxyManagedByGlass) && (
                                <button
                                  type="button"
                                  disabled={anyBusy}
                                  onClick={() =>
                                    void (dev.proxyManagedByGlass
                                      ? adbRestoreProxy(dev.serial)
                                      : adbClearProxy(dev.serial))
                                  }
                                  className="cursor-pointer rounded-[6px] border border-field-border bg-surface-subtle px-2.5 py-1 text-[11px] font-medium text-fg hover:bg-surface-hover disabled:cursor-not-allowed disabled:opacity-50"
                                >
                                  {dev.proxyManagedByGlass
                                    ? t("mobile.adbRestoreProxy")
                                    : t("mobile.adbClearProxy")}
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                {/* Android System CA Export (<hash>.0) */}
                <div className="border-t border-border-subtle pt-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="font-medium text-fg flex items-center gap-1.5">
                      <CheckCircle2 className="h-3.5 w-3.5 text-cyan" />
                      <span>
                        {t("mobile.androidCertTitle", {
                          filename: androidCertHash?.filename ?? "<hash>.0",
                        })}
                      </span>
                    </div>
                    <div className="text-[11px] text-fg-muted">
                      {t("mobile.androidCertDesc")}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={!androidCertHash || exportingAndroidCert}
                    onClick={() => void handleExportAndroidSystemCert()}
                    className="flex shrink-0 cursor-pointer items-center gap-1.5 rounded-[6px] border border-field-border bg-field px-2.5 py-1.5 text-[11px] font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover disabled:opacity-50"
                  >
                    {exportingAndroidCert ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <FolderOpen className="h-3 w-3 text-cyan" />
                    )}
                    <span>
                      {t("mobile.androidCertExportBtn", {
                        filename: androidCertHash?.filename ?? ".0",
                      })}
                    </span>
                  </button>
                </div>
              </div>
            </div>
          )}
          </TabPanel>
        </div>
      </div>
    </ModalDialog>
  );
}
