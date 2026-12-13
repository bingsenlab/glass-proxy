import {
  ArrowUpCircle,
  Bot,
  Check,
  ExternalLink,
  FolderOpen,
  HardDrive,
  KeyRound,
  Keyboard,
  Languages,
  Monitor,
  Moon,
  Palette,
  RefreshCw,
  Settings,
  Sliders,
  Sun,
  Terminal,
} from "lucide-react";
import { useEffect, useId, useState } from "react";
import {
  Button,
  FormField,
  Input,
  ModalDialog,
  Select,
  Switch,
  TabPanel,
  Tabs,
} from "@/components/ui";
import { useT } from "@/i18n";
import { openDataDir } from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import {
  type AppLocale,
  type CodeFontSize,
  type ThemeMode,
  type UiDensity,
  usePreferencesStore,
} from "@/store/usePreferencesStore";
import { useUpdaterStore } from "@/store/useUpdaterStore";
import {
  getPrismAtmosphereMeta,
  PRISM_ATMOSPHERES,
  type PrismAtmosphere,
  THEME_PRESETS,
  type ThemePreviewPalette,
} from "@/styles/themes";
import type { AgentAccessMode } from "@/types/ipc";
import { formatBytes } from "@/utils/format";

type SettingsTab = "general" | "appearance" | "capture" | "shortcuts";

const SETTINGS_TAB_ORDER: readonly SettingsTab[] = [
  "general",
  "appearance",
  "capture",
  "shortcuts",
];
const STREAM_OPTIONS = ["1m", "2m", "5m", "10m", "20m", "50m"] as const;
const CODE_FONT_SIZES: CodeFontSize[] = [11, 12, 13, 14];

function ThemePreviewThumbnail({
  palette,
  prismAtmosphere,
  resolvedTheme,
}: {
  palette: ThemePreviewPalette;
  prismAtmosphere: PrismAtmosphere;
  resolvedTheme: "light" | "dark";
}) {
  const isPrism = palette.backdropStyle === "prism";

  if (isPrism) {
    const atmo = getPrismAtmosphereMeta(prismAtmosphere);
    return (
      <div
        aria-hidden="true"
        style={{
          backgroundColor: palette.canvas,
          backgroundImage: atmo.previewBackdrop[resolvedTheme],
        }}
        className="relative flex h-[90px] w-full flex-col gap-1 overflow-hidden rounded-[12px] border border-border-subtle p-1.5"
      >
        {/* Floating Glass Top Bar Island */}
        <div
          style={{
            backgroundColor: palette.glass,
            borderColor: palette.glassEdge,
          }}
          className="flex h-3.5 shrink-0 items-center justify-between rounded-[6px] border px-1.5 backdrop-blur-sm"
        >
          <div className="flex items-center gap-1">
            <span style={{ backgroundColor: palette.danger }} className="h-1 w-1 rounded-full opacity-80" />
            <span style={{ backgroundColor: palette.warning }} className="h-1 w-1 rounded-full opacity-80" />
            <span style={{ backgroundColor: palette.success }} className="h-1 w-1 rounded-full opacity-80" />
            <span
              style={{ background: atmo.spectrumSwatch }}
              className="ms-1 h-1.5 w-1.5 rounded-full"
            />
          </div>
          <div
            style={{
              backgroundColor: palette.glassRaised,
              borderColor: palette.glassEdge,
            }}
            className="h-2 w-12 rounded-full border"
          />
          <div
            style={{ backgroundColor: palette.glassRaised }}
            className="h-2 w-4 rounded-full"
          />
        </div>

        {/* Floating Sidebar Island + Floating Main Workspace Island */}
        <div className="flex flex-1 min-h-0 gap-1">
          <div
            style={{
              backgroundColor: palette.surface,
              borderColor: palette.glassEdge,
            }}
            className="flex w-9 shrink-0 flex-col gap-1 rounded-[7px] border p-1 backdrop-blur-sm"
          >
            <div
              style={{
                backgroundColor: palette.glassRaised,
                borderColor: palette.glassEdge,
              }}
              className="h-2 w-full rounded-full border"
            />
            <div style={{ backgroundColor: palette.fgMuted }} className="mx-0.5 h-1 w-5 rounded-full opacity-35" />
            <div style={{ backgroundColor: palette.fgMuted }} className="mx-0.5 h-1 w-4 rounded-full opacity-25" />
          </div>

          <div
            style={{
              backgroundColor: palette.surface,
              borderColor: palette.glassEdge,
            }}
            className="flex flex-1 flex-col justify-between rounded-[7px] border p-1.5 backdrop-blur-sm"
          >
            <div className="grid grid-cols-2 gap-1">
              <div
                style={{
                  backgroundColor: palette.glassRaised,
                  borderColor: palette.glassEdge,
                }}
                className="flex h-6 flex-col justify-between rounded-[5px] border p-1"
              >
                <div style={{ backgroundColor: palette.fg }} className="h-1 w-2/3 rounded-full opacity-45" />
                <div style={{ backgroundColor: palette.success }} className="h-1 w-1/2 rounded-full opacity-75" />
              </div>
              <div
                style={{
                  backgroundColor: palette.glassRaised,
                  borderColor: palette.glassEdge,
                }}
                className="flex h-6 flex-col justify-between rounded-[5px] border p-1"
              >
                <div style={{ backgroundColor: palette.fg }} className="h-1 w-3/4 rounded-full opacity-45" />
                <div style={{ backgroundColor: palette.accent }} className="h-1.5 w-3/5 rounded-full opacity-85" />
              </div>
            </div>
            {/* Prism "Light as State" Spectrum Ray */}
            <div
              style={{ background: atmo.previewSpectrumLine }}
              className="h-1 w-2/3 rounded-full opacity-95"
            />
          </div>
        </div>

        {/* Floating Statusbar Island */}
        <div
          style={{
            backgroundColor: palette.glass,
            borderColor: palette.glassEdge,
          }}
          className="flex h-2 shrink-0 items-center justify-between rounded-[4px] border px-1.5 backdrop-blur-sm"
        >
          <span style={{ backgroundColor: palette.success }} className="h-1 w-1 rounded-full" />
          <span style={{ backgroundColor: palette.fgMuted }} className="h-0.5 w-8 rounded-full opacity-40" />
        </div>
      </div>
    );
  }

  return (
    <div
      aria-hidden="true"
      style={{
        backgroundColor: palette.surface,
        borderColor: palette.border,
      }}
      className="relative flex h-[90px] w-full flex-col overflow-hidden rounded-[8px] border"
    >
      {/* Edge-to-edge Flat Toolbar */}
      <div
        style={{
          borderBottomColor: palette.border,
          backgroundColor: palette.surface,
        }}
        className="flex h-4 shrink-0 items-center justify-between border-b px-2"
      >
        <div className="flex items-center gap-1">
          <span style={{ backgroundColor: palette.danger }} className="h-1.5 w-1.5 rounded-full opacity-80" />
          <span style={{ backgroundColor: palette.warning }} className="h-1.5 w-1.5 rounded-full opacity-80" />
          <span style={{ backgroundColor: palette.success }} className="h-1.5 w-1.5 rounded-full opacity-80" />
        </div>
        <div
          style={{ borderColor: palette.border, backgroundColor: palette.canvas }}
          className="h-2 w-12 rounded-[2px] border"
        />
        <div
          style={{ backgroundColor: palette.accent }}
          className="h-2 w-4 rounded-[2px] opacity-85"
        />
      </div>

      {/* Edge-to-edge Sidebar + 10px Hairline Grid Paper Workspace */}
      <div className="flex flex-1 min-h-0">
        <div
          style={{
            borderRightColor: palette.border,
            backgroundColor: palette.surfaceSubtle,
          }}
          className="flex w-10 shrink-0 flex-col gap-1 border-r p-1.5"
        >
          <div style={{ backgroundColor: palette.glassRaised }} className="h-2 w-full rounded-[3px]" />
          <div style={{ backgroundColor: palette.fgMuted }} className="h-1 w-5 rounded-[2px] opacity-35" />
          <div style={{ backgroundColor: palette.fgMuted }} className="h-1 w-4 rounded-[2px] opacity-25" />
        </div>

        <div
          style={{
            backgroundColor: palette.canvas,
            backgroundImage: `linear-gradient(to right, ${palette.border} 1px, transparent 1px), linear-gradient(to bottom, ${palette.border} 1px, transparent 1px)`,
            backgroundSize: "8px 8px",
          }}
          className="flex flex-1 flex-col justify-center gap-1.5 p-2"
        >
          <div className="grid grid-cols-2 gap-1.5">
            <div
              style={{
                backgroundColor: palette.glass,
                borderColor: palette.border,
              }}
              className="flex h-7 flex-col justify-between rounded-[4px] border p-1"
            >
              <div style={{ backgroundColor: palette.fg }} className="h-1 w-3/4 rounded-[1px] opacity-45" />
              <div style={{ backgroundColor: palette.success }} className="h-1 w-1/2 rounded-[1px] opacity-75" />
            </div>
            <div
              style={{
                backgroundColor: palette.glass,
                borderColor: palette.border,
              }}
              className="flex h-7 flex-col justify-between rounded-[4px] border p-1"
            >
              <div style={{ backgroundColor: palette.fg }} className="h-1 w-2/3 rounded-[1px] opacity-45" />
              <div style={{ backgroundColor: palette.accent }} className="h-1.5 w-3/5 rounded-[2px] opacity-85" />
            </div>
          </div>
        </div>
      </div>

      {/* Edge-to-edge Status Bar */}
      <div
        style={{
          borderTopColor: palette.border,
          backgroundColor: palette.surface,
        }}
        className="flex h-2.5 shrink-0 items-center justify-between border-t px-2"
      >
        <span style={{ backgroundColor: palette.success }} className="h-1 w-1 rounded-full" />
        <span style={{ backgroundColor: palette.fgMuted }} className="h-0.5 w-8 rounded-[1px] opacity-40" />
      </div>
    </div>
  );
}

export function SettingsModal() {
  const { t } = useT();
  const tabsId = useId();
  const open = useLayoutStore((s) => s.settingsModalOpen);
  const setOpen = useLayoutStore((s) => s.setSettingsModalOpen);
  const setUpdateModalOpen = useLayoutStore((s) => s.setUpdateModalOpen);
  const openAgentHubModal = useLayoutStore((s) => s.openAgentHubModal);

  const appSettings = useAppStore((s) => s.appSettings);
  const storageStats = useAppStore((s) => s.storageStats);
  const busyEngine = useAppStore((s) => s.busyEngine);
  const refreshAppSettings = useAppStore((s) => s.refreshAppSettings);
  const refreshSessions = useAppStore((s) => s.refreshSessions);
  const saveAppSettings = useAppStore((s) => s.saveAppSettings);
  const updateAgentAccess = useAppStore((s) => s.updateAgentAccess);
  const rotateCliToken = useAppStore((s) => s.rotateCliToken);
  const installCliToPath = useAppStore((s) => s.installCliToPath);
  const pruneStorage = useAppStore((s) => s.pruneStorage);
  const showToast = useAppStore((s) => s.showToast);

  const locale = usePreferencesStore((s) => s.locale);
  const themePreset = usePreferencesStore((s) => s.themePreset);
  const prismAtmosphere = usePreferencesStore((s) => s.prismAtmosphere);
  const themeMode = usePreferencesStore((s) => s.themeMode);
  const systemTheme = usePreferencesStore((s) => s.systemTheme);
  const resolvedTheme = usePreferencesStore((s) => s.resolvedTheme);
  const density = usePreferencesStore((s) => s.density);
  const codeFontSize = usePreferencesStore((s) => s.codeFontSize);
  const autoCheckUpdates = usePreferencesStore((s) => s.autoCheckUpdates);
  const platformInfo = usePreferencesStore((s) => s.platformInfo);
  const setLocale = usePreferencesStore((s) => s.setLocale);
  const setThemePreset = usePreferencesStore((s) => s.setThemePreset);
  const setPrismAtmosphere = usePreferencesStore((s) => s.setPrismAtmosphere);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);
  const setDensity = usePreferencesStore((s) => s.setDensity);
  const setCodeFontSize = usePreferencesStore((s) => s.setCodeFontSize);
  const setAutoCheckUpdates = usePreferencesStore((s) => s.setAutoCheckUpdates);

  const currentVersion = useUpdaterStore((s) => s.currentVersion);
  const updaterStatus = useUpdaterStore((s) => s.status);
  const updateInfo = useUpdaterStore((s) => s.updateInfo);
  const updaterError = useUpdaterStore((s) => s.error);
  const checkForUpdates = useUpdaterStore((s) => s.checkForUpdates);
  const openManualDownload = useUpdaterStore((s) => s.openManualDownload);

  const [tab, setTab] = useState<SettingsTab>("general");
  const [proxyPort, setProxyPort] = useState("8888");
  const [listenLan, setListenLan] = useState(false);
  const [closeToTray, setCloseToTray] = useState(false);
  const [streamLargeBodies, setStreamLargeBodies] = useState("5m");
  const [maxSessions, setMaxSessions] = useState("20");
  const [maxStorageMb, setMaxStorageMb] = useState("1024");
  const [busyAgentAccess, setBusyAgentAccess] = useState(false);

  const agentAccessMode: AgentAccessMode = appSettings?.agentAccessMode ?? "debug";
  const allowCliUnredacted = appSettings?.allowCliUnredacted ?? true;

  const handleSetAgentMode = async (mode: AgentAccessMode) => {
    setBusyAgentAccess(true);
    try {
      await updateAgentAccess({ agentAccessMode: mode });
    } finally {
      setBusyAgentAccess(false);
    }
  };

  const handleToggleAllowUnredacted = async (checked: boolean) => {
    setBusyAgentAccess(true);
    try {
      await updateAgentAccess({ allowCliUnredacted: checked });
    } finally {
      setBusyAgentAccess(false);
    }
  };

  const handleRotateCliToken = async () => {
    setBusyAgentAccess(true);
    try {
      await rotateCliToken();
    } finally {
      setBusyAgentAccess(false);
    }
  };

  useEffect(() => {
    if (open) {
      void refreshAppSettings();
      void refreshSessions();
    }
  }, [open, refreshAppSettings, refreshSessions]);

  const backendProxyPort = appSettings?.proxyPort;
  const backendListenLan = appSettings?.listenLan;
  const backendCloseToTray = appSettings?.closeToTray;
  const backendStreamLargeBodies = appSettings?.streamLargeBodies;
  const backendMaxSessions = appSettings?.maxSessions;
  const backendMaxStorageMb = appSettings?.maxStorageMb;

  // Depend ONLY on backend capture/general primitives (not the full `appSettings` reference)
  // so immediate-apply CLI/Agent access clicks never clobber unsaved edits in other tabs.
  useEffect(() => {
    if (backendProxyPort === undefined) return;
    setProxyPort(String(backendProxyPort));
    setListenLan(Boolean(backendListenLan));
    setCloseToTray(Boolean(backendCloseToTray));
    setStreamLargeBodies(backendStreamLargeBodies ?? "5m");
    setMaxSessions(String(backendMaxSessions ?? 20));
    setMaxStorageMb(String(backendMaxStorageMb ?? 1024));
  }, [
    open,
    backendProxyPort,
    backendListenLan,
    backendCloseToTray,
    backendStreamLargeBodies,
    backendMaxSessions,
    backendMaxStorageMb,
  ]);

  const parsedPort = Number(proxyPort);
  const parsedMaxSessions = Number(maxSessions);
  const parsedMaxStorageMb = Number(maxStorageMb);

  const engineRestartNeeded =
    appSettings != null &&
    (parsedPort !== appSettings.proxyPort ||
      listenLan !== appSettings.listenLan ||
      streamLargeBodies !== appSettings.streamLargeBodies);

  const hasBackendChanges =
    appSettings != null &&
    (engineRestartNeeded ||
      closeToTray !== appSettings.closeToTray ||
      parsedMaxSessions !== appSettings.maxSessions ||
      parsedMaxStorageMb !== appSettings.maxStorageMb);

  const handleSaveBackend = async () => {
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      showToast("error", t("settings.errPortRange"));
      return;
    }
    if (!Number.isInteger(parsedMaxSessions) || parsedMaxSessions < 1 || parsedMaxSessions > 200) {
      showToast("error", t("settings.errMaxSessions"));
      return;
    }
    if (
      !Number.isInteger(parsedMaxStorageMb) ||
      parsedMaxStorageMb < 50 ||
      parsedMaxStorageMb > 51200
    ) {
      showToast("error", t("settings.errMaxStorage"));
      return;
    }
    await saveAppSettings({
      proxyPort: parsedPort,
      listenLan,
      closeToTray,
      streamLargeBodies,
      maxSessions: parsedMaxSessions,
      maxStorageMb: parsedMaxStorageMb,
    });
  };

  const modKey = platformInfo.os === "macos" ? "⌘" : "Ctrl";
  const currentSystemLabel =
    systemTheme === "dark" ? t("settings.themeDark") : t("settings.themeLight");

  const quotaBytes = (storageStats?.max_storage_mb ?? 1024) * 1024 * 1024;
  const usedBytes = storageStats?.total_bytes ?? 0;
  const usagePct = Math.min(100, Math.round((usedBytes / Math.max(1, quotaBytes)) * 100));

  const shortcuts: { keys: string; desc: string }[] = [
    { keys: `${modKey} + ,`, desc: t("settings.shortcutSettings") },
    { keys: `${modKey} + F / /`, desc: t("settings.shortcutSearch") },
    { keys: `${modKey} + K`, desc: t("settings.shortcutClear") },
    { keys: `${modKey} + E`, desc: t("settings.shortcutRecord") },
    { keys: `${modKey} + Shift + P`, desc: t("settings.shortcutProxy") },
    { keys: "↑ / ↓", desc: t("settings.shortcutNav") },
    { keys: "Esc", desc: t("settings.shortcutEscape") },
  ];

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      title={t("settings.title")}
      icon={<Settings className="h-4 w-4 text-accent" aria-hidden="true" />}
      size="lg"
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <span className="text-[11px] text-fg-muted">
            {(tab === "general" || tab === "capture") && engineRestartNeeded
              ? t("settings.proxyPortHelp")
              : ""}
          </span>
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
              {t("common.close")}
            </Button>
            {(tab === "general" || tab === "capture") && (
              <Button
                variant="primary"
                size="sm"
                disabled={!hasBackendChanges}
                loading={busyEngine}
                onClick={() => void handleSaveBackend()}
              >
                {engineRestartNeeded
                  ? t("settings.applyEngineChanges")
                  : t("settings.saveChanges")}
              </Button>
            )}
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        <Tabs<SettingsTab>
          idPrefix={tabsId}
          ariaLabel={t("settings.title")}
          activeId={tab}
          onChange={setTab}
          items={[
            {
              id: "general",
              icon: <Sliders className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("settings.tabGeneral"),
            },
            {
              id: "appearance",
              icon: <Palette className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("settings.tabAppearance"),
            },
            {
              id: "capture",
              icon: <HardDrive className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("settings.tabCapture"),
            },
            {
              id: "shortcuts",
              icon: <Keyboard className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("settings.tabShortcuts"),
            },
          ]}
        />

        <div className="min-h-[340px]">
          <TabPanel activeKey={tab} order={SETTINGS_TAB_ORDER} idPrefix={tabsId}>
            {tab === "general" && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <FormField
                label={t("settings.proxyPort")}
                htmlFor="settings-proxy-port"
                hint={t("settings.proxyPortHelp")}
              >
                <Input
                  id="settings-proxy-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={proxyPort}
                  onChange={(e) => setProxyPort(e.target.value)}
                  className="font-mono-code"
                />
              </FormField>

              <FormField label={t("settings.dataDir")}>
                <div className="flex items-center gap-2">
                  <Input
                    readOnly
                    value={appSettings?.dataDir ?? "—"}
                    className="flex-1 font-mono-code text-[11px] text-fg-muted"
                  />
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void openDataDir().catch((e) => showToast("error", String(e)))}
                  >
                    <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("settings.openDataDir")}</span>
                  </Button>
                </div>
              </FormField>
            </div>

            <div className="space-y-3.5 rounded-[10px] border border-border bg-surface-subtle p-4">
              <div className="flex items-start justify-between gap-4">
                <div className="space-y-0.5">
                  <p className="text-xs font-medium text-fg">{t("settings.listenLan")}</p>
                  <p className="text-[11px] text-fg-muted">{t("settings.listenLanHelp")}</p>
                </div>
                <Switch
                  checked={listenLan}
                  onChange={setListenLan}
                  ariaLabel={t("settings.listenLan")}
                />
              </div>

              <div className="h-px bg-border-subtle" />

              <div className="flex items-start justify-between gap-4">
                <div className="space-y-0.5">
                  <p className="text-xs font-medium text-fg">{t("settings.closeToTray")}</p>
                  <p className="text-[11px] text-fg-muted">{t("settings.closeToTrayHelp")}</p>
                </div>
                <Switch
                  checked={closeToTray}
                  onChange={setCloseToTray}
                  ariaLabel={t("settings.closeToTray")}
                />
              </div>
            </div>

            <div className="space-y-3.5 rounded-[10px] border border-border bg-surface-subtle p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-0.5 max-w-md">
                  <p className="flex items-center gap-1.5 text-xs font-medium text-fg">
                    <Terminal className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                    <span>{t("settings.agentAccessTitle")}</span>
                  </p>
                  <p className="text-[11px] text-fg-muted">{t("settings.agentAccessHelp")}</p>
                </div>
                <div className="inline-flex rounded-[var(--gp-radius-tab-track)] border border-border bg-field p-0.5">
                  {(
                    [
                      { value: "off", label: t("settings.agentModeOff") },
                      { value: "read", label: t("settings.agentModeRead") },
                      { value: "debug", label: t("settings.agentModeDebug") },
                    ] as { value: AgentAccessMode; label: string }[]
                  ).map((item) => (
                    <Button
                      key={item.value}
                      variant={agentAccessMode === item.value ? "primary" : "ghost"}
                      size="xs"
                      disabled={busyAgentAccess}
                      pressed={agentAccessMode === item.value}
                      onClick={() => void handleSetAgentMode(item.value)}
                    >
                      {item.label}
                    </Button>
                  ))}
                </div>
              </div>

              <div className="h-px bg-border-subtle" />

              <div className="flex items-start justify-between gap-4">
                <div className="space-y-0.5">
                  <p className="text-xs font-medium text-fg">
                    {t("settings.allowCliUnredacted")}
                  </p>
                  <p className="text-[11px] text-fg-muted">
                    {t("settings.allowCliUnredactedHelp")}
                  </p>
                </div>
                <Switch
                  checked={allowCliUnredacted}
                  disabled={busyAgentAccess || agentAccessMode === "off"}
                  onChange={(val) => void handleToggleAllowUnredacted(val)}
                  ariaLabel={t("settings.allowCliUnredacted")}
                />
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Button
                  variant="secondary"
                  size="xs"
                  disabled={busyAgentAccess || agentAccessMode === "off"}
                  onClick={() => void handleRotateCliToken()}
                >
                  <KeyRound className="h-3 w-3" aria-hidden="true" />
                  <span>{t("settings.rotateCliToken")}</span>
                </Button>
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => void installCliToPath()}
                >
                  <Terminal className="h-3 w-3" aria-hidden="true" />
                  <span>{t("settings.installCli")}</span>
                </Button>
                <Button
                  variant="primary"
                  size="xs"
                  onClick={() => {
                    setOpen(false);
                    openAgentHubModal("mcp");
                  }}
                >
                  <Bot className="h-3 w-3" aria-hidden="true" />
                  <span>{t("settings.openAgentHub")}</span>
                </Button>
              </div>
            </div>

            {/* Software Updates & Version */}
            <div className="space-y-3.5 rounded-[10px] border border-border bg-surface-subtle p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-0.5">
                  <p className="flex items-center gap-1.5 text-xs font-medium text-fg">
                    <ArrowUpCircle className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                    <span>{t("updater.sectionTitle")}</span>
                  </p>
                  <p className="font-mono-code text-[11px] text-fg-muted">
                    {t("updater.currentVersion", { version: currentVersion || "—" })}
                  </p>
                  {updaterStatus === "available" && updateInfo?.version && (
                    <p className="text-[11px] font-medium text-success">
                      {t("updater.statusAvailable", { version: updateInfo.version })}
                    </p>
                  )}
                  {updaterStatus === "up-to-date" && (
                    <p className="text-[11px] text-fg-secondary">{t("updater.statusUpToDate")}</p>
                  )}
                  {updaterStatus === "unconfigured" && (
                    <p className="text-[11px] text-fg-muted">{t("updater.statusUnconfigured")}</p>
                  )}
                  {updaterStatus === "error" && updaterError && (
                    <p className="text-[11px] text-danger break-words">
                      {t("updater.statusError", { error: updaterError })}
                    </p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {updaterStatus === "available" && updateInfo?.version ? (
                    <Button
                      variant="primary"
                      size="xs"
                      onClick={() => {
                        setOpen(false);
                        setUpdateModalOpen(true);
                      }}
                    >
                      <ArrowUpCircle className="h-3 w-3" aria-hidden="true" />
                      <span>{t("updater.viewUpdate", { version: updateInfo.version })}</span>
                    </Button>
                  ) : (
                    <Button
                      variant="secondary"
                      size="xs"
                      loading={updaterStatus === "checking"}
                      disabled={
                        updaterStatus === "checking" ||
                        updaterStatus === "downloading" ||
                        updaterStatus === "verifying" ||
                        updaterStatus === "installing" ||
                        updaterStatus === "restarting"
                      }
                      onClick={() => void checkForUpdates({ silent: false })}
                    >
                      {updaterStatus !== "checking" && (
                        <RefreshCw className="h-3 w-3" aria-hidden="true" />
                      )}
                      <span>
                        {updaterStatus === "checking"
                          ? t("updater.checking")
                          : t("updater.checkNow")}
                      </span>
                    </Button>
                  )}
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => void openManualDownload()}
                  >
                    <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    <span>{t("updater.releasesLink")}</span>
                  </Button>
                </div>
              </div>

              <div className="h-px bg-border-subtle" />

              <div className="flex items-start justify-between gap-4">
                <div className="space-y-0.5">
                  <p className="text-xs font-medium text-fg">{t("updater.autoCheck")}</p>
                  <p className="text-[11px] text-fg-muted">{t("updater.autoCheckHelp")}</p>
                </div>
                <Switch
                  checked={autoCheckUpdates}
                  onChange={setAutoCheckUpdates}
                  ariaLabel={t("updater.autoCheck")}
                />
              </div>
            </div>
          </div>
        )}

        {tab === "appearance" && (
          <div className="space-y-4">
            {/* Language Switcher */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-border bg-surface-subtle p-4">
              <div className="space-y-0.5">
                <p className="flex items-center gap-1.5 text-xs font-medium text-fg">
                  <Languages className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />
                  <span>{t("settings.language")}</span>
                </p>
                <p className="text-[11px] text-fg-muted">{t("settings.languageHelp")}</p>
              </div>
              <div className="inline-flex rounded-[var(--gp-radius-tab-track)] border border-border bg-field p-0.5">
                {(
                  [
                    { value: "en", label: "English" },
                    { value: "zh-CN", label: "简体中文" },
                  ] as { value: AppLocale; label: string }[]
                ).map((item) => (
                  <Button
                    key={item.value}
                    variant={locale === item.value ? "primary" : "ghost"}
                    size="xs"
                    pressed={locale === item.value}
                    onClick={() => setLocale(item.value)}
                  >
                    {item.label}
                  </Button>
                ))}
              </div>
            </div>

            {/* Theme Preset & Light/Dark Mode Selector */}
            <div className="space-y-3.5 rounded-[10px] border border-border bg-surface-subtle p-4">
              <div className="space-y-0.5">
                <p className="text-xs font-medium text-fg">{t("settings.themePreset")}</p>
                <p className="text-[11px] text-fg-muted">{t("settings.themePresetHelp")}</p>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {THEME_PRESETS.map((preset) => {
                  const active = themePreset === preset.id;
                  const previewPalette = preset.preview[resolvedTheme];
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      aria-pressed={active}
                      onClick={() => setThemePreset(preset.id)}
                      className={`gp-theme-card group flex cursor-pointer flex-col gap-2.5 rounded-[10px] border p-2.5 text-left transition-colors ${
                        active
                          ? "border-accent bg-surface shadow-[var(--gp-shadow-low)]"
                          : "border-field-border bg-field/80 hover:border-border-strong hover:bg-surface"
                      }`}
                    >
                      <ThemePreviewThumbnail
                        palette={previewPalette}
                        prismAtmosphere={prismAtmosphere}
                        resolvedTheme={resolvedTheme}
                      />
                      <div className="flex items-start justify-between gap-2 px-0.5">
                        <div className="min-w-0 space-y-0.5">
                          <p className="truncate text-xs font-medium text-fg">
                            {t(preset.nameKey)}
                          </p>
                          <p className="line-clamp-2 text-[11px] leading-snug text-fg-muted">
                            {t(preset.descKey)}
                          </p>
                        </div>
                        <span
                          aria-hidden="true"
                          className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border transition-colors ${
                            active
                              ? "border-accent bg-accent text-accent-fg"
                              : "border-border-strong bg-transparent text-transparent"
                          }`}
                        >
                          <Check className="h-2.5 w-2.5 stroke-[2.5]" />
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>

              {themePreset === "prism-glass" && (
                <div className="space-y-2 pt-0.5">
                  <p className="text-xs font-medium text-fg">{t("settings.prismAtmosphere")}</p>
                  <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
                    {PRISM_ATMOSPHERES.map((atmo) => {
                      const active = prismAtmosphere === atmo.id;
                      return (
                        <button
                          key={atmo.id}
                          type="button"
                          aria-pressed={active}
                          onClick={() => setPrismAtmosphere(atmo.id)}
                          className={`gp-atmo-pill flex cursor-pointer items-center gap-2 rounded-[8px] border px-2.5 py-1.5 text-[11px] font-medium transition-colors ${
                            active
                              ? "border-border-strong bg-accent-soft text-fg"
                              : "border-field-border bg-field text-fg-secondary hover:bg-surface-hover hover:text-fg"
                          }`}
                        >
                          <span aria-hidden="true" className="relative flex h-3.5 w-5 shrink-0 items-center">
                            <span
                              style={{ backgroundColor: atmo.backdropSwatch[resolvedTheme] }}
                              className="h-3.5 w-3.5 rounded-full border border-border-strong/50"
                            />
                            <span
                              style={{ background: atmo.spectrumSwatch }}
                              className="-ms-1.5 h-3 w-3 rounded-full border border-surface"
                            />
                          </span>
                          <span className="truncate">{t(atmo.nameKey)}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className="h-px bg-border-subtle" />

              <div className="space-y-2">
                <p className="text-xs font-medium text-fg">{t("settings.themeMode")}</p>
                <div className="grid grid-cols-3 gap-2">
                  {(
                    [
                      {
                        value: "system",
                        label: t("settings.themeSystem", { current: currentSystemLabel }),
                        icon: Monitor,
                      },
                      { value: "light", label: t("settings.themeLight"), icon: Sun },
                      { value: "dark", label: t("settings.themeDark"), icon: Moon },
                    ] as { value: ThemeMode; label: string; icon: typeof Sun }[]
                  ).map((item) => {
                    const Icon = item.icon;
                    const active = themeMode === item.value;
                    return (
                      <button
                        key={item.value}
                        type="button"
                        aria-pressed={active}
                        onClick={() => setThemeMode(item.value)}
                        className={`gp-mode-btn flex cursor-pointer items-center justify-center gap-1.5 rounded-[8px] border px-2.5 py-2 text-xs font-medium transition-colors ${
                          active
                            ? "border-border-strong bg-accent-soft text-fg"
                            : "border-field-border bg-field text-fg-secondary hover:bg-surface-hover hover:text-fg"
                        }`}
                      >
                        <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                        <span className="truncate">{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Density + Code Font Size */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-2.5 rounded-[10px] border border-border bg-surface-subtle p-4">
                <p className="text-xs font-medium text-fg">{t("settings.density")}</p>
                <div className="grid grid-cols-3 gap-1.5">
                  {(
                    [
                      { value: "compact", label: t("settings.densityCompact") },
                      { value: "default", label: t("settings.densityDefault") },
                      { value: "comfortable", label: t("settings.densityComfortable") },
                    ] as { value: UiDensity; label: string }[]
                  ).map((item) => (
                    <Button
                      key={item.value}
                      variant={density === item.value ? "primary" : "secondary"}
                      size="xs"
                      pressed={density === item.value}
                      onClick={() => setDensity(item.value)}
                    >
                      {item.label}
                    </Button>
                  ))}
                </div>
              </div>

              <div className="space-y-2.5 rounded-[10px] border border-border bg-surface-subtle p-4">
                <p className="text-xs font-medium text-fg">{t("settings.codeFontSize")}</p>
                <div className="grid grid-cols-4 gap-1.5">
                  {CODE_FONT_SIZES.map((sz) => (
                    <Button
                      key={sz}
                      variant={codeFontSize === sz ? "primary" : "secondary"}
                      size="xs"
                      pressed={codeFontSize === sz}
                      onClick={() => setCodeFontSize(sz)}
                      className="font-mono-code"
                    >
                      {sz}px
                    </Button>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === "capture" && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <FormField
                label={t("settings.streamLargeBodies")}
                htmlFor="settings-stream-threshold"
                hint={t("settings.streamLargeBodiesHelp")}
              >
                <Select
                  id="settings-stream-threshold"
                  value={streamLargeBodies}
                  onChange={(e) => setStreamLargeBodies(e.target.value)}
                  className="font-mono-code"
                >
                  {STREAM_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt.toUpperCase()}iB
                    </option>
                  ))}
                </Select>
              </FormField>

              <FormField
                label={t("settings.maxSessions")}
                htmlFor="settings-max-sessions"
                hint={t("settings.maxSessionsHelp")}
              >
                <Input
                  id="settings-max-sessions"
                  type="number"
                  min={1}
                  max={200}
                  value={maxSessions}
                  onChange={(e) => setMaxSessions(e.target.value)}
                  className="font-mono-code"
                />
              </FormField>

              <FormField
                label={t("settings.maxStorageMb")}
                htmlFor="settings-max-storage"
                hint={t("settings.maxStorageMbHelp")}
              >
                <Input
                  id="settings-max-storage"
                  type="number"
                  min={50}
                  max={51200}
                  value={maxStorageMb}
                  onChange={(e) => setMaxStorageMb(e.target.value)}
                  className="font-mono-code"
                />
              </FormField>
            </div>

            {storageStats && (
              <div className="rounded-[10px] border border-border bg-surface-subtle p-4 space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-fg">{t("settings.storageUsage")}</span>
                  <span className="font-mono-code text-[11px] text-fg-secondary">
                    {t("settings.storageSummary", {
                      used: formatBytes(storageStats.total_bytes),
                      maxMb: storageStats.max_storage_mb,
                      sessions: storageStats.session_count,
                      maxSessions: storageStats.max_sessions,
                      flows: storageStats.flow_count,
                    })}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-[3px] border border-border-subtle bg-field">
                  <div
                    style={{ width: `${usagePct}%` }}
                    className={`h-full rounded-[2px] transition-all ${
                      usagePct > 85 ? "bg-danger" : usagePct > 65 ? "bg-warning" : "bg-accent"
                    }`}
                  />
                </div>
                <div className="flex items-center justify-between text-[11px] text-fg-muted">
                  <span className="font-mono-code">
                    SQLite: {formatBytes(storageStats.db_bytes)} · Blobs:{" "}
                    {formatBytes(storageStats.blob_bytes)}
                  </span>
                  <Button variant="secondary" size="xs" onClick={() => void pruneStorage()}>
                    {t("settings.pruneNow")}
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}

        {tab === "shortcuts" && (
          <div className="overflow-hidden rounded-[10px] border border-border bg-surface">
            <table className="w-full text-xs">
              <tbody className="divide-y divide-border-subtle">
                {shortcuts.map((row) => (
                  <tr key={row.keys} className="hover:bg-surface-hover">
                    <td className="px-4 py-2.5 text-fg">{row.desc}</td>
                    <td className="px-4 py-2.5 text-right">
                      <kbd className="gp-kbd px-2 py-0.5 text-[11px] text-fg-secondary">
                        {row.keys}
                      </kbd>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
          </TabPanel>
        </div>
      </div>
    </ModalDialog>
  );
}
