import {
  Activity,
  Bot,
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Network,
  PlugZap,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  Unplug,
  Wifi,
  Wrench,
} from "lucide-react";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { Badge, Button, Input, ModalDialog, Select, Switch, TabPanel, Tabs } from "@/components/ui";
import { useT } from "@/i18n";
import {
  getCliInstallStatus,
  getMcpLanToken,
  getSkillStatus,
  installAgentSkill,
  isTauriRuntime,
  updateAgentSkill,
} from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { type AgentHubModalTab, useLayoutStore } from "@/store/useLayoutStore";
import type {
  AgentAccessMode,
  CliInstallStatus,
  LanMcpAccessMode,
  SkillStatusSummary,
} from "@/types/ipc";
import { formatClockTime } from "@/utils/format";
import {
  buildLanMcpEndpoint,
  buildLanMcpSnippet,
  buildLocalMcpSnippet,
  type LanMcpClientId,
  type LocalMcpClientId,
} from "@/utils/mcpConfig";

const AGENT_HUB_TAB_ORDER: readonly AgentHubModalTab[] = ["overview", "mcp", "setup"];

const LOCAL_CLIENTS: { id: LocalMcpClientId; label: string }[] = [
  { id: "claude-cli", label: "Claude Code CLI" },
  { id: "claude-json", label: "Claude / .mcp.json" },
  { id: "cursor", label: "Cursor" },
  { id: "antigravity", label: "Antigravity" },
  { id: "codex", label: "Codex" },
];

const LAN_CLIENTS: { id: LanMcpClientId; labelKey?: string; label: string }[] = [
  { id: "claude-cli", label: "Claude Code CLI" },
  { id: "claude-json", label: "Claude JSON" },
  { id: "cursor", label: "Cursor" },
  { id: "antigravity", label: "Antigravity" },
  { id: "codex", label: "Codex" },
  { id: "bridge", labelKey: "agentHub.clientBridge", label: "stdio Bridge" },
  { id: "curl", labelKey: "agentHub.clientCurl", label: "curl Test" },
];

function maskToken(tok: string): string {
  if (!tok) return "••••••••••••••••••••••••••••••••";
  if (tok.length <= 12) return "••••••••••••";
  return `${tok.slice(0, 6)}••••••••••••••••••••••••${tok.slice(-6)}`;
}

function transportBadgeLabel(transport: string): string {
  if (transport === "mcp-http-lan") return "MCP LAN";
  if (transport === "mcp-http-local") return "MCP HTTP";
  if (transport === "mcp-stdio") return "MCP stdio";
  return "CLI";
}

export function AgentHubModal() {
  const { t } = useT();
  const tabsId = useId();
  const open = useLayoutStore((s) => s.agentHubModalOpen);
  const tab = useLayoutStore((s) => s.agentHubModalTab);
  const setOpen = useLayoutStore((s) => s.setAgentHubModalOpen);
  const setTab = useLayoutStore((s) => s.setAgentHubModalTab);

  const appSettings = useAppStore((s) => s.appSettings);
  const lanInterfaces = useAppStore((s) => s.lanInterfaces);
  const mcpLanStatus = useAppStore((s) => s.mcpLanStatus);
  const busyMcpLan = useAppStore((s) => s.busyMcpLan);
  const agentActivity = useAppStore((s) => s.agentActivity);
  const rewriteRules = useAppStore((s) => s.rewriteRules);
  const sslRules = useAppStore((s) => s.sslRules);

  const refreshPlatformState = useAppStore((s) => s.refreshPlatformState);
  const refreshMcpLanStatus = useAppStore((s) => s.refreshMcpLanStatus);
  const updateAgentAccess = useAppStore((s) => s.updateAgentAccess);
  const rotateCliToken = useAppStore((s) => s.rotateCliToken);
  const installCliToPath = useAppStore((s) => s.installCliToPath);
  const updateMcpLanConfig = useAppStore((s) => s.updateMcpLanConfig);
  const rotateMcpLanToken = useAppStore((s) => s.rotateMcpLanToken);
  const disconnectMcpLanSession = useAppStore((s) => s.disconnectMcpLanSession);
  const clearAgentActivity = useAppStore((s) => s.clearAgentActivity);
  const clearAllEphemeralRules = useAppStore((s) => s.clearAllEphemeralRules);
  const showToast = useAppStore((s) => s.showToast);

  const [busyAccess, setBusyAccess] = useState(false);
  const [busyEphemeral, setBusyEphemeral] = useState(false);
  const [mcpMode, setMcpMode] = useState<"lan" | "local">("lan");
  const [localClient, setLocalClient] = useState<LocalMcpClientId>("claude-cli");
  const [lanClient, setLanClient] = useState<LanMcpClientId>("claude-cli");
  const [lanPortInput, setLanPortInput] = useState("8889");
  const [selectedLanIp, setSelectedLanIp] = useState("");
  const [useMdnsHost, setUseMdnsHost] = useState(false);
  const [lanToken, setLanToken] = useState<string>("");
  const [lanTokenState, setLanTokenState] = useState<"loading" | "ready" | "error">("loading");
  const [lanTokenError, setLanTokenError] = useState<string | null>(null);
  const [showToken, setShowToken] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const setupRequest = useRef(0);
  const [cliStatus, setCliStatus] = useState<CliInstallStatus | null>(null);
  const [skillStatus, setSkillStatus] = useState<SkillStatusSummary | null>(null);
  const [busySkill, setBusySkill] = useState(false);

  const agentAccessMode: AgentAccessMode = appSettings?.agentAccessMode ?? "debug";
  const allowCliUnredacted = appSettings?.allowCliUnredacted ?? true;
  const lanEnabled = mcpLanStatus?.enabled ?? appSettings?.mcpLanEnabled ?? false;
  const lanRunning = mcpLanStatus?.running ?? false;
  const lanPort = mcpLanStatus?.port ?? appSettings?.mcpLanPort ?? 8889;
  const lanAccessCap: LanMcpAccessMode =
    mcpLanStatus?.accessMode ?? appSettings?.mcpLanAccessMode ?? "debug";
  const lanAllowUnredacted =
    mcpLanStatus?.allowUnredacted ?? appSettings?.mcpLanAllowUnredacted ?? false;
  const localHostname = mcpLanStatus?.localHostname ?? null;

  const ephemeralMockCount = rewriteRules?.ephemeral_count ?? 0;
  const ephemeralSslCount = sslRules?.ephemeral_rules?.length ?? 0;
  const totalEphemeralCount = ephemeralMockCount + ephemeralSslCount;

  const primaryLanIp = useMemo(() => {
    const primary = lanInterfaces.find((i) => i.isPrimary) ?? lanInterfaces[0];
    return primary?.ip ?? "";
  }, [lanInterfaces]);

  useEffect(() => {
    if (!open) return;
    if (selectedLanIp && lanInterfaces.some((i) => i.ip === selectedLanIp)) return;
    setSelectedLanIp(primaryLanIp);
  }, [open, lanInterfaces, primaryLanIp, selectedLanIp]);

  useEffect(() => {
    setLanPortInput(String(mcpLanStatus?.requestedPort || appSettings?.mcpLanPort || 8889));
  }, [mcpLanStatus?.requestedPort, appSettings?.mcpLanPort]);

  const refreshSetupStatus = useCallback(async () => {
    if (!isTauriRuntime()) return;
    const request = ++setupRequest.current;
    const [cliRes, skillRes] = await Promise.allSettled([getCliInstallStatus(), getSkillStatus()]);
    if (request !== setupRequest.current) return;
    setCliStatus(cliRes.status === "fulfilled" ? cliRes.value : null);
    if (skillRes.status === "fulfilled") setSkillStatus(skillRes.value);
  }, []);

  const loadLanToken = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setLanTokenState("loading");
    setLanTokenError(null);
    try {
      const res = await getMcpLanToken();
      setLanToken(res.token);
      setLanTokenState(res.token ? "ready" : "error");
    } catch (err) {
      setLanToken("");
      setLanTokenState("error");
      setLanTokenError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    if (!open || !isTauriRuntime()) return;
    void refreshPlatformState();
    void refreshMcpLanStatus();
    void refreshSetupStatus();
    void loadLanToken();
  }, [open, refreshPlatformState, refreshMcpLanStatus, refreshSetupStatus, loadLanToken]);

  // Periodically refresh connected LAN sessions while MCP tab is open and LAN server is running
  useEffect(() => {
    if (!open || tab !== "mcp" || !lanRunning || !isTauriRuntime()) return;
    const timer = window.setInterval(() => {
      void refreshMcpLanStatus();
    }, 4000);
    return () => window.clearInterval(timer);
  }, [open, tab, lanRunning, refreshMcpLanStatus]);

  const effectiveEndpointHost =
    useMdnsHost && localHostname
      ? `${localHostname}.local`
      : selectedLanIp || primaryLanIp || "127.0.0.1";
  const lanEndpointUrl = buildLanMcpEndpoint(effectiveEndpointHost, lanPort);
  const cliPath = cliStatus?.pathResolved ?? cliStatus?.installedPath ?? cliStatus?.bundledPath;
  const suggestedCliCmd = cliStatus?.suggestedCommand || "glassproxy";

  const localSnippet = useMemo(
    () => buildLocalMcpSnippet(localClient, suggestedCliCmd),
    [localClient, suggestedCliCmd],
  );
  const lanSnippet = useMemo(
    () => buildLanMcpSnippet(lanClient, lanEndpointUrl, lanToken),
    [lanClient, lanEndpointUrl, lanToken],
  );

  const copyText = async (id: string, text: string, toastMsg: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      showToast("success", toastMsg);
      window.setTimeout(() => {
        setCopiedId((cur) => (cur === id ? null : cur));
      }, 1500);
    } catch {
      showToast("error", t("toast.clipboardDenied"));
    }
  };

  const handleSetGlobalMode = async (mode: AgentAccessMode) => {
    setBusyAccess(true);
    try {
      await updateAgentAccess({ agentAccessMode: mode });
    } finally {
      setBusyAccess(false);
    }
  };

  const handleToggleLocalUnredacted = async (checked: boolean) => {
    setBusyAccess(true);
    try {
      await updateAgentAccess({ allowCliUnredacted: checked });
    } finally {
      setBusyAccess(false);
    }
  };

  const handleRotateCli = async () => {
    setBusyAccess(true);
    try {
      await rotateCliToken();
    } finally {
      setBusyAccess(false);
    }
  };

  const handleClearEphemeral = async () => {
    setBusyEphemeral(true);
    try {
      await clearAllEphemeralRules();
    } finally {
      setBusyEphemeral(false);
    }
  };

  const handleApplyLanPort = async () => {
    const parsed = Number.parseInt(lanPortInput, 10);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
      showToast("error", "Port must be between 1 and 65535.");
      return;
    }
    await updateMcpLanConfig({ port: parsed });
  };

  const handleRotateLanToken = async () => {
    const rotated = await rotateMcpLanToken();
    if (rotated) {
      setLanToken(rotated);
      setLanTokenState("ready");
      setLanTokenError(null);
    }
  };

  const handleInstallCli = async () => {
    await installCliToPath();
    await refreshSetupStatus();
  };

  const handleInstallSkill = async (target: string, force = false) => {
    setBusySkill(true);
    try {
      await installAgentSkill(target, force);
      await refreshSetupStatus();
      showToast("success", t("toast.skillInstalled", { target }));
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : String(err));
    } finally {
      setBusySkill(false);
    }
  };

  const handleUpdateAllSkills = async () => {
    setBusySkill(true);
    try {
      const res = await updateAgentSkill(null, false);
      await refreshSetupStatus();
      const updated = Number(res.updated_count ?? 0);
      showToast("success", t("toast.skillUpdated", { count: updated }));
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : String(err));
    } finally {
      setBusySkill(false);
    }
  };

  const parsedPortNum = Number.parseInt(lanPortInput, 10);
  const portDirty =
    Number.isInteger(parsedPortNum) &&
    parsedPortNum >= 1 &&
    parsedPortNum <= 65535 &&
    parsedPortNum !== (mcpLanStatus?.requestedPort ?? appSettings?.mcpLanPort ?? 8889);

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      title={t("agentHub.title")}
      subtitle={t("agentHub.subtitle")}
      icon={<Bot className="h-4 w-4 text-accent" aria-hidden="true" />}
      size="lg"
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-[11px] text-fg-muted">
            <Badge
              tone={
                agentAccessMode === "off"
                  ? "neutral"
                  : lanRunning
                    ? "cyan"
                    : agentAccessMode === "debug"
                      ? "success"
                      : "accent"
              }
            >
              {agentAccessMode === "off"
                ? t("toolbar.agentOff")
                : lanRunning
                  ? `MCP LAN :${lanPort} (${mcpLanStatus?.effectiveAccessMode ?? lanAccessCap})`
                  : `${t("toolbar.agentHub")}: ${agentAccessMode}`}
            </Badge>
            {lanRunning && (mcpLanStatus?.activeSessions.length ?? 0) > 0 && (
              <span className="font-mono-code">
                {t("agentHub.activeSessions", {
                  count: mcpLanStatus?.activeSessions.length ?? 0,
                })}
              </span>
            )}
          </div>
          <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
            {t("common.close")}
          </Button>
        </div>
      }
    >
      <div className="space-y-4">
        <Tabs<AgentHubModalTab>
          idPrefix={tabsId}
          ariaLabel={t("agentHub.title")}
          activeId={tab}
          onChange={setTab}
          items={[
            {
              id: "overview",
              icon: <Activity className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("agentHub.tabOverview"),
              badge: agentActivity.length > 0 ? agentActivity.length : undefined,
            },
            {
              id: "mcp",
              icon: <PlugZap className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("agentHub.tabMcp"),
              badge: lanRunning ? "LAN" : undefined,
            },
            {
              id: "setup",
              icon: <Wrench className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("agentHub.tabSetup"),
            },
          ]}
        />

        <div className="min-h-[380px]">
          <TabPanel activeKey={tab} order={AGENT_HUB_TAB_ORDER} idPrefix={tabsId}>
            {tab === "overview" && (
              <div className="space-y-4">
                {/* Global Permissions */}
                <div className="space-y-3 rounded-[10px] border border-border bg-surface-subtle p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="max-w-md space-y-0.5">
                      <p className="flex items-center gap-1.5 text-xs font-medium text-fg">
                        <ShieldCheck className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                        <span>{t("agentHub.accessTitle")}</span>
                      </p>
                      <p className="text-[11px] text-fg-muted">{t("agentHub.accessDesc")}</p>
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
                          disabled={busyAccess}
                          pressed={agentAccessMode === item.value}
                          onClick={() => void handleSetGlobalMode(item.value)}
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
                      disabled={busyAccess || agentAccessMode === "off"}
                      onChange={(val) => void handleToggleLocalUnredacted(val)}
                      ariaLabel={t("settings.allowCliUnredacted")}
                    />
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <Button
                      variant="secondary"
                      size="xs"
                      disabled={busyAccess || agentAccessMode === "off"}
                      onClick={() => void handleRotateCli()}
                    >
                      <KeyRound className="h-3 w-3" aria-hidden="true" />
                      <span>{t("settings.rotateCliToken")}</span>
                    </Button>

                    <div className="flex items-center gap-2">
                      <span className="text-[11px] text-fg-muted">
                        {totalEphemeralCount > 0
                          ? t("agentHub.ephemeralSummary", {
                              mocks: ephemeralMockCount,
                              ssl: ephemeralSslCount,
                            })
                          : t("agentHub.ephemeralEmpty")}
                      </span>
                      {totalEphemeralCount > 0 && (
                        <Button
                          variant="danger"
                          size="xs"
                          loading={busyEphemeral}
                          onClick={() => void handleClearEphemeral()}
                        >
                          <Trash2 className="h-3 w-3" aria-hidden="true" />
                          <span>{t("agentHub.clearEphemeral")}</span>
                        </Button>
                      )}
                    </div>
                  </div>
                </div>

                {/* Live Agent Audit Stream */}
                <div className="space-y-2.5 rounded-[10px] border border-border bg-surface-subtle p-4">
                  <div className="flex items-center justify-between gap-2">
                    <p className="flex items-center gap-1.5 text-xs font-medium text-fg">
                      <Activity className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />
                      <span>{t("agentHub.activityTitle")}</span>
                      {agentActivity.length > 0 && (
                        <Badge tone="neutral">{agentActivity.length}</Badge>
                      )}
                    </p>
                    {agentActivity.length > 0 && (
                      <Button
                        variant="ghost"
                        size="xs"
                        onClick={() => void clearAgentActivity()}
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                        <span>{t("agentHub.activityClear")}</span>
                      </Button>
                    )}
                  </div>

                  {agentActivity.length === 0 ? (
                    <div className="rounded-[8px] border border-dashed border-border bg-field/40 px-4 py-6 text-center text-[11px] text-fg-muted">
                      {t("agentHub.activityEmpty")}
                    </div>
                  ) : (
                    <div className="max-h-[210px] divide-y divide-border-subtle overflow-y-auto rounded-[8px] border border-border bg-surface">
                      {agentActivity.map((item) => {
                        const isBlocked = item.status >= 400;
                        return (
                          <div
                            key={item.id}
                            className="flex items-center justify-between gap-2 px-3 py-1.5 font-mono-code text-[11px]"
                          >
                            <div className="flex min-w-0 items-center gap-2">
                              <span className="shrink-0 text-[10px] text-fg-muted">
                                {formatClockTime(item.ts_ms)}
                              </span>
                              <Badge
                                tone={
                                  item.transport === "mcp-http-lan"
                                    ? "cyan"
                                    : item.transport.startsWith("mcp")
                                      ? "violet"
                                      : "neutral"
                                }
                              >
                                {transportBadgeLabel(item.transport)}
                              </Badge>
                              <span className="truncate font-medium text-fg" title={item.operation}>
                                {item.operation}
                              </span>
                              {(item.peer || item.client) && (
                                <span className="hidden sm:inline truncate text-[10px] text-fg-muted">
                                  {[item.client, item.peer].filter(Boolean).join(" · ")}
                                </span>
                              )}
                            </div>
                            <div className="flex shrink-0 items-center gap-2">
                              {item.duration_ms > 0 && (
                                <span className="text-[10px] text-fg-muted">
                                  {item.duration_ms}ms
                                </span>
                              )}
                              <Badge tone={isBlocked ? "danger" : "success"}>{item.status}</Badge>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}

            {tab === "mcp" && (
              <div className="space-y-4">
                {/* Transport switcher: LAN Cross-Device vs Local stdio */}
                <div className="flex items-center justify-between gap-2">
                  <div className="inline-flex rounded-[var(--gp-radius-tab-track)] border border-border bg-field p-0.5">
                    <Button
                      variant={mcpMode === "lan" ? "primary" : "ghost"}
                      size="xs"
                      pressed={mcpMode === "lan"}
                      onClick={() => setMcpMode("lan")}
                    >
                      <Wifi className="h-3 w-3" aria-hidden="true" />
                      <span>{t("agentHub.mcpModeLan")}</span>
                    </Button>
                    <Button
                      variant={mcpMode === "local" ? "primary" : "ghost"}
                      size="xs"
                      pressed={mcpMode === "local"}
                      onClick={() => setMcpMode("local")}
                    >
                      <Terminal className="h-3 w-3" aria-hidden="true" />
                      <span>{t("agentHub.mcpModeLocal")}</span>
                    </Button>
                  </div>
                </div>

                {mcpMode === "local" ? (
                  <div className="space-y-3 rounded-[10px] border border-border bg-surface-subtle p-4">
                    <p className="text-[11px] leading-relaxed text-fg-secondary">
                      {t("agentHub.localMcpDesc")}
                    </p>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {LOCAL_CLIENTS.map((c) => (
                        <Button
                          key={c.id}
                          variant={localClient === c.id ? "primary" : "secondary"}
                          size="xs"
                          pressed={localClient === c.id}
                          onClick={() => setLocalClient(c.id)}
                        >
                          {c.label}
                        </Button>
                      ))}
                    </div>
                    <div className="relative">
                      <pre className="overflow-x-auto rounded-[8px] border border-border bg-field p-3 font-mono-code text-[11px] leading-relaxed text-fg">
                        {localSnippet}
                      </pre>
                      <Button
                        variant="secondary"
                        size="xs"
                        className="absolute top-2 end-2"
                        onClick={() =>
                          void copyText(
                            `local-${localClient}`,
                            localSnippet,
                            t("agentHub.copiedConfig", {
                              label:
                                LOCAL_CLIENTS.find((c) => c.id === localClient)?.label ?? "MCP",
                            }),
                          )
                        }
                      >
                        {copiedId === `local-${localClient}` ? (
                          <Check className="h-3 w-3 text-success" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3 w-3" aria-hidden="true" />
                        )}
                        <span>{t("common.copy")}</span>
                      </Button>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-3.5">
                    {/* LAN Master Controls */}
                    <div className="space-y-3 rounded-[10px] border border-border bg-surface-subtle p-4">
                      <div className="flex items-start justify-between gap-4">
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <Wifi className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />
                            <p className="text-xs font-medium text-fg">
                              {t("agentHub.lanMcpTitle")}
                            </p>
                            {lanRunning && (
                              <Badge tone="cyan">0.0.0.0:{lanPort}</Badge>
                            )}
                          </div>
                          <p className="text-[11px] leading-relaxed text-fg-muted">
                            {t("agentHub.lanMcpDesc")}
                          </p>
                        </div>
                        <Switch
                          checked={lanEnabled}
                          disabled={busyMcpLan}
                          onChange={(next) => void updateMcpLanConfig({ enabled: next })}
                          ariaLabel={t("agentHub.lanMcpTitle")}
                        />
                      </div>

                      {agentAccessMode === "off" && (
                        <div className="rounded-[8px] border border-warning/35 bg-warning-soft px-3 py-2 text-[11px] text-warning">
                          {t("agentHub.lanMcpGlobalOffNotice")}
                        </div>
                      )}

                      {mcpLanStatus?.portFallback && (
                        <div className="rounded-[8px] border border-warning/35 bg-warning-soft px-3 py-1.5 text-[11px] text-warning">
                          {t("agentHub.lanMcpPortFallback", {
                            requested: mcpLanStatus.requestedPort,
                            port: mcpLanStatus.port,
                          })}
                        </div>
                      )}

                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div className="space-y-1">
                          <label
                            htmlFor="mcp-lan-port"
                            className="block text-[11px] font-medium text-fg"
                          >
                            {t("agentHub.lanMcpPort")}
                          </label>
                          <div className="flex items-center gap-1.5">
                            <Input
                              id="mcp-lan-port"
                              type="number"
                              min={1}
                              max={65535}
                              value={lanPortInput}
                              onChange={(e) => setLanPortInput(e.target.value)}
                              className="w-28 font-mono-code"
                            />
                            <Button
                              variant="secondary"
                              size="xs"
                              disabled={!portDirty || busyMcpLan}
                              onClick={() => void handleApplyLanPort()}
                            >
                              {t("agentHub.lanMcpApplyPort")}
                            </Button>
                          </div>
                        </div>

                        <div className="space-y-1">
                          <p className="text-[11px] font-medium text-fg">
                            {t("agentHub.lanMcpAccessCap")}
                          </p>
                          <div className="inline-flex rounded-[var(--gp-radius-tab-track)] border border-border bg-field p-0.5">
                            {(
                              [
                                { value: "read", label: t("settings.agentModeRead") },
                                { value: "debug", label: t("settings.agentModeDebug") },
                              ] as { value: LanMcpAccessMode; label: string }[]
                            ).map((item) => (
                              <Button
                                key={item.value}
                                variant={lanAccessCap === item.value ? "primary" : "ghost"}
                                size="xs"
                                disabled={busyMcpLan}
                                pressed={lanAccessCap === item.value}
                                onClick={() =>
                                  void updateMcpLanConfig({ accessMode: item.value })
                                }
                              >
                                {item.label}
                              </Button>
                            ))}
                          </div>
                          <p className="text-[10px] text-fg-muted">
                            {t("agentHub.lanMcpAccessCapHint")}
                          </p>
                        </div>
                      </div>

                      <div className="h-px bg-border-subtle" />

                      <div className="flex items-start justify-between gap-4">
                        <div className="space-y-0.5">
                          <p className="text-xs font-medium text-fg">
                            {t("agentHub.lanMcpAllowUnredacted")}
                          </p>
                          <p className="text-[11px] text-fg-muted">
                            {t("agentHub.lanMcpAllowUnredactedHelp")}
                          </p>
                        </div>
                        <Switch
                          checked={lanAllowUnredacted}
                          disabled={busyMcpLan}
                          onChange={(val) =>
                            void updateMcpLanConfig({ allowUnredacted: val })
                          }
                          ariaLabel={t("agentHub.lanMcpAllowUnredacted")}
                        />
                      </div>

                      <div className="rounded-[8px] border border-border-subtle bg-field/60 px-3 py-2 text-[11px] leading-relaxed text-fg-muted">
                        {t("agentHub.lanMcpSecurityNote")}
                      </div>
                    </div>

                    {/* Endpoint, Token & Client Config Copy */}
                    <div className="space-y-3 rounded-[10px] border border-border bg-surface-subtle p-4">
                      {/* Endpoint Picker */}
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="flex items-center gap-1.5 text-xs font-medium text-fg">
                            <Network className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />
                            <span>{t("agentHub.lanEndpoint")}</span>
                          </span>
                          <div className="flex items-center gap-2">
                            {lanInterfaces.length > 1 && !useMdnsHost && (
                              <Select
                                value={selectedLanIp}
                                onChange={(e) => setSelectedLanIp(e.target.value)}
                                className="h-6 py-0 text-[11px] font-mono-code"
                              >
                                {lanInterfaces.map((iface) => (
                                  <option key={iface.ip} value={iface.ip}>
                                    {iface.ip} ({iface.name})
                                  </option>
                                ))}
                              </Select>
                            )}
                            {localHostname && (
                              <Button
                                variant={useMdnsHost ? "primary" : "secondary"}
                                size="xs"
                                pressed={useMdnsHost}
                                onClick={() => setUseMdnsHost((v) => !v)}
                              >
                                {t("agentHub.lanUseMdns", { host: localHostname })}
                              </Button>
                            )}
                          </div>
                        </div>

                        <div className="flex items-center gap-2">
                          <Input
                            readOnly
                            value={lanEndpointUrl}
                            className="flex-1 font-mono-code text-[11px]"
                          />
                          <Button
                            variant="secondary"
                            size="xs"
                            onClick={() =>
                              void copyText(
                                "lan-endpoint",
                                lanEndpointUrl,
                                t("agentHub.copiedEndpoint"),
                              )
                            }
                          >
                            {copiedId === "lan-endpoint" ? (
                              <Check className="h-3 w-3 text-success" aria-hidden="true" />
                            ) : (
                              <Copy className="h-3 w-3" aria-hidden="true" />
                            )}
                            <span>{t("common.copy")}</span>
                          </Button>
                        </div>
                        {lanInterfaces.length === 0 && !useMdnsHost && (
                          <p className="text-[10px] text-warning">{t("agentHub.lanNoInterface")}</p>
                        )}
                      </div>

                      {/* Bearer Token */}
                      <div className="space-y-1.5">
                        <span className="flex items-center gap-1.5 text-xs font-medium text-fg">
                          <KeyRound className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                          <span>{t("agentHub.lanToken")}</span>
                        </span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Input
                            readOnly
                            value={showToken ? lanToken : maskToken(lanToken)}
                            className="flex-1 min-w-[180px] font-mono-code text-[11px]"
                          />
                          <Button
                            variant="secondary"
                            size="xs"
                            disabled={lanTokenState !== "ready"}
                            onClick={() => setShowToken((v) => !v)}
                          >
                            {showToken ? (
                              <EyeOff className="h-3 w-3" aria-hidden="true" />
                            ) : (
                              <Eye className="h-3 w-3" aria-hidden="true" />
                            )}
                            <span>{showToken ? t("agentHub.hide") : t("agentHub.reveal")}</span>
                          </Button>
                          <Button
                            variant="secondary"
                            size="xs"
                            disabled={lanTokenState !== "ready" || !lanToken}
                            onClick={() =>
                              void copyText("lan-token", lanToken, t("agentHub.copiedToken"))
                            }
                          >
                            {copiedId === "lan-token" ? (
                              <Check className="h-3 w-3 text-success" aria-hidden="true" />
                            ) : (
                              <Copy className="h-3 w-3" aria-hidden="true" />
                            )}
                            <span>{t("common.copy")}</span>
                          </Button>
                          <Button
                            variant="secondary"
                            size="xs"
                            disabled={busyMcpLan}
                            onClick={() => void handleRotateLanToken()}
                          >
                            <RefreshCw className="h-3 w-3" aria-hidden="true" />
                            <span>{t("agentHub.rotateToken")}</span>
                          </Button>
                        </div>
                        <p className="text-[10px] text-fg-muted">{t("agentHub.lanTokenHint")}</p>
                        {lanTokenState === "error" && (
                          <div className="flex items-center justify-between gap-2 rounded-[6px] border border-danger/35 bg-danger-soft px-2.5 py-1.5 text-[11px] text-danger">
                            <span className="truncate">{lanTokenError || "Failed to load LAN MCP token."}</span>
                            <Button
                              variant="secondary"
                              size="xs"
                              onClick={() => void loadLanToken()}
                            >
                              {t("common.refresh")}
                            </Button>
                          </div>
                        )}
                      </div>

                      {/* One-Click Client Configs */}
                      <div className="space-y-2 pt-1">
                        <p className="text-xs font-medium text-fg">
                          {t("agentHub.clientConfigTitle")}
                        </p>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {LAN_CLIENTS.map((c) => {
                            const label = c.labelKey ? t(c.labelKey as never) : c.label;
                            return (
                              <Button
                                key={c.id}
                                variant={lanClient === c.id ? "primary" : "secondary"}
                                size="xs"
                                pressed={lanClient === c.id}
                                onClick={() => setLanClient(c.id)}
                              >
                                {label}
                              </Button>
                            );
                          })}
                        </div>
                        <div className="relative">
                          <pre className="max-h-40 overflow-auto rounded-[8px] border border-border bg-field p-3 font-mono-code text-[11px] leading-relaxed text-fg">
                            {showToken || !lanToken
                              ? lanSnippet
                              : lanSnippet.replaceAll(lanToken, maskToken(lanToken))}
                          </pre>
                          <Button
                            variant="secondary"
                            size="xs"
                            disabled={lanTokenState !== "ready" || !lanToken}
                            className="absolute top-2 end-2"
                            onClick={() => {
                              const current = LAN_CLIENTS.find((c) => c.id === lanClient);
                              const label = current?.labelKey
                                ? t(current.labelKey as never)
                                : current?.label ?? "MCP";
                              void copyText(
                                `lan-${lanClient}`,
                                lanSnippet,
                                t("agentHub.copiedConfig", { label }),
                              );
                            }}
                          >
                            {copiedId === `lan-${lanClient}` ? (
                              <Check className="h-3 w-3 text-success" aria-hidden="true" />
                            ) : (
                              <Copy className="h-3 w-3" aria-hidden="true" />
                            )}
                            <span>{t("common.copy")}</span>
                          </Button>
                        </div>
                      </div>
                    </div>

                    {/* Connected Remote LAN Sessions */}
                    <div className="space-y-2 rounded-[10px] border border-border bg-surface-subtle p-4">
                      <div className="flex items-center justify-between">
                        <p className="text-xs font-medium text-fg">
                          {t("agentHub.activeSessions", {
                            count: mcpLanStatus?.activeSessions.length ?? 0,
                          })}
                        </p>
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => void refreshMcpLanStatus()}
                        >
                          <RefreshCw className="h-3 w-3" aria-hidden="true" />
                          <span>{t("common.refresh")}</span>
                        </Button>
                      </div>
                      {(mcpLanStatus?.activeSessions.length ?? 0) === 0 ? (
                        <p className="text-[11px] text-fg-muted">
                          {t("agentHub.noActiveSessions")}
                        </p>
                      ) : (
                        <div className="divide-y divide-border-subtle rounded-[8px] border border-border bg-surface">
                          {mcpLanStatus?.activeSessions.map((sess) => (
                            <div
                              key={sess.sessionId}
                              className="flex items-center justify-between gap-2 px-3 py-2 text-xs"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-success" />
                                  <span className="truncate font-medium text-fg">
                                    {sess.clientName
                                      ? `${sess.clientName}${sess.clientVersion ? ` ${sess.clientVersion}` : ""}`
                                      : "MCP Client"}
                                  </span>
                                  <span className="font-mono-code text-[11px] text-cyan">
                                    {sess.peerIp}
                                  </span>
                                </div>
                                <div className="mt-0.5 font-mono-code text-[10px] text-fg-muted">
                                  {t("agentHub.requestsCount", { count: sess.requestCount })} ·{" "}
                                  {formatClockTime(sess.lastSeenAtMs)} · {sess.protocolVersion}
                                </div>
                              </div>
                              <Button
                                variant="secondary"
                                size="xs"
                                onClick={() => void disconnectMcpLanSession(sess.sessionId)}
                              >
                                <Unplug className="h-3 w-3" aria-hidden="true" />
                                <span>{t("agentHub.disconnectSession")}</span>
                              </Button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}

            {tab === "setup" && (
              <div className="space-y-4">
                {/* CLI Binary Setup */}
                <div className="space-y-3 rounded-[10px] border border-border bg-surface-subtle p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-0.5">
                      <p className="flex items-center gap-1.5 text-xs font-medium text-fg">
                        <Terminal className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                        <span>{t("agentHub.cliTitle")}</span>
                        {cliStatus && (
                          <Badge tone={cliStatus.inPath || cliStatus.installedPath ? "success" : "warning"}>
                            {cliStatus.inPath
                              ? t("agentHub.cliInPath")
                              : cliStatus.installedPath
                                ? t("agentHub.cliInstalled")
                                : t("agentHub.cliNotInPath")}
                          </Badge>
                        )}
                      </p>
                      {cliPath && (
                        <p className="font-mono-code text-[11px] text-fg-muted break-all">
                          {cliPath}
                        </p>
                      )}
                    </div>
                    <Button
                      variant="primary"
                      size="xs"
                      onClick={() => void handleInstallCli()}
                    >
                      <Terminal className="h-3 w-3" aria-hidden="true" />
                      <span>{t("agentHub.cliInstallBtn")}</span>
                    </Button>
                  </div>
                  {cliStatus?.installedPath && !cliStatus.inPath && (
                    <p className="text-[11px] text-fg-muted">{t("agentHub.cliPathHint")}</p>
                  )}
                </div>

                {/* Official Agent SKILL Setup */}
                <div className="space-y-3 rounded-[10px] border border-border bg-surface-subtle p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-0.5">
                      <p className="flex items-center gap-1.5 text-xs font-medium text-fg">
                        <Sparkles className="h-3.5 w-3.5 text-violet" aria-hidden="true" />
                        <span>{t("agentHub.skillTitle")}</span>
                      </p>
                      <p className="text-[11px] text-fg-muted">
                        {t("agentHub.skillDesc", {
                          version: skillStatus?.bundled_version ?? "0.4.3",
                        })}
                      </p>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {(skillStatus?.outdated_count ?? 0) > 0 && (
                        <Button
                          variant="primary"
                          size="xs"
                          loading={busySkill}
                          onClick={() => void handleUpdateAllSkills()}
                        >
                          <RefreshCw className="h-3 w-3" aria-hidden="true" />
                          <span>{t("agentHub.skillUpdateInstalled")}</span>
                        </Button>
                      )}
                      <Button
                        variant="secondary"
                        size="xs"
                        loading={busySkill}
                        onClick={() => void handleInstallSkill("all", false)}
                      >
                        <Sparkles className="h-3 w-3" aria-hidden="true" />
                        <span>{t("agentHub.skillInstallAll")}</span>
                      </Button>
                    </div>
                  </div>

                  {skillStatus && (
                    <div className="divide-y divide-border-subtle rounded-[8px] border border-border bg-surface">
                      {skillStatus.targets.map((item) => {
                        const tone =
                          item.status === "up_to_date"
                            ? "success"
                            : item.status === "outdated"
                              ? "warning"
                              : item.status === "modified" || item.status === "unmanaged"
                                ? "violet"
                                : "neutral";
                        const label =
                          item.status === "up_to_date"
                            ? t("agentHub.skillStatusUpToDate")
                            : item.status === "outdated"
                              ? t("agentHub.skillStatusOutdated")
                              : item.status === "modified"
                                ? t("agentHub.skillStatusModified")
                                : item.status === "unmanaged"
                                  ? t("agentHub.skillStatusUnmanaged")
                                  : t("agentHub.skillStatusNotInstalled");
                        return (
                          <div
                            key={item.target}
                            className="flex items-center justify-between gap-2 px-3 py-2 text-xs"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="font-medium capitalize text-fg">
                                  {item.target}
                                </span>
                                <Badge tone={tone}>{label}</Badge>
                                {item.installed_version && (
                                  <span className="font-mono-code text-[10px] text-fg-muted">
                                    v{item.installed_version}
                                  </span>
                                )}
                              </div>
                              <p className="mt-0.5 truncate font-mono-code text-[10px] text-fg-muted">
                                {item.path}
                              </p>
                            </div>
                            <div className="shrink-0">
                              {item.status === "not_installed" || item.status === "outdated" ? (
                                <Button
                                  variant="secondary"
                                  size="xs"
                                  disabled={busySkill}
                                  onClick={() => void handleInstallSkill(item.target, false)}
                                >
                                  {t("agentHub.skillInstallOne")}
                                </Button>
                              ) : item.status === "modified" || item.status === "unmanaged" ? (
                                <Button
                                  variant="secondary"
                                  size="xs"
                                  disabled={busySkill}
                                  onClick={() => void handleInstallSkill(item.target, true)}
                                >
                                  {t("agentHub.skillForceSync")}
                                </Button>
                              ) : (
                                <Check className="h-3.5 w-3.5 text-success" aria-hidden="true" />
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}
          </TabPanel>
        </div>
      </div>
    </ModalDialog>
  );
}
