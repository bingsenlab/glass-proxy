import {
  Activity,
  AlertTriangle,
  ChevronRight,
  FolderArchive,
  Globe,
  Layers,
  Lock,
  LockOpen,
  Monitor,
  Radio,
  RotateCcw,
  Shield,
  Smartphone,
  Wifi,
} from "lucide-react";
import { type ReactNode, useMemo, useState } from "react";
import { Collapsible } from "@/components/ui";
import { formatLocalizedNumber, useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { ProtocolFilter, StatusGroupFilter } from "@/types/filter";
import { formatClientLabel } from "@/utils/format";
import { isHostDecrypted } from "@/utils/sslRules";

function SidebarSection({
  title,
  defaultOpen = true,
  children,
}: {
  title: ReactNode;
  defaultOpen?: boolean;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="group flex w-full cursor-pointer items-center justify-between rounded-[6px] px-2 py-1 text-[11px] font-medium text-fg-muted transition-colors hover:text-fg-secondary"
      >
        <span>{title}</span>
        <ChevronRight
          aria-hidden="true"
          className={`h-3 w-3 shrink-0 opacity-60 transition-transform duration-200 ease-out group-hover:opacity-100 ${
            open ? "rotate-90" : ""
          }`}
        />
      </button>
      <Collapsible open={open} innerClassName="pt-1">
        {children}
      </Collapsible>
    </div>
  );
}

export function FilterSidebar() {
  const { t, locale } = useT();
  const facets = useFlowStore((s) => s.facets);
  const filter = useFlowStore((s) => s.filter);
  const setProtocolFilter = useFlowStore((s) => s.setProtocolFilter);
  const setStatusGroupFilter = useFlowStore((s) => s.setStatusGroupFilter);
  const setHostFilter = useFlowStore((s) => s.setHostFilter);
  const setClientIpFilter = useFlowStore((s) => s.setClientIpFilter);
  const resetFilters = useFlowStore((s) => s.resetFilters);
  const viewingSessionId = useFlowStore((s) => s.viewingSessionId);
  const sessions = useAppStore((s) => s.sessions);
  const sslRules = useAppStore((s) => s.sslRules);
  const toggleSslDomain = useAppStore((s) => s.toggleSslDomain);
  const setSessionsModalOpen = useLayoutStore((s) => s.setSessionsModalOpen);

  const currentSession = viewingSessionId
    ? sessions.find((s) => s.id === viewingSessionId)
    : sessions.find((s) => s.is_active);

  const [hostSearch, setHostSearch] = useState("");

  const hasActiveFilters =
    filter.protocol !== "all" ||
    filter.statusGroup !== "all" ||
    filter.host !== null ||
    filter.clientIp !== null ||
    filter.query.trim() !== "";

  const wsCount = (facets.protocols.ws ?? 0) + (facets.protocols.wss ?? 0);

  const filteredHosts = useMemo(() => {
    const q = hostSearch.trim().toLowerCase();
    if (!q) return facets.hosts;
    return facets.hosts.filter((h) => h.host.toLowerCase().includes(q));
  }, [facets.hosts, hostSearch]);

  const protocolItems: { id: ProtocolFilter; label: string; count: number; icon: typeof Globe }[] = [
    { id: "all", label: t("sidebar.allTraffic"), count: facets.total, icon: Layers },
    { id: "https", label: "HTTPS", count: facets.protocols.https ?? 0, icon: Lock },
    { id: "http", label: "HTTP", count: facets.protocols.http ?? 0, icon: Globe },
    { id: "ws", label: "WebSocket", count: wsCount, icon: Wifi },
    { id: "sse", label: t("sse.title"), count: facets.protocols.sse ?? 0, icon: Radio },
  ];

  const statusItems: { id: StatusGroupFilter; label: string; count: number; dotClass: string }[] = [
    { id: "2xx", label: t("sidebar.status2xx"), count: facets.status_groups["2xx"], dotClass: "bg-success" },
    { id: "3xx", label: t("sidebar.status3xx"), count: facets.status_groups["3xx"], dotClass: "bg-warning" },
    { id: "4xx", label: t("sidebar.status4xx"), count: facets.status_groups["4xx"], dotClass: "bg-orange" },
    { id: "5xx", label: t("sidebar.status5xx"), count: facets.status_groups["5xx"], dotClass: "bg-danger" },
    { id: "error", label: t("sidebar.statusError"), count: facets.status_groups.error, dotClass: "bg-danger" },
  ];

  return (
    <aside className="flex h-full w-full flex-col border-e border-border bg-surface select-none overflow-hidden">
      {/* Compact Session Entry + Filter Reset */}
      <div className="flex items-center justify-between gap-1.5 border-b border-border-subtle px-2.5 py-2">
        <button
          type="button"
          onClick={() => setSessionsModalOpen(true)}
          title={t("sidebar.manageSessions")}
          className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 rounded-[6px] px-2 py-1 text-left text-xs font-medium text-fg transition-colors hover:bg-surface-hover"
        >
          <FolderArchive
            className={`h-3.5 w-3.5 shrink-0 ${viewingSessionId ? "text-violet" : "text-fg-secondary"}`}
            aria-hidden="true"
          />
          <span className="truncate">{currentSession?.name ?? t("sidebar.filters")}</span>
          {viewingSessionId && (
            <span className="shrink-0 rounded-[4px] bg-violet-soft px-1 py-0.2 text-[9px] font-medium uppercase text-violet">
              {currentSession?.source === "har_import" ? t("sessions.harBadge") : t("sessions.viewingBadge")}
            </span>
          )}
          <ChevronRight className="ms-auto h-3 w-3 shrink-0 text-fg-muted" aria-hidden="true" />
        </button>
        {hasActiveFilters && (
          <button
            type="button"
            onClick={resetFilters}
            className="flex shrink-0 cursor-pointer items-center gap-1 rounded-[5px] px-2 py-0.5 text-[11px] font-medium text-fg hover:bg-accent-soft"
          >
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            <span>{t("common.reset")}</span>
          </button>
        )}
      </div>

      <div className="flex-1 overflow-y-auto px-2.5 py-2.5 space-y-3.5">
        {/* Protocols */}
        <SidebarSection title={t("sidebar.protocols")}>
          <div className="space-y-0.5">
            {protocolItems.map((item) => {
              const Icon = item.icon;
              const active = filter.protocol === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setProtocolFilter(item.id)}
                  className="flex w-full cursor-pointer items-center justify-between rounded-[6px] px-2 py-1.5 text-xs text-fg-secondary transition-colors hover:bg-surface-hover hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg aria-pressed:font-medium"
                >
                  <span className="flex items-center gap-2 truncate">
                    <Icon className="h-3.5 w-3.5 shrink-0 opacity-80" aria-hidden="true" />
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="font-mono-code text-[11px] text-fg-muted">
                    {formatLocalizedNumber(item.count, locale)}
                  </span>
                </button>
              );
            })}
          </div>
        </SidebarSection>

        {/* Status Groups */}
        <SidebarSection title={t("sidebar.status")}>
          <div className="space-y-0.5">
            {statusItems.map((item) => {
              const active = filter.statusGroup === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setStatusGroupFilter(active ? "all" : item.id)}
                  className="flex w-full cursor-pointer items-center justify-between rounded-[6px] px-2 py-1.5 text-xs text-fg-secondary transition-colors hover:bg-surface-hover hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg aria-pressed:font-medium"
                >
                  <span className="flex items-center gap-2 truncate">
                    {item.id === "error" ? (
                      <AlertTriangle className="h-3 w-3 shrink-0 text-danger" aria-hidden="true" />
                    ) : (
                      <span className={`h-2 w-2 shrink-0 rounded-full ${item.dotClass}`} aria-hidden="true" />
                    )}
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="font-mono-code text-[11px] text-fg-muted">
                    {formatLocalizedNumber(item.count, locale)}
                  </span>
                </button>
              );
            })}
          </div>
        </SidebarSection>

        {/* Clients */}
        {(facets.clients?.length ?? 0) > 0 && (
          <SidebarSection title={t("sidebar.clients", { count: facets.clients.length })}>
            <div className="space-y-0.5">
              {facets.clients.map((entry) => {
                const active = filter.clientIp === entry.ip;
                const info = formatClientLabel(entry.ip);
                const label =
                  info.kind === "local"
                    ? t("sidebar.thisMachine")
                    : info.kind === "wireguard"
                      ? t("sidebar.wireguardDevice")
                      : entry.ip;
                const ClientIcon =
                  info.kind === "local"
                    ? Monitor
                    : info.kind === "wireguard"
                      ? Shield
                      : Smartphone;
                return (
                  <button
                    key={entry.ip}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setClientIpFilter(active ? null : entry.ip)}
                    title={`${label} (${entry.ip})`}
                    className="flex w-full cursor-pointer items-center justify-between rounded-[6px] px-2 py-1.5 text-xs text-fg-secondary transition-colors hover:bg-surface-hover hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg aria-pressed:font-medium"
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <ClientIcon
                        aria-hidden="true"
                        className={`h-3.5 w-3.5 shrink-0 ${
                          info.kind === "wireguard"
                            ? "text-success"
                            : info.kind === "lan"
                              ? "text-cyan"
                              : "opacity-80"
                        }`}
                      />
                      <span className="truncate text-[11px]">{label}</span>
                    </span>
                    <span className="ms-1.5 shrink-0 font-mono-code text-[10px] text-fg-muted">
                      {formatLocalizedNumber(entry.count, locale)}
                    </span>
                  </button>
                );
              })}
            </div>
          </SidebarSection>
        )}

        {/* Domains Tree */}
        <SidebarSection title={t("sidebar.domains", { count: facets.hosts.length })}>
          {facets.hosts.length > 6 && (
            <input
              type="search"
              value={hostSearch}
              onChange={(e) => setHostSearch(e.target.value)}
              placeholder={t("sidebar.filterDomainsPlaceholder")}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              className="mb-1.5 h-7 w-full rounded-[6px] border border-field-border bg-field px-2 text-[11px] text-fg placeholder:text-fg-muted focus:border-accent focus:outline-none"
            />
          )}
          <div className="space-y-0.5">
            {filteredHosts.length === 0 ? (
              <div className="flex items-center gap-1.5 px-2 py-2 text-[11px] text-fg-muted">
                <Activity className="h-3 w-3 shrink-0" aria-hidden="true" />
                <span>{t("sidebar.noDomains")}</span>
              </div>
            ) : (
              filteredHosts.map((entry) => {
                const active = filter.host === entry.host;
                const decrypted = isHostDecrypted(entry.host, sslRules);
                return (
                  <div
                    key={entry.host}
                    className={`group flex w-full items-center gap-1 rounded-[6px] px-1.5 py-1 text-xs transition-colors ${
                      active
                        ? "bg-accent-soft text-fg font-medium"
                        : "text-fg-secondary hover:bg-surface-hover hover:text-fg"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        void toggleSslDomain(entry.host, !decrypted, false);
                      }}
                      aria-label={decrypted ? t("sidebar.sslDecryptTip") : t("sidebar.sslBypassTip")}
                      title={decrypted ? t("sidebar.sslDecryptTip") : t("sidebar.sslBypassTip")}
                      className={`shrink-0 cursor-pointer rounded p-0.5 transition-colors ${
                        decrypted
                          ? "text-success hover:bg-success-soft"
                          : "text-fg-muted hover:bg-surface-subtle hover:text-warning"
                      }`}
                    >
                      {decrypted ? (
                        <LockOpen className="h-3 w-3" aria-hidden="true" />
                      ) : (
                        <Lock className="h-3 w-3" aria-hidden="true" />
                      )}
                    </button>
                    <button
                      type="button"
                      onClick={() => setHostFilter(active ? null : entry.host)}
                      title={entry.host}
                      className="flex min-w-0 flex-1 cursor-pointer items-center justify-between py-0.5 text-left"
                    >
                      <span className="truncate font-mono-code text-[11px]">{entry.host}</span>
                      <span className="ms-1.5 shrink-0 rounded bg-surface-subtle px-1.5 py-0.2 font-mono-code text-[10px] text-fg-muted">
                        {formatLocalizedNumber(entry.count, locale)}
                      </span>
                    </button>
                  </div>
                );
              })
            )}
          </div>
        </SidebarSection>
      </div>
    </aside>
  );
}
