import { ArrowDownToLine, ArrowUpCircle, Circle } from "lucide-react";
import { useEffect } from "react";
import { formatLocalizedNumber, useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import { useUpdaterStore } from "@/store/useUpdaterStore";

export function StatusBar() {
  const { t, locale } = useT();
  const connection = useAppStore((s) => s.connection);
  const lanIp = useAppStore((s) =>
    (s.lanInterfaces.find((iface) => iface.isPrimary) ?? s.lanInterfaces[0])?.ip,
  );
  const wsConnected = useAppStore((s) => s.wsConnected);
  const localCapture = useAppStore((s) => s.localCapture);
  const localCaptureFilter = useAppStore((s) => s.localCaptureFilter);
  const wireguardEnabled = useAppStore((s) => s.wireguardEnabled);
  const wireguardPort = useAppStore((s) => s.wireguardPort);
  const systemProxy = useAppStore((s) => s.systemProxy);
  const itemsCount = useFlowStore((s) => s.items.length);
  const totalMatched = useFlowStore((s) => s.totalMatched);
  const totalAll = useFlowStore((s) => s.facets.total);
  const live = useFlowStore((s) => s.viewingSessionId === null);
  const autoScroll = useFlowStore((s) => s.autoScroll);
  const setAutoScroll = useFlowStore((s) => s.setAutoScroll);
  const setUpdateModalOpen = useLayoutStore((s) => s.setUpdateModalOpen);
  const skippedUpdateVersion = usePreferencesStore((s) => s.skippedUpdateVersion);
  const currentVersion = useUpdaterStore((s) => s.currentVersion);
  const updateInfo = useUpdaterStore((s) => s.updateInfo);

  useEffect(() => {
    const refresh = () => void useAppStore.getState().refreshLanInterfaces();
    window.addEventListener("focus", refresh);
    window.addEventListener("online", refresh);
    window.addEventListener("offline", refresh);
    return () => {
      window.removeEventListener("focus", refresh);
      window.removeEventListener("online", refresh);
      window.removeEventListener("offline", refresh);
    };
  }, []);

  const showUpdateBadge = Boolean(
    updateInfo?.available &&
      updateInfo.version &&
      updateInfo.version !== skippedUpdateVersion,
  );

  return (
    <footer className="gp-statusbar flex h-7 shrink-0 items-center justify-between gap-2 border-t border-border bg-surface px-3.5 text-[11px] text-fg-muted select-none font-mono-code">
      <div className="flex min-w-0 items-center gap-3 overflow-hidden">
        <span className="flex shrink-0 items-center gap-1.5">
          <Circle
            aria-hidden="true"
            className={`h-2 w-2 fill-current ${wsConnected ? "text-success" : "text-warning"}`}
          />
          {connection ? (
            <>
              <span className="text-fg-secondary" title={lanIp ? undefined : t("mobile.noLan")}>
                {lanIp
                  ? `${lanIp}:${connection.proxyPort}`
                  : t("status.proxyPort", { port: connection.proxyPort })}
              </span>
              <span
                className={`gp-statusbar-pill rounded-[var(--gp-radius-control)] border px-1.5 py-0.5 text-[10px] font-medium ${
                  connection.listenLan
                    ? "border-success/35 bg-success-soft text-success"
                    : "border-border bg-surface-subtle text-fg-muted"
                }`}
              >
                {t(connection.listenLan ? "status.lanAllowed" : "status.localOnly")}
              </span>
            </>
          ) : (
            <span className="text-fg-secondary">{t("status.engineStarting")}</span>
          )}
        </span>
        {connection?.upstreamProxy && (
          <span className="truncate text-cyan">→ {connection.upstreamProxy}</span>
        )}
        {localCapture && (
          <span className="truncate text-violet">
            {t("status.localPrefix", { filter: localCaptureFilter || t("status.localAllApps") })}
          </span>
        )}
        {wireguardEnabled && (
          <span className="shrink-0 text-success">WG :{wireguardPort}</span>
        )}
        {systemProxy?.enabled && systemProxy.activeServices.length > 0 && (
          <span
            className={`truncate ${
              systemProxy.diagnostic && !systemProxy.diagnostic.effectiveGlobally
                ? "text-warning"
                : "text-success"
            }`}
          >
            {t("status.osProxyPrefix", { services: systemProxy.activeServices.join(", ") })}
            {systemProxy.diagnostic && !systemProxy.diagnostic.effectiveGlobally
              ? ` (${systemProxy.diagnostic.primaryInterface ?? "TUN"})`
              : ""}
          </span>
        )}
        {connection?.mitmproxyVersion && (
          <span className="hidden lg:inline shrink-0 text-fg-muted">
            mitmproxy {connection.mitmproxyVersion}
          </span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-2.5">
        {showUpdateBadge && updateInfo?.version ? (
          <button
            type="button"
            onClick={() => setUpdateModalOpen(true)}
            title={t("updater.badgeTip", { version: updateInfo.version })}
            className="gp-statusbar-pill flex cursor-pointer items-center gap-1 rounded-[var(--gp-radius-control)] border border-success/35 bg-success-soft px-1.5 py-0.5 text-[10px] font-medium text-success transition-colors hover:border-success/55"
          >
            <ArrowUpCircle className="h-3 w-3 shrink-0" aria-hidden="true" />
            <span>{t("updater.badgeLabel", { version: updateInfo.version })}</span>
          </button>
        ) : (
          currentVersion && (
            <span className="hidden md:inline text-[10px] text-fg-muted">v{currentVersion}</span>
          )
        )}
        <span>
          {t("status.showing", {
            shown: formatLocalizedNumber(itemsCount, locale),
            matched: formatLocalizedNumber(totalMatched, locale),
            total: formatLocalizedNumber(totalAll, locale),
          })}
        </span>
        {live && (
          <button
            type="button"
            aria-pressed={autoScroll}
            onClick={() => setAutoScroll(!autoScroll)}
            title={t(autoScroll ? "status.followTip" : "status.latest")}
            className="gp-statusbar-pill flex cursor-pointer items-center gap-1 rounded-[var(--gp-radius-control)] border border-transparent px-1.5 py-0.5 text-[10px] transition-colors bg-surface-subtle text-fg-muted hover:text-fg aria-pressed:border-border aria-pressed:bg-accent-soft aria-pressed:text-fg"
          >
            <ArrowDownToLine className="h-3 w-3" aria-hidden="true" />
            <span>{t(autoScroll ? "status.follow" : "status.latest")}</span>
          </button>
        )}
      </div>
    </footer>
  );
}
