import { ArrowDownToLine, Circle } from "lucide-react";
import { formatLocalizedNumber, useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";

export function StatusBar() {
  const { t, locale } = useT();
  const connection = useAppStore((s) => s.connection);
  const wsConnected = useAppStore((s) => s.wsConnected);
  const localCapture = useAppStore((s) => s.localCapture);
  const localCaptureFilter = useAppStore((s) => s.localCaptureFilter);
  const wireguardEnabled = useAppStore((s) => s.wireguardEnabled);
  const wireguardPort = useAppStore((s) => s.wireguardPort);
  const systemProxy = useAppStore((s) => s.systemProxy);
  const itemsCount = useFlowStore((s) => s.items.length);
  const totalMatched = useFlowStore((s) => s.totalMatched);
  const totalAll = useFlowStore((s) => s.facets.total);
  const autoScroll = useFlowStore((s) => s.autoScroll);
  const setAutoScroll = useFlowStore((s) => s.setAutoScroll);

  return (
    <footer className="flex h-7 shrink-0 items-center justify-between gap-2 border-t border-border bg-surface px-3.5 text-[11px] text-fg-muted select-none font-mono-code">
      <div className="flex min-w-0 items-center gap-3 overflow-hidden">
        <span className="flex shrink-0 items-center gap-1.5">
          <Circle
            aria-hidden="true"
            className={`h-2 w-2 fill-current ${wsConnected ? "text-success" : "text-warning"}`}
          />
          <span className="text-fg-secondary">
            {connection
              ? `${connection.proxyHost}:${connection.proxyPort}`
              : t("status.engineStarting")}
          </span>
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
        <span>
          {t("status.showing", {
            shown: formatLocalizedNumber(itemsCount, locale),
            matched: formatLocalizedNumber(totalMatched, locale),
            total: formatLocalizedNumber(totalAll, locale),
          })}
        </span>
        <button
          type="button"
          aria-pressed={autoScroll}
          onClick={() => setAutoScroll(!autoScroll)}
          title={t("status.followTip")}
          className="flex cursor-pointer items-center gap-1 rounded-[5px] border border-transparent px-1.5 py-0.5 text-[10px] transition-colors bg-surface-subtle text-fg-muted hover:text-fg aria-pressed:border-border aria-pressed:bg-accent-soft aria-pressed:text-fg"
        >
          <ArrowDownToLine className="h-3 w-3" aria-hidden="true" />
          <span>{t("status.follow")}</span>
        </button>
      </div>
    </footer>
  );
}
