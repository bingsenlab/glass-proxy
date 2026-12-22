import { AlertTriangle, Lock, LockOpen, ShieldAlert, Smartphone } from "lucide-react";
import { Button } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { FlowDetail } from "@/types/flow";
import {
  formatBytes,
  formatClockTime,
  formatDuration,
  isLoopbackClientIp,
} from "@/utils/format";
import { isHostDecrypted, wildcardForHost } from "@/utils/sslRules";
import { TimingBreakdown } from "./TimingBreakdown";

interface OverviewTabProps {
  detail: FlowDetail;
}

export function OverviewTab({ detail }: OverviewTabProps) {
  const { t } = useT();
  const sslRules = useAppStore((s) => s.sslRules);
  const toggleSslDomain = useAppStore((s) => s.toggleSslDomain);
  const setMobileModalOpen = useLayoutStore((s) => s.setMobileModalOpen);

  const decryptedNow = isHostDecrypted(detail.host, sslRules, detail.port);
  const wildcard = wildcardForHost(detail.host);
  const isPassthrough = detail.state === "passthrough";
  const isMobileClient = !isLoopbackClientIp(detail.client_ip);

  const tlsLabel =
    detail.tls_error_category === "untrusted_ca"
      ? t("flow.tlsUntrustedCa")
      : detail.tls_error_category === "ssl_pinning"
        ? t("flow.tlsSslPinning")
        : t("flow.tlsProtocolError");

  const rows: [string, string][] = [
    [t("overview.url"), detail.url],
    [t("overview.method"), detail.method],
    [
      t("overview.status"),
      isPassthrough
        ? t("overview.statusPassthrough")
        : detail.status_code != null
          ? `${detail.status_code} ${detail.reason ?? ""}`.trim()
          : detail.state.toUpperCase(),
    ],
    [t("overview.protocol"), `${detail.protocol.toUpperCase()} (${detail.http_version})`],
    [t("overview.clientIp"), detail.client_ip],
    [
      t("overview.serverAddress"),
      detail.server_ip ? `${detail.server_ip}:${detail.port}` : `${detail.host}:${detail.port}`,
    ],
    [t("overview.startedAt"), formatClockTime(detail.started_at_ms)],
    [t("overview.duration"), formatDuration(detail.duration_ms)],
    [
      t("overview.reqSize"),
      `${formatBytes(detail.req_size_bytes)}${detail.is_req_streamed ? t("overview.streamedSuffix") : ""}`,
    ],
    [
      t("overview.resSize"),
      `${formatBytes(detail.res_size_bytes)}${detail.is_res_streamed ? t("overview.streamedSuffix") : ""}`,
    ],
  ];

  if (detail.tls_version || detail.tls_alpn) {
    rows.push([t("overview.tlsAlpn"), `${detail.tls_version ?? "—"} / ${detail.tls_alpn ?? "—"}`]);
  }
  if (detail.event_count > 0) {
    rows.push([t("overview.streamEvents"), t("overview.framesChunks", { count: detail.event_count })]);
  }
  if (detail.response_body_meta?.sha256) {
    rows.push([t("overview.resSha256"), detail.response_body_meta.sha256]);
  }

  return (
    <div className="h-full overflow-auto p-3.5 space-y-3 text-xs">
      {isPassthrough && (
        <div className="rounded-[10px] border border-border bg-surface p-4 space-y-2.5">
          <div className="flex items-center gap-2 font-medium text-fg">
            <Lock className="h-4 w-4 text-fg-muted" aria-hidden="true" />
            <span>{t("overview.passthroughTitle")}</span>
          </div>
          <p className="text-[11px] leading-relaxed text-fg-secondary">
            {decryptedNow
              ? t("overview.passthroughEnabledDesc", { host: detail.host })
              : t("overview.passthroughDisabledDesc", { host: detail.host })}
          </p>
          <div className="flex flex-wrap items-center gap-2 pt-0.5">
            {!decryptedNow ? (
              <>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => void toggleSslDomain(detail.host, true, false, detail.port)}
                >
                  <LockOpen className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t("overview.enableSsl", { host: detail.host })}</span>
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void toggleSslDomain(detail.host, true, true, detail.port)}
                >
                  <LockOpen className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t("overview.enableSslWildcard", { wildcard })}</span>
                </Button>
              </>
            ) : (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void toggleSslDomain(detail.host, false, false, detail.port)}
              >
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("overview.disableSsl", { host: detail.host })}</span>
              </Button>
            )}
          </div>
        </div>
      )}

      {(detail.tls_error_category || detail.error_message) && (
        <div className="rounded-[10px] border border-danger/25 bg-danger-soft p-3.5 space-y-2">
          <div className="flex items-center gap-2 font-medium text-danger">
            {detail.tls_error_category ? (
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-4 w-4" aria-hidden="true" />
            )}
            <span>
              {detail.tls_error_category
                ? t("overview.tlsDiagTitle", { label: tlsLabel })
                : t("overview.reqErrorTitle")}
            </span>
          </div>
          {detail.error_message && (
            <p className="font-mono-code text-[11px] text-fg break-all">{detail.error_message}</p>
          )}
          {detail.tls_error_category && (
            <div className="space-y-2 pt-0.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-[11px] text-fg-secondary">
                  {detail.tls_error_category === "ssl_pinning"
                    ? isMobileClient
                      ? t("overview.tlsPinningMobile", { ip: detail.client_ip })
                      : t("overview.tlsPinningLocal")
                    : isMobileClient
                      ? t("overview.tlsUntrustedMobile", { ip: detail.client_ip })
                      : t("overview.tlsUntrustedLocal")}
                </p>
                <div className="flex flex-wrap items-center gap-1.5">
                  {isMobileClient && (
                    <Button variant="secondary" size="xs" onClick={() => setMobileModalOpen(true)}>
                      <Smartphone className="h-3 w-3" aria-hidden="true" />
                      <span>{t("overview.mobileSetupWizard")}</span>
                    </Button>
                  )}
                  <Button
                    variant="danger"
                    size="xs"
                    onClick={() => void toggleSslDomain(detail.host, false, false, detail.port)}
                  >
                    <Lock className="h-3 w-3" aria-hidden="true" />
                    <span>{t("overview.bypassSsl", { host: detail.host })}</span>
                  </Button>
                </div>
              </div>
              {isMobileClient && detail.tls_error_category !== "ssl_pinning" && (
                <div className="rounded-[6px] border border-danger/20 bg-surface px-3 py-2 text-[11px] leading-relaxed text-fg-secondary space-y-1">
                  <div>{t("overview.iosTrustHint")}</div>
                  <div>{t("overview.androidTrustHint")}</div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {!isPassthrough && (
        <TimingBreakdown
          timings={detail.timings}
          durationMs={detail.duration_ms}
          decodedResBytes={detail.response_body_meta?.decoded_size_bytes}
          state={detail.state}
        />
      )}

      <div className="overflow-hidden rounded-[10px] border border-border bg-surface">
        <table className="w-full border-collapse text-left font-mono-code text-[11px]">
          <tbody>
            {rows.map(([label, val]) => (
              <tr key={label} className="border-b border-border-subtle last:border-b-0">
                <td className="w-36 shrink-0 bg-surface-subtle/60 px-3 py-1.5 text-fg-muted font-sans font-medium">
                  {label}
                </td>
                <td className="px-3 py-1.5 text-fg break-all select-text">{val}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
