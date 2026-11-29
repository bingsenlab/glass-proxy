import { FolderOpen, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { Button, ModalDialog } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";

export function CaCertModal() {
  const { t } = useT();
  const open = useLayoutStore((s) => s.certModalOpen);
  const setOpen = useLayoutStore((s) => s.setCertModalOpen);
  const caCert = useAppStore((s) => s.caCert);
  const busyCert = useAppStore((s) => s.busyCert);
  const installCert = useAppStore((s) => s.installCert);
  const revealCert = useAppStore((s) => s.revealCert);
  const refreshPlatformState = useAppStore((s) => s.refreshPlatformState);

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      size="md"
      title={t("modal.caTitle")}
      icon={
        caCert?.trusted ? (
          <ShieldCheck className="h-4 w-4 text-success" aria-hidden="true" />
        ) : (
          <ShieldAlert className="h-4 w-4 text-warning" aria-hidden="true" />
        )
      }
      footer={
        <>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void revealCert()}
              disabled={!caCert?.exists}
            >
              <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("ca.revealFile")}</span>
            </Button>
            <Button variant="secondary" size="sm" onClick={() => void refreshPlatformState()}>
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("banner.recheck")}</span>
            </Button>
          </div>
          <Button
            variant="primary"
            size="sm"
            loading={busyCert}
            disabled={!caCert?.exists}
            onClick={() => void installCert()}
          >
            {busyCert
              ? t("ca.installing")
              : caCert?.trusted
                ? t("ca.reinstall")
                : t("table.stepCaAction")}
          </Button>
        </>
      }
    >
      <div className="space-y-4 text-xs text-fg-secondary">
        <div
          className={`rounded-[10px] border p-3.5 leading-relaxed ${
            caCert?.trusted
              ? "border-success/25 bg-success-soft text-success"
              : "border-warning/25 bg-warning-soft text-warning"
          }`}
        >
          {caCert?.trusted
            ? t("table.stepCaTrustedDesc")
            : t("table.stepCaUntrustedDesc")}
        </div>

        <div className="space-y-2 rounded-[10px] border border-border bg-surface-subtle p-3.5 font-mono-code text-[11px]">
          <div>
            <span className="text-fg-muted">{t("ca.statusLabel")}</span>
            <span className={caCert?.exists ? "text-fg font-medium" : "text-danger"}>
              {caCert?.exists
                ? caCert.trusted
                  ? t("ca.statusTrusted")
                  : t("ca.statusUntrusted")
                : t("ca.statusPending")}
            </span>
          </div>
          <div className="break-all">
            <span className="text-fg-muted">{t("ca.pathLabel")}</span>
            <span className="text-fg-secondary select-text">{caCert?.certPath ?? "—"}</span>
          </div>
          {caCert?.fingerprintSha256 && (
            <div className="break-all">
              <span className="text-fg-muted">{t("ca.sha256Label")}</span>
              <span className="text-cyan select-text">{caCert.fingerprintSha256}</span>
            </div>
          )}
        </div>

        <p className="text-[11px] leading-relaxed text-fg-muted">
          {caCert?.platform === "windows" ? t("ca.descWindows") : t("ca.descMac")}
        </p>
      </div>
    </ModalDialog>
  );
}
