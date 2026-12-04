import {
  CheckCircle2,
  Download,
  FolderOpen,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Button, ModalDialog } from "@/components/ui";
import { type TranslationKey, useT } from "@/i18n";
import { revealExportedFile } from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { ExportCaBundleResult } from "@/types/ipc";

const TRANSFER_ERROR_KEY_BY_CODE: Record<string, TranslationKey> = {
  password_required: "ca.errPasswordRequired",
  invalid_password: "ca.errInvalidPassword",
  missing_private_key: "ca.errMissingPrivateKey",
  missing_certificate: "ca.errMissingCertificate",
  key_cert_mismatch: "ca.errKeyCertMismatch",
  not_ca_cert: "ca.errNotCaCert",
  not_root_ca: "ca.errNotRootCa",
  cert_expired: "ca.errCertExpired",
  cert_not_yet_valid: "ca.errCertNotYetValid",
  unsupported_key: "ca.errUnsupportedKey",
  invalid_format: "ca.errInvalidFormat",
  mitmproxy_incompatible: "ca.errMitmproxyIncompatible",
  file_too_large: "ca.importErrTooLarge",
  fingerprint_mismatch: "ca.errFingerprintMismatch",
  engine_restarted: "ca.errEngineRestarted",
};

type ActiveTransferOp = "export" | "import" | null;

export function CaCertModal() {
  const { t } = useT();
  const open = useLayoutStore((s) => s.certModalOpen);
  const setOpen = useLayoutStore((s) => s.setCertModalOpen);
  const caCert = useAppStore((s) => s.caCert);
  const busyCert = useAppStore((s) => s.busyCert);
  const busyCertTransfer = useAppStore((s) => s.busyCertTransfer);
  const installCert = useAppStore((s) => s.installCert);
  const revealCert = useAppStore((s) => s.revealCert);
  const exportCaBundle = useAppStore((s) => s.exportCaBundle);
  const importCaBundle = useAppStore((s) => s.importCaBundle);
  const refreshPlatformState = useAppStore((s) => s.refreshPlatformState);
  const showToast = useAppStore((s) => s.showToast);

  const [activeOp, setActiveOp] = useState<ActiveTransferOp>(null);
  const [transferError, setTransferError] = useState<string | null>(null);
  const [lastExport, setLastExport] = useState<ExportCaBundleResult | null>(null);
  const [importedNeedsTrust, setImportedNeedsTrust] = useState(false);

  const anyBusy = busyCert || busyCertTransfer;
  const isMac = caCert?.platform === "macos";

  useEffect(() => {
    if (!open) {
      setActiveOp(null);
      setTransferError(null);
      setLastExport(null);
      setImportedNeedsTrust(false);
    }
  }, [open]);

  useEffect(() => {
    if (caCert?.trusted && importedNeedsTrust) {
      setImportedNeedsTrust(false);
    }
  }, [caCert?.trusted, importedNeedsTrust]);

  const handleExport = async () => {
    if (anyBusy) return;
    setTransferError(null);
    setActiveOp("export");
    try {
      const res = await exportCaBundle();
      if (res) {
        setLastExport(res);
      }
    } finally {
      setActiveOp(null);
    }
  };

  const handleImport = async () => {
    if (anyBusy) return;
    setTransferError(null);
    setActiveOp("import");
    try {
      const res = await importCaBundle();
      if (res.ok) {
        setLastExport(null);
        setImportedNeedsTrust(!res.trusted);
      } else if (res.code !== "user_cancelled") {
        const mappedKey = res.code ? TRANSFER_ERROR_KEY_BY_CODE[res.code] : undefined;
        setTransferError(mappedKey ? t(mappedKey) : res.error);
      }
    } finally {
      setActiveOp(null);
    }
  };

  const handleRevealExport = async () => {
    if (!lastExport) return;
    try {
      await revealExportedFile(lastExport.savedPath);
    } catch (err) {
      const msg = err instanceof Error ? err.message : t("attach.revealFailed");
      showToast("error", msg);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      preventClose={busyCertTransfer}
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
              disabled={!caCert?.exists || anyBusy}
            >
              <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("ca.revealFile")}</span>
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={anyBusy}
              onClick={() => void refreshPlatformState()}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("banner.recheck")}</span>
            </Button>
          </div>
          <Button
            variant="primary"
            size="sm"
            loading={busyCert}
            disabled={!caCert?.exists || busyCertTransfer}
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
          {importedNeedsTrust && !caCert?.trusted
            ? t("ca.importedTrustHint")
            : caCert?.trusted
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

        {/* Multi-device CA Export / Import (handled natively by desktop host dialogs) */}
        <div className="rounded-[10px] border border-border bg-surface-subtle/60 p-3.5 space-y-3">
          <div className="flex items-start gap-2.5">
            <KeyRound className="h-3.5 w-3.5 mt-0.5 shrink-0 text-fg-muted" aria-hidden="true" />
            <div className="min-w-0 space-y-1">
              <div className="text-xs font-medium text-fg">{t("ca.transferTitle")}</div>
              <p className="text-[11px] leading-relaxed text-fg-muted">
                {t("ca.transferDesc")}
              </p>
              <p className="text-[11px] leading-relaxed text-fg-muted/85">
                {t("ca.transferNativeHint")}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <Button
              variant="secondary"
              size="sm"
              className="w-full justify-center"
              loading={activeOp === "export"}
              disabled={!caCert?.exists || anyBusy}
              onClick={() => void handleExport()}
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{activeOp === "export" ? t("ca.exporting") : t("ca.exportBtn")}</span>
            </Button>
            <Button
              variant="secondary"
              size="sm"
              className="w-full justify-center"
              loading={activeOp === "import"}
              disabled={anyBusy}
              onClick={() => void handleImport()}
            >
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{activeOp === "import" ? t("ca.importing") : t("ca.importBtn")}</span>
            </Button>
          </div>

          {lastExport && (
            <div className="flex items-center justify-between gap-2 rounded-[8px] border border-success/25 bg-success-soft px-3 py-2 text-[11px] text-success">
              <div className="flex min-w-0 items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate font-mono-code">
                  {lastExport.restrictedPermissions
                    ? t("ca.exportSuccessRestricted", { filename: lastExport.filename })
                    : t("ca.exportSuccess", { filename: lastExport.filename })}
                </span>
              </div>
              <Button
                variant="secondary"
                size="xs"
                onClick={() => void handleRevealExport()}
                className="shrink-0"
              >
                <FolderOpen className="h-3 w-3" aria-hidden="true" />
                <span>{isMac ? t("attach.revealInFinder") : t("attach.revealInFolder")}</span>
              </Button>
            </div>
          )}

          {transferError && (
            <p
              role="alert"
              className="rounded-[8px] border border-danger/25 bg-danger-soft px-3 py-2 text-[11px] text-danger leading-snug"
            >
              {transferError}
            </p>
          )}
        </div>

        <p className="text-[11px] leading-relaxed text-fg-muted">
          {caCert?.platform === "windows" ? t("ca.descWindows") : t("ca.descMac")}
        </p>
      </div>
    </ModalDialog>
  );
}
