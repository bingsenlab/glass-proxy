import {
  AlertCircle,
  ArrowRight,
  Download,
  ExternalLink,
  Loader2,
  RefreshCw,
  Shield,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { ReactNode } from "react";
import { Badge, Button, ModalDialog } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { useUpdaterStore } from "@/store/useUpdaterStore";
import { formatBytes } from "@/utils/format";

function renderInlineMarkdown(text: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  const tokenRe = /(`[^`]+`|\*\*[^*]+\*\*)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null = tokenRe.exec(text);
  let keyIdx = 0;

  while (match !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith("`") && token.endsWith("`")) {
      nodes.push(
        <code
          key={`c-${keyIdx++}`}
          className="rounded-[4px] border border-border-subtle bg-field px-1 py-0.2 font-mono-code text-[11px] text-fg"
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith("**") && token.endsWith("**")) {
      nodes.push(
        <strong key={`b-${keyIdx++}`} className="font-semibold text-fg">
          {token.slice(2, -2)}
        </strong>,
      );
    }
    lastIndex = match.index + token.length;
    match = tokenRe.exec(text);
  }
  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes;
}

function ReleaseNotesView({ markdown }: { markdown: string }) {
  const lines = markdown.split(/\r?\n/);
  const blocks: ReactNode[] = [];
  let listItems: ReactNode[] = [];
  let blockKey = 0;

  const flushList = () => {
    if (listItems.length > 0) {
      blocks.push(
        <ul key={`ul-${blockKey++}`} className="space-y-1.5 ps-4 list-disc text-fg-secondary">
          {listItems}
        </ul>,
      );
      listItems = [];
    }
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      flushList();
      continue;
    }

    const headingMatch = line.match(/^#{1,4}\s+(.+)$/);
    if (headingMatch) {
      flushList();
      blocks.push(
        <h3
          key={`h-${blockKey++}`}
          className="pt-1.5 first:pt-0 text-[12px] font-semibold text-fg"
        >
          {renderInlineMarkdown(headingMatch[1])}
        </h3>,
      );
      continue;
    }

    const bulletMatch = line.match(/^[-*]\s+(.+)$/);
    if (bulletMatch) {
      listItems.push(
        <li key={`li-${blockKey++}`} className="leading-relaxed">
          {renderInlineMarkdown(bulletMatch[1])}
        </li>,
      );
      continue;
    }

    flushList();
    blocks.push(
      <p key={`p-${blockKey++}`} className="leading-relaxed text-fg-secondary">
        {renderInlineMarkdown(line)}
      </p>,
    );
  }
  flushList();

  return <div className="space-y-2 text-[12px]">{blocks}</div>;
}

function formatPublishDate(raw: string | null | undefined, locale: string): string | null {
  if (!raw) return null;
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return null;
  try {
    return new Intl.DateTimeFormat(locale === "zh-CN" ? "zh-CN" : "en-US", {
      year: "numeric",
      month: "short",
      day: "numeric",
    }).format(parsed);
  } catch {
    return raw.slice(0, 10);
  }
}

export function UpdateModal() {
  const { t, locale } = useT();
  const open = useLayoutStore((s) => s.updateModalOpen);
  const setOpen = useLayoutStore((s) => s.setUpdateModalOpen);

  const currentVersion = useUpdaterStore((s) => s.currentVersion);
  const status = useUpdaterStore((s) => s.status);
  const updateInfo = useUpdaterStore((s) => s.updateInfo);
  const progress = useUpdaterStore((s) => s.progress);
  const error = useUpdaterStore((s) => s.error);
  const engineStoppedOnInstallError = useUpdaterStore((s) => s.engineStoppedOnInstallError);
  const checkForUpdates = useUpdaterStore((s) => s.checkForUpdates);
  const installUpdate = useUpdaterStore((s) => s.installUpdate);
  const skipAvailableVersion = useUpdaterStore((s) => s.skipAvailableVersion);
  const openManualDownload = useUpdaterStore((s) => s.openManualDownload);

  const recoverFromCrash = useAppStore((s) => s.recoverFromCrash);
  const busyEngine = useAppStore((s) => s.busyEngine);

  const isBusy =
    status === "downloading" ||
    status === "verifying" ||
    status === "installing" ||
    status === "restarting";
  const isChecking = status === "checking";
  const isSignatureVerified = status === "installing" || status === "restarting";

  const targetVersion = updateInfo?.version ?? "";
  const formattedDate = formatPublishDate(updateInfo?.date, locale);
  const notes = updateInfo?.body?.trim() || "";

  const phaseLabel =
    status === "downloading"
      ? t("updater.phaseDownloading")
      : status === "verifying"
        ? t("updater.phaseVerifying")
        : status === "installing"
          ? t("updater.phaseInstalling")
          : status === "restarting"
            ? t("updater.phaseRestarting")
            : "";

  const progressWidth =
    status === "verifying" || status === "installing" || status === "restarting"
      ? 100
      : progress.percent ?? 18;

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      preventClose={isBusy}
      title={t("updater.modalTitle")}
      subtitle={
        formattedDate
          ? t("updater.publishedOn", { date: formattedDate })
          : t("updater.modalSubtitle")
      }
      icon={<Sparkles className="h-4 w-4 text-accent" aria-hidden="true" />}
      size="md"
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            {updateInfo?.available && !isBusy && (
              <Button variant="ghost" size="sm" onClick={skipAvailableVersion}>
                {t("updater.skipVersion")}
              </Button>
            )}
            <Button
              variant="ghost"
              size="sm"
              disabled={isBusy}
              onClick={() => void openManualDownload()}
            >
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("updater.manualDownload")}</span>
            </Button>
          </div>

          <div className="flex items-center gap-2">
            {!isBusy && (
              <Button variant="secondary" size="sm" onClick={() => setOpen(false)}>
                {t("updater.remindLater")}
              </Button>
            )}
            {updateInfo?.available ? (
              <Button
                variant="primary"
                size="sm"
                loading={isBusy || isChecking}
                disabled={isBusy || isChecking}
                onClick={() => void installUpdate()}
              >
                {!isBusy && !isChecking && <Download className="h-3.5 w-3.5" aria-hidden="true" />}
                <span>
                  {isBusy
                    ? phaseLabel
                    : isChecking
                      ? t("updater.checking")
                      : status === "error"
                        ? t("updater.retryInstall")
                        : t("updater.downloadAndInstall")}
                </span>
              </Button>
            ) : (
              <Button
                variant="primary"
                size="sm"
                loading={status === "checking"}
                onClick={() => void checkForUpdates({ silent: false })}
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("updater.checkNow")}</span>
              </Button>
            )}
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        {/* Version Transition Strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-border bg-surface-subtle px-4 py-3">
          <div className="flex items-center gap-2 font-mono-code text-xs">
            <Badge tone="neutral">v{currentVersion || "—"}</Badge>
            {targetVersion && (
              <>
                <ArrowRight className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
                <Badge tone="success">v{targetVersion}</Badge>
              </>
            )}
          </div>
          <span
            className={`inline-flex items-center gap-1.5 text-[11px] ${
              isSignatureVerified ? "font-medium text-success" : "text-fg-muted"
            }`}
          >
            {isSignatureVerified ? (
              <ShieldCheck className="h-3.5 w-3.5 text-success" aria-hidden="true" />
            ) : (
              <Shield className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
            )}
            <span>
              {isSignatureVerified
                ? t("updater.signatureVerifiedHint")
                : t("updater.signaturePendingHint")}
            </span>
          </span>
        </div>

        {/* Release Notes */}
        <div className="space-y-1.5">
          <p className="text-[11px] font-medium text-fg-muted">{t("updater.releaseNotes")}</p>
          <div className="max-h-[240px] overflow-y-auto rounded-[10px] border border-border bg-surface px-4 py-3">
            {notes ? (
              <ReleaseNotesView markdown={notes} />
            ) : (
              <p className="text-xs text-fg-muted">{t("updater.noReleaseNotes")}</p>
            )}
          </div>
        </div>

        {/* Active Download / Verify / Install Progress */}
        {isBusy && (
          <div className="space-y-2 rounded-[10px] border border-border bg-surface-subtle px-4 py-3">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="flex items-center gap-2 font-medium text-fg">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-accent" aria-hidden="true" />
                <span>{phaseLabel}</span>
              </span>
              <span className="font-mono-code text-[11px] text-fg-secondary">
                {status === "downloading"
                  ? progress.totalBytes
                    ? `${formatBytes(progress.downloadedBytes)} / ${formatBytes(progress.totalBytes)} (${progress.percent ?? 0}%)`
                    : formatBytes(progress.downloadedBytes)
                  : status === "verifying" || status === "installing" || status === "restarting"
                    ? "100%"
                    : ""}
              </span>
            </div>
            <div
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={progressWidth}
              className="gp-progress-track h-1.5 w-full overflow-hidden rounded-full border border-border-subtle bg-field"
            >
              <div
                style={{ width: `${progressWidth}%` }}
                className={`gp-progress-fill h-full rounded-full transition-[width] duration-200 ${
                  status === "downloading" && progress.percent === null ? "animate-pulse" : ""
                }`}
              />
            </div>
            <p className="text-[11px] text-fg-muted">{t("updater.safeRestartHint")}</p>
          </div>
        )}

        {/* Error Alert */}
        {status === "error" && error && (
          <div className="space-y-2 rounded-[10px] border border-danger/35 bg-danger-soft px-3.5 py-3 text-xs text-danger">
            <div className="flex items-start gap-2">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div className="min-w-0 leading-relaxed break-words text-fg">
                <span className="font-semibold text-danger">{t("updater.errorTitle")} </span>
                <span>{error}</span>
              </div>
            </div>
            {engineStoppedOnInstallError && (
              <div className="flex items-center justify-between gap-2 pt-1">
                <span className="text-[11px] text-fg-secondary">
                  {t("updater.engineStoppedHint")}
                </span>
                <Button
                  variant="secondary"
                  size="xs"
                  loading={busyEngine}
                  onClick={() => void recoverFromCrash()}
                >
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                  <span>{t("banner.restartEngine")}</span>
                </Button>
              </div>
            )}
          </div>
        )}
      </div>
    </ModalDialog>
  );
}
