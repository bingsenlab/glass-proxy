import {
  CheckCircle2,
  FilterX,
  Globe,
  Radar,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import { Button } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";

export function FlowEmptyState() {
  const { t } = useT();
  const totalAll = useFlowStore((s) => s.facets.total);
  const filter = useFlowStore((s) => s.filter);
  const resetFilters = useFlowStore((s) => s.resetFilters);

  const caCert = useAppStore((s) => s.caCert);
  const systemProxy = useAppStore((s) => s.systemProxy);
  const localCapture = useAppStore((s) => s.localCapture);
  const busyProxy = useAppStore((s) => s.busyProxy);
  const busyLocalCapture = useAppStore((s) => s.busyLocalCapture);
  const toggleProxy = useAppStore((s) => s.toggleProxy);
  const setLocalCapture = useAppStore((s) => s.setLocalCapture);

  const setCertModalOpen = useLayoutStore((s) => s.setCertModalOpen);
  const setMobileModalOpen = useLayoutStore((s) => s.setMobileModalOpen);

  const flowViewMode = usePreferencesStore((s) => s.flowViewMode);
  const excludeEnabled = usePreferencesStore((s) => s.excludeEnabled);
  const excludePatterns = usePreferencesStore((s) => s.excludePatterns);
  const focusEnabled = usePreferencesStore((s) => s.focusEnabled);
  const focusPatterns = usePreferencesStore((s) => s.focusPatterns);
  const sequenceFocusOnly = usePreferencesStore((s) => s.sequenceFocusOnly);
  const setExcludeEnabled = usePreferencesStore((s) => s.setExcludeEnabled);
  const setSequenceFocusOnly = usePreferencesStore((s) => s.setSequenceFocusOnly);

  const certTrusted = caCert?.trusted ?? false;
  const captureRunning = Boolean(systemProxy?.enabled || localCapture);

  const hasClassicFilters =
    filter.protocol !== "all" ||
    filter.statusGroup !== "all" ||
    filter.host !== null ||
    filter.clientIp !== null ||
    filter.query.trim() !== "";
  const activeExclude = excludeEnabled && excludePatterns.length > 0;
  const activeSeqFocus =
    flowViewMode === "sequence" && focusEnabled && sequenceFocusOnly && focusPatterns.length > 0;

  return (
    <div className="gp-grid-paper gp-empty-stage flex flex-1 flex-col items-center justify-center p-8 select-none">
      {totalAll > 0 ? (
        <div className="gp-glass-panel gp-empty-card flex max-w-sm flex-col items-center gap-3 p-6 text-center">
          <div className="gp-empty-icon flex h-10 w-10 items-center justify-center rounded-[10px] border border-border bg-field text-fg-muted">
            <FilterX className="h-4.5 w-4.5" aria-hidden="true" />
          </div>
          <div className="space-y-1">
            <h2 className="gp-empty-title text-[14px] font-medium text-fg">
              {t("table.emptyFilteredTitle")}
            </h2>
            <p className="text-xs text-fg-muted leading-relaxed">
              {activeExclude || activeSeqFocus
                ? t("table.emptyScopeSubtitle")
                : t("table.emptyFilteredSubtitle")}
            </p>
          </div>
          <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
            {(hasClassicFilters || (!activeExclude && !activeSeqFocus)) && (
              <Button variant="secondary" size="sm" onClick={resetFilters}>
                {t("table.emptyResetFilters")}
              </Button>
            )}
            {activeExclude && (
              <Button variant="secondary" size="sm" onClick={() => setExcludeEnabled(false)}>
                {t("scope.pauseExcludeBtn")}
              </Button>
            )}
            {activeSeqFocus && (
              <Button variant="secondary" size="sm" onClick={() => setSequenceFocusOnly(false)}>
                {t("scope.showAllSequenceBtn")}
              </Button>
            )}
          </div>
        </div>
      ) : (
        <div className="flex w-full max-w-[660px] flex-col items-center gap-6">
          <div className="flex flex-col items-center gap-2 text-center">
            <div className="gp-empty-icon flex h-10 w-10 items-center justify-center rounded-[10px] border border-border bg-field text-fg shadow-[var(--gp-shadow-low)]">
              <Radio
                className={`h-4.5 w-4.5 ${captureRunning ? "text-success animate-pulse" : ""}`}
                aria-hidden="true"
              />
            </div>
            <h2 className="gp-paper-halo gp-empty-title text-[16px] font-medium tracking-[-0.01em] text-fg">
              {t("table.emptyTitle")}
            </h2>
            <p className="gp-paper-halo max-w-md text-xs text-fg-muted leading-relaxed">
              {t("table.emptySubtitle")}
            </p>
          </div>

          {/* Frosted Grid task panes separated by a 16px grid gap */}
          <div className="grid w-full grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="gp-glass-panel gp-empty-card flex flex-col justify-between gap-4 p-5">
              <div className="space-y-1.5">
                <div className="flex items-center gap-2 text-[13px] font-medium text-fg">
                  {certTrusted ? (
                    <ShieldCheck className="h-4 w-4 text-success shrink-0" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="h-4 w-4 text-warning shrink-0" aria-hidden="true" />
                  )}
                  <span>{t("table.stepCaTitle")}</span>
                </div>
                <p className="text-xs leading-relaxed text-fg-muted">
                  {certTrusted ? t("table.stepCaTrustedDesc") : t("table.stepCaUntrustedDesc")}
                </p>
              </div>
              <div className="border-t border-border-subtle pt-3">
                {certTrusted ? (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-success">
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t("toolbar.caTrusted")}</span>
                    </span>
                    <Button variant="secondary" size="sm" onClick={() => setCertModalOpen(true)}>
                      {t("table.stepCaManage")}
                    </Button>
                  </div>
                ) : (
                  <Button variant="secondary" size="sm" onClick={() => setCertModalOpen(true)}>
                    {t("table.stepCaAction")}
                  </Button>
                )}
              </div>
            </div>

            <div className="gp-glass-panel gp-empty-card flex flex-col justify-between gap-4 p-5">
              <div className="space-y-1.5">
                <div className="flex items-center gap-2 text-[13px] font-medium text-fg">
                  <Globe
                    className={`h-4 w-4 shrink-0 ${captureRunning ? "text-success" : "text-fg-secondary"}`}
                    aria-hidden="true"
                  />
                  <span>{t("table.stepCaptureTitle")}</span>
                </div>
                <p className="text-xs leading-relaxed text-fg-muted">
                  {captureRunning
                    ? t("table.stepCaptureActiveDesc")
                    : t("table.stepCaptureIdleDesc")}
                </p>
              </div>
              <div className="flex flex-col items-start gap-2 border-t border-border-subtle pt-3">
                {!systemProxy?.enabled && (
                  <Button
                    variant="primary"
                    size="sm"
                    loading={busyProxy}
                    onClick={() => void toggleProxy()}
                  >
                    <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("table.stepEnableSystemProxy")}</span>
                  </Button>
                )}
                {!localCapture && (
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={busyLocalCapture}
                    onClick={() => void setLocalCapture(true)}
                  >
                    <Radar className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{t("table.stepEnableLocalCapture")}</span>
                  </Button>
                )}
                <Button variant="ghost" size="sm" onClick={() => setMobileModalOpen(true)}>
                  <Smartphone className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t("table.stepMobileAction")}</span>
                </Button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
