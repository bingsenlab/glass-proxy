import { ExternalLink, Radar } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { Button, FormField, Input, ModalDialog, Switch } from "@/components/ui";
import { useT } from "@/i18n";
import { openNetworkExtensionsSettings } from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";

const QUICK_APPS = ["Arc", "Google Chrome", "Safari", "curl", "node", "Electron"];

export function LocalCaptureModal() {
  const { t } = useT();
  const filterInputId = useId();
  const open = useLayoutStore((s) => s.localCaptureModalOpen);
  const setOpen = useLayoutStore((s) => s.setLocalCaptureModalOpen);

  const localCapture = useAppStore((s) => s.localCapture);
  const localCaptureFilter = useAppStore((s) => s.localCaptureFilter);
  const busyLocalCapture = useAppStore((s) => s.busyLocalCapture);
  const setLocalCapture = useAppStore((s) => s.setLocalCapture);

  const [enabled, setEnabled] = useState(true);
  const [scope, setScope] = useState<"all" | "apps">("all");
  const [appFilter, setAppFilter] = useState("");
  const [waitingApproval, setWaitingApproval] = useState(false);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (!busyLocalCapture) {
      setWaitingApproval(false);
      return;
    }
    const timer = window.setTimeout(() => setWaitingApproval(true), 2500);
    return () => window.clearTimeout(timer);
  }, [busyLocalCapture]);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    setEnabled(true);
    if (localCaptureFilter.trim()) {
      setScope("apps");
      setAppFilter(localCaptureFilter);
    } else {
      setScope("all");
      setAppFilter("");
    }
  }, [open, localCaptureFilter]);

  const parsedAppTokens = appFilter
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const hasPositiveApp = parsedAppTokens.some((tok) => !tok.startsWith("!"));
  const hasNegatedApp = parsedAppTokens.some((tok) => tok.startsWith("!"));
  const hasEmptyNegation = parsedAppTokens.some((tok) => tok === "!");
  const appsFilterError =
    enabled && scope === "apps"
      ? parsedAppTokens.length === 0
        ? t("localCapture.errEmpty")
        : hasEmptyNegation
          ? t("localCapture.errEmptyNegation")
          : hasPositiveApp && hasNegatedApp
            ? t("localCapture.errMixed")
            : null
      : null;

  const toggleQuickApp = (app: string) => {
    setScope("apps");
    setEnabled(true);
    const current = appFilter
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const exists = current.some((x) => x.toLowerCase() === app.toLowerCase());
    const next = exists
      ? current.filter((x) => x.toLowerCase() !== app.toLowerCase())
      : [...current, app];
    setAppFilter(next.join(", "));
  };

  const selectedChips = new Set(
    appFilter
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );

  const handleApply = async () => {
    const finalFilter = scope === "apps" ? appFilter.trim() : "";
    const ok = await setLocalCapture(enabled, finalFilter);
    if (ok) setOpen(false);
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      size="md"
      title={t("modal.localCaptureTitle")}
      icon={<Radar className="h-4 w-4 text-violet" aria-hidden="true" />}
      footer={
        <>
          <div>
            {localCapture && (
              <Button
                variant="danger"
                size="sm"
                disabled={busyLocalCapture}
                onClick={async () => {
                  const ok = await setLocalCapture(false);
                  if (ok) setOpen(false);
                }}
              >
                {t("localCapture.stopBtn")}
              </Button>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={() => setOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="primary"
              size="sm"
              loading={busyLocalCapture}
              disabled={appsFilterError !== null}
              onClick={() => void handleApply()}
            >
              {busyLocalCapture
                ? t("localCapture.starting")
                : enabled
                  ? localCapture
                    ? t("localCapture.updateBtn")
                    : t("localCapture.startBtn")
                  : t("localCapture.stopBtn")}
            </Button>
          </div>
        </>
      }
    >
      <div className="space-y-4 text-xs text-fg-secondary">
        <div className="rounded-[10px] border border-violet/25 bg-violet-soft/60 p-3.5">
          <Switch
            checked={enabled}
            onChange={setEnabled}
            label={t("localCapture.switchLabel")}
            description={t("localCapture.switchDesc")}
          />
        </div>

        <div className="space-y-2">
          <div className="text-[11px] font-medium text-fg-muted">
            {t("localCapture.scopeTitle")}
          </div>
          <div className="grid grid-cols-2 gap-3">
            <button
              type="button"
              aria-pressed={scope === "all"}
              onClick={() => {
                setScope("all");
                setEnabled(true);
              }}
              className={`cursor-pointer rounded-[10px] border p-3 text-left transition-colors ${
                scope === "all"
                  ? "border-violet/35 bg-violet-soft text-fg"
                  : "border-border bg-field text-fg-muted hover:border-border-strong"
              }`}
            >
              <div className="font-medium text-xs text-fg">{t("localCapture.scopeAllTitle")}</div>
              <div className="mt-0.5 text-[11px] text-fg-muted">
                {t("localCapture.scopeAllDesc")}
              </div>
            </button>
            <button
              type="button"
              aria-pressed={scope === "apps"}
              onClick={() => {
                setScope("apps");
                setEnabled(true);
              }}
              className={`cursor-pointer rounded-[10px] border p-3 text-left transition-colors ${
                scope === "apps"
                  ? "border-violet/35 bg-violet-soft text-fg"
                  : "border-border bg-field text-fg-muted hover:border-border-strong"
              }`}
            >
              <div className="font-medium text-xs text-fg">{t("localCapture.scopeAppsTitle")}</div>
              <div className="mt-0.5 text-[11px] text-fg-muted">
                {t("localCapture.scopeAppsDesc")}
              </div>
            </button>
          </div>
        </div>

        {scope === "apps" && (
          <div className="space-y-2.5">
            <div className="flex flex-wrap gap-1.5">
              {QUICK_APPS.map((app) => {
                const active = selectedChips.has(app.toLowerCase());
                return (
                  <button
                    key={app}
                    type="button"
                    aria-pressed={active}
                    onClick={() => toggleQuickApp(app)}
                    className="cursor-pointer rounded-[6px] border border-field-border bg-field px-2.5 py-1 text-[11px] text-fg-secondary transition-colors hover:border-border-strong hover:text-fg aria-pressed:border-violet/35 aria-pressed:bg-violet-soft aria-pressed:text-violet aria-pressed:font-medium"
                  >
                    {app}
                  </button>
                );
              })}
            </div>
            <FormField
              htmlFor={filterInputId}
              label={t("localCapture.filterLabel")}
              error={appsFilterError}
            >
              <Input
                id={filterInputId}
                technical
                value={appFilter}
                onChange={(e) => {
                  setEnabled(true);
                  setAppFilter(e.target.value);
                }}
                placeholder={t("localCapture.filterPlaceholder")}
              />
            </FormField>
          </div>
        )}

        {waitingApproval && (
          <div className="rounded-[10px] border border-warning/30 bg-warning-soft p-3.5 space-y-2 text-[11px] text-fg">
            <div className="font-medium text-warning">
              {t("localCapture.waitingTitle")}
            </div>
            <p className="text-fg-secondary leading-relaxed">
              {t("localCapture.waitingDesc")}
            </p>
            <Button variant="secondary" size="xs" onClick={() => void openNetworkExtensionsSettings()}>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
              <span>{t("localCapture.openSettingsBtn")}</span>
            </Button>
          </div>
        )}

        <p className="text-[11px] leading-relaxed text-fg-muted">
          {t("localCapture.firstActivationNote")}
        </p>
      </div>
    </ModalDialog>
  );
}
