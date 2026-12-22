import { Crosshair, EyeOff, Plus, Trash2, X } from "lucide-react";
import { useId, useState } from "react";
import {
  Badge,
  Button,
  Input,
  PopoverPanel,
  Switch,
  TabPanel,
  Tabs,
  type TabOption,
} from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import { MAX_SCOPE_PATTERN_LENGTH, MAX_SCOPE_PATTERNS, normalizeScopePattern } from "@/utils/format";

type ScopeTab = "focus" | "exclude";
const SCOPE_TAB_ORDER = ["focus", "exclude"] as const;

export function FocusExcludePopover() {
  const { t } = useT();
  const tabsId = useId();
  const [tab, setTab] = useState<ScopeTab>("focus");
  const [draft, setDraft] = useState("");

  const focusEnabled = usePreferencesStore((s) => s.focusEnabled);
  const focusPatterns = usePreferencesStore((s) => s.focusPatterns);
  const excludeEnabled = usePreferencesStore((s) => s.excludeEnabled);
  const excludePatterns = usePreferencesStore((s) => s.excludePatterns);
  const sequenceFocusOnly = usePreferencesStore((s) => s.sequenceFocusOnly);

  const setFocusEnabled = usePreferencesStore((s) => s.setFocusEnabled);
  const addFocusPattern = usePreferencesStore((s) => s.addFocusPattern);
  const removeFocusPattern = usePreferencesStore((s) => s.removeFocusPattern);
  const clearFocusPatterns = usePreferencesStore((s) => s.clearFocusPatterns);
  const setExcludeEnabled = usePreferencesStore((s) => s.setExcludeEnabled);
  const addExcludePattern = usePreferencesStore((s) => s.addExcludePattern);
  const removeExcludePattern = usePreferencesStore((s) => s.removeExcludePattern);
  const clearExcludePatterns = usePreferencesStore((s) => s.clearExcludePatterns);
  const setSequenceFocusOnly = usePreferencesStore((s) => s.setSequenceFocusOnly);
  const showToast = useAppStore((s) => s.showToast);

  const activeFocusCount = focusEnabled ? focusPatterns.length : 0;
  const activeExcludeCount = excludeEnabled ? excludePatterns.length : 0;
  const anyActive = activeFocusCount > 0 || activeExcludeCount > 0;

  const handleAdd = () => {
    const val = draft.trim();
    if (!val) return;
    const norm = normalizeScopePattern(val);
    if (!norm) {
      showToast("warn", t("toast.scopePatternInvalid", { maxLen: MAX_SCOPE_PATTERN_LENGTH }));
      return;
    }
    const existing = tab === "focus" ? focusPatterns : excludePatterns;
    if (!existing.includes(norm) && existing.length >= MAX_SCOPE_PATTERNS) {
      showToast("warn", t("toast.scopeLimitReached", { max: MAX_SCOPE_PATTERNS }));
      return;
    }
    const added = tab === "focus" ? addFocusPattern(val) : addExcludePattern(val);
    if (added) setDraft("");
  };

  const tabOptions: TabOption<ScopeTab>[] = [
    {
      id: "focus",
      icon: <Crosshair className="h-3 w-3 shrink-0" aria-hidden="true" />,
      label: t("scope.tabFocus"),
      badge: focusPatterns.length > 0 ? focusPatterns.length : undefined,
      tone: "cyan",
    },
    {
      id: "exclude",
      icon: <EyeOff className="h-3 w-3 shrink-0" aria-hidden="true" />,
      label: t("scope.tabExclude"),
      badge: excludePatterns.length > 0 ? excludePatterns.length : undefined,
    },
  ];

  const triggerLabel =
    activeFocusCount > 0 && activeExcludeCount > 0
      ? t("scope.triggerBoth", { focus: activeFocusCount, exclude: activeExcludeCount })
      : activeFocusCount > 0
        ? t("scope.triggerFocus", { count: activeFocusCount })
        : activeExcludeCount > 0
          ? t("scope.triggerExclude", { count: activeExcludeCount })
          : t("scope.triggerIdle");

  const currentPatterns = tab === "focus" ? focusPatterns : excludePatterns;

  return (
    <PopoverPanel
      align="end"
      className="w-[360px] max-w-[calc(100vw-24px)] p-3.5"
      renderTrigger={({ popoverId, open, triggerRef }) => (
        <button
          ref={triggerRef}
          type="button"
          popoverTarget={popoverId}
          data-testid="focus-exclude-trigger"
          aria-expanded={open}
          title={t("scope.triggerTip")}
          className={`flex h-6 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border px-2 text-[11px] font-medium transition-colors ${
            anyActive
              ? activeExcludeCount > 0 && activeFocusCount === 0
                ? "border-warning/35 bg-warning-soft text-warning"
                : "border-cyan/35 bg-cyan-soft text-cyan"
              : "border-border bg-field text-fg-secondary hover:bg-surface-hover hover:text-fg"
          }`}
        >
          {activeExcludeCount > 0 && activeFocusCount === 0 ? (
            <EyeOff className="h-3 w-3 shrink-0" aria-hidden="true" />
          ) : (
            <Crosshair className="h-3 w-3 shrink-0" aria-hidden="true" />
          )}
          <span className="truncate">{triggerLabel}</span>
        </button>
      )}
    >
      {() => (
        <div className="space-y-3 text-xs">
          {/* Quick master switches for both Focus and Exclude */}
          <div className="grid grid-cols-2 gap-2">
            <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border-subtle bg-surface/70 px-2.5 py-2">
              <div className="flex min-w-0 items-center gap-1.5">
                <Crosshair
                  className={`h-3.5 w-3.5 shrink-0 ${focusEnabled && focusPatterns.length > 0 ? "text-cyan" : "text-fg-muted"}`}
                  aria-hidden="true"
                />
                <span className="truncate font-medium text-fg">{t("scope.tabFocus")}</span>
              </div>
              <Switch
                checked={focusEnabled}
                onChange={setFocusEnabled}
                ariaLabel={t("scope.toggleFocusMaster")}
              />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-[8px] border border-border-subtle bg-surface/70 px-2.5 py-2">
              <div className="flex min-w-0 items-center gap-1.5">
                <EyeOff
                  className={`h-3.5 w-3.5 shrink-0 ${excludeEnabled && excludePatterns.length > 0 ? "text-warning" : "text-fg-muted"}`}
                  aria-hidden="true"
                />
                <span className="truncate font-medium text-fg">{t("scope.tabExclude")}</span>
              </div>
              <Switch
                checked={excludeEnabled}
                onChange={setExcludeEnabled}
                ariaLabel={t("scope.toggleExcludeMaster")}
              />
            </div>
          </div>

          <Tabs
            idPrefix={tabsId}
            variant="pill"
            size="sm"
            items={tabOptions}
            activeId={tab}
            onChange={(next) => {
              setTab(next);
              setDraft("");
            }}
            className="w-full"
            buttonClassName="flex-1 justify-center"
          />

          <TabPanel idPrefix={tabsId} activeKey={tab} order={SCOPE_TAB_ORDER} className="space-y-2.5">
            <p className="text-[11px] leading-relaxed text-fg-muted">
              {tab === "focus" ? t("scope.focusDesc") : t("scope.excludeDesc")}
            </p>

            {tab === "focus" && (
              <div className="rounded-[8px] border border-border-subtle bg-surface/55 px-2.5 py-2">
                <Switch
                  checked={sequenceFocusOnly}
                  onChange={setSequenceFocusOnly}
                  label={t("scope.sequenceFocusOnly")}
                  description={t("scope.sequenceFocusOnlyDesc")}
                />
              </div>
            )}

            {/* Add pattern row */}
            <div className="flex items-center gap-1.5">
              <Input
                technical
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                onEnterPress={handleAdd}
                placeholder={t("scope.patternPlaceholder")}
                aria-label={t("scope.patternInputLabel")}
                data-testid="scope-pattern-input"
                className="h-7.5 flex-1 text-[11px]"
              />
              <Button
                variant="secondary"
                size="sm"
                onClick={handleAdd}
                disabled={!draft.trim()}
                data-testid="scope-pattern-add-btn"
                className="h-7.5 shrink-0 px-2.5"
              >
                <Plus className="h-3 w-3" aria-hidden="true" />
                <span>{t("scope.addBtn")}</span>
              </Button>
            </div>

            {/* Active pattern list */}
            {currentPatterns.length === 0 ? (
              <div className="rounded-[8px] border border-dashed border-border px-3 py-4 text-center text-[11px] text-fg-muted">
                {tab === "focus" ? t("scope.focusEmpty") : t("scope.excludeEmpty")}
              </div>
            ) : (
              <div className="space-y-1">
                <div className="max-h-40 space-y-1 overflow-y-auto pe-0.5">
                  {currentPatterns.map((pat) => (
                    <div
                      key={pat}
                      data-testid={`scope-pattern-item-${pat}`}
                      className="flex items-center justify-between gap-2 rounded-[6px] border border-border-subtle bg-field/70 px-2 py-1"
                    >
                      <span className="truncate font-mono-code text-[11px] text-fg" title={pat}>
                        {pat}
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          tab === "focus" ? removeFocusPattern(pat) : removeExcludePattern(pat)
                        }
                        aria-label={t("scope.removePattern", { pattern: pat })}
                        title={t("scope.removePattern", { pattern: pat })}
                        className="shrink-0 cursor-pointer rounded p-0.5 text-fg-muted transition-colors hover:bg-surface-hover hover:text-danger"
                      >
                        <X className="h-3 w-3" aria-hidden="true" />
                      </button>
                    </div>
                  ))}
                </div>
                <div className="flex items-center justify-between pt-1">
                  <Badge tone={tab === "focus" ? "cyan" : "warning"}>
                    {tab === "focus"
                      ? focusEnabled
                        ? t("scope.statusActive")
                        : t("scope.statusPaused")
                      : excludeEnabled
                        ? t("scope.statusActive")
                        : t("scope.statusPaused")}
                  </Badge>
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={tab === "focus" ? clearFocusPatterns : clearExcludePatterns}
                    data-testid="scope-clear-all-btn"
                    className="text-danger hover:bg-danger-soft"
                  >
                    <Trash2 className="h-3 w-3" aria-hidden="true" />
                    <span>{t("scope.clearAll")}</span>
                  </Button>
                </div>
              </div>
            )}
          </TabPanel>
        </div>
      )}
    </PopoverPanel>
  );
}
