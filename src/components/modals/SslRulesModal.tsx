import { Lock, LockOpen, Plus, Shield, Trash2, X } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { Button, FormField, Input, ModalDialog } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { SslRule, SslRulesConfig } from "@/types/ipc";

export function SslRulesModal() {
  const { t } = useT();
  const inputId = useId();
  const open = useLayoutStore((s) => s.sslRulesModalOpen);
  const setOpen = useLayoutStore((s) => s.setSslRulesModalOpen);

  const sslRules = useAppStore((s) => s.sslRules);
  const updateSslRules = useAppStore((s) => s.updateSslRules);
  const clearEphemeralSslRules = useAppStore((s) => s.clearEphemeralSslRules);
  const ephemeralSslRules = sslRules?.ephemeral_rules ?? [];

  const [mode, setMode] = useState<"allowlist" | "all">("allowlist");
  const [includeRules, setIncludeRules] = useState<SslRule[]>([]);
  const [excludeRules, setExcludeRules] = useState<SslRule[]>([]);
  const [newPattern, setNewPattern] = useState("");
  const [saving, setSaving] = useState(false);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (!sslRules) return;
    setMode(sslRules.mode);
    setIncludeRules(sslRules.include_rules.map((r) => ({ ...r })));
    setExcludeRules(sslRules.exclude_rules.map((r) => ({ ...r })));
    if (!wasOpenRef.current) {
      setNewPattern("");
      wasOpenRef.current = true;
    }
  }, [open, sslRules]);

  const isAllowlist = mode === "allowlist";
  const activeList = isAllowlist ? includeRules : excludeRules;
  const setActiveList = isAllowlist ? setIncludeRules : setExcludeRules;

  const persistImmediate = async (next: SslRulesConfig) => {
    setSaving(true);
    try {
      await updateSslRules(next);
    } finally {
      setSaving(false);
    }
  };

  const handleModeSwitch = async (nextMode: "allowlist" | "all") => {
    setMode(nextMode);
    await persistImmediate({
      mode: nextMode,
      include_rules: includeRules,
      exclude_rules: excludeRules,
    });
  };

  const handleAddPattern = async () => {
    const cleaned = newPattern.trim().toLowerCase();
    if (!cleaned) return;
    if (activeList.some((r) => r.pattern === cleaned)) {
      setNewPattern("");
      return;
    }
    const nextList = [...activeList, { pattern: cleaned, enabled: true }];
    setActiveList(nextList);
    setNewPattern("");
    await persistImmediate({
      mode,
      include_rules: isAllowlist ? nextList : includeRules,
      exclude_rules: isAllowlist ? excludeRules : nextList,
    });
  };

  const handleToggleItem = async (listKind: "include" | "exclude", idx: number) => {
    const nextInc =
      listKind === "include"
        ? includeRules.map((r, i) => (i === idx ? { ...r, enabled: !r.enabled } : r))
        : includeRules;
    const nextExc =
      listKind === "exclude"
        ? excludeRules.map((r, i) => (i === idx ? { ...r, enabled: !r.enabled } : r))
        : excludeRules;
    setIncludeRules(nextInc);
    setExcludeRules(nextExc);
    await persistImmediate({
      mode,
      include_rules: nextInc,
      exclude_rules: nextExc,
    });
  };

  const handleDeleteItem = async (listKind: "include" | "exclude", idx: number) => {
    const nextInc =
      listKind === "include" ? includeRules.filter((_, i) => i !== idx) : includeRules;
    const nextExc =
      listKind === "exclude" ? excludeRules.filter((_, i) => i !== idx) : excludeRules;
    setIncludeRules(nextInc);
    setExcludeRules(nextExc);
    await persistImmediate({
      mode,
      include_rules: nextInc,
      exclude_rules: nextExc,
    });
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      size="md"
      title={t("modal.sslTitle")}
      icon={<Shield className="h-4 w-4 text-success" aria-hidden="true" />}
      footer={
        <>
          <span className="text-[11px] text-fg-muted">
            {t("ssl.footerHint")}
          </span>
          <Button variant="secondary" size="sm" onClick={() => setOpen(false)}>
            {t("common.close")}
          </Button>
        </>
      }
    >
      <div className="space-y-4 text-xs text-fg-secondary">
        <div className="grid grid-cols-2 gap-3">
          <button
            type="button"
            disabled={saving}
            aria-pressed={isAllowlist}
            onClick={() => void handleModeSwitch("allowlist")}
            className={`cursor-pointer rounded-[10px] border p-3.5 text-left transition-colors ${
              isAllowlist
                ? "border-success/35 bg-success-soft text-fg"
                : "border-border bg-field text-fg-muted hover:border-border-strong hover:text-fg"
            }`}
          >
            <div className="flex items-center gap-1.5 font-medium text-xs text-fg">
              <Lock className={`h-3.5 w-3.5 ${isAllowlist ? "text-success" : ""}`} aria-hidden="true" />
              <span>{t("ssl.modeAllowlistTitle")}</span>
            </div>
            <div className="mt-1 text-[11px] leading-relaxed text-fg-muted">
              {t("ssl.modeAllowlistDesc")}
            </div>
          </button>

          <button
            type="button"
            disabled={saving}
            aria-pressed={!isAllowlist}
            onClick={() => void handleModeSwitch("all")}
            className={`cursor-pointer rounded-[10px] border p-3.5 text-left transition-colors ${
              !isAllowlist
                ? "border-warning/35 bg-warning-soft text-fg"
                : "border-border bg-field text-fg-muted hover:border-border-strong hover:text-fg"
            }`}
          >
            <div className="flex items-center gap-1.5 font-medium text-xs text-fg">
              <LockOpen className={`h-3.5 w-3.5 ${!isAllowlist ? "text-warning" : ""}`} aria-hidden="true" />
              <span>{t("ssl.modeAllTitle")}</span>
            </div>
            <div className="mt-1 text-[11px] leading-relaxed text-fg-muted">
              {t("ssl.modeAllDesc")}
            </div>
          </button>
        </div>

        <FormField
          htmlFor={inputId}
          label={
            isAllowlist
              ? t("ssl.addAllowlistLabel")
              : t("ssl.addExcludeLabel")
          }
        >
          <div className="flex gap-2">
            <Input
              id={inputId}
              technical
              value={newPattern}
              onChange={(e) => setNewPattern(e.target.value)}
              onEnterPress={() => void handleAddPattern()}
              placeholder={
                isAllowlist
                  ? t("ssl.addAllowlistPlaceholder")
                  : t("ssl.addExcludePlaceholder")
              }
              className="flex-1"
            />
            <Button
              variant="primary"
              size="sm"
              disabled={saving || !newPattern.trim()}
              onClick={() => void handleAddPattern()}
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("common.add")}</span>
            </Button>
          </div>
        </FormField>

        <div className="max-h-56 overflow-y-auto rounded-[10px] border border-border bg-surface-subtle/60 divide-y divide-border-subtle">
          {activeList.length === 0 ? (
            <div className="p-4 text-center text-[11px] text-fg-muted">
              {isAllowlist ? t("ssl.emptyAllowlist") : t("ssl.emptyExclude")}
            </div>
          ) : (
            activeList.map((rule, idx) => (
              <div
                key={rule.pattern}
                className="flex items-center justify-between px-3.5 py-2 font-mono-code text-xs"
              >
                <label className="flex cursor-pointer items-center gap-2.5">
                  <input
                    type="checkbox"
                    checked={rule.enabled}
                    onChange={() =>
                      void handleToggleItem(isAllowlist ? "include" : "exclude", idx)
                    }
                    className="h-3.5 w-3.5 accent-accent"
                  />
                  <span className={rule.enabled ? "text-fg" : "text-fg-muted line-through"}>
                    {rule.pattern}
                  </span>
                </label>
                <button
                  type="button"
                  onClick={() => void handleDeleteItem(isAllowlist ? "include" : "exclude", idx)}
                  className="cursor-pointer rounded-[var(--gp-radius-control)] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                  title={t("common.remove")}
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            ))
          )}
        </div>

        {ephemeralSslRules.length > 0 && (
          <div className="space-y-2 rounded-[10px] border border-warning/25 bg-warning-soft/50 p-3">
            <div className="flex items-center justify-between gap-2 text-[11px] text-warning">
              <span>{t("ssl.ephemeralBanner", { count: ephemeralSslRules.length })}</span>
              <Button
                variant="secondary"
                size="xs"
                onClick={() => void clearEphemeralSslRules()}
              >
                {t("ssl.clearEphemeral")}
              </Button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {ephemeralSslRules.map((item) => (
                <span
                  key={item.pattern}
                  className="inline-flex items-center gap-1.5 rounded-[var(--gp-radius-badge)] border border-warning/30 bg-field px-2 py-0.5 font-mono-code text-[11px] text-fg"
                >
                  <span>{item.pattern}</span>
                  <span className="text-[10px] text-warning">
                    {item.enabled ? t("ssl.ephemeralDecrypt") : t("ssl.ephemeralBypass")}
                  </span>
                </span>
              ))}
            </div>
          </div>
        )}

        {isAllowlist && excludeRules.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-[11px] font-medium text-fg-muted">
              {t("ssl.explicitOverrides", { count: excludeRules.length })}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {excludeRules.map((r, idx) => (
                <span
                  key={r.pattern}
                  className="inline-flex items-center gap-1 rounded-[var(--gp-radius-badge)] border border-border bg-field px-2 py-0.5 font-mono-code text-[11px] text-fg-secondary"
                >
                  <Lock className="h-2.5 w-2.5 text-fg-muted" aria-hidden="true" />
                  {r.pattern}
                  <button
                    type="button"
                    onClick={() => void handleDeleteItem("exclude", idx)}
                    className="ms-0.5 cursor-pointer text-fg-muted hover:text-danger"
                    aria-label={t("common.remove")}
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </ModalDialog>
  );
}
