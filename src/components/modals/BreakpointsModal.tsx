import { OctagonPause, Play, Plus, Save, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Badge, Button, Input, ModalDialog, Switch } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { BreakpointRule } from "@/types/ipc";

const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];

export function BreakpointsModal() {
  const { t } = useT();
  const open = useLayoutStore((s) => s.breakpointsModalOpen);
  const setOpen = useLayoutStore((s) => s.setBreakpointsModalOpen);
  const setActivePausedFlowId = useLayoutStore((s) => s.setActivePausedFlowId);

  const breakpoints = useAppStore((s) => s.breakpoints);
  const pausedBreakpoints = useAppStore((s) => s.pausedBreakpoints);
  const updateBreakpoints = useAppStore((s) => s.updateBreakpoints);
  const resumeAllBreakpoints = useAppStore((s) => s.resumeAllBreakpoints);

  const [enabled, setEnabled] = useState(true);
  const [rules, setRules] = useState<BreakpointRule[]>([]);
  const [newPattern, setNewPattern] = useState("");
  const [newBreakReq, setNewBreakReq] = useState(true);
  const [newBreakRes, setNewBreakRes] = useState(true);
  const [newIsRegex, setNewIsRegex] = useState(false);
  const [saving, setSaving] = useState(false);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    setEnabled(breakpoints?.enabled ?? true);
    setRules((breakpoints?.rules ?? []).map((r) => ({ ...r, methods: [...r.methods] })));
    setNewPattern("");
  }, [open, breakpoints]);

  const persist = async (nextEnabled: boolean, nextRules: BreakpointRule[]) => {
    setSaving(true);
    try {
      const ok = await updateBreakpoints({ enabled: nextEnabled, rules: nextRules });
      if (ok) {
        const saved = useAppStore.getState().breakpoints;
        if (saved) {
          setEnabled(saved.enabled);
          setRules(saved.rules.map((r) => ({ ...r, methods: [...r.methods] })));
        }
      }
    } finally {
      setSaving(false);
    }
  };

  const handleAdd = async () => {
    const pat = newPattern.trim();
    if (!pat) return;
    const rule: BreakpointRule = {
      id: `bp-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
      name: pat,
      url_pattern: pat,
      enabled: true,
      is_regex: newIsRegex,
      methods: [],
      break_request: newBreakReq || !newBreakRes,
      break_response: newBreakRes,
    };
    const next = [...rules, rule];
    setRules(next);
    setNewPattern("");
    await persist(enabled, next);
  };

  const patchRule = (id: string, patch: Partial<BreakpointRule>) => {
    setRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const toggleMethod = (rule: BreakpointRule, m: string) => {
    const next = rule.methods.includes(m)
      ? rule.methods.filter((x) => x !== m)
      : [...rule.methods, m];
    patchRule(rule.id, { methods: next });
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      size="lg"
      title={t("modal.breakpointsTitle")}
      icon={<OctagonPause className="h-4 w-4 text-warning" aria-hidden="true" />}
      headerExtra={
        <div className="flex items-center gap-2 text-xs text-fg-secondary">
          <span>{t("bp.globalActive")}</span>
          <Switch
            checked={enabled}
            ariaLabel={t("bp.globalActive")}
            onChange={(val) => {
              setEnabled(val);
              void persist(val, rules);
            }}
          />
        </div>
      }
      bodyClassName="p-0 flex flex-col max-h-[68vh]"
      footer={
        <>
          <span className="text-[11px] text-fg-muted">
            {t("bp.footerHint")}
          </span>
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={() => setOpen(false)}>
              {t("common.close")}
            </Button>
            <Button
              variant="primary"
              size="sm"
              loading={saving}
              onClick={() => void persist(enabled, rules)}
            >
              <Save className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{saving ? t("common.saving") : t("common.save")}</span>
            </Button>
          </div>
        </>
      }
    >
      <div className="flex flex-1 min-h-0 flex-col">

        <div className="flex-1 overflow-y-auto space-y-4 p-5 text-xs">
          {/* Active Paused Queue inside modal */}
          {pausedBreakpoints.length > 0 && (
            <div className="rounded-[10px] border border-warning/25 bg-warning-soft p-3.5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="font-medium text-warning">
                  {t("bp.pausedCountTitle", { count: pausedBreakpoints.length })}
                </span>
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => void resumeAllBreakpoints("resume")}
                  className="border-warning/30 text-warning"
                >
                  <Play className="h-3 w-3" aria-hidden="true" />
                  <span>{t("bp.resumeAll")}</span>
                </Button>
              </div>
              <div className="space-y-1.5">
                {pausedBreakpoints.map((p) => (
                  <div
                    key={p.flow_id}
                    className="flex items-center justify-between gap-2 rounded-[8px] border border-warning/25 bg-field px-3 py-2 font-mono-code text-[11px]"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <Badge tone="warning" className="uppercase">
                        {p.phase === "request" ? t("bp.phaseReqShort") : t("bp.phaseResShort")}
                      </Badge>
                      <span className="text-cyan font-medium">{p.method}</span>
                      <span className="truncate text-fg">
                        {p.host}
                        {p.path}
                      </span>
                    </div>
                    <Button
                      variant="primary"
                      size="xs"
                      onClick={() => {
                        setOpen(false);
                        setActivePausedFlowId(p.flow_id);
                      }}
                      className="shrink-0 font-sans"
                    >
                      {t("bp.editResume")}
                    </Button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Add Breakpoint bar */}
          <div className="space-y-2.5 rounded-[10px] border border-border bg-surface-subtle p-3.5">
            <div className="flex items-center justify-between">
              <label className="text-[11px] font-medium text-fg-muted">
                {t("bp.addLabel")}
              </label>
              <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-fg-muted">
                <input
                  type="checkbox"
                  checked={newIsRegex}
                  onChange={(e) => setNewIsRegex(e.target.checked)}
                  className="accent-accent"
                />
                <span>{t("rules.regexLabel")}</span>
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="text"
                technical
                value={newPattern}
                onChange={(e) => setNewPattern(e.target.value)}
                onEnterPress={() => void handleAdd()}
                placeholder="api.example.com/v1/*"
                className="min-w-60 flex-1"
              />
              <label
                className="gp-field flex h-8 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border border-field-border bg-field px-3 text-[11px]"
                title={
                  newBreakReq && !newBreakRes
                    ? t("bp.phaseMinOneHint")
                    : undefined
                }
              >
                <input
                  type="checkbox"
                  checked={newBreakReq}
                  disabled={newBreakReq && !newBreakRes}
                  onChange={(e) => setNewBreakReq(e.target.checked)}
                  className="accent-accent disabled:opacity-50"
                />
                <span className="text-cyan font-medium">{t("bp.phaseRequest")}</span>
              </label>
              <label
                className="gp-field flex h-8 cursor-pointer items-center gap-1.5 rounded-[var(--gp-radius-control)] border border-field-border bg-field px-3 text-[11px]"
                title={
                  newBreakRes && !newBreakReq
                    ? t("bp.phaseMinOneHint")
                    : undefined
                }
              >
                <input
                  type="checkbox"
                  checked={newBreakRes}
                  disabled={newBreakRes && !newBreakReq}
                  onChange={(e) => setNewBreakRes(e.target.checked)}
                  className="accent-accent disabled:opacity-50"
                />
                <span className="text-warning font-medium">{t("bp.phaseResponse")}</span>
              </label>
              <Button
                variant="primary"
                size="sm"
                disabled={saving || !newPattern.trim()}
                onClick={() => void handleAdd()}
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("common.add")}</span>
              </Button>
            </div>
          </div>

          {/* Rules List */}
          <div className="rounded-[10px] border border-border bg-surface-subtle divide-y divide-border-subtle">
            {rules.length === 0 ? (
              <div className="p-6 text-center text-[11px] text-fg-muted">
                {t("bp.emptyRules")}
              </div>
            ) : (
              rules.map((rule) => (
                <div key={rule.id} className="space-y-2.5 p-3.5">
                  <div className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={rule.enabled}
                      onChange={(e) => patchRule(rule.id, { enabled: e.target.checked })}
                      className="h-3.5 w-3.5 accent-accent"
                    />
                    <Input
                      type="text"
                      technical
                      value={rule.url_pattern}
                      onChange={(e) =>
                        patchRule(rule.id, { url_pattern: e.target.value, name: e.target.value })
                      }
                      className="h-7 flex-1"
                    />
                    <label className="flex cursor-pointer items-center gap-1 text-[11px] text-fg-muted">
                      <input
                        type="checkbox"
                        checked={rule.is_regex}
                        onChange={(e) => patchRule(rule.id, { is_regex: e.target.checked })}
                        className="accent-accent"
                      />
                      <span>{t("rules.regexLabel")}</span>
                    </label>
                    <label
                      className="flex cursor-pointer items-center gap-1 text-[11px] text-cyan font-medium"
                      title={
                        rule.break_request && !rule.break_response
                          ? t("bp.phaseMinOneHint")
                          : undefined
                      }
                    >
                      <input
                        type="checkbox"
                        checked={rule.break_request}
                        disabled={rule.break_request && !rule.break_response}
                        onChange={(e) => patchRule(rule.id, { break_request: e.target.checked })}
                        className="accent-accent disabled:opacity-50"
                      />
                      <span>{t("bp.phaseReqShort")}</span>
                    </label>
                    <label
                      className="flex cursor-pointer items-center gap-1 text-[11px] text-warning font-medium"
                      title={
                        rule.break_response && !rule.break_request
                          ? t("bp.phaseMinOneHint")
                          : undefined
                      }
                    >
                      <input
                        type="checkbox"
                        checked={rule.break_response}
                        disabled={rule.break_response && !rule.break_request}
                        onChange={(e) => patchRule(rule.id, { break_response: e.target.checked })}
                        className="accent-accent disabled:opacity-50"
                      />
                      <span>{t("bp.phaseResShort")}</span>
                    </label>
                    <button
                      type="button"
                      onClick={() => setRules((prev) => prev.filter((r) => r.id !== rule.id))}
                      className="cursor-pointer rounded-[var(--gp-radius-control)] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 pl-6">
                    <span className="mr-1 text-[10px] text-fg-muted">{t("rules.methodsLabel")}</span>
                    <button
                      type="button"
                      aria-pressed={rule.methods.length === 0}
                      onClick={() => patchRule(rule.id, { methods: [] })}
                      className={`cursor-pointer rounded-[var(--gp-radius-control)] border px-2 py-0.5 text-[10px] font-medium transition-colors ${
                        rule.methods.length === 0
                          ? "border-warning/30 bg-warning-soft text-warning"
                          : "border-field-border bg-field text-fg-muted hover:text-fg"
                      }`}
                    >
                      {t("rules.methodAny")}
                    </button>
                    {HTTP_METHODS.map((m) => (
                      <button
                        key={m}
                        type="button"
                        aria-pressed={rule.methods.includes(m)}
                        onClick={() => toggleMethod(rule, m)}
                        className={`cursor-pointer rounded-[var(--gp-radius-control)] border px-2 py-0.5 font-mono-code text-[10px] font-medium transition-colors ${
                          rule.methods.includes(m)
                            ? "border-warning/30 bg-warning-soft text-warning"
                            : "border-field-border bg-field text-fg-muted hover:text-fg"
                        }`}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </ModalDialog>
  );
}
