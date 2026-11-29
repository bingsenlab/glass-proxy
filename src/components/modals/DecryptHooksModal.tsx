import {
  KeyRound,
  Loader2,
  Play,
  Plus,
  Save,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { CodeEditorView } from "@/components/inspector/CodeEditorView";
import { Badge, Button, ModalDialog, Switch } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { DecryptHook, DecryptHookRunResult } from "@/types/ipc";

const BLANK_CODE = `import base64
import json

def decrypt(ctx):
    """
    ctx keys:
      side ('request'|'response'), method, url, host, path, status_code,
      content_type, headers (lowercased dict), body_bytes, body_text
    Return dict/list/str/bytes for decrypted view, or None to skip.
    """
    return {"preview": ctx["body_text"][:200]}
`;

export function DecryptHooksModal() {
  const { t } = useT();
  const open = useLayoutStore((s) => s.hooksModalOpen);
  const setOpen = useLayoutStore((s) => s.setHooksModalOpen);

  const api = useAppStore((s) => s.api);
  const decryptHooks = useAppStore((s) => s.decryptHooks);
  const updateDecryptHooks = useAppStore((s) => s.updateDecryptHooks);
  const selectedFlowId = useFlowStore((s) => s.selectedFlowId);

  const [enabled, setEnabled] = useState(true);
  const [hooks, setHooks] = useState<DecryptHook[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  // Sandbox tester state
  const [testMode, setTestMode] = useState<"sample" | "selected">("sample");
  const [testSide, setTestSide] = useState<"request" | "response">("response");
  const [sampleBody, setSampleBody] = useState('{"data": "SGVsbG8gR2xhc3NQcm94eSE="}');
  const [runningTest, setRunningTest] = useState(false);
  const [testResult, setTestResult] = useState<DecryptHookRunResult | null>(null);
  const wasOpenRef = useRef(false);
  const testSeqRef = useRef(0);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      testSeqRef.current += 1;
      setRunningTest(false);
      return;
    }
    if (wasOpenRef.current || !decryptHooks) return;
    wasOpenRef.current = true;
    setEnabled(decryptHooks.enabled);
    const cloned = decryptHooks.hooks.map((h) => ({ ...h }));
    setHooks(cloned);
    setSelectedId(cloned[0]?.id ?? null);
    setTestResult(null);
  }, [open, decryptHooks]);

  const templates = decryptHooks?.templates ?? [];
  const selected = hooks.find((h) => h.id === selectedId) ?? null;

  const patchHook = (id: string, patch: Partial<DecryptHook>) => {
    setHooks((prev) => prev.map((h) => (h.id === id ? { ...h, ...patch } : h)));
  };

  const addHook = (template?: { name: string; code: string }) => {
    const item: DecryptHook = {
      id: `hook-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
      name: template?.name ?? t("hooks.defaultName"),
      url_pattern: "*",
      code: template?.code ?? BLANK_CODE,
      enabled: true,
      is_regex: false,
      side: "both",
      timeout_ms: 2000,
    };
    testSeqRef.current += 1;
    setRunningTest(false);
    setHooks((prev) => [...prev, item]);
    setSelectedId(item.id);
    setTestResult(null);
  };

  const deleteHook = (id: string) => {
    const next = hooks.filter((h) => h.id !== id);
    setHooks(next);
    if (selectedId === id) {
      testSeqRef.current += 1;
      setRunningTest(false);
      setSelectedId(next[0]?.id ?? null);
      setTestResult(null);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      await updateDecryptHooks({ enabled, hooks });
    } finally {
      setSaving(false);
    }
  };

  const handleRunTest = async () => {
    if (!api || !selected || runningTest) return;
    const seq = ++testSeqRef.current;
    setRunningTest(true);
    setTestResult(null);
    try {
      const res = await api.testDecryptHook({
        code: selected.code,
        timeout_ms: selected.timeout_ms,
        side: testSide,
        ...(testMode === "selected" && selectedFlowId
          ? { flow_id: selectedFlowId }
          : { sample_body_text: sampleBody }),
      });
      if (seq !== testSeqRef.current) return;
      setTestResult(res);
    } catch (err) {
      if (seq !== testSeqRef.current) return;
      setTestResult({
        ok: false,
        matched: false,
        format: "text",
        output: "",
        logs: "",
        error: err instanceof Error ? err.message : t("hooks.testFailed"),
        duration_ms: 0,
      });
    } finally {
      if (seq === testSeqRef.current) {
        setRunningTest(false);
      }
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      size="2xl"
      title={t("modal.hooksTitle")}
      icon={<KeyRound className="h-4 w-4 text-success" aria-hidden="true" />}
      headerExtra={
        <div className="flex items-center gap-3">
          <Badge tone="success">
            <ShieldCheck className="h-3 w-3" aria-hidden="true" />
            <span>{t("hooks.isolatedBadge")}</span>
          </Badge>
          <div className="flex items-center gap-2 text-xs text-fg-secondary">
            <span>{t("common.enabled")}</span>
            <Switch checked={enabled} onChange={setEnabled} ariaLabel={t("hooks.enabledAria")} />
          </div>
        </div>
      }
      bodyClassName="p-0 flex flex-col h-[74vh]"
      footer={
        <>
          <span className="text-[11px] text-fg-muted">
            {t("hooks.footerHint")}
          </span>
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={() => setOpen(false)}>
              {t("common.close")}
            </Button>
            <Button variant="primary" size="sm" loading={saving} onClick={() => void handleSave()}>
              <Save className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{saving ? t("common.saving") : t("common.save")}</span>
            </Button>
          </div>
        </>
      }
    >
      <div className="flex flex-1 min-h-0 flex-col overflow-hidden">

        {/* Body */}
        <div className="grid flex-1 min-h-0 grid-cols-[260px_1fr] divide-x divide-border overflow-hidden text-xs">
          {/* Left hook list + templates */}
          <div className="flex min-h-0 flex-col bg-surface-subtle">
            <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
              <span className="text-[11px] font-medium text-fg-muted">
                {t("hooks.listHeader", { count: hooks.length })}
              </span>
              <button
                type="button"
                onClick={() => addHook()}
                className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2.5 py-1 text-[11px] font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover"
              >
                <Plus className="h-3 w-3" />
                <span>{t("hooks.blankBtn")}</span>
              </button>
            </div>

            <div className="flex-1 overflow-y-auto divide-y divide-border-subtle">
              {hooks.length === 0 ? (
                <div className="p-5 text-[11px] text-fg-muted">
                  {t("hooks.emptyList")}
                </div>
              ) : (
                hooks.map((h) => (
                  <div
                    key={h.id}
                    onClick={() => {
                      testSeqRef.current += 1;
                      setRunningTest(false);
                      setSelectedId(h.id);
                      setTestResult(null);
                    }}
                    className={`flex cursor-pointer items-start justify-between gap-2 px-3.5 py-2.5 transition-colors ${
                      selectedId === h.id
                        ? "bg-surface-active text-fg shadow-[inset_2px_0_0_var(--gp-accent)]"
                        : "text-fg-secondary hover:bg-surface-hover"
                    }`}
                  >
                    <div className="flex min-w-0 items-start gap-2">
                      <input
                        type="checkbox"
                        checked={h.enabled}
                        onClick={(e) => e.stopPropagation()}
                        onChange={(e) => patchHook(h.id, { enabled: e.target.checked })}
                        className="mt-0.5 accent-accent"
                      />
                      <div className="min-w-0">
                        <div className="truncate font-medium">{h.name}</div>
                        <div className="truncate font-mono-code text-[10px] text-fg-muted">
                          {h.url_pattern}
                        </div>
                        <span className="mt-1 inline-block rounded-[4px] border border-border-subtle bg-field px-1.5 py-0.5 text-[9px] uppercase text-fg-muted">
                          {h.side === "both"
                            ? t("hooks.sideBoth")
                            : h.side === "request"
                              ? t("hooks.sideRequest")
                              : t("hooks.sideResponse")}
                        </span>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        deleteHook(h.id);
                      }}
                      className="rounded-[6px] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>

            {/* Starter templates */}
            <div className="shrink-0 border-t border-border p-3 space-y-1.5">
              <div className="flex items-center gap-1 text-[11px] font-medium text-fg-muted">
                <Sparkles className="h-3 w-3 text-success" />
                <span>{t("hooks.quickTemplates")}</span>
              </div>
              {templates.map((tpl) => (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => addHook({ name: tpl.name, code: tpl.code })}
                  className="w-full cursor-pointer rounded-[8px] border border-border bg-field px-2.5 py-2 text-left transition-colors hover:border-success/35 hover:bg-surface-hover"
                >
                  <div className="text-[11px] font-medium text-success">{tpl.name}</div>
                  <div className="line-clamp-2 text-[10px] text-fg-muted mt-0.5">{tpl.description}</div>
                </button>
              ))}
            </div>
          </div>

          {/* Right editor + sandbox tester */}
          {selected ? (
            <div className="flex min-h-0 flex-col overflow-hidden">
              {/* Hook metadata */}
              <div className="grid shrink-0 grid-cols-12 gap-2.5 border-b border-border bg-surface-subtle p-3.5">
                <div className="col-span-4">
                  <label className="mb-1 block text-[10px] font-medium text-fg-muted">{t("hooks.nameLabel")}</label>
                  <input
                    type="text"
                    value={selected.name}
                    onChange={(e) => patchHook(selected.id, { name: e.target.value })}
                    className="h-7 w-full rounded-[6px] border border-field-border bg-field px-2 text-fg focus:border-accent focus:outline-none"
                  />
                </div>
                <div className="col-span-4">
                  <div className="mb-1 flex items-center justify-between text-[10px] font-medium text-fg-muted">
                    <span>{t("hooks.urlMatchLabel")}</span>
                    <label className="flex cursor-pointer items-center gap-1">
                      <input
                        type="checkbox"
                        checked={selected.is_regex}
                        onChange={(e) => patchHook(selected.id, { is_regex: e.target.checked })}
                        className="accent-accent"
                      />
                      <span>{t("rules.regexLabel")}</span>
                    </label>
                  </div>
                  <input
                    type="text"
                    value={selected.url_pattern}
                    onChange={(e) => patchHook(selected.id, { url_pattern: e.target.value })}
                    placeholder="api.app.com/v1/*"
                    className="h-7 w-full rounded-[6px] border border-field-border bg-field px-2 font-mono-code text-fg focus:border-accent focus:outline-none"
                  />
                </div>
                <div className="col-span-2">
                  <label className="mb-1 block text-[10px] font-medium text-fg-muted">{t("hooks.appliesToLabel")}</label>
                  <select
                    value={selected.side}
                    onChange={(e) =>
                      patchHook(selected.id, {
                        side: e.target.value as DecryptHook["side"],
                      })
                    }
                    className="h-7 w-full rounded-[6px] border border-field-border bg-field px-1.5 text-fg focus:border-accent focus:outline-none"
                  >
                    <option value="both">{t("hooks.sideBoth")}</option>
                    <option value="request">{t("hooks.sideRequest")}</option>
                    <option value="response">{t("hooks.sideResponse")}</option>
                  </select>
                </div>
                <div className="col-span-2">
                  <label className="mb-1 block text-[10px] font-medium text-fg-muted">{t("hooks.timeoutLabel")}</label>
                  <input
                    type="number"
                    min={200}
                    max={5000}
                    step={200}
                    value={selected.timeout_ms}
                    onChange={(e) =>
                      patchHook(selected.id, {
                        timeout_ms: Math.max(200, Math.min(5000, Number(e.target.value) || 2000)),
                      })
                    }
                    className="h-7 w-full rounded-[6px] border border-field-border bg-field px-2 font-mono-code text-fg focus:border-accent focus:outline-none"
                  />
                </div>
              </div>

              {/* Python script editor */}
              <div className="flex flex-1 min-h-0 flex-col overflow-hidden">
                <div className="flex shrink-0 items-center justify-between border-b border-border bg-canvas px-3.5 py-1.5 text-[10px] text-fg-muted">
                  <span>{t("hooks.allowedModulesHint")}</span>
                  <span className="text-fg-muted">{t("hooks.blockedModulesHint")}</span>
                </div>
                <div className="flex-1 min-h-0 overflow-hidden bg-canvas">
                  <CodeEditorView
                    value={selected.code}
                    language="plain"
                    readOnly={false}
                    onChange={(val) => patchHook(selected.id, { code: val })}
                  />
                </div>
              </div>

              {/* Sandbox test runner */}
              <div className="flex h-48 shrink-0 flex-col border-t border-border bg-surface-subtle">
                <div className="flex shrink-0 items-center justify-between border-b border-border px-3.5 py-2 text-[11px]">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-fg-secondary">{t("hooks.sandboxTitle")}</span>
                    <select
                      value={testMode}
                      onChange={(e) => setTestMode(e.target.value as "sample" | "selected")}
                      className="h-6 rounded-[6px] border border-field-border bg-field px-1.5 text-[11px] text-fg focus:border-accent focus:outline-none"
                    >
                      <option value="sample">{t("hooks.modeSample")}</option>
                      <option value="selected" disabled={!selectedFlowId}>
                        {selectedFlowId ? t("hooks.modeSelected") : t("hooks.modeSelectedNone")}
                      </option>
                    </select>
                    <select
                      value={testSide}
                      onChange={(e) => setTestSide(e.target.value as "request" | "response")}
                      className="h-6 rounded-[6px] border border-field-border bg-field px-1.5 text-[11px] text-fg focus:border-accent focus:outline-none"
                    >
                      <option value="response">{t("bp.phaseResponse")}</option>
                      <option value="request">{t("bp.phaseRequest")}</option>
                    </select>
                  </div>
                  <button
                    type="button"
                    disabled={runningTest}
                    onClick={() => void handleRunTest()}
                    className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-success/30 bg-success-soft px-2.5 py-1 font-medium text-success hover:opacity-90 disabled:opacity-40"
                  >
                    {runningTest ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <Play className="h-3 w-3" />
                    )}
                    <span>{t("hooks.runTestBtn")}</span>
                  </button>
                </div>

                <div className="grid flex-1 min-h-0 grid-cols-2 divide-x divide-border overflow-hidden">
                  <div className="flex flex-col min-h-0 p-2.5">
                    {testMode === "sample" ? (
                      <textarea
                        value={sampleBody}
                        onChange={(e) => setSampleBody(e.target.value)}
                        placeholder={t("hooks.samplePlaceholder")}
                        className="flex-1 resize-none rounded-[6px] border border-field-border bg-field p-2 font-mono-code text-[11px] text-fg focus:border-accent focus:outline-none"
                      />
                    ) : (
                      <div className="flex h-full items-center justify-center text-[11px] text-fg-muted">
                        {testSide === "request"
                          ? t("hooks.willRunSelectedReq")
                          : t("hooks.willRunSelectedRes")}
                      </div>
                    )}
                  </div>
                  <div className="overflow-auto p-2 font-mono-code text-[11px]">
                    {!testResult ? (
                      <div className="text-fg-muted">{t("hooks.testEmptyHint")}</div>
                    ) : !testResult.ok ? (
                      <pre className="whitespace-pre-wrap text-danger">{testResult.error}</pre>
                    ) : !testResult.matched ? (
                      <div className="text-warning">
                        {t("hooks.returnedNone", { ms: testResult.duration_ms })}
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        <div className="text-[10px] text-success">
                          {t("hooks.okOutput", {
                            format: testResult.format,
                            ms: testResult.duration_ms,
                          })}
                        </div>
                        <pre className="whitespace-pre-wrap text-fg">{testResult.output}</pre>
                        {testResult.logs && (
                          <pre className="border-t border-border pt-1 text-[10px] text-fg-muted">
                            stdout: {testResult.logs}
                          </pre>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="flex h-full items-center justify-center text-fg-muted">
              {t("hooks.emptyEditor")}
            </div>
          )}
        </div>
      </div>
    </ModalDialog>
  );
}
