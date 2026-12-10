import {
  ArrowRightLeft,
  FileCode2,
  FolderOpen,
  Plus,
  Save,
  Trash2,
} from "lucide-react";
import { useEffect, useId, useState } from "react";
import { CodeEditorView, type CodeLanguage } from "@/components/inspector/CodeEditorView";
import { Button, ModalDialog, Switch, TabPanel, Tabs } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { MapLocalRule, MapRemoteRule } from "@/types/ipc";

const RULES_TAB_ORDER = ["local", "remote"] as const;

const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

function makeEmptyLocal(
  defaultName: string,
  prefill?: { urlPattern?: string; name?: string; method?: string },
): MapLocalRule {
  return {
    id: `ml-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    name: prefill?.name || prefill?.urlPattern || defaultName,
    url_pattern: prefill?.urlPattern || "api.example.com/v1/*",
    enabled: true,
    is_regex: false,
    methods: prefill?.method ? [prefill.method.toUpperCase()] : [],
    status_code: 200,
    content_type: "application/json; charset=utf-8",
    headers: [],
    source_type: "inline",
    body_text: '{\n  "mocked": true,\n  "source": "GlassProxy Map Local"\n}',
    file_path: "",
  };
}

function makeEmptyRemote(
  defaultName: string,
  prefill?: { urlPattern?: string; name?: string; method?: string },
): MapRemoteRule {
  return {
    id: `mr-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    name: prefill?.name || prefill?.urlPattern || defaultName,
    url_pattern: prefill?.urlPattern || "api.example.com/v1/*",
    target_url: "http://127.0.0.1:8080/v1",
    enabled: true,
    is_regex: false,
    methods: prefill?.method ? [prefill.method.toUpperCase()] : [],
    preserve_path: true,
    preserve_host_header: false,
  };
}

function headersToText(headers: [string, string][]): string {
  return headers.map(([k, v]) => `${k}: ${v}`).join("\n");
}

function textToHeaders(text: string): [string, string][] {
  const out: [string, string][] = [];
  for (const line of text.split("\n")) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (k) out.push([k, v]);
  }
  return out;
}

function langFromContentType(ct: string): CodeLanguage {
  const low = ct.toLowerCase();
  if (low.includes("json")) return "json";
  if (low.includes("html")) return "html";
  if (low.includes("xml")) return "xml";
  if (low.includes("javascript")) return "javascript";
  if (low.includes("css")) return "css";
  return "plain";
}

export function RulesModal() {
  const { t } = useT();
  const tabsId = useId();
  const open = useLayoutStore((s) => s.rulesModalOpen);
  const prefill = useLayoutStore((s) => s.rulesModalPrefill);
  const closeRulesModal = useLayoutStore((s) => s.closeRulesModal);

  const rewriteRules = useAppStore((s) => s.rewriteRules);
  const updateRewriteRules = useAppStore((s) => s.updateRewriteRules);
  const deleteEphemeralRewriteRule = useAppStore((s) => s.deleteEphemeralRewriteRule);
  const clearEphemeralRewriteRules = useAppStore((s) => s.clearEphemeralRewriteRules);

  const [tab, setTab] = useState<"local" | "remote">("local");
  const [localEnabled, setLocalEnabled] = useState(true);
  const [remoteEnabled, setRemoteEnabled] = useState(true);
  const [localRules, setLocalRules] = useState<MapLocalRule[]>([]);
  const [remoteRules, setRemoteRules] = useState<MapRemoteRule[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [headersDrafts, setHeadersDrafts] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);

  // Persisted draft state is completely decoupled from live in-memory ephemeral rules
  // so WS updates or TTL expirations never overwrite unsaved user edits.
  const ephemeralLocal = (rewriteRules?.map_local_rules ?? []).filter((r) => r.ephemeral);
  const ephemeralRemote = (rewriteRules?.map_remote_rules ?? []).filter((r) => r.ephemeral);
  const visibleLocalRules = [...ephemeralLocal, ...localRules];
  const visibleRemoteRules = [...ephemeralRemote, ...remoteRules];

  useEffect(() => {
    if (!open) return;
    const baseLocal = (rewriteRules?.map_local_rules ?? [])
      .filter((r) => !r.ephemeral)
      .map((r) => ({
        ...r,
        methods: [...r.methods],
        headers: r.headers.map(([k, v]) => [k, v] as [string, string]),
      }));
    const baseRemote = (rewriteRules?.map_remote_rules ?? [])
      .filter((r) => !r.ephemeral)
      .map((r) => ({
        ...r,
        methods: [...r.methods],
      }));
    const initialDrafts: Record<string, string> = {};
    for (const r of baseLocal) {
      initialDrafts[r.id] = headersToText(r.headers);
    }
    setLocalEnabled(rewriteRules?.map_local_enabled ?? true);
    setRemoteEnabled(rewriteRules?.map_remote_enabled ?? true);

    if (prefill) {
      setTab(prefill.tab);
      if (prefill.tab === "local") {
        const draft = makeEmptyLocal(t("rules.newLocalName"), prefill);
        initialDrafts[draft.id] = headersToText(draft.headers);
        setLocalRules([...baseLocal, draft]);
        setRemoteRules(baseRemote);
        setSelectedId(draft.id);
        setHeadersDrafts(initialDrafts);
      } else {
        const draft = makeEmptyRemote(t("rules.newRemoteName"), prefill);
        setLocalRules(baseLocal);
        setRemoteRules([...baseRemote, draft]);
        setSelectedId(draft.id);
        setHeadersDrafts(initialDrafts);
      }
    } else {
      setLocalRules(baseLocal);
      setRemoteRules(baseRemote);
      setHeadersDrafts(initialDrafts);
      const firstLocal =
        (rewriteRules?.map_local_rules ?? []).find((r) => r.ephemeral)?.id ??
        baseLocal[0]?.id ??
        null;
      const firstRemote =
        (rewriteRules?.map_remote_rules ?? []).find((r) => r.ephemeral)?.id ??
        baseRemote[0]?.id ??
        null;
      setSelectedId(tab === "local" ? firstLocal : firstRemote);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, prefill]);

  const selectedLocal =
    tab === "local" ? visibleLocalRules.find((r) => r.id === selectedId) ?? null : null;
  const selectedRemote =
    tab === "remote" ? visibleRemoteRules.find((r) => r.id === selectedId) ?? null : null;
  const currentHeadersDraft = selectedLocal
    ? selectedLocal.ephemeral
      ? headersToText(selectedLocal.headers)
      : (headersDrafts[selectedLocal.id] ?? headersToText(selectedLocal.headers))
    : "";

  const switchTab = (next: "local" | "remote") => {
    setTab(next);
    if (next === "local") {
      setSelectedId(visibleLocalRules[0]?.id ?? null);
    } else {
      setSelectedId(visibleRemoteRules[0]?.id ?? null);
    }
  };

  const selectLocal = (rule: MapLocalRule) => {
    setSelectedId(rule.id);
  };

  const patchLocal = (id: string, patch: Partial<MapLocalRule>) => {
    setLocalRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const patchRemote = (id: string, patch: Partial<MapRemoteRule>) => {
    setRemoteRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const toggleMethod = (current: string[], m: string): string[] => {
    return current.includes(m) ? current.filter((x) => x !== m) : [...current, m];
  };

  const handleAddRule = () => {
    if (tab === "local") {
      const rule = makeEmptyLocal(t("rules.newLocalName"));
      setLocalRules((prev) => [...prev, rule]);
      setHeadersDrafts((prev) => ({ ...prev, [rule.id]: "" }));
      setSelectedId(rule.id);
    } else {
      const rule = makeEmptyRemote(t("rules.newRemoteName"));
      setRemoteRules((prev) => [...prev, rule]);
      setSelectedId(rule.id);
    }
  };

  const ephemeralCount = ephemeralLocal.length + ephemeralRemote.length;

  const handleDeleteRule = (id: string) => {
    const isEphLocal = ephemeralLocal.some((r) => r.id === id);
    const isEphRemote = ephemeralRemote.some((r) => r.id === id);
    if (isEphLocal || isEphRemote) {
      void deleteEphemeralRewriteRule(id);
      if (selectedId === id) {
        const fallback =
          tab === "local"
            ? visibleLocalRules.find((r) => r.id !== id)?.id ?? null
            : visibleRemoteRules.find((r) => r.id !== id)?.id ?? null;
        setSelectedId(fallback);
      }
      return;
    }
    if (tab === "local") {
      const next = localRules.filter((r) => r.id !== id);
      setLocalRules(next);
      setHeadersDrafts((prev) => {
        const copy = { ...prev };
        delete copy[id];
        return copy;
      });
      if (selectedId === id) {
        setSelectedId(ephemeralLocal[0]?.id ?? next[0]?.id ?? null);
      }
    } else {
      const next = remoteRules.filter((r) => r.id !== id);
      setRemoteRules(next);
      if (selectedId === id) {
        setSelectedId(ephemeralRemote[0]?.id ?? next[0]?.id ?? null);
      }
    }
  };

  const handleSaveAll = async () => {
    setSaving(true);
    try {
      const finalizedLocal = localRules.map((r) => {
        const draft = headersDrafts[r.id];
        return draft !== undefined ? { ...r, headers: textToHeaders(draft) } : r;
      });
      await updateRewriteRules({
        map_local_enabled: localEnabled,
        map_remote_enabled: remoteEnabled,
        map_local_rules: finalizedLocal,
        map_remote_rules: remoteRules,
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={closeRulesModal}
      size="xl"
      title={t("modal.rulesTitle")}
      icon={<FileCode2 className="h-4 w-4 text-violet" aria-hidden="true" />}
      headerExtra={
        <div className="flex items-center gap-3">
          <Tabs
            idPrefix={tabsId}
            ariaLabel={t("modal.rulesTitle")}
            activeId={tab}
            onChange={switchTab}
            items={[
              {
                id: "local",
                label: `Map Local (${visibleLocalRules.filter((r) => r.enabled).length})`,
                icon: <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />,
              },
              {
                id: "remote",
                label: `Map Remote (${visibleRemoteRules.filter((r) => r.enabled).length})`,
                icon: <ArrowRightLeft className="h-3.5 w-3.5" aria-hidden="true" />,
              },
            ]}
          />
          <Switch
            checked={tab === "local" ? localEnabled : remoteEnabled}
            ariaLabel={
              tab === "local" ? t("rules.mapLocalEnabledAria") : t("rules.mapRemoteEnabledAria")
            }
            onChange={(val) =>
              tab === "local" ? setLocalEnabled(val) : setRemoteEnabled(val)
            }
          />
        </div>
      }
      bodyClassName="p-0 flex flex-col h-[70vh]"
      footer={
        <>
          <span className="text-[11px] text-fg-muted">
            {t("rules.footerHint")}
          </span>
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={closeRulesModal}>
              {t("common.close")}
            </Button>
            <Button variant="primary" size="sm" loading={saving} onClick={() => void handleSaveAll()}>
              <Save className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{saving ? t("common.saving") : t("common.save")}</span>
            </Button>
          </div>
        </>
      }
    >
      <div className="flex flex-1 min-h-0 flex-col overflow-hidden">
        {ephemeralCount > 0 && (
          <div className="flex items-center justify-between gap-3 border-b border-warning/25 bg-warning-soft/60 px-4 py-2 text-[11px] text-warning">
            <span>{t("rules.ephemeralBanner", { count: ephemeralCount })}</span>
            <Button
              variant="secondary"
              size="xs"
              onClick={() => void clearEphemeralRewriteRules()}
            >
              {t("rules.clearEphemeral")}
            </Button>
          </div>
        )}

        {/* Body split: list + editor */}
        <TabPanel
          activeKey={tab}
          order={RULES_TAB_ORDER}
          idPrefix={tabsId}
          className="flex flex-1 min-h-0 overflow-hidden"
        >
          {/* Left rule list */}
          <div className="flex w-72 shrink-0 flex-col border-r border-border bg-surface-subtle">
            <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
              <span className="text-[11px] font-medium text-fg-muted">
                {tab === "local" ? t("rules.localListHeader") : t("rules.remoteListHeader")}
              </span>
              <button
                type="button"
                onClick={handleAddRule}
                className="flex cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2.5 py-1 text-[11px] font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover"
              >
                <Plus className="h-3 w-3" />
                <span>{t("common.add")}</span>
              </button>
            </div>

            <div className="flex-1 overflow-y-auto divide-y divide-border-subtle">
              {tab === "local" ? (
                visibleLocalRules.length === 0 ? (
                  <div className="p-5 text-center text-[11px] text-fg-muted">
                    {t("rules.emptyLocal")}
                  </div>
                ) : (
                  visibleLocalRules.map((rule) => (
                    <div
                      key={rule.id}
                      onClick={() => selectLocal(rule)}
                      className={`flex cursor-pointer items-start justify-between gap-2 px-3.5 py-2.5 text-xs transition-colors ${
                        selectedId === rule.id
                          ? "bg-surface-active text-fg shadow-[inset_2px_0_0_var(--gp-accent)]"
                          : "text-fg-secondary hover:bg-surface-hover"
                      }`}
                    >
                      <div className="flex min-w-0 items-start gap-2">
                        <input
                          type="checkbox"
                          checked={rule.enabled}
                          disabled={Boolean(rule.ephemeral)}
                          onClick={(e) => e.stopPropagation()}
                          onChange={(e) => {
                            if (!rule.ephemeral) patchLocal(rule.id, { enabled: e.target.checked });
                          }}
                          className="mt-0.5 h-3.5 w-3.5 accent-accent disabled:opacity-50"
                        />
                        <div className="min-w-0">
                          <div className="truncate font-medium">{rule.name}</div>
                          <div className="truncate font-mono-code text-[10px] text-fg-muted">
                            {rule.url_pattern}
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1 text-[10px] font-mono-code">
                            {rule.ephemeral && (
                              <span className="rounded-[4px] bg-warning-soft px-1.5 py-0.5 text-warning">
                                {t("rules.ephemeralBadge")}
                              </span>
                            )}
                            <span className="rounded-[4px] bg-success-soft px-1.5 py-0.5 text-success">
                              {rule.status_code}
                            </span>
                            <span className="rounded-[4px] border border-border-subtle bg-field px-1.5 py-0.5 text-fg-muted">
                              {rule.source_type === "file"
                                ? t("rules.sourceFileBadge")
                                : t("rules.sourceInlineBadge")}
                            </span>
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDeleteRule(rule.id);
                        }}
                        className="rounded-[6px] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )
              ) : visibleRemoteRules.length === 0 ? (
                <div className="p-5 text-center text-[11px] text-fg-muted">
                  {t("rules.emptyRemote")}
                </div>
              ) : (
                visibleRemoteRules.map((rule) => (
                  <div
                    key={rule.id}
                    onClick={() => setSelectedId(rule.id)}
                    className={`flex cursor-pointer items-start justify-between gap-2 px-3.5 py-2.5 text-xs transition-colors ${
                      selectedId === rule.id
                        ? "bg-surface-active text-fg shadow-[inset_2px_0_0_var(--gp-accent)]"
                        : "text-fg-secondary hover:bg-surface-hover"
                    }`}
                  >
                    <div className="flex min-w-0 items-start gap-2">
                      <input
                        type="checkbox"
                        checked={rule.enabled}
                        disabled={Boolean(rule.ephemeral)}
                        onClick={(e) => e.stopPropagation()}
                        onChange={(e) => {
                          if (!rule.ephemeral) patchRemote(rule.id, { enabled: e.target.checked });
                        }}
                        className="mt-0.5 h-3.5 w-3.5 accent-accent disabled:opacity-50"
                      />
                      <div className="min-w-0">
                        <div className="truncate font-medium">{rule.name}</div>
                        <div className="truncate font-mono-code text-[10px] text-fg-muted">
                          {rule.url_pattern}
                        </div>
                        <div className="truncate font-mono-code text-[10px] text-cyan">
                          → {rule.target_url}
                        </div>
                        {rule.ephemeral && (
                          <div className="mt-1 flex items-center gap-1 text-[10px] font-mono-code">
                            <span className="rounded-[4px] bg-warning-soft px-1.5 py-0.5 text-warning">
                              {t("rules.ephemeralBadge")}
                            </span>
                          </div>
                        )}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeleteRule(rule.id);
                      }}
                      className="rounded-[6px] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Right editor pane */}
          <div className="flex flex-1 flex-col min-w-0 overflow-y-auto p-5 text-xs">
            {tab === "local" && selectedLocal ? (
              <fieldset
                disabled={Boolean(selectedLocal.ephemeral)}
                className="flex flex-1 flex-col gap-3.5 min-w-0 disabled:opacity-80"
              >
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                      {t("rules.ruleNameLabel")}
                    </label>
                    <input
                      type="text"
                      value={selectedLocal.name}
                      onChange={(e) => patchLocal(selectedLocal.id, { name: e.target.value })}
                      className="h-8 w-full rounded-[6px] border border-field-border bg-field px-2.5 text-fg focus:border-accent focus:outline-none"
                    />
                  </div>
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <label className="text-[11px] font-medium text-fg-muted">
                        {t("rules.localPatternLabel")}
                      </label>
                      <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-fg-muted">
                        <input
                          type="checkbox"
                          checked={selectedLocal.is_regex}
                          onChange={(e) =>
                            patchLocal(selectedLocal.id, { is_regex: e.target.checked })
                          }
                          className="accent-accent"
                        />
                        <span>{t("rules.regexLabel")}</span>
                      </label>
                    </div>
                    <input
                      type="text"
                      value={selectedLocal.url_pattern}
                      onChange={(e) => patchLocal(selectedLocal.id, { url_pattern: e.target.value })}
                      placeholder="api.example.com/v1/profile*"
                      className="h-8 w-full rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-fg focus:border-accent focus:outline-none"
                    />
                  </div>
                </div>

                {/* Methods filter */}
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-[11px] text-fg-muted">{t("rules.methodsLabel")}</span>
                  <button
                    type="button"
                    onClick={() => patchLocal(selectedLocal.id, { methods: [] })}
                    className={`cursor-pointer rounded-[5px] border px-2 py-0.5 text-[10px] font-medium transition-colors ${
                      selectedLocal.methods.length === 0
                        ? "border-violet/30 bg-violet-soft text-violet"
                        : "border-field-border bg-field text-fg-muted hover:text-fg"
                    }`}
                  >
                    {t("rules.methodAny")}
                  </button>
                  {HTTP_METHODS.map((m) => {
                    const active = selectedLocal.methods.includes(m);
                    return (
                      <button
                        key={m}
                        type="button"
                        onClick={() =>
                          patchLocal(selectedLocal.id, {
                            methods: toggleMethod(selectedLocal.methods, m),
                          })
                        }
                        className={`cursor-pointer rounded-[5px] border px-2 py-0.5 font-mono-code text-[10px] font-medium transition-colors ${
                          active
                            ? "border-violet/30 bg-violet-soft text-violet"
                            : "border-field-border bg-field text-fg-muted hover:text-fg"
                        }`}
                      >
                        {m}
                      </button>
                    );
                  })}
                </div>

                {/* Status / Content-Type / Source */}
                <div className="grid grid-cols-3 gap-3">
                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                      {t("rules.statusCodeLabel")}
                    </label>
                    <input
                      type="number"
                      min={100}
                      max={599}
                      value={selectedLocal.status_code}
                      onChange={(e) =>
                        patchLocal(selectedLocal.id, {
                          status_code: Math.max(100, Math.min(599, Number(e.target.value) || 200)),
                        })
                      }
                      className="h-8 w-full rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-fg focus:border-accent focus:outline-none"
                    />
                  </div>
                  <div className="col-span-2">
                    <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                      {t("rules.contentTypeLabel")}
                    </label>
                    <input
                      type="text"
                      value={selectedLocal.content_type}
                      onChange={(e) => patchLocal(selectedLocal.id, { content_type: e.target.value })}
                      className="h-8 w-full rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-fg focus:border-accent focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                    {t("rules.extraHeadersLabel")}
                  </label>
                  <textarea
                    rows={2}
                    value={currentHeadersDraft}
                    onChange={(e) => {
                      const nextText = e.target.value;
                      setHeadersDrafts((prev) => ({ ...prev, [selectedLocal.id]: nextText }));
                      patchLocal(selectedLocal.id, { headers: textToHeaders(nextText) });
                    }}
                    placeholder="X-Mock-Env: staging&#10;Cache-Control: no-store"
                    className="w-full rounded-[6px] border border-field-border bg-field p-2.5 font-mono-code text-[11px] text-fg placeholder:text-fg-muted focus:border-accent focus:outline-none"
                  />
                </div>

                {/* Source selector */}
                <div className="flex items-center gap-3">
                  <span className="text-[11px] font-medium text-fg-muted">
                    {t("rules.responseSourceLabel")}
                  </span>
                  {(["inline", "file"] as const).map((src) => (
                    <label key={src} className="flex cursor-pointer items-center gap-1.5 text-xs">
                      <input
                        type="radio"
                        checked={selectedLocal.source_type === src}
                        onChange={() => patchLocal(selectedLocal.id, { source_type: src })}
                        className="accent-accent"
                      />
                      <span>
                        {src === "inline" ? t("rules.sourceInline") : t("rules.sourceFile")}
                      </span>
                    </label>
                  ))}
                </div>

                {selectedLocal.source_type === "file" ? (
                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                      {t("rules.filePathLabel")}
                    </label>
                    <input
                      type="text"
                      value={selectedLocal.file_path}
                      onChange={(e) => patchLocal(selectedLocal.id, { file_path: e.target.value })}
                      placeholder="/Users/you/mocks/response.json"
                      className="h-8 w-full rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-fg focus:border-accent focus:outline-none"
                    />
                  </div>
                ) : (
                  <div className="flex min-h-48 flex-1 flex-col overflow-hidden rounded-[10px] border border-border bg-surface-subtle">
                    <div className="border-b border-border-subtle px-3 py-1.5 text-[11px] font-medium text-fg-muted">
                      {t("rules.mockBodyHeader")}
                    </div>
                    <div className="flex-1 min-h-0 overflow-hidden bg-canvas">
                      <CodeEditorView
                        value={selectedLocal.body_text}
                        language={langFromContentType(selectedLocal.content_type)}
                        readOnly={Boolean(selectedLocal.ephemeral)}
                        onChange={(val) => {
                          if (!selectedLocal.ephemeral) {
                            patchLocal(selectedLocal.id, { body_text: val });
                          }
                        }}
                      />
                    </div>
                  </div>
                )}
              </fieldset>
            ) : tab === "remote" && selectedRemote ? (
              <fieldset
                disabled={Boolean(selectedRemote.ephemeral)}
                className="space-y-4 min-w-0 disabled:opacity-80"
              >
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                      {t("rules.ruleNameLabel")}
                    </label>
                    <input
                      type="text"
                      value={selectedRemote.name}
                      onChange={(e) => patchRemote(selectedRemote.id, { name: e.target.value })}
                      className="h-8 w-full rounded-[6px] border border-field-border bg-field px-2.5 text-fg focus:border-accent focus:outline-none"
                    />
                  </div>
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <label className="text-[11px] font-medium text-fg-muted">
                        {t("rules.remotePatternLabel")}
                      </label>
                      <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-fg-muted">
                        <input
                          type="checkbox"
                          checked={selectedRemote.is_regex}
                          onChange={(e) =>
                            patchRemote(selectedRemote.id, { is_regex: e.target.checked })
                          }
                          className="accent-accent"
                        />
                        <span>{t("rules.regexLabel")}</span>
                      </label>
                    </div>
                    <input
                      type="text"
                      value={selectedRemote.url_pattern}
                      onChange={(e) =>
                        patchRemote(selectedRemote.id, { url_pattern: e.target.value })
                      }
                      placeholder="api.prod.com/v1/*"
                      className="h-8 w-full rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-fg focus:border-accent focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                    {t("rules.targetUrlLabel")}
                  </label>
                  <input
                    type="text"
                    value={selectedRemote.target_url}
                    onChange={(e) => patchRemote(selectedRemote.id, { target_url: e.target.value })}
                    placeholder="http://127.0.0.1:8080/v1"
                    className="h-8 w-full rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-cyan focus:border-accent focus:outline-none"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-[11px] text-fg-muted">{t("rules.methodsLabel")}</span>
                  <button
                    type="button"
                    onClick={() => patchRemote(selectedRemote.id, { methods: [] })}
                    className={`cursor-pointer rounded-[5px] border px-2 py-0.5 text-[10px] font-medium transition-colors ${
                      selectedRemote.methods.length === 0
                        ? "border-cyan/30 bg-cyan-soft text-cyan"
                        : "border-field-border bg-field text-fg-muted hover:text-fg"
                    }`}
                  >
                    {t("rules.methodAny")}
                  </button>
                  {HTTP_METHODS.map((m) => {
                    const active = selectedRemote.methods.includes(m);
                    return (
                      <button
                        key={m}
                        type="button"
                        onClick={() =>
                          patchRemote(selectedRemote.id, {
                            methods: toggleMethod(selectedRemote.methods, m),
                          })
                        }
                        className={`cursor-pointer rounded-[5px] border px-2 py-0.5 font-mono-code text-[10px] font-medium transition-colors ${
                          active
                            ? "border-cyan/30 bg-cyan-soft text-cyan"
                            : "border-field-border bg-field text-fg-muted hover:text-fg"
                        }`}
                      >
                        {m}
                      </button>
                    );
                  })}
                </div>

                <div className="space-y-2.5 rounded-[10px] border border-border bg-surface-subtle p-3.5">
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-fg">
                    <input
                      type="checkbox"
                      checked={selectedRemote.preserve_path}
                      onChange={(e) =>
                        patchRemote(selectedRemote.id, { preserve_path: e.target.checked })
                      }
                      className="accent-accent"
                    />
                    <span>{t("rules.preservePathLabel")}</span>
                  </label>
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-fg">
                    <input
                      type="checkbox"
                      checked={selectedRemote.preserve_host_header}
                      onChange={(e) =>
                        patchRemote(selectedRemote.id, { preserve_host_header: e.target.checked })
                      }
                      className="accent-accent"
                    />
                    <span>{t("rules.preserveHostLabel")}</span>
                  </label>
                </div>
              </fieldset>
            ) : (
              <div className="flex h-full items-center justify-center text-fg-muted">
                {tab === "local" ? t("rules.emptyEditorLocal") : t("rules.emptyEditorRemote")}
              </div>
            )}
          </div>
        </TabPanel>
      </div>
    </ModalDialog>
  );
}
