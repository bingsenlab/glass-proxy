import {
  ArrowDown,
  ArrowRightLeft,
  ArrowUp,
  FileCode2,
  FolderOpen,
  Plus,
  Save,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import { useEffect, useId, useState } from "react";
import { CodeEditorView, type CodeLanguage } from "@/components/inspector/CodeEditorView";
import {
  Badge,
  Button,
  Input,
  ModalDialog,
  Select,
  Switch,
  TabPanel,
  Tabs,
  Textarea,
} from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type {
  MapLocalRule,
  MapRemoteRule,
  ModifyAction,
  ModifyActionType,
  ModifyRule,
  ModifyScope,
} from "@/types/ipc";

type RulesTab = "local" | "remote" | "modify";
const RULES_TAB_ORDER: readonly RulesTab[] = ["local", "remote", "modify"];

const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

const REQUEST_ACTION_TYPES: readonly ModifyActionType[] = [
  "header_set",
  "header_remove",
  "query_set",
  "query_remove",
  "body_replace",
];

const RESPONSE_ACTION_TYPES: readonly ModifyActionType[] = [
  "header_set",
  "header_remove",
  "status_set",
  "body_replace",
];

function makeEmptyAction(scope: ModifyScope = "request"): ModifyAction {
  return {
    scope,
    type: "header_set",
    name: "",
    value: "",
    status_code: 200,
    match: "",
    replace: "",
    is_regex: false,
    replace_all: true,
  };
}

function makeEmptyModify(
  defaultName: string,
  prefill?: { urlPattern?: string; name?: string; method?: string },
): ModifyRule {
  return {
    id: `rw-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    name: prefill?.name || prefill?.urlPattern || defaultName,
    url_pattern: prefill?.urlPattern || "api.example.com/v1/*",
    enabled: true,
    is_regex: false,
    methods: prefill?.method ? [prefill.method.toUpperCase()] : [],
    actions: [makeEmptyAction("request")],
  };
}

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

function clampStatusCode(raw: string, fallback: number): number {
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(200, Math.min(599, parsed));
}

function statusDraftKey(ruleId: string, index: number): string {
  return `${ruleId}:${index}`;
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

  const [tab, setTab] = useState<RulesTab>("local");
  const [localEnabled, setLocalEnabled] = useState(true);
  const [remoteEnabled, setRemoteEnabled] = useState(true);
  const [modifyEnabled, setModifyEnabled] = useState(true);
  const [localRules, setLocalRules] = useState<MapLocalRule[]>([]);
  const [remoteRules, setRemoteRules] = useState<MapRemoteRule[]>([]);
  const [modifyRules, setModifyRules] = useState<ModifyRule[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [headersDrafts, setHeadersDrafts] = useState<Record<string, string>>({});
  const [statusDrafts, setStatusDrafts] = useState<Record<string, string>>({});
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
    const baseModify = (rewriteRules?.modify_rules ?? []).map((r) => ({
      ...r,
      methods: [...r.methods],
      actions: r.actions.map((a) => ({ ...a })),
    }));
    const initialDrafts: Record<string, string> = {};
    for (const r of baseLocal) {
      initialDrafts[r.id] = headersToText(r.headers);
    }
    setLocalEnabled(rewriteRules?.map_local_enabled ?? true);
    setRemoteEnabled(rewriteRules?.map_remote_enabled ?? true);
    setModifyEnabled(rewriteRules?.modify_enabled ?? true);
    setStatusDrafts({});

    if (prefill) {
      setTab(prefill.tab);
      if (prefill.tab === "local") {
        const draft = makeEmptyLocal(t("rules.newLocalName"), prefill);
        initialDrafts[draft.id] = headersToText(draft.headers);
        setLocalRules([...baseLocal, draft]);
        setRemoteRules(baseRemote);
        setModifyRules(baseModify);
        setSelectedId(draft.id);
        setHeadersDrafts(initialDrafts);
      } else if (prefill.tab === "remote") {
        const draft = makeEmptyRemote(t("rules.newRemoteName"), prefill);
        setLocalRules(baseLocal);
        setRemoteRules([...baseRemote, draft]);
        setModifyRules(baseModify);
        setSelectedId(draft.id);
        setHeadersDrafts(initialDrafts);
      } else {
        const draft = makeEmptyModify(t("rules.newModifyName"), prefill);
        setLocalRules(baseLocal);
        setRemoteRules(baseRemote);
        setModifyRules([...baseModify, draft]);
        setSelectedId(draft.id);
        setHeadersDrafts(initialDrafts);
      }
    } else {
      setLocalRules(baseLocal);
      setRemoteRules(baseRemote);
      setModifyRules(baseModify);
      setHeadersDrafts(initialDrafts);
      const firstLocal =
        (rewriteRules?.map_local_rules ?? []).find((r) => r.ephemeral)?.id ??
        baseLocal[0]?.id ??
        null;
      const firstRemote =
        (rewriteRules?.map_remote_rules ?? []).find((r) => r.ephemeral)?.id ??
        baseRemote[0]?.id ??
        null;
      const firstModify = baseModify[0]?.id ?? null;
      setSelectedId(
        tab === "local" ? firstLocal : tab === "remote" ? firstRemote : firstModify,
      );
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, prefill]);

  const selectedLocal =
    tab === "local" ? visibleLocalRules.find((r) => r.id === selectedId) ?? null : null;
  const selectedRemote =
    tab === "remote" ? visibleRemoteRules.find((r) => r.id === selectedId) ?? null : null;
  const selectedModify =
    tab === "modify" ? modifyRules.find((r) => r.id === selectedId) ?? null : null;
  const currentHeadersDraft = selectedLocal
    ? selectedLocal.ephemeral
      ? headersToText(selectedLocal.headers)
      : (headersDrafts[selectedLocal.id] ?? headersToText(selectedLocal.headers))
    : "";

  const switchTab = (next: RulesTab) => {
    setTab(next);
    if (next === "local") {
      setSelectedId(visibleLocalRules[0]?.id ?? null);
    } else if (next === "remote") {
      setSelectedId(visibleRemoteRules[0]?.id ?? null);
    } else {
      setSelectedId(modifyRules[0]?.id ?? null);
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

  const patchModify = (id: string, patch: Partial<ModifyRule>) => {
    setModifyRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const addModifyAction = (ruleId: string) => {
    setModifyRules((prev) =>
      prev.map((r) =>
        r.id === ruleId ? { ...r, actions: [...r.actions, makeEmptyAction("request")] } : r,
      ),
    );
  };

  const patchModifyAction = (
    ruleId: string,
    index: number,
    patch: Partial<ModifyAction>,
  ) => {
    setModifyRules((prev) =>
      prev.map((r) => {
        if (r.id !== ruleId) return r;
        const nextActions = r.actions.map((act, i) => {
          if (i !== index) return act;
          const updated: ModifyAction = { ...act, ...patch };
          if (patch.scope) {
            const validTypes =
              patch.scope === "request" ? REQUEST_ACTION_TYPES : RESPONSE_ACTION_TYPES;
            if (!validTypes.includes(updated.type)) {
              updated.type = "header_set";
            }
          }
          // Clear irrelevant fields whenever the effective action type changes so stale
          // credentials (e.g. header_set value) never linger after switching to header_remove/status_set.
          if (updated.type !== act.type) {
            if (updated.type === "header_remove" || updated.type === "query_remove") {
              updated.value = "";
              updated.match = "";
              updated.replace = "";
              updated.status_code = 200;
            } else if (updated.type === "header_set" || updated.type === "query_set") {
              updated.match = "";
              updated.replace = "";
              updated.status_code = 200;
            } else if (updated.type === "status_set") {
              updated.name = "";
              updated.value = "";
              updated.match = "";
              updated.replace = "";
            } else if (updated.type === "body_replace") {
              updated.name = "";
              updated.value = "";
              updated.status_code = 200;
            }
          }
          return updated;
        });
        return { ...r, actions: nextActions };
      }),
    );
  };

  const clearRuleStatusDrafts = (ruleId: string) => {
    setStatusDrafts((prev) => {
      const prefix = `${ruleId}:`;
      let changed = false;
      const next: Record<string, string> = {};
      for (const [k, v] of Object.entries(prev)) {
        if (k.startsWith(prefix)) {
          changed = true;
        } else {
          next[k] = v;
        }
      }
      return changed ? next : prev;
    });
  };

  const finalizeRuleStatusDrafts = (rules: ModifyRule[]): ModifyRule[] =>
    rules.map((r) => ({
      ...r,
      actions: r.actions.map((act, i) => {
        const draft = statusDrafts[statusDraftKey(r.id, i)];
        if (draft === undefined) return act;
        return { ...act, status_code: clampStatusCode(draft, act.status_code) };
      }),
    }));

  const moveModifyAction = (ruleId: string, index: number, delta: -1 | 1) => {
    setModifyRules((prev) =>
      finalizeRuleStatusDrafts(prev).map((r) => {
        if (r.id !== ruleId) return r;
        const target = index + delta;
        if (target < 0 || target >= r.actions.length) return r;
        const copy = [...r.actions];
        const [moved] = copy.splice(index, 1);
        copy.splice(target, 0, moved);
        return { ...r, actions: copy };
      }),
    );
    clearRuleStatusDrafts(ruleId);
  };

  const removeModifyAction = (ruleId: string, index: number) => {
    setModifyRules((prev) =>
      finalizeRuleStatusDrafts(prev).map((r) =>
        r.id === ruleId
          ? { ...r, actions: r.actions.filter((_, i) => i !== index) }
          : r,
      ),
    );
    clearRuleStatusDrafts(ruleId);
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
    } else if (tab === "remote") {
      const rule = makeEmptyRemote(t("rules.newRemoteName"));
      setRemoteRules((prev) => [...prev, rule]);
      setSelectedId(rule.id);
    } else {
      const rule = makeEmptyModify(t("rules.newModifyName"));
      setModifyRules((prev) => [...prev, rule]);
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
    } else if (tab === "remote") {
      const next = remoteRules.filter((r) => r.id !== id);
      setRemoteRules(next);
      if (selectedId === id) {
        setSelectedId(ephemeralRemote[0]?.id ?? next[0]?.id ?? null);
      }
    } else {
      const next = modifyRules.filter((r) => r.id !== id);
      setModifyRules(next);
      clearRuleStatusDrafts(id);
      if (selectedId === id) {
        setSelectedId(next[0]?.id ?? null);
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
      const finalizedModify = finalizeRuleStatusDrafts(modifyRules);
      setModifyRules(finalizedModify);
      setStatusDrafts({});
      await updateRewriteRules({
        map_local_enabled: localEnabled,
        map_remote_enabled: remoteEnabled,
        modify_enabled: modifyEnabled,
        map_local_rules: finalizedLocal,
        map_remote_rules: remoteRules,
        modify_rules: finalizedModify,
      });
    } finally {
      setSaving(false);
    }
  };

  const actionTypeLabel = (actionType: ModifyActionType): string => {
    switch (actionType) {
      case "header_set":
        return t("rules.actionHeaderSet");
      case "header_remove":
        return t("rules.actionHeaderRemove");
      case "query_set":
        return t("rules.actionQuerySet");
      case "query_remove":
        return t("rules.actionQueryRemove");
      case "status_set":
        return t("rules.actionStatusSet");
      case "body_replace":
        return t("rules.actionBodyReplace");
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={closeRulesModal}
      preventClose={saving}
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
              {
                id: "modify",
                label: `${t("rules.tabModify")} (${modifyRules.filter((r) => r.enabled).length})`,
                icon: <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />,
              },
            ]}
          />
          <Switch
            checked={
              tab === "local"
                ? localEnabled
                : tab === "remote"
                  ? remoteEnabled
                  : modifyEnabled
            }
            ariaLabel={
              tab === "local"
                ? t("rules.mapLocalEnabledAria")
                : tab === "remote"
                  ? t("rules.mapRemoteEnabledAria")
                  : t("rules.modifyEnabledAria")
            }
            onChange={(val) => {
              if (tab === "local") setLocalEnabled(val);
              else if (tab === "remote") setRemoteEnabled(val);
              else setModifyEnabled(val);
            }}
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
            <Button variant="secondary" size="sm" disabled={saving} onClick={closeRulesModal}>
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
                {tab === "local"
                  ? t("rules.localListHeader")
                  : tab === "remote"
                    ? t("rules.remoteListHeader")
                    : t("rules.modifyListHeader")}
              </span>
              <Button variant="secondary" size="xs" data-testid="rules-add-btn" onClick={handleAddRule}>
                <Plus className="h-3 w-3" aria-hidden="true" />
                <span>{t("common.add")}</span>
              </Button>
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
                              <Badge tone="warning">{t("rules.ephemeralBadge")}</Badge>
                            )}
                            <Badge tone="success">{rule.status_code}</Badge>
                            <Badge tone="neutral">
                              {rule.source_type === "file"
                                ? t("rules.sourceFileBadge")
                                : t("rules.sourceInlineBadge")}
                            </Badge>
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDeleteRule(rule.id);
                        }}
                        className="cursor-pointer rounded-[var(--gp-radius-control)] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )
              ) : tab === "remote" ? (
                visibleRemoteRules.length === 0 ? (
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
                              <Badge tone="warning">{t("rules.ephemeralBadge")}</Badge>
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
                        className="cursor-pointer rounded-[var(--gp-radius-control)] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )
              ) : modifyRules.length === 0 ? (
                <div className="p-5 text-center text-[11px] text-fg-muted">
                  {t("rules.emptyModify")}
                </div>
              ) : (
                modifyRules.map((rule) => {
                  const hasReq = rule.actions.some((a) => a.scope === "request");
                  const hasRes = rule.actions.some((a) => a.scope === "response");
                  return (
                    <div
                      key={rule.id}
                      data-testid={`modify-rule-item-${rule.id}`}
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
                          onClick={(e) => e.stopPropagation()}
                          onChange={(e) => patchModify(rule.id, { enabled: e.target.checked })}
                          className="mt-0.5 h-3.5 w-3.5 accent-accent"
                        />
                        <div className="min-w-0">
                          <div className="truncate font-medium">{rule.name}</div>
                          <div className="truncate font-mono-code text-[10px] text-fg-muted">
                            {rule.url_pattern}
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1 text-[10px] font-mono-code">
                            <Badge tone="orange">
                              {t("rules.actionCount", { count: rule.actions.length })}
                            </Badge>
                            {hasReq && <Badge tone="neutral">REQ</Badge>}
                            {hasRes && <Badge tone="cyan">RES</Badge>}
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        aria-label={t("common.delete")}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDeleteRule(rule.id);
                        }}
                        className="cursor-pointer rounded-[var(--gp-radius-control)] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  );
                })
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
                    <Input
                      type="text"
                      value={selectedLocal.name}
                      onChange={(e) => patchLocal(selectedLocal.id, { name: e.target.value })}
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
                    <Input
                      type="text"
                      technical
                      value={selectedLocal.url_pattern}
                      onChange={(e) => patchLocal(selectedLocal.id, { url_pattern: e.target.value })}
                      placeholder="api.example.com/v1/profile*"
                    />
                  </div>
                </div>

                {/* Methods filter */}
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-[11px] text-fg-muted">{t("rules.methodsLabel")}</span>
                  <button
                    type="button"
                    aria-pressed={selectedLocal.methods.length === 0}
                    onClick={() => patchLocal(selectedLocal.id, { methods: [] })}
                    className={`cursor-pointer rounded-[var(--gp-radius-control)] border px-2.5 py-0.5 text-[10px] font-medium transition-colors ${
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
                        aria-pressed={active}
                        onClick={() =>
                          patchLocal(selectedLocal.id, {
                            methods: toggleMethod(selectedLocal.methods, m),
                          })
                        }
                        className={`cursor-pointer rounded-[var(--gp-radius-control)] border px-2.5 py-0.5 font-mono-code text-[10px] font-medium transition-colors ${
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
                    <Input
                      type="number"
                      technical
                      min={100}
                      max={599}
                      value={selectedLocal.status_code}
                      onChange={(e) =>
                        patchLocal(selectedLocal.id, {
                          status_code: Math.max(200, Math.min(599, Number(e.target.value) || 200)),
                        })
                      }
                    />
                  </div>
                  <div className="col-span-2">
                    <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                      {t("rules.contentTypeLabel")}
                    </label>
                    <Input
                      type="text"
                      technical
                      value={selectedLocal.content_type}
                      onChange={(e) => patchLocal(selectedLocal.id, { content_type: e.target.value })}
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                    {t("rules.extraHeadersLabel")}
                  </label>
                  <Textarea
                    technical
                    rows={2}
                    value={currentHeadersDraft}
                    onChange={(e) => {
                      const nextText = e.target.value;
                      setHeadersDrafts((prev) => ({ ...prev, [selectedLocal.id]: nextText }));
                      patchLocal(selectedLocal.id, { headers: textToHeaders(nextText) });
                    }}
                    placeholder="X-Mock-Env: staging&#10;Cache-Control: no-store"
                    className="text-[11px]"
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
                    <Input
                      type="text"
                      technical
                      value={selectedLocal.file_path}
                      onChange={(e) => patchLocal(selectedLocal.id, { file_path: e.target.value })}
                      placeholder="/Users/you/mocks/response.json"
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
                    <Input
                      type="text"
                      value={selectedRemote.name}
                      onChange={(e) => patchRemote(selectedRemote.id, { name: e.target.value })}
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
                    <Input
                      type="text"
                      technical
                      value={selectedRemote.url_pattern}
                      onChange={(e) =>
                        patchRemote(selectedRemote.id, { url_pattern: e.target.value })
                      }
                      placeholder="api.prod.com/v1/*"
                    />
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                    {t("rules.targetUrlLabel")}
                  </label>
                  <Input
                    type="text"
                    technical
                    value={selectedRemote.target_url}
                    onChange={(e) => patchRemote(selectedRemote.id, { target_url: e.target.value })}
                    placeholder="http://127.0.0.1:8080/v1"
                    className="text-cyan"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-[11px] text-fg-muted">{t("rules.methodsLabel")}</span>
                  <button
                    type="button"
                    aria-pressed={selectedRemote.methods.length === 0}
                    onClick={() => patchRemote(selectedRemote.id, { methods: [] })}
                    className={`cursor-pointer rounded-[var(--gp-radius-control)] border px-2.5 py-0.5 text-[10px] font-medium transition-colors ${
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
                        aria-pressed={active}
                        onClick={() =>
                          patchRemote(selectedRemote.id, {
                            methods: toggleMethod(selectedRemote.methods, m),
                          })
                        }
                        className={`cursor-pointer rounded-[var(--gp-radius-control)] border px-2.5 py-0.5 font-mono-code text-[10px] font-medium transition-colors ${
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
            ) : tab === "modify" && selectedModify ? (
              <div className="space-y-4 min-w-0" data-testid="modify-rule-editor">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block text-[11px] font-medium text-fg-muted">
                      {t("rules.ruleNameLabel")}
                    </label>
                    <Input
                      type="text"
                      data-testid="modify-rule-name"
                      value={selectedModify.name}
                      onChange={(e) => patchModify(selectedModify.id, { name: e.target.value })}
                    />
                  </div>
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <label className="text-[11px] font-medium text-fg-muted">
                        {t("rules.modifyPatternLabel")}
                      </label>
                      <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-fg-muted">
                        <input
                          type="checkbox"
                          checked={selectedModify.is_regex}
                          onChange={(e) =>
                            patchModify(selectedModify.id, { is_regex: e.target.checked })
                          }
                          className="accent-accent"
                        />
                        <span>{t("rules.regexLabel")}</span>
                      </label>
                    </div>
                    <Input
                      type="text"
                      technical
                      data-testid="modify-rule-pattern"
                      value={selectedModify.url_pattern}
                      onChange={(e) =>
                        patchModify(selectedModify.id, { url_pattern: e.target.value })
                      }
                      placeholder="api.example.com/v1/*"
                    />
                  </div>
                </div>

                {/* Methods filter */}
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="mr-1 text-[11px] text-fg-muted">{t("rules.methodsLabel")}</span>
                  <button
                    type="button"
                    aria-pressed={selectedModify.methods.length === 0}
                    onClick={() => patchModify(selectedModify.id, { methods: [] })}
                    className={`cursor-pointer rounded-[var(--gp-radius-control)] border px-2.5 py-0.5 text-[10px] font-medium transition-colors ${
                      selectedModify.methods.length === 0
                        ? "border-orange/30 bg-orange-soft text-orange"
                        : "border-field-border bg-field text-fg-muted hover:text-fg"
                    }`}
                  >
                    {t("rules.methodAny")}
                  </button>
                  {HTTP_METHODS.map((m) => {
                    const active = selectedModify.methods.includes(m);
                    return (
                      <button
                        key={m}
                        type="button"
                        aria-pressed={active}
                        onClick={() =>
                          patchModify(selectedModify.id, {
                            methods: toggleMethod(selectedModify.methods, m),
                          })
                        }
                        className={`cursor-pointer rounded-[var(--gp-radius-control)] border px-2.5 py-0.5 font-mono-code text-[10px] font-medium transition-colors ${
                          active
                            ? "border-orange/30 bg-orange-soft text-orange"
                            : "border-field-border bg-field text-fg-muted hover:text-fg"
                        }`}
                      >
                        {m}
                      </button>
                    );
                  })}
                </div>

                {/* Dynamic ordered actions list */}
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-fg-muted">
                      {t("rules.modifyActionsHeader")}
                    </span>
                    <Button
                      variant="secondary"
                      size="xs"
                      data-testid="modify-add-action-btn"
                      onClick={() => addModifyAction(selectedModify.id)}
                    >
                      <Plus className="h-3 w-3" aria-hidden="true" />
                      <span>{t("rules.addAction")}</span>
                    </Button>
                  </div>

                  {selectedModify.actions.length === 0 ? (
                    <div className="rounded-[10px] border border-dashed border-border bg-surface-subtle/60 p-4 text-center text-[11px] text-fg-muted">
                      {t("rules.emptyActions")}
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      {selectedModify.actions.map((action, idx) => {
                        const availableTypes =
                          action.scope === "request"
                            ? REQUEST_ACTION_TYPES
                            : RESPONSE_ACTION_TYPES;
                        return (
                          <div
                            key={idx}
                            data-testid={`modify-action-row-${idx}`}
                            className="space-y-2.5 rounded-[10px] border border-border bg-surface-subtle p-3"
                          >
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-surface text-[10px] font-mono-code font-medium text-fg-muted border border-border-subtle">
                                {idx + 1}
                              </span>
                              <Select
                                aria-label={t("rules.actionScopeAria")}
                                data-testid={`modify-action-scope-${idx}`}
                                value={action.scope}
                                onChange={(e) =>
                                  patchModifyAction(selectedModify.id, idx, {
                                    scope: e.target.value as ModifyScope,
                                  })
                                }
                                className="h-7 w-28"
                              >
                                <option value="request">{t("rules.scopeRequest")}</option>
                                <option value="response">{t("rules.scopeResponse")}</option>
                              </Select>
                              <Select
                                aria-label={t("rules.actionTypeAria")}
                                data-testid={`modify-action-type-${idx}`}
                                value={action.type}
                                onChange={(e) =>
                                  patchModifyAction(selectedModify.id, idx, {
                                    type: e.target.value as ModifyActionType,
                                  })
                                }
                                className="h-7 w-44"
                              >
                                {availableTypes.map((tp) => (
                                  <option key={tp} value={tp}>
                                    {actionTypeLabel(tp)}
                                  </option>
                                ))}
                              </Select>

                              <div className="ms-auto flex items-center gap-1">
                                <button
                                  type="button"
                                  disabled={idx === 0}
                                  aria-label={t("rules.moveActionUp")}
                                  title={t("rules.moveActionUp")}
                                  onClick={() => moveModifyAction(selectedModify.id, idx, -1)}
                                  className="cursor-pointer rounded-[var(--gp-radius-control)] p-1 text-fg-muted hover:bg-surface-hover hover:text-fg disabled:cursor-not-allowed disabled:opacity-35"
                                >
                                  <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                                <button
                                  type="button"
                                  disabled={idx === selectedModify.actions.length - 1}
                                  aria-label={t("rules.moveActionDown")}
                                  title={t("rules.moveActionDown")}
                                  onClick={() => moveModifyAction(selectedModify.id, idx, 1)}
                                  className="cursor-pointer rounded-[var(--gp-radius-control)] p-1 text-fg-muted hover:bg-surface-hover hover:text-fg disabled:cursor-not-allowed disabled:opacity-35"
                                >
                                  <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                                <button
                                  type="button"
                                  aria-label={t("rules.removeAction")}
                                  title={t("rules.removeAction")}
                                  onClick={() => removeModifyAction(selectedModify.id, idx)}
                                  className="cursor-pointer rounded-[var(--gp-radius-control)] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                                >
                                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                              </div>
                            </div>

                            {action.type === "header_set" && (
                              <div className="grid grid-cols-2 gap-2.5">
                                <div>
                                  <label className="mb-1 block text-[10px] text-fg-muted">
                                    {t("rules.actionHeaderNameLabel")}
                                  </label>
                                  <Input
                                    type="text"
                                    technical
                                    data-testid={`modify-action-name-${idx}`}
                                    value={action.name}
                                    onChange={(e) =>
                                      patchModifyAction(selectedModify.id, idx, {
                                        name: e.target.value,
                                      })
                                    }
                                    placeholder="X-Debug-Env"
                                  />
                                </div>
                                <div>
                                  <label className="mb-1 block text-[10px] text-fg-muted">
                                    {t("rules.actionHeaderValueLabel")}
                                  </label>
                                  <Input
                                    type="text"
                                    technical
                                    data-testid={`modify-action-value-${idx}`}
                                    value={action.value}
                                    onChange={(e) =>
                                      patchModifyAction(selectedModify.id, idx, {
                                        value: e.target.value,
                                      })
                                    }
                                    placeholder="staging"
                                  />
                                </div>
                              </div>
                            )}

                            {action.type === "header_remove" && (
                              <div>
                                <label className="mb-1 block text-[10px] text-fg-muted">
                                  {t("rules.actionHeaderNameLabel")}
                                </label>
                                <Input
                                  type="text"
                                  technical
                                  data-testid={`modify-action-name-${idx}`}
                                  value={action.name}
                                  onChange={(e) =>
                                    patchModifyAction(selectedModify.id, idx, {
                                      name: e.target.value,
                                    })
                                  }
                                  placeholder="X-Powered-By"
                                />
                              </div>
                            )}

                            {action.type === "query_set" && (
                              <div className="grid grid-cols-2 gap-2.5">
                                <div>
                                  <label className="mb-1 block text-[10px] text-fg-muted">
                                    {t("rules.actionQueryNameLabel")}
                                  </label>
                                  <Input
                                    type="text"
                                    technical
                                    data-testid={`modify-action-name-${idx}`}
                                    value={action.name}
                                    onChange={(e) =>
                                      patchModifyAction(selectedModify.id, idx, {
                                        name: e.target.value,
                                      })
                                    }
                                    placeholder="debug"
                                  />
                                </div>
                                <div>
                                  <label className="mb-1 block text-[10px] text-fg-muted">
                                    {t("rules.actionQueryValueLabel")}
                                  </label>
                                  <Input
                                    type="text"
                                    technical
                                    data-testid={`modify-action-value-${idx}`}
                                    value={action.value}
                                    onChange={(e) =>
                                      patchModifyAction(selectedModify.id, idx, {
                                        value: e.target.value,
                                      })
                                    }
                                    placeholder="1"
                                  />
                                </div>
                              </div>
                            )}

                            {action.type === "query_remove" && (
                              <div>
                                <label className="mb-1 block text-[10px] text-fg-muted">
                                  {t("rules.actionQueryNameLabel")}
                                </label>
                                <Input
                                  type="text"
                                  technical
                                  data-testid={`modify-action-name-${idx}`}
                                  value={action.name}
                                  onChange={(e) =>
                                    patchModifyAction(selectedModify.id, idx, {
                                      name: e.target.value,
                                    })
                                  }
                                  placeholder="utm_source"
                                />
                              </div>
                            )}

                            {action.type === "status_set" && (
                              <div className="max-w-[160px]">
                                <label className="mb-1 block text-[10px] text-fg-muted">
                                  {t("rules.statusCodeLabel")}
                                </label>
                                <Input
                                  type="text"
                                  inputMode="numeric"
                                  technical
                                  data-testid={`modify-action-status-${idx}`}
                                  value={
                                    statusDrafts[statusDraftKey(selectedModify.id, idx)] ??
                                    String(action.status_code)
                                  }
                                  onChange={(e) => {
                                    const raw = e.target.value.replace(/[^\d]/g, "").slice(0, 3);
                                    const key = statusDraftKey(selectedModify.id, idx);
                                    setStatusDrafts((prev) => ({ ...prev, [key]: raw }));
                                    const parsed = Number.parseInt(raw, 10);
                                    if (Number.isFinite(parsed) && parsed >= 200 && parsed <= 599) {
                                      patchModifyAction(selectedModify.id, idx, {
                                        status_code: parsed,
                                      });
                                    }
                                  }}
                                  onBlur={() => {
                                    const key = statusDraftKey(selectedModify.id, idx);
                                    const draft = statusDrafts[key];
                                    if (draft === undefined) return;
                                    const clamped = clampStatusCode(draft, action.status_code);
                                    patchModifyAction(selectedModify.id, idx, {
                                      status_code: clamped,
                                    });
                                    setStatusDrafts((prev) => {
                                      const copy = { ...prev };
                                      delete copy[key];
                                      return copy;
                                    });
                                  }}
                                />
                              </div>
                            )}

                            {action.type === "body_replace" && (
                              <div className="space-y-2">
                                <div className="grid grid-cols-2 gap-2.5">
                                  <div>
                                    <label className="mb-1 block text-[10px] text-fg-muted">
                                      {t("rules.actionMatchLabel")}
                                    </label>
                                    <Input
                                      type="text"
                                      technical
                                      data-testid={`modify-action-match-${idx}`}
                                      value={action.match}
                                      onChange={(e) =>
                                        patchModifyAction(selectedModify.id, idx, {
                                          match: e.target.value,
                                        })
                                      }
                                      placeholder='"env":"prod"'
                                    />
                                  </div>
                                  <div>
                                    <label className="mb-1 block text-[10px] text-fg-muted">
                                      {t("rules.actionReplaceLabel")}
                                    </label>
                                    <Input
                                      type="text"
                                      technical
                                      data-testid={`modify-action-replace-${idx}`}
                                      value={action.replace}
                                      onChange={(e) =>
                                        patchModifyAction(selectedModify.id, idx, {
                                          replace: e.target.value,
                                        })
                                      }
                                      placeholder='"env":"staging"'
                                    />
                                  </div>
                                </div>
                                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-fg-muted">
                                  <div className="flex items-center gap-4">
                                    <label className="flex cursor-pointer items-center gap-1.5">
                                      <input
                                        type="checkbox"
                                        checked={action.is_regex}
                                        onChange={(e) =>
                                          patchModifyAction(selectedModify.id, idx, {
                                            is_regex: e.target.checked,
                                          })
                                        }
                                        className="accent-accent"
                                      />
                                      <span>{t("rules.regexLabel")}</span>
                                    </label>
                                    <label className="flex cursor-pointer items-center gap-1.5">
                                      <input
                                        type="checkbox"
                                        checked={action.replace_all}
                                        onChange={(e) =>
                                          patchModifyAction(selectedModify.id, idx, {
                                            replace_all: e.target.checked,
                                          })
                                        }
                                        className="accent-accent"
                                      />
                                      <span>{t("rules.replaceAllLabel")}</span>
                                    </label>
                                  </div>
                                  <span className="text-[10px] text-fg-muted">
                                    {t("rules.bodyReplaceHint")}
                                  </span>
                                </div>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="flex h-full items-center justify-center text-fg-muted">
                {tab === "local"
                  ? t("rules.emptyEditorLocal")
                  : tab === "remote"
                    ? t("rules.emptyEditorRemote")
                    : t("rules.emptyEditorModify")}
              </div>
            )}
          </div>
        </TabPanel>
      </div>
    </ModalDialog>
  );
}
