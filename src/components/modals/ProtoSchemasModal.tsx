import { Binary, FileUp, Link2, Plus, Save, Trash2 } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { CodeEditorView } from "@/components/inspector/CodeEditorView";
import { ModalDialog, TabPanel, Tabs } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { ProtoMappingRule } from "@/types/ipc";

const PROTO_TAB_ORDER = ["schemas", "mappings"] as const;

const SAMPLE_PROTO = `syntax = "proto3";
package demo.v1;

message GetUserRequest {
  int64 user_id = 1;
  bool include_roles = 2;
}

message UserProfile {
  int64 id = 1;
  string email = 2;
  repeated string roles = 3;
}

service UserService {
  rpc GetUser (GetUserRequest) returns (UserProfile);
}`;

export function ProtoSchemasModal() {
  const { t } = useT();
  const tabsId = useId();
  const open = useLayoutStore((s) => s.protoModalOpen);
  const setOpen = useLayoutStore((s) => s.setProtoModalOpen);

  const protoSchemas = useAppStore((s) => s.protoSchemas);
  const addProtoSchema = useAppStore((s) => s.addProtoSchema);
  const deleteProtoSchema = useAppStore((s) => s.deleteProtoSchema);
  const updateProtoMappings = useAppStore((s) => s.updateProtoMappings);

  const [tab, setTab] = useState<"schemas" | "mappings">("schemas");
  const [name, setName] = useState("");
  const [content, setContent] = useState("");
  const [mappings, setMappings] = useState<ProtoMappingRule[]>([]);
  const [busy, setBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (wasOpenRef.current || !protoSchemas) return;
    wasOpenRef.current = true;
    setMappings(protoSchemas.mappings.map((m) => ({ ...m })));
  }, [open, protoSchemas]);

  const schemas = protoSchemas?.schemas ?? [];
  const allMessages = protoSchemas?.all_messages ?? [];

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setName(file.name);
    setContent(text);
    e.target.value = "";
  };

  const handleImport = async () => {
    if (!content.trim() || busy) return;
    setBusy(true);
    try {
      const ok = await addProtoSchema({
        name: name.trim() || "custom.proto",
        filename: name.trim() || "custom.proto",
        content,
      });
      if (ok) {
        setName("");
        setContent("");
      }
    } finally {
      setBusy(false);
    }
  };

  const addMapping = () => {
    setMappings((prev) => [
      ...prev,
      {
        id: `pm-${Date.now().toString(36)}`,
        url_pattern: "api.example.com/v1/*",
        request_message: allMessages[0] ?? "",
        response_message: allMessages[0] ?? "",
        enabled: true,
        is_regex: false,
      },
    ]);
  };

  const saveMappings = async () => {
    setBusy(true);
    try {
      await updateProtoMappings(mappings);
    } finally {
      setBusy(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      size="xl"
      title={t("modal.protoTitle")}
      icon={<Binary className="h-4 w-4 text-cyan" aria-hidden="true" />}
      headerExtra={
        <Tabs
          idPrefix={tabsId}
          ariaLabel={t("modal.protoTitle")}
          activeId={tab}
          onChange={setTab}
          items={[
            { id: "schemas", label: t("proto.tabSchemas", { count: schemas.length }) },
            {
              id: "mappings",
              label: t("proto.tabMappings", { count: mappings.length }),
              icon: <Link2 className="h-3 w-3" aria-hidden="true" />,
            },
          ]}
        />
      }
      bodyClassName="p-0 flex flex-col h-[72vh]"
    >
      <TabPanel
        activeKey={tab}
        order={PROTO_TAB_ORDER}
        idPrefix={tabsId}
        className="flex flex-1 min-h-0 flex-col overflow-hidden"
      >
        {tab === "schemas" ? (
          <div className="grid flex-1 min-h-0 grid-cols-[290px_1fr] divide-x divide-border overflow-hidden text-xs">
            {/* Loaded schemas list */}
            <div className="flex flex-col min-h-0 bg-surface-subtle">
              <div className="border-b border-border px-3.5 py-2.5 text-[11px] font-medium text-fg-muted">
                {t("proto.loadedHeader", { count: allMessages.length })}
              </div>
              <div className="flex-1 overflow-y-auto divide-y divide-border-subtle">
                {schemas.length === 0 ? (
                  <div className="p-5 text-[11px] leading-relaxed text-fg-muted">
                    {t("proto.emptySchemas")}
                  </div>
                ) : (
                  schemas.map((s) => (
                    <div key={s.id} className="space-y-1.5 p-3.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="truncate font-medium text-fg">{s.name}</div>
                          {s.package && (
                            <div className="font-mono-code text-[10px] text-cyan">
                              package {s.package}
                            </div>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => void deleteProtoSchema(s.id)}
                          className="rounded-[6px] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                          title={t("proto.deleteSchemaTitle")}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {s.messages.slice(0, 8).map((m) => (
                          <span
                            key={m}
                            className="rounded-[5px] border border-border-subtle bg-field px-1.5 py-0.5 font-mono-code text-[10px] text-fg-secondary"
                          >
                            {m}
                          </span>
                        ))}
                        {s.messages.length > 8 && (
                          <span className="text-[10px] text-fg-muted">
                            {t("proto.moreMessages", { count: s.messages.length - 8 })}
                          </span>
                        )}
                      </div>
                      {s.rpcs.length > 0 && (
                        <div className="text-[10px] text-success">
                          {t("proto.autoMapsRpcs", { count: s.rpcs.length })}
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Import form */}
            <div className="flex flex-col min-h-0 gap-3.5 p-5">
              <div className="flex items-center justify-between gap-2">
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t("proto.namePlaceholder")}
                  className="h-8 flex-1 rounded-[6px] border border-field-border bg-field px-2.5 font-mono-code text-xs text-fg focus:border-accent focus:outline-none"
                />
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".proto,.txt"
                  onChange={(e) => void handleFileUpload(e)}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="flex h-8 cursor-pointer items-center gap-1.5 rounded-[6px] border border-field-border bg-field px-3 font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover"
                >
                  <FileUp className="h-3.5 w-3.5 text-cyan" />
                  <span>{t("proto.loadFileBtn")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setName("demo.proto");
                    setContent(SAMPLE_PROTO);
                  }}
                  className="h-8 cursor-pointer rounded-[6px] border border-field-border bg-field px-2.5 text-[11px] font-medium text-fg-secondary hover:bg-surface-hover hover:text-fg"
                >
                  {t("proto.insertSampleBtn")}
                </button>
              </div>

              <div className="flex flex-1 min-h-0 flex-col overflow-hidden rounded-[10px] border border-border bg-surface-subtle">
                <div className="border-b border-border-subtle px-3 py-1.5 text-[11px] font-medium text-fg-muted">
                  {t("proto.editorHeader")}
                </div>
                <div className="flex-1 min-h-0 overflow-hidden bg-canvas">
                  <CodeEditorView
                    value={content}
                    language="plain"
                    readOnly={false}
                    onChange={setContent}
                  />
                </div>
              </div>

              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  disabled={busy || !content.trim()}
                  onClick={() => void handleImport()}
                  className="flex h-8 cursor-pointer items-center gap-1.5 rounded-[6px] bg-accent px-4 font-medium text-accent-fg hover:bg-accent-hover disabled:border disabled:border-border disabled:bg-surface-hover disabled:text-fg-muted"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>{busy ? t("proto.parsing") : t("proto.importBtn")}</span>
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex flex-1 flex-col min-h-0 p-5 text-xs gap-3.5">
            <div className="flex items-center justify-between gap-3">
              <p className="text-[11px] text-fg-muted">
                {t("proto.mappingsDesc")}
              </p>
              <button
                type="button"
                onClick={addMapping}
                className="flex shrink-0 cursor-pointer items-center gap-1 rounded-[6px] border border-field-border bg-field px-2.5 py-1 font-medium text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("proto.addMappingBtn")}</span>
              </button>
            </div>

            <div className="flex-1 overflow-y-auto rounded-[10px] border border-border bg-surface-subtle divide-y divide-border-subtle">
              {mappings.length === 0 ? (
                <div className="p-6 text-center text-fg-muted">{t("proto.emptyMappings")}</div>
              ) : (
                mappings.map((m, idx) => (
                  <div key={m.id} className="grid grid-cols-[24px_1.3fr_1fr_1fr_32px] items-center gap-2 p-3">
                    <input
                      type="checkbox"
                      checked={m.enabled}
                      onChange={(e) =>
                        setMappings((prev) =>
                          prev.map((x, i) => (i === idx ? { ...x, enabled: e.target.checked } : x)),
                        )
                      }
                      className="accent-accent"
                    />
                    <input
                      type="text"
                      value={m.url_pattern}
                      onChange={(e) =>
                        setMappings((prev) =>
                          prev.map((x, i) => (i === idx ? { ...x, url_pattern: e.target.value } : x)),
                        )
                      }
                      placeholder="api.example.com/pb/*"
                      className="h-7 rounded-[6px] border border-field-border bg-field px-2 font-mono-code text-[11px] text-fg focus:border-accent focus:outline-none"
                    />
                    <select
                      value={m.request_message}
                      onChange={(e) =>
                        setMappings((prev) =>
                          prev.map((x, i) =>
                            i === idx ? { ...x, request_message: e.target.value } : x,
                          ),
                        )
                      }
                      className="h-7 rounded-[6px] border border-field-border bg-field px-2 font-mono-code text-[11px] text-fg focus:border-accent focus:outline-none"
                    >
                      <option value="">{t("proto.reqAutoBlind")}</option>
                      {allMessages.map((msg) => (
                        <option key={msg} value={msg}>
                          {t("proto.reqOption", { msg })}
                        </option>
                      ))}
                    </select>
                    <select
                      value={m.response_message}
                      onChange={(e) =>
                        setMappings((prev) =>
                          prev.map((x, i) =>
                            i === idx ? { ...x, response_message: e.target.value } : x,
                          ),
                        )
                      }
                      className="h-7 rounded-[6px] border border-field-border bg-field px-2 font-mono-code text-[11px] text-fg focus:border-accent focus:outline-none"
                    >
                      <option value="">{t("proto.resAutoBlind")}</option>
                      {allMessages.map((msg) => (
                        <option key={msg} value={msg}>
                          {t("proto.resOption", { msg })}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => setMappings((prev) => prev.filter((_, i) => i !== idx))}
                      className="rounded-[6px] p-1 text-fg-muted hover:bg-danger-soft hover:text-danger"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                disabled={busy}
                onClick={() => void saveMappings()}
                className="flex h-8 cursor-pointer items-center gap-1.5 rounded-[6px] bg-accent px-3.5 font-medium text-accent-fg hover:bg-accent-hover disabled:border disabled:border-border disabled:bg-surface-hover disabled:text-fg-muted"
              >
                <Save className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("proto.saveMappingsBtn")}</span>
              </button>
            </div>
          </div>
        )}
      </TabPanel>
    </ModalDialog>
  );
}
