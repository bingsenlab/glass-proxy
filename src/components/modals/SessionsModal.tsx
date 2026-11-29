import {
  Check,
  Download,
  FolderArchive,
  HardDrive,
  Pencil,
  Pin,
  PinOff,
  Plus,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Badge, Button, Input, ModalDialog, Switch } from "@/components/ui";
import { formatLocalizedDateTime, formatLocalizedNumber, useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { formatBytes } from "@/utils/format";

export function SessionsModal() {
  const { t, locale } = useT();
  const open = useLayoutStore((s) => s.sessionsModalOpen);
  const setOpen = useLayoutStore((s) => s.setSessionsModalOpen);

  const sessions = useAppStore((s) => s.sessions);
  const storageStats = useAppStore((s) => s.storageStats);
  const busySessions = useAppStore((s) => s.busySessions);
  const refreshSessions = useAppStore((s) => s.refreshSessions);
  const createNewSession = useAppStore((s) => s.createNewSession);
  const renameSession = useAppStore((s) => s.renameSession);
  const togglePinSession = useAppStore((s) => s.togglePinSession);
  const deleteSession = useAppStore((s) => s.deleteSession);
  const openSession = useAppStore((s) => s.openSession);
  const exportHar = useAppStore((s) => s.exportHar);
  const importHarFile = useAppStore((s) => s.importHarFile);
  const pruneStorage = useAppStore((s) => s.pruneStorage);

  const viewingSessionId = useFlowStore((s) => s.viewingSessionId);

  const [newName, setNewName] = useState("");
  const [sanitizeExport, setSanitizeExport] = useState(true);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingName, setEditingName] = useState("");
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      void refreshSessions();
    } else {
      setEditingId(null);
    }
  }, [open, refreshSessions]);

  const handleCreate = async () => {
    const ok = await createNewSession(newName.trim() || undefined);
    if (ok) {
      setNewName("");
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const ok = await importHarFile(file);
    if (ok) {
      setOpen(false);
    }
  };

  const handleSaveRename = async (sessionId: string) => {
    const trimmed = editingName.trim();
    if (!trimmed) {
      setEditingId(null);
      return;
    }
    await renameSession(sessionId, trimmed);
    setEditingId(null);
  };

  const quotaBytes = (storageStats?.max_storage_mb ?? 1024) * 1024 * 1024;
  const usedBytes = storageStats?.total_bytes ?? 0;
  const usagePct = Math.min(100, Math.round((usedBytes / Math.max(1, quotaBytes)) * 100));

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      title={t("sessions.title")}
      icon={<FolderArchive className="h-4 w-4 text-cyan" aria-hidden="true" />}
      size="lg"
    >
      <div className="space-y-4">
        {/* Top Action Bar: New Session + Import / Export HAR */}
        <div className="rounded-[10px] border border-border bg-surface-subtle p-4 space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                  void handleCreate();
                }
              }}
              placeholder={t("sessions.newSession")}
              className="flex-1 min-w-[180px]"
            />
            <Button
              variant="primary"
              size="sm"
              loading={busySessions}
              onClick={() => void handleCreate()}
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("sessions.newSession")}</span>
            </Button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".har,.json,application/json"
              onChange={(e) => void handleFileChange(e)}
              className="hidden"
            />
            <Button
              variant="secondary"
              size="sm"
              loading={busySessions}
              onClick={() => fileInputRef.current?.click()}
            >
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("sessions.importHar")}</span>
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void exportHar({ sanitize: sanitizeExport })}
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t("sessions.exportCurrentHar")}</span>
            </Button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-fg-secondary">
            <Switch
              checked={sanitizeExport}
              onChange={setSanitizeExport}
              label={t("sessions.sanitizeExport")}
            />
            <span className="text-fg-muted">{t("sessions.dropHarHint")}</span>
          </div>
        </div>

        {/* Storage Quota Bar */}
        {storageStats && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-border bg-surface-subtle p-3.5">
            <div className="flex-1 min-w-[200px] space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-1.5 font-medium text-fg">
                  <HardDrive className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
                  <span>{t("settings.storageUsage")}</span>
                </span>
                <span className="font-mono-code text-[11px] text-fg-secondary">
                  {formatBytes(storageStats.total_bytes)} / {storageStats.max_storage_mb} MiB ·{" "}
                  {storageStats.session_count}/{storageStats.max_sessions}
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-[3px] border border-border-subtle bg-field">
                <div
                  style={{ width: `${usagePct}%` }}
                  className={`h-full rounded-[2px] transition-all ${
                    usagePct > 85 ? "bg-danger" : usagePct > 65 ? "bg-warning" : "bg-accent"
                  }`}
                />
              </div>
            </div>
            <Button variant="secondary" size="xs" onClick={() => void pruneStorage()}>
              {t("settings.pruneNow")}
            </Button>
          </div>
        )}

        {/* Sessions List */}
        <div className="max-h-[380px] overflow-y-auto divide-y divide-border-subtle rounded-[10px] border border-border bg-surface">
          {sessions.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-fg-muted">—</div>
          ) : (
            sessions.map((sess) => {
              const isViewing =
                (viewingSessionId === null && sess.is_active) || viewingSessionId === sess.id;
              const isEditing = editingId === sess.id;

              return (
                <div
                  key={sess.id}
                  className={`flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 transition-colors ${
                    isViewing
                      ? "bg-surface-active shadow-[inset_2px_0_0_var(--gp-accent)]"
                      : "hover:bg-surface-hover"
                  }`}
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex items-center gap-1.5">
                      {isEditing ? (
                        <div className="flex items-center gap-1">
                          <Input
                            value={editingName}
                            onChange={(e) => setEditingName(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" && !e.nativeEvent.isComposing) {
                                void handleSaveRename(sess.id);
                              } else if (e.key === "Escape") {
                                setEditingId(null);
                              }
                            }}
                            autoFocus
                            className="h-6.5 w-48 text-xs"
                          />
                          <Button
                            variant="primary"
                            size="xs"
                            className="px-1.5"
                            aria-label={t("common.save")}
                            onClick={() => void handleSaveRename(sess.id)}
                          >
                            <Check className="h-3 w-3" aria-hidden="true" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="xs"
                            className="px-1.5"
                            aria-label={t("common.cancel")}
                            onClick={() => setEditingId(null)}
                          >
                            <X className="h-3 w-3" aria-hidden="true" />
                          </Button>
                        </div>
                      ) : (
                        <span className="truncate text-xs font-medium text-fg">{sess.name}</span>
                      )}

                      {sess.is_active && <Badge tone="success">{t("sessions.liveBadge")}</Badge>}
                      {sess.source === "har_import" && (
                        <Badge tone="violet">{t("sessions.harBadge")}</Badge>
                      )}
                      {isViewing && <Badge tone="accent">{t("sessions.viewingBadge")}</Badge>}
                      {sess.pinned && <Badge tone="warning">{t("sessions.pinnedBadge")}</Badge>}
                    </div>

                    <div className="flex items-center gap-2 font-mono-code text-[11px] text-fg-muted">
                      <span>
                        {t("sessions.flowsCount", {
                          count: formatLocalizedNumber(sess.flow_count, locale),
                        })}
                      </span>
                      <span>·</span>
                      <span>{formatBytes(sess.total_bytes)}</span>
                      <span>·</span>
                      <span>{formatLocalizedDateTime(sess.created_at_ms, locale)}</span>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1">
                    {!isViewing && (
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() => {
                          openSession(sess.is_active ? null : sess.id);
                          setOpen(false);
                        }}
                      >
                        {sess.is_active ? t("banner.backToLive") : t("sessions.open")}
                      </Button>
                    )}

                    <Button
                      variant="ghost"
                      size="xs"
                      className="px-1.5"
                      title={t("sessions.rename")}
                      aria-label={t("sessions.rename")}
                      onClick={() => {
                        setEditingId(sess.id);
                        setEditingName(sess.name);
                      }}
                    >
                      <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                    </Button>

                    {!sess.is_active && (
                      <Button
                        variant="ghost"
                        size="xs"
                        className="px-1.5"
                        title={sess.pinned ? t("sessions.unpin") : t("sessions.pin")}
                        aria-label={sess.pinned ? t("sessions.unpin") : t("sessions.pin")}
                        onClick={() => void togglePinSession(sess.id, !sess.pinned)}
                      >
                        {sess.pinned ? (
                          <PinOff className="h-3.5 w-3.5 text-warning" aria-hidden="true" />
                        ) : (
                          <Pin className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                      </Button>
                    )}

                    <Button
                      variant="ghost"
                      size="xs"
                      className="px-1.5"
                      title={t("sessions.exportCurrentHar")}
                      aria-label={t("sessions.exportCurrentHar")}
                      onClick={() =>
                        void exportHar({ sessionId: sess.id, sanitize: sanitizeExport })
                      }
                    >
                      <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    </Button>

                    {!sess.is_active && (
                      <Button
                        variant="ghost"
                        size="xs"
                        title={t("common.delete")}
                        aria-label={t("common.delete")}
                        className="px-1.5 text-danger hover:bg-danger-soft"
                        onClick={() => void deleteSession(sess.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </Button>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </ModalDialog>
  );
}
