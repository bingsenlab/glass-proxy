import { AlertTriangle, FileUp, Network, Plus, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, Input, ModalDialog, Switch, Textarea } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { HostMappingRule } from "@/types/ipc";

export function HostMappingModal() {
  const { t } = useT();
  const open = useLayoutStore((s) => s.hostMappingModalOpen);
  const setOpen = useLayoutStore((s) => s.setHostMappingModalOpen);

  const hostMapping = useAppStore((s) => s.hostMapping);
  const connection = useAppStore((s) => s.connection);
  const updateHostMapping = useAppStore((s) => s.updateHostMapping);
  const importHostsText = useAppStore((s) => s.importHostsText);

  const [enabled, setEnabled] = useState(true);
  const [rules, setRules] = useState<HostMappingRule[]>([]);
  const [showImport, setShowImport] = useState(false);
  const [hostsText, setHostsText] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (open && hostMapping) {
      setEnabled(hostMapping.enabled);
      setRules(hostMapping.rules.map((r) => ({ ...r })));
    }
  }, [open, hostMapping]);

  const handleAddRule = () => {
    setRules((prev) => [
      ...prev,
      {
        id: `hm-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        name: "",
        source_host: "",
        source_port: null,
        target_host: "127.0.0.1",
        target_port: null,
        enabled: true,
      },
    ]);
  };

  const patchRule = (id: string, patch: Partial<HostMappingRule>) => {
    setRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      const cleaned = rules
        .filter((r) => r.source_host.trim() && r.target_host.trim())
        .map((r) => ({
          ...r,
          name: r.name.trim() || `${r.source_host.trim()} -> ${r.target_host.trim()}`,
          source_host: r.source_host.trim(),
          target_host: r.target_host.trim(),
        }));
      const ok = await updateHostMapping({ enabled, rules: cleaned });
      if (ok) setOpen(false);
    } finally {
      setSaving(false);
    }
  };

  const handleImport = async () => {
    if (!hostsText.trim()) return;
    const count = await importHostsText(hostsText, false);
    if (count > 0) {
      setHostsText("");
      setShowImport(false);
    }
  };

  const upstreamActive = Boolean(connection?.upstreamProxy);

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      title={t("modal.hostMappingTitle")}
      icon={<Network className="h-4 w-4 text-cyan" aria-hidden="true" />}
      size="lg"
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <Button variant="secondary" size="sm" onClick={() => setShowImport((v) => !v)}>
            <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("hostMap.importHostsBtn")}</span>
          </Button>
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button variant="primary" size="sm" loading={saving} onClick={() => void handleSave()}>
              {t("common.save")}
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-3.5">
        {upstreamActive && (
          <div className="flex items-start gap-2 rounded-[10px] border border-warning/25 bg-warning-soft p-3 text-[11px] text-warning">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>
              {t("hostMap.upstreamWarning", { upstream: connection?.upstreamProxy ?? "" })}
            </span>
          </div>
        )}

        <div className="flex items-center justify-between rounded-[10px] border border-border bg-surface-subtle px-3.5 py-2.5">
          <Switch
            checked={enabled}
            onChange={setEnabled}
            label={t("hostMap.enableLabel")}
          />
          <Button variant="secondary" size="xs" onClick={handleAddRule}>
            <Plus className="h-3 w-3" aria-hidden="true" />
            <span>{t("common.add")}</span>
          </Button>
        </div>

        {showImport && (
          <div className="space-y-2.5 rounded-[10px] border border-border-strong bg-surface-subtle p-3.5">
            <p className="text-[11px] font-medium text-fg">
              {t("hostMap.pasteHint")}
            </p>
            <Textarea
              technical
              rows={4}
              value={hostsText}
              onChange={(e) => setHostsText(e.target.value)}
              placeholder={"127.0.0.1 api.example.com\n10.0.0.15 staging.example.com"}
            />
            <div className="flex justify-end gap-2">
              <Button variant="ghost" size="xs" onClick={() => setShowImport(false)}>
                {t("common.cancel")}
              </Button>
              <Button variant="primary" size="xs" onClick={() => void handleImport()}>
                {t("hostMap.mergeBtn")}
              </Button>
            </div>
          </div>
        )}

        <div className="max-h-[340px] space-y-2 overflow-y-auto">
          {rules.length === 0 ? (
            <div className="rounded-[10px] border border-dashed border-border p-6 text-center text-xs text-fg-muted">
              {t("hostMap.emptyList")}
            </div>
          ) : (
            rules.map((rule) => (
              <div
                key={rule.id}
                className="grid grid-cols-[auto_1fr_72px_1fr_72px_auto] items-center gap-2 rounded-[10px] border border-border bg-surface-subtle/60 p-2.5"
              >
                <Switch
                  checked={rule.enabled}
                  onChange={(v) => patchRule(rule.id, { enabled: v })}
                  ariaLabel={rule.source_host || t("hostMap.enableRuleAria")}
                />
                <Input
                  technical
                  value={rule.source_host}
                  onChange={(e) => patchRule(rule.id, { source_host: e.target.value })}
                  placeholder={t("hostMap.sourceHostPlaceholder")}
                />
                <Input
                  technical
                  type="number"
                  min={1}
                  max={65535}
                  value={rule.source_port ?? ""}
                  onChange={(e) =>
                    patchRule(rule.id, {
                      source_port: e.target.value ? Number(e.target.value) : null,
                    })
                  }
                  placeholder={t("hostMap.portPlaceholder")}
                />
                <Input
                  technical
                  value={rule.target_host}
                  onChange={(e) => patchRule(rule.id, { target_host: e.target.value })}
                  placeholder="127.0.0.1"
                />
                <Input
                  technical
                  type="number"
                  min={1}
                  max={65535}
                  value={rule.target_port ?? ""}
                  onChange={(e) =>
                    patchRule(rule.id, {
                      target_port: e.target.value ? Number(e.target.value) : null,
                    })
                  }
                  placeholder={t("hostMap.portPlaceholder")}
                />
                <Button
                  variant="ghost"
                  size="xs"
                  className="px-1.5 text-danger hover:bg-danger-soft"
                  aria-label={t("common.delete")}
                  onClick={() => setRules((prev) => prev.filter((r) => r.id !== rule.id))}
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </div>
            ))
          )}
        </div>
      </div>
    </ModalDialog>
  );
}
