import { AlertTriangle, Copy, Download, Package, Upload } from "lucide-react";
import { useId, useRef, useState } from "react";
import { Button, ModalDialog, Switch, TabPanel, Tabs, Textarea } from "@/components/ui";
import { type TranslationKey, useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";

type BundleTab = "export" | "import";
const BUNDLE_TAB_ORDER: readonly BundleTab[] = ["export", "import"];

const EXPORT_SECTIONS: readonly { id: string; labelKey: TranslationKey }[] = [
  { id: "ssl_rules", labelKey: "bundle.secSsl" },
  { id: "rewrite_rules", labelKey: "bundle.secRewrite" },
  { id: "breakpoints", labelKey: "bundle.secBreakpoints" },
  { id: "host_mapping", labelKey: "bundle.secHostMapping" },
  { id: "network_profile", labelKey: "bundle.secNetwork" },
];

export function RulesBundleModal() {
  const { t } = useT();
  const tabsId = useId();
  const open = useLayoutStore((s) => s.rulesBundleModalOpen);
  const setOpen = useLayoutStore((s) => s.setRulesBundleModalOpen);

  const api = useAppStore((s) => s.api);
  const showToast = useAppStore((s) => s.showToast);

  const [tab, setTab] = useState<BundleTab>("export");
  const [selected, setSelected] = useState<Record<string, boolean>>({
    ssl_rules: true,
    rewrite_rules: true,
    breakpoints: true,
    host_mapping: true,
    network_profile: true,
  });
  const [includeHooks, setIncludeHooks] = useState(false);
  const [busy, setBusy] = useState(false);

  const [importText, setImportText] = useState("");
  const [importMode, setImportMode] = useState<"merge" | "replace">("merge");
  const [allowHooks, setAllowHooks] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const toggleSection = (id: string) => {
    setSelected((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const buildExportJson = async (): Promise<string | null> => {
    if (!api) return null;
    const sections = Object.entries(selected)
      .filter(([, checked]) => checked)
      .map(([k]) => k);
    if (sections.length === 0 && !includeHooks) {
      showToast("warn", t("bundle.selectOneWarn"));
      return null;
    }
    const bundle = await api.exportRulesBundle({ sections, includeHooks });
    return JSON.stringify(bundle, null, 2);
  };

  const handleDownload = async () => {
    setBusy(true);
    try {
      const json = await buildExportJson();
      if (!json) return;
      const blob = new Blob([json], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `glassproxy-rules-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast("success", t("bundle.exportedToast"));
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyJson = async () => {
    setBusy(true);
    try {
      const json = await buildExportJson();
      if (!json) return;
      await navigator.clipboard.writeText(json);
      showToast("success", t("bundle.copiedToast"));
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleFileLoad = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const text = await file.text();
    setImportText(text);
  };

  const handleImport = async () => {
    if (!api) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(importText) as Record<string, unknown>;
    } catch {
      showToast("error", t("bundle.invalidJsonToast"));
      return;
    }
    setBusy(true);
    try {
      const res = await api.importRulesBundle({
        bundle: parsed,
        mode: importMode,
        allowHooks,
      });
      const sectionsStr = res.imported_sections.join(", ");
      const msg = res.skipped_hooks
        ? t("bundle.importedSkippedHooks", { sections: sectionsStr })
        : t("bundle.importedOk", { sections: sectionsStr });
      showToast("success", msg);
      setImportText("");
      setOpen(false);
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const bundleHasHooks = importText.includes('"decrypt_hooks"');

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      title={t("modal.rulesBundleTitle")}
      icon={<Package className="h-4 w-4 text-violet" aria-hidden="true" />}
      size="md"
    >
      <div className="space-y-4">
        <Tabs<BundleTab>
          idPrefix={tabsId}
          ariaLabel={t("modal.rulesBundleTitle")}
          activeId={tab}
          onChange={setTab}
          items={[
            {
              id: "export",
              icon: <Download className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("common.export"),
            },
            {
              id: "import",
              icon: <Upload className="h-3.5 w-3.5" aria-hidden="true" />,
              label: t("common.import"),
            },
          ]}
        />

        <div className="min-h-[290px]">
          <TabPanel activeKey={tab} order={BUNDLE_TAB_ORDER} idPrefix={tabsId}>
            {tab === "export" ? (
          <div className="space-y-3.5">
            <div className="space-y-2.5 rounded-[10px] border border-border bg-surface-subtle p-4">
              {EXPORT_SECTIONS.map((sec) => (
                <Switch
                  key={sec.id}
                  checked={Boolean(selected[sec.id])}
                  onChange={() => toggleSection(sec.id)}
                  label={t(sec.labelKey)}
                />
              ))}
              <div className="my-2.5 h-px bg-border-subtle" />
              <Switch
                checked={includeHooks}
                onChange={setIncludeHooks}
                label={t("bundle.includeHooksLabel")}
              />
            </div>

            {includeHooks && (
              <div className="flex items-start gap-2 rounded-[10px] border border-warning/25 bg-warning-soft p-3 text-[11px] text-warning">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{t("bundle.includeHooksWarn")}</span>
              </div>
            )}

            <div className="flex justify-end gap-2">
              <Button variant="secondary" size="sm" loading={busy} onClick={() => void handleCopyJson()}>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("bundle.copyJsonBtn")}</span>
              </Button>
              <Button variant="primary" size="sm" loading={busy} onClick={() => void handleDownload()}>
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("bundle.downloadBtn")}</span>
              </Button>
            </div>
          </div>
        ) : (
          <div className="space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <input
                ref={fileRef}
                type="file"
                accept=".json,application/json"
                onChange={(e) => void handleFileLoad(e)}
                className="hidden"
              />
              <Button variant="secondary" size="xs" onClick={() => fileRef.current?.click()}>
                <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("bundle.chooseFileBtn")}</span>
              </Button>

              <div className="inline-flex rounded-[10px] border border-border bg-surface-subtle p-0.5">
                <Button
                  variant={importMode === "merge" ? "primary" : "ghost"}
                  size="xs"
                  onClick={() => setImportMode("merge")}
                >
                  {t("bundle.modeMerge")}
                </Button>
                <Button
                  variant={importMode === "replace" ? "primary" : "ghost"}
                  size="xs"
                  onClick={() => setImportMode("replace")}
                >
                  {t("bundle.modeReplace")}
                </Button>
              </div>
            </div>

            <Textarea
              technical
              rows={8}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder={t("bundle.importPlaceholder")}
            />

            {bundleHasHooks && (
              <div className="space-y-2.5 rounded-[10px] border border-warning/25 bg-warning-soft p-3 text-[11px] text-warning">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{t("bundle.importHooksWarn")}</span>
                </div>
                <Switch
                  checked={allowHooks}
                  onChange={setAllowHooks}
                  label={t("bundle.trustHooksLabel")}
                />
              </div>
            )}

            <div className="flex justify-end gap-2">
              <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
                {t("common.cancel")}
              </Button>
              <Button
                variant="primary"
                size="sm"
                loading={busy}
                disabled={!importText.trim()}
                onClick={() => void handleImport()}
              >
                {t("common.import")}
              </Button>
            </div>
          </div>
        )}
          </TabPanel>
        </div>
      </div>
    </ModalDialog>
  );
}
