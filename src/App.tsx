import { AlertTriangle, Loader2, RefreshCw } from "lucide-react";
import { useEffect } from "react";
import { AppShell } from "@/components/layout/AppShell";
import { Button } from "@/components/ui";
import { useSearchQuerySync } from "@/hooks/useSearchQuery";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { isAnyModalOpenState, useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import { useUpdaterStore } from "@/store/useUpdaterStore";

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return Boolean(target.closest(".cm-editor, [contenteditable='true']"));
}

export default function App() {
  const { t } = useT();
  const booting = useAppStore((s) => s.booting);
  const bootError = useAppStore((s) => s.bootError);
  const bootstrap = useAppStore((s) => s.bootstrap);
  const clearSession = useAppStore((s) => s.clearSession);
  const toggleRecording = useAppStore((s) => s.toggleRecording);
  const toggleProxy = useAppStore((s) => s.toggleProxy);
  const setSettingsModalOpen = useLayoutStore((s) => s.setSettingsModalOpen);
  const initPreferences = usePreferencesStore((s) => s.initPreferences);
  const autoCheckUpdates = usePreferencesStore((s) => s.autoCheckUpdates);
  const initUpdater = useUpdaterStore((s) => s.initUpdater);
  const checkForUpdates = useUpdaterStore((s) => s.checkForUpdates);

  useEffect(() => {
    initPreferences();
    void initUpdater();
    void bootstrap();
  }, [initPreferences, initUpdater, bootstrap]);

  // Delayed silent update check after capture engine finishes booting
  useEffect(() => {
    if (booting || bootError || !autoCheckUpdates) return;
    const timer = window.setTimeout(() => {
      void checkForUpdates({ silent: true });
    }, 4000);
    return () => window.clearTimeout(timer);
  }, [booting, bootError, autoCheckUpdates, checkForUpdates]);

  // Global keyboard shortcuts (disabled while typing, composing IME, or inside modals)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing) return;
      const mod = e.metaKey || e.ctrlKey;
      const key = e.key.toLowerCase();
      const editable = isEditableElement(e.target) || isEditableElement(document.activeElement);
      const modalOpen = isAnyModalOpenState(useLayoutStore.getState());

      if (mod && !e.altKey && !e.shiftKey && key === ",") {
        e.preventDefault();
        setSettingsModalOpen(true);
        return;
      }

      if (modalOpen) return;

      if ((mod && !e.altKey && !e.shiftKey && key === "f") || (!mod && !e.altKey && !editable && e.key === "/")) {
        e.preventDefault();
        const searchEl = document.getElementById("gp-search-input") as HTMLInputElement | null;
        searchEl?.focus();
        searchEl?.select();
        return;
      }

      if (editable) return;

      if (mod && !e.altKey && !e.shiftKey && key === "k") {
        e.preventDefault();
        void clearSession();
      } else if (mod && !e.altKey && !e.shiftKey && key === "e") {
        e.preventDefault();
        void toggleRecording();
      } else if (mod && !e.altKey && e.shiftKey && key === "p") {
        e.preventDefault();
        void toggleProxy();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [clearSession, toggleRecording, toggleProxy, setSettingsModalOpen]);

  useSearchQuerySync();

  if (booting) {
    return (
      <div
        data-tauri-drag-region
        className="gp-grid-paper flex h-screen w-screen flex-col items-center justify-center p-6 text-fg select-none"
      >
        <div className="gp-glass-panel flex flex-col items-center gap-3 rounded-[14px] px-7 py-6 text-center">
          <Loader2 className="h-5 w-5 animate-spin text-fg-secondary" aria-hidden="true" />
          <div className="space-y-1">
            <div className="text-[13px] font-medium tracking-[-0.005em] text-fg">
              {t("app.startingTitle")}
            </div>
            <div className="text-[12px] text-fg-muted">{t("app.startingSubtitle")}</div>
          </div>
        </div>
      </div>
    );
  }

  if (bootError) {
    return (
      <div
        data-tauri-drag-region
        className="gp-grid-paper flex h-screen w-screen flex-col items-center justify-center p-6 text-fg"
      >
        <div className="gp-glass-panel flex max-w-lg flex-col items-center gap-3.5 rounded-[14px] p-6 text-center">
          <div className="flex h-9 w-9 items-center justify-center rounded-[10px] border border-danger/25 bg-danger-soft text-danger">
            <AlertTriangle className="h-4.5 w-4.5" aria-hidden="true" />
          </div>
          <h1 className="text-[14px] font-medium tracking-[-0.005em] text-danger">
            {t("app.bootFailedTitle")}
          </h1>
          <p className="font-mono-code text-[11px] leading-relaxed text-fg-secondary break-words">
            {bootError}
          </p>
          <Button variant="primary" size="md" onClick={() => void bootstrap()} className="mt-1">
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("app.retryStartup")}</span>
          </Button>
        </div>
      </div>
    );
  }

  return <AppShell />;
}
