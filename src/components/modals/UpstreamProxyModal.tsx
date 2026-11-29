import { ArrowRightLeft, CheckCircle2, XCircle } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { Button, FormField, Input, ModalDialog, Switch } from "@/components/ui";
import { useT } from "@/i18n";
import { testUpstreamProxy } from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { UpstreamTestResult } from "@/types/ipc";

const PRESETS = [
  { label: "Surge HTTP (:6152)", url: "http://127.0.0.1:6152" },
  { label: "Clash (:7890)", url: "http://127.0.0.1:7890" },
  { label: "Clash Verge (:7897)", url: "http://127.0.0.1:7897" },
];

export function UpstreamProxyModal() {
  const { t } = useT();
  const urlId = useId();
  const userId = useId();
  const passId = useId();

  const open = useLayoutStore((s) => s.upstreamModalOpen);
  const setOpen = useLayoutStore((s) => s.setUpstreamModalOpen);

  const connection = useAppStore((s) => s.connection);
  const busyEngine = useAppStore((s) => s.busyEngine);
  const setUpstreamProxy = useAppStore((s) => s.setUpstreamProxy);

  const [enabled, setEnabled] = useState(true);
  const [urlInput, setUrlInput] = useState("http://127.0.0.1:6152");
  const [authUser, setAuthUser] = useState("");
  const [authPass, setAuthPass] = useState("");
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<UpstreamTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const wasOpenRef = useRef(false);
  const testSeqRef = useRef(0);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      testSeqRef.current += 1;
      setTesting(false);
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    const activeUpstream = connection?.upstreamProxy ?? null;
    setEnabled(true);
    setUrlInput(activeUpstream ?? "http://127.0.0.1:6152");
    setAuthUser("");
    setAuthPass("");
    setTestResult(null);
    setTestError(null);
  }, [open, connection?.upstreamProxy]);

  const currentlyActive = Boolean(connection?.upstreamProxy);

  const handleTest = async () => {
    const seq = ++testSeqRef.current;
    setTesting(true);
    setTestResult(null);
    setTestError(null);
    try {
      const res = await testUpstreamProxy(urlInput);
      if (seq !== testSeqRef.current) return;
      setTestResult(res);
    } catch (err) {
      if (seq !== testSeqRef.current) return;
      setTestError(
        err && typeof err === "object" && "message" in err
          ? String((err as { message: unknown }).message)
          : String(err),
      );
    } finally {
      if (seq === testSeqRef.current) setTesting(false);
    }
  };

  const handleSave = async () => {
    const auth =
      authUser.trim() || authPass.trim() ? `${authUser.trim()}:${authPass}` : undefined;
    const ok = await setUpstreamProxy({
      enabled,
      upstreamProxy: enabled ? urlInput : undefined,
      upstreamAuth: enabled ? auth : undefined,
    });
    if (ok) setOpen(false);
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      size="md"
      title={t("modal.upstreamTitle")}
      icon={<ArrowRightLeft className="h-4 w-4 text-cyan" aria-hidden="true" />}
      footer={
        <>
          <div>
            {currentlyActive && (
              <Button
                variant="danger"
                size="sm"
                disabled={busyEngine}
                onClick={async () => {
                  const ok = await setUpstreamProxy({ enabled: false });
                  if (ok) setOpen(false);
                }}
              >
                {t("upstream.disableBtn")}
              </Button>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={() => setOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="primary"
              size="sm"
              loading={busyEngine}
              disabled={enabled && !urlInput.trim()}
              onClick={() => void handleSave()}
            >
              {busyEngine
                ? t("upstream.applying")
                : enabled
                  ? t("upstream.saveEnable")
                  : t("upstream.saveDisabled")}
            </Button>
          </div>
        </>
      }
    >
      <div className="space-y-4 text-xs text-fg-secondary">
        <div className="rounded-[10px] border border-border bg-surface-subtle p-3.5">
          <Switch
            checked={enabled}
            onChange={setEnabled}
            label={t("upstream.switchLabel")}
            description={t("upstream.switchDesc", { port: connection?.proxyPort ?? 8888 })}
          />
        </div>

        <div className={`space-y-3 transition-opacity ${enabled ? "opacity-100" : "opacity-65"}`}>
          <div className="flex flex-wrap items-center justify-between gap-1.5">
            <label htmlFor={urlId} className="text-xs font-medium text-fg-secondary">
              {t("upstream.addressLabel")}
            </label>
            <div className="flex items-center gap-1">
              {PRESETS.map((p) => (
                <button
                  key={p.url}
                  type="button"
                  onClick={() => {
                    testSeqRef.current += 1;
                    setTesting(false);
                    setEnabled(true);
                    setUrlInput(p.url);
                    setTestResult(null);
                    setTestError(null);
                  }}
                  className={`cursor-pointer rounded-[5px] border px-2 py-0.5 text-[10px] font-mono-code transition-colors ${
                    urlInput === p.url && enabled
                      ? "border-border-strong bg-accent-soft text-fg font-medium"
                      : "border-field-border bg-field text-fg-secondary hover:bg-surface-hover hover:text-fg"
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div className="flex gap-2">
            <Input
              id={urlId}
              technical
              value={urlInput}
              onChange={(e) => {
                testSeqRef.current += 1;
                setTesting(false);
                if (!enabled) setEnabled(true);
                setUrlInput(e.target.value);
                setTestResult(null);
                setTestError(null);
              }}
              onEnterPress={() => void handleTest()}
              placeholder="http://127.0.0.1:6152"
              className="flex-1"
            />
            <Button
              variant="secondary"
              size="sm"
              loading={testing}
              disabled={!urlInput.trim()}
              onClick={() => void handleTest()}
            >
              {t("upstream.testBtn")}
            </Button>
          </div>

          {testResult && (
            <div
              className={`flex items-center gap-2 rounded-[8px] border px-3 py-2 text-[11px] ${
                testResult.reachable
                  ? "border-success/25 bg-success-soft text-success"
                  : "border-danger/25 bg-danger-soft text-danger"
              }`}
            >
              {testResult.reachable ? (
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              )}
              <span>{testResult.message}</span>
            </div>
          )}

          {testError && (
            <div className="flex items-center gap-2 rounded-[8px] border border-danger/25 bg-danger-soft px-3 py-2 text-[11px] text-danger">
              <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{testError}</span>
            </div>
          )}

          <div className="grid grid-cols-2 gap-2.5 pt-1">
            <FormField htmlFor={userId} label={t("upstream.usernameLabel")}>
              <Input
                id={userId}
                technical
                value={authUser}
                onChange={(e) => {
                  if (!enabled) setEnabled(true);
                  setAuthUser(e.target.value);
                }}
                placeholder={connection?.hasUpstreamAuth ? t("upstream.unchangedPlaceholder") : ""}
              />
            </FormField>
            <FormField htmlFor={passId} label={t("upstream.passwordLabel")}>
              <Input
                id={passId}
                type="password"
                value={authPass}
                onChange={(e) => {
                  if (!enabled) setEnabled(true);
                  setAuthPass(e.target.value);
                }}
                placeholder={connection?.hasUpstreamAuth ? "••••••••" : ""}
              />
            </FormField>
          </div>

          <p className="text-[11px] leading-relaxed text-fg-muted">
            {t("upstream.note")}
          </p>
        </div>
      </div>
    </ModalDialog>
  );
}
