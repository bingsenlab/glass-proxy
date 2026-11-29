import { Flame, Gauge, Plus, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, FormField, Input, ModalDialog, Select, Switch } from "@/components/ui";
import { type TranslationKey, useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { ChaosRule } from "@/types/ipc";

const PRESET_LIST: readonly {
  id: string;
  labelKey: TranslationKey;
  descKey?: TranslationKey;
  descLiteral?: string;
}[] = [
  { id: "normal", labelKey: "network.presetNormal", descKey: "network.presetNormalDesc" },
  { id: "fast_4g", labelKey: "network.presetFast4g", descLiteral: "40ms · 15/5 Mbps" },
  { id: "slow_3g", labelKey: "network.presetSlow3g", descLiteral: "300ms · 400/200 kbps" },
  { id: "edge_2g", labelKey: "network.presetEdge2g", descLiteral: "800ms · 120/60 kbps" },
  { id: "high_latency", labelKey: "network.presetHighLatency", descLiteral: "1500ms ± 400ms" },
  { id: "offline", labelKey: "network.presetOffline", descKey: "network.presetOfflineDesc" },
  { id: "custom", labelKey: "network.presetCustom", descKey: "network.presetCustomDesc" },
];

export function NetworkConditionModal() {
  const { t } = useT();
  const open = useLayoutStore((s) => s.networkModalOpen);
  const setOpen = useLayoutStore((s) => s.setNetworkModalOpen);

  const networkProfile = useAppStore((s) => s.networkProfile);
  const updateNetworkProfile = useAppStore((s) => s.updateNetworkProfile);

  const [throttleEnabled, setThrottleEnabled] = useState(false);
  const [preset, setPreset] = useState("normal");
  const [latencyMs, setLatencyMs] = useState("0");
  const [jitterMs, setJitterMs] = useState("0");
  const [downKbps, setDownKbps] = useState("0");
  const [upKbps, setUpKbps] = useState("0");
  const [packetLossPct, setPacketLossPct] = useState("0");
  const [offline, setOffline] = useState(false);
  const [chaosEnabled, setChaosEnabled] = useState(false);
  const [chaosRules, setChaosRules] = useState<ChaosRule[]>([]);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (open && networkProfile) {
      setThrottleEnabled(networkProfile.throttle_enabled);
      setPreset(networkProfile.preset);
      setLatencyMs(String(networkProfile.latency_ms));
      setJitterMs(String(networkProfile.jitter_ms));
      setDownKbps(String(networkProfile.down_kbps));
      setUpKbps(String(networkProfile.up_kbps));
      setPacketLossPct(String(networkProfile.packet_loss_pct));
      setOffline(networkProfile.offline);
      setChaosEnabled(networkProfile.chaos_enabled);
      setChaosRules(networkProfile.chaos_rules.map((r) => ({ ...r })));
    }
  }, [open, networkProfile]);

  const applyPresetSelection = (id: string) => {
    setPreset(id);
    if (id !== "normal") {
      setThrottleEnabled(true);
    } else {
      setThrottleEnabled(false);
    }
    const def = networkProfile?.presets?.[id];
    if (def) {
      setLatencyMs(String(def.latency_ms));
      setJitterMs(String(def.jitter_ms));
      setDownKbps(String(def.down_kbps));
      setUpKbps(String(def.up_kbps));
      setPacketLossPct(String(def.packet_loss_pct));
      setOffline(def.offline);
    }
  };

  const addChaosRule = () => {
    setChaosEnabled(true);
    setChaosRules((prev) => [
      ...prev,
      {
        id: `ch-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
        name: t("network.defaultChaosName"),
        url_pattern: "api.example.com/*",
        enabled: true,
        is_regex: false,
        methods: [],
        probability: 1.0,
        action: "status",
        delay_ms: 1500,
        status_code: 503,
        body_text: '{"error":"Injected by GlassProxy Chaos"}',
      },
    ]);
  };

  const patchChaos = (id: string, patch: Partial<ChaosRule>) => {
    setChaosRules((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      const ok = await updateNetworkProfile({
        throttle_enabled: throttleEnabled,
        preset,
        latency_ms: Math.max(0, Number(latencyMs) || 0),
        jitter_ms: Math.max(0, Number(jitterMs) || 0),
        down_kbps: Math.max(0, Number(downKbps) || 0),
        up_kbps: Math.max(0, Number(upKbps) || 0),
        packet_loss_pct: Math.max(0, Math.min(100, Number(packetLossPct) || 0)),
        offline,
        chaos_enabled: chaosEnabled,
        chaos_rules: chaosRules.filter((r) => r.url_pattern.trim()),
      });
      if (ok) setOpen(false);
    } finally {
      setSaving(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      title={t("modal.networkTitle")}
      icon={<Gauge className="h-4 w-4 text-warning" aria-hidden="true" />}
      size="lg"
      footer={
        <div className="flex w-full items-center justify-end gap-2">
          <Button variant="ghost" size="sm" onClick={() => setOpen(false)}>
            {t("common.cancel")}
          </Button>
          <Button variant="primary" size="sm" loading={saving} onClick={() => void handleSave()}>
            {t("common.apply")}
          </Button>
        </div>
      }
    >
      <div className="space-y-4">
        {/* Global Throttling Section */}
        <div className="space-y-3.5 rounded-[10px] border border-border bg-surface-subtle p-4">
          <Switch
            checked={throttleEnabled}
            onChange={setThrottleEnabled}
            label={t("network.globalThrottling")}
          />

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {PRESET_LIST.map((item) => {
              const active = preset === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => applyPresetSelection(item.id)}
                  className={`cursor-pointer rounded-[8px] border px-2.5 py-2 text-left transition-colors ${
                    active
                      ? "border-border-strong bg-accent-soft text-fg"
                      : "border-field-border bg-field text-fg-secondary hover:bg-surface-hover hover:text-fg"
                  }`}
                >
                  <div className="text-xs font-medium">{t(item.labelKey)}</div>
                  <div className="mt-0.5 font-mono-code text-[10px] text-fg-muted">
                    {item.descKey ? t(item.descKey) : item.descLiteral}
                  </div>
                </button>
              );
            })}
          </div>

          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5">
            <FormField label={t("network.latencyMs")}>
              <Input
                technical
                type="number"
                min={0}
                max={30000}
                value={latencyMs}
                onChange={(e) => {
                  setPreset("custom");
                  setLatencyMs(e.target.value);
                }}
              />
            </FormField>
            <FormField label={t("network.jitterMs")}>
              <Input
                technical
                type="number"
                min={0}
                max={10000}
                value={jitterMs}
                onChange={(e) => {
                  setPreset("custom");
                  setJitterMs(e.target.value);
                }}
              />
            </FormField>
            <FormField label={t("network.downKbps")}>
              <Input
                technical
                type="number"
                min={0}
                value={downKbps}
                onChange={(e) => {
                  setPreset("custom");
                  setDownKbps(e.target.value);
                }}
              />
            </FormField>
            <FormField label={t("network.upKbps")}>
              <Input
                technical
                type="number"
                min={0}
                value={upKbps}
                onChange={(e) => {
                  setPreset("custom");
                  setUpKbps(e.target.value);
                }}
              />
            </FormField>
            <FormField label={t("network.lossPct")}>
              <Input
                technical
                type="number"
                min={0}
                max={100}
                step="0.5"
                value={packetLossPct}
                onChange={(e) => {
                  setPreset("custom");
                  setPacketLossPct(e.target.value);
                }}
              />
            </FormField>
          </div>
        </div>

        {/* Targeted Chaos Fault Injection Section */}
        <div className="space-y-3 rounded-[10px] border border-border bg-surface-subtle p-4">
          <div className="flex items-center justify-between">
            <Switch
              checked={chaosEnabled}
              onChange={setChaosEnabled}
              label={
                <span className="inline-flex items-center gap-1.5">
                  <Flame className="h-3.5 w-3.5 text-danger" aria-hidden="true" />
                  <span>{t("network.chaosTitle")}</span>
                </span>
              }
            />
            <Button variant="secondary" size="xs" onClick={addChaosRule}>
              <Plus className="h-3 w-3" aria-hidden="true" />
              <span>{t("network.addChaosBtn")}</span>
            </Button>
          </div>

          {chaosRules.length === 0 ? (
            <p className="text-[11px] text-fg-muted">
              {t("network.chaosEmpty")}
            </p>
          ) : (
            <div className="max-h-[220px] space-y-2 overflow-y-auto">
              {chaosRules.map((rule) => (
                <div
                  key={rule.id}
                  className="grid grid-cols-[auto_1fr_110px_88px_72px_auto] items-center gap-2 rounded-[8px] border border-border bg-surface p-2.5"
                >
                  <Switch
                    checked={rule.enabled}
                    onChange={(v) => patchChaos(rule.id, { enabled: v })}
                    ariaLabel={rule.name}
                  />
                  <Input
                    technical
                    value={rule.url_pattern}
                    onChange={(e) => patchChaos(rule.id, { url_pattern: e.target.value })}
                    placeholder="api.example.com/v1/*"
                  />
                  <Select
                    value={rule.action}
                    onChange={(e) =>
                      patchChaos(rule.id, { action: e.target.value as ChaosRule["action"] })
                    }
                  >
                    <option value="status">{t("network.chaosActionStatus")}</option>
                    <option value="delay">{t("network.chaosActionDelay")}</option>
                    <option value="reset">{t("network.chaosActionReset")}</option>
                    <option value="timeout">{t("network.chaosActionTimeout")}</option>
                  </Select>
                  {rule.action === "status" ? (
                    <Input
                      technical
                      type="number"
                      min={400}
                      max={599}
                      value={rule.status_code}
                      onChange={(e) =>
                        patchChaos(rule.id, { status_code: Number(e.target.value) || 503 })
                      }
                      title={t("network.chaosStatusTitle")}
                    />
                  ) : (
                    <Input
                      technical
                      type="number"
                      min={0}
                      max={60000}
                      value={rule.delay_ms}
                      onChange={(e) =>
                        patchChaos(rule.id, { delay_ms: Number(e.target.value) || 0 })
                      }
                      title={t("network.chaosDelayTitle")}
                      disabled={rule.action === "reset"}
                    />
                  )}
                  <Input
                    technical
                    type="number"
                    min={0}
                    max={100}
                    value={Math.round(rule.probability * 100)}
                    onChange={(e) =>
                      patchChaos(rule.id, {
                        probability: Math.max(0, Math.min(100, Number(e.target.value) || 0)) / 100,
                      })
                    }
                    title={t("network.chaosProbTitle")}
                  />
                  <Button
                    variant="ghost"
                    size="xs"
                    className="px-1.5 text-danger hover:bg-danger-soft"
                    aria-label={t("common.delete")}
                    onClick={() => setChaosRules((prev) => prev.filter((r) => r.id !== rule.id))}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </ModalDialog>
  );
}
