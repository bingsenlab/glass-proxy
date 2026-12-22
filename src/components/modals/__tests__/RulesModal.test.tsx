import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TopToolbar } from "@/components/toolbar/TopToolbar";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import type { RewriteRulesConfig } from "@/types/ipc";
import { RulesModal } from "../RulesModal";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function setNativeValue(
  el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement,
  value: string,
) {
  const proto =
    el instanceof HTMLSelectElement
      ? HTMLSelectElement.prototype
      : el instanceof HTMLTextAreaElement
        ? HTMLTextAreaElement.prototype
        : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")!.set!;
  setter.call(el, value);
  el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true }));
}

const initialApp = useAppStore.getState();
const initialLayout = useLayoutStore.getState();

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
  usePreferencesStore.setState({ locale: "en" });
  useLayoutStore.setState({
    rulesModalOpen: false,
    rulesModalPrefill: null,
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  useAppStore.setState(initialApp);
  useLayoutStore.setState(initialLayout);
});

describe("RulesModal Rewrite tab & TopToolbar No Caching", () => {
  it("adds, reorders, edits, deletes actions in the Rewrite tab and saves without clobbering no_caching", async () => {
    const updateRewriteRules = vi.fn().mockResolvedValue(true);
    const seedRules: RewriteRulesConfig = {
      map_local_enabled: true,
      map_remote_enabled: true,
      modify_enabled: true,
      map_local_rules: [],
      map_remote_rules: [],
      modify_rules: [],
      no_caching: { enabled: true, scope: "all", patterns: [] },
    };
    useAppStore.setState({
      rewriteRules: seedRules,
      updateRewriteRules,
    });
    useLayoutStore.getState().openRulesModal(null);

    const el = document.createElement("div");
    document.body.appendChild(el);
    const root = createRoot(el);

    try {
      await act(async () => root.render(<RulesModal />));

      // Switch to Rewrite tab
      const rewriteTab = Array.from(el.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find(
        (b) => b.textContent?.includes("Rewrite"),
      );
      expect(rewriteTab).toBeDefined();
      await act(async () => rewriteTab!.click());

      // Add a new Rewrite rule
      const addBtn = el.querySelector<HTMLButtonElement>('[data-testid="rules-add-btn"]')!;
      await act(async () => addBtn.click());

      const patternInput = el.querySelector<HTMLInputElement>('[data-testid="modify-rule-pattern"]')!;
      await act(async () => setNativeValue(patternInput, "api.shop.com/v1/*"));

      // Action 0: request query_set -> switch scope to response should auto-fallback to header_set
      const type0 = el.querySelector<HTMLSelectElement>('[data-testid="modify-action-type-0"]')!;
      await act(async () => setNativeValue(type0, "query_set"));
      expect(type0.value).toBe("query_set");

      const scope0 = el.querySelector<HTMLSelectElement>('[data-testid="modify-action-scope-0"]')!;
      await act(async () => setNativeValue(scope0, "response"));
      expect(type0.value).toBe("header_set");

      // Switch action 0 back to request + header_set
      await act(async () => setNativeValue(scope0, "request"));
      const name0 = el.querySelector<HTMLInputElement>('[data-testid="modify-action-name-0"]')!;
      const val0 = el.querySelector<HTMLInputElement>('[data-testid="modify-action-value-0"]')!;
      await act(async () => {
        setNativeValue(name0, "X-Env");
        setNativeValue(val0, "staging");
      });

      // Add action 1: response body_replace
      const addActionBtn = el.querySelector<HTMLButtonElement>(
        '[data-testid="modify-add-action-btn"]',
      )!;
      await act(async () => addActionBtn.click());

      const scope1 = el.querySelector<HTMLSelectElement>('[data-testid="modify-action-scope-1"]')!;
      const type1 = el.querySelector<HTMLSelectElement>('[data-testid="modify-action-type-1"]')!;
      await act(async () => {
        setNativeValue(scope1, "response");
        setNativeValue(type1, "body_replace");
      });
      const match1 = el.querySelector<HTMLInputElement>('[data-testid="modify-action-match-1"]')!;
      const replace1 = el.querySelector<HTMLInputElement>(
        '[data-testid="modify-action-replace-1"]',
      )!;
      await act(async () => {
        setNativeValue(match1, "prod");
        setNativeValue(replace1, "stage");
      });

      // Reorder: move action 1 up -> becomes action 0
      const moveUpBtn = el
        .querySelector('[data-testid="modify-action-row-1"]')!
        .querySelector<HTMLButtonElement>('[aria-label="Move action up"]')!;
      await act(async () => moveUpBtn.click());

      // Save all
      const saveBtn = Array.from(el.querySelectorAll<HTMLButtonElement>("button")).find((b) =>
        b.textContent?.includes("Save"),
      )!;
      await act(async () => saveBtn.click());

      expect(updateRewriteRules).toHaveBeenCalledTimes(1);
      const saved = updateRewriteRules.mock.calls[0][0] as RewriteRulesConfig;
      expect(saved.modify_enabled).toBe(true);
      expect(saved.no_caching).toBeUndefined();
      expect(saved.modify_rules).toHaveLength(1);
      expect(saved.modify_rules![0].url_pattern).toBe("api.shop.com/v1/*");
      expect(saved.modify_rules![0].actions.map((a) => `${a.scope}:${a.type}`)).toEqual([
        "response:body_replace",
        "request:header_set",
      ]);
      expect(saved.modify_rules![0].actions[0]).toMatchObject({
        match: "prod",
        replace: "stage",
      });
      expect(saved.modify_rules![0].actions[1]).toMatchObject({
        name: "X-Env",
        value: "staging",
      });
    } finally {
      act(() => root.unmount());
      el.remove();
    }
  });

  it("prefills a new Rewrite rule when opened from flow or tree context menu", async () => {
    useAppStore.setState({
      rewriteRules: {
        map_local_enabled: true,
        map_remote_enabled: true,
        modify_enabled: true,
        map_local_rules: [],
        map_remote_rules: [],
        modify_rules: [],
        no_caching: { enabled: false, scope: "all", patterns: [] },
      },
    });
    useLayoutStore.getState().openRulesModal({
      tab: "modify",
      urlPattern: "api.example.com/v1/orders",
      name: "Rewrite api.example.com/v1/orders",
      method: "POST",
    });

    const el = document.createElement("div");
    document.body.appendChild(el);
    const root = createRoot(el);
    try {
      await act(async () => root.render(<RulesModal />));

      const editor = el.querySelector('[data-testid="modify-rule-editor"]');
      expect(editor).not.toBeNull();
      const nameInput = el.querySelector<HTMLInputElement>('[data-testid="modify-rule-name"]')!;
      const patternInput = el.querySelector<HTMLInputElement>('[data-testid="modify-rule-pattern"]')!;
      expect(nameInput.value).toBe("Rewrite api.example.com/v1/orders");
      expect(patternInput.value).toBe("api.example.com/v1/orders");
      const postBtn = Array.from(editor!.querySelectorAll<HTMLButtonElement>("button")).find(
        (b) => b.textContent === "POST",
      );
      expect(postBtn?.getAttribute("aria-pressed")).toBe("true");
    } finally {
      act(() => root.unmount());
      el.remove();
    }
  });

  it("toggles No Caching and updates pattern scope from TopToolbar Debug Tools menu with active badge", async () => {
    const updateNoCaching = vi.fn().mockImplementation(async (cfg) => {
      const cur = useAppStore.getState().rewriteRules!;
      useAppStore.setState({
        rewriteRules: {
          ...cur,
          no_caching: {
            enabled: cfg.enabled,
            scope: cfg.scope ?? cur.no_caching?.scope ?? "all",
            patterns: cfg.patterns ?? cur.no_caching?.patterns ?? [],
          },
        },
      });
      return true;
    });

    useAppStore.setState({
      rewriteRules: {
        map_local_enabled: true,
        map_remote_enabled: true,
        modify_enabled: true,
        map_local_rules: [],
        map_remote_rules: [],
        modify_rules: [],
        no_caching: { enabled: false, scope: "all", patterns: [] },
      },
      updateNoCaching,
    });

    const el = document.createElement("div");
    document.body.appendChild(el);
    const root = createRoot(el);

    try {
      await act(async () => root.render(<TopToolbar />));

      const trigger = el.querySelector<HTMLButtonElement>('[data-testid="debug-tools-trigger"]')!;
      expect(trigger).not.toBeNull();
      expect(trigger.textContent).not.toContain("1");

      // Open Debug Tools popover
      await act(async () => trigger.click());

      // Toggle No Caching ON
      const toggle = document.body.querySelector<HTMLInputElement>(
        'input[type="checkbox"][aria-label="No Caching"]',
      )!;
      expect(toggle).not.toBeNull();
      expect(toggle.checked).toBe(false);

      await act(async () => toggle.click());
      expect(updateNoCaching).toHaveBeenCalledWith({
        enabled: true,
      });
      // Toolbar badge now counts No Caching as active (+1)
      expect(trigger.textContent).toContain("1");

      // Open compact scope panel, switch to patterns, enter patterns, and apply
      const scopeBtn = document.body.querySelector<HTMLButtonElement>(
        '[data-testid="no-caching-scope-btn"]',
      )!;
      await act(async () => scopeBtn.click());

      const patternsTabBtn = document.body.querySelector<HTMLButtonElement>(
        '[data-testid="no-caching-scope-patterns"]',
      )!;
      await act(async () => patternsTabBtn.click());

      const textarea = document.body.querySelector<HTMLTextAreaElement>(
        '[data-testid="no-caching-patterns-input"]',
      )!;
      expect(textarea).not.toBeNull();
      await act(async () => setNativeValue(textarea, "api.example.com/*\n*.staging.local"));

      const applyBtn = document.body.querySelector<HTMLButtonElement>(
        '[data-testid="no-caching-apply-scope-btn"]',
      )!;
      await act(async () => applyBtn.click());

      expect(updateNoCaching).toHaveBeenLastCalledWith({
        enabled: true,
        scope: "patterns",
        patterns: ["api.example.com/*", "*.staging.local"],
      });

      // F-15: Even with an oversized (>200 lines) uncommitted pattern draft open, toggling OFF sends ONLY { enabled: false }
      const oversizedDraft = Array.from({ length: 205 }, (_, i) => `host-${i}.example.com/*`).join(
        "\n",
      );
      await act(async () => setNativeValue(textarea, oversizedDraft));
      await act(async () => toggle.click());
      expect(updateNoCaching).toHaveBeenLastCalledWith({ enabled: false });
    } finally {
      act(() => root.unmount());
      el.remove();
    }
  });

  it("supports keystroke-friendly status_set editing, bilingual a11y labels, delete/disable flows, and disables Close while saving", async () => {
    let resolveSave: ((ok: boolean) => void) | null = null;
    const updateRewriteRules = vi.fn().mockImplementation(
      () =>
        new Promise<boolean>((resolve) => {
          resolveSave = resolve;
        }),
    );

    usePreferencesStore.setState({ locale: "zh-CN" });
    useAppStore.setState({
      rewriteRules: {
        map_local_enabled: true,
        map_remote_enabled: true,
        modify_enabled: true,
        map_local_rules: [],
        map_remote_rules: [],
        modify_rules: [
          {
            id: "rw-existing-1",
            name: "Existing Rule 1",
            url_pattern: "api.example.com/v1/*",
            enabled: true,
            is_regex: false,
            methods: ["GET"],
            actions: [
              {
                scope: "response",
                type: "status_set",
                name: "",
                value: "",
                status_code: 200,
                match: "",
                replace: "",
                is_regex: false,
                replace_all: true,
              },
              {
                scope: "request",
                type: "header_set",
                name: "X-Remove-Action",
                value: "1",
                status_code: 200,
                match: "",
                replace: "",
                is_regex: false,
                replace_all: true,
              },
            ],
          },
          {
            id: "rw-existing-2",
            name: "Rule To Delete",
            url_pattern: "delete.example.com/*",
            enabled: true,
            is_regex: false,
            methods: [],
            actions: [
              {
                scope: "request",
                type: "header_remove",
                name: "X-Old",
                value: "",
                status_code: 200,
                match: "",
                replace: "",
                is_regex: false,
                replace_all: true,
              },
            ],
          },
        ],
        no_caching: { enabled: false, scope: "all", patterns: [] },
      },
      updateRewriteRules,
    });
    useLayoutStore.getState().openRulesModal(null);

    const el = document.createElement("div");
    document.body.appendChild(el);
    const root = createRoot(el);

    try {
      await act(async () => root.render(<RulesModal />));

      // Switch to Rewrite tab
      const rewriteTab = Array.from(el.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find(
        (b) => b.textContent?.includes("Rewrite"),
      )!;
      await act(async () => rewriteTab.click());

      // F-17: Verify localized Chinese aria-labels on scope & action-type selects
      const scope0 = el.querySelector<HTMLSelectElement>('[data-testid="modify-action-scope-0"]')!;
      const type0 = el.querySelector<HTMLSelectElement>('[data-testid="modify-action-type-0"]')!;
      expect(scope0.getAttribute("aria-label")).toBe("作用阶段");
      expect(type0.getAttribute("aria-label")).toBe("动作类型");

      // F-14: Type 404 keystroke-by-keystroke ("", "4", "40", "404") without premature clamping to 100
      const statusInput = el.querySelector<HTMLInputElement>(
        '[data-testid="modify-action-status-0"]',
      )!;
      expect(statusInput.value).toBe("200");
      await act(async () => setNativeValue(statusInput, ""));
      expect(statusInput.value).toBe("");
      await act(async () => setNativeValue(statusInput, "4"));
      expect(statusInput.value).toBe("4");
      await act(async () => setNativeValue(statusInput, "40"));
      expect(statusInput.value).toBe("40");
      await act(async () => setNativeValue(statusInput, "404"));
      expect(statusInput.value).toBe("404");

      // F-18: Delete action 1 ("X-Remove-Action")
      const removeActionBtn = el
        .querySelector('[data-testid="modify-action-row-1"]')!
        .querySelector<HTMLButtonElement>('[aria-label="删除动作"]')!;
      await act(async () => removeActionBtn.click());
      expect(el.querySelector('[data-testid="modify-action-row-1"]')).toBeNull();

      // F-18: Delete second pre-existing rule ("Rule To Delete") from left list
      const deleteSecondRuleBtn = el
        .querySelector('[data-testid="modify-rule-item-rw-existing-2"]')!
        .querySelector<HTMLButtonElement>('button[aria-label="删除"]')!;
      await act(async () => deleteSecondRuleBtn.click());

      // F-18: Disable remaining rule AND toggle global Rewrite switch OFF
      const ruleEnableCheckbox = el
        .querySelector('[data-testid="modify-rule-item-rw-existing-1"]')!
        .querySelector<HTMLInputElement>('input[type="checkbox"]')!;
      await act(async () => ruleEnableCheckbox.click());

      const globalModifySwitch = el.querySelector<HTMLInputElement>(
        'input[type="checkbox"][aria-label="启用 Rewrite 原地改写"]',
      )!;
      await act(async () => globalModifySwitch.click());

      // F-16: While Save is in flight, Close button is disabled and clicking it does not close the modal
      const saveBtn = Array.from(el.querySelectorAll<HTMLButtonElement>("button")).find((b) =>
        b.textContent?.includes("保存"),
      )!;
      const closeBtn = Array.from(el.querySelectorAll<HTMLButtonElement>("button")).find(
        (b) => b.textContent === "关闭",
      )!;

      await act(async () => {
        saveBtn.click();
      });
      expect(closeBtn.disabled).toBe(true);
      await act(async () => {
        closeBtn.click();
      });
      expect(useLayoutStore.getState().rulesModalOpen).toBe(true);

      await act(async () => {
        resolveSave?.(true);
      });
      expect(closeBtn.disabled).toBe(false);

      expect(updateRewriteRules).toHaveBeenCalledTimes(1);
      const saved = updateRewriteRules.mock.calls[0][0] as RewriteRulesConfig;
      expect(saved.modify_enabled).toBe(false);
      expect(saved.modify_rules).toHaveLength(1);
      expect(saved.modify_rules![0].id).toBe("rw-existing-1");
      expect(saved.modify_rules![0].enabled).toBe(false);
      expect(saved.modify_rules![0].actions).toHaveLength(1);
      expect(saved.modify_rules![0].actions[0].status_code).toBe(404);
    } finally {
      act(() => root.unmount());
      el.remove();
    }
  });

  it("ignores stale out-of-order HTTP responses for concurrent rewrite/no-caching updates and counts ephemeral rules in TopToolbar", async () => {
    // F-16: Out-of-order HTTP response from an older request must NOT overwrite newer mutation state
    const resolvers: Array<(cfg: RewriteRulesConfig) => void> = [];
    const staleConfig: RewriteRulesConfig = {
      map_local_enabled: true,
      map_remote_enabled: true,
      modify_enabled: true,
      map_local_rules: [],
      map_remote_rules: [],
      modify_rules: [],
      no_caching: { enabled: true, scope: "all", patterns: [] },
    };
    const newerConfig: RewriteRulesConfig = {
      ...staleConfig,
      no_caching: { enabled: false, scope: "patterns", patterns: ["fresh.example.com/*"] },
    };
    const fakeApi = {
      updateNoCaching: vi.fn().mockImplementation(
        () =>
          new Promise<RewriteRulesConfig>((resolve) => {
            resolvers.push(resolve);
          }),
      ),
    };

    useAppStore.setState({
      api: fakeApi as never,
      rewriteRules: {
        ...staleConfig,
        no_caching: { enabled: false, scope: "all", patterns: [] },
      },
    });

    // Launch slow PUT #1, then fast PUT #2 which resolves first with newerConfig
    const p1 = useAppStore.getState().updateNoCaching({ enabled: true });
    const p2 = useAppStore.getState().updateNoCaching({
      enabled: false,
      scope: "patterns",
      patterns: ["fresh.example.com/*"],
    });
    expect(resolvers).toHaveLength(2);

    resolvers[1](newerConfig);
    expect(await p2).toBe(true);
    expect(useAppStore.getState().rewriteRules?.no_caching).toEqual(newerConfig.no_caching);

    // Now stale PUT #1 resolves late -> MUST NOT clobber newerConfig!
    resolvers[0](staleConfig);
    expect(await p1).toBe(true);
    expect(useAppStore.getState().rewriteRules?.no_caching).toEqual({
      enabled: false,
      scope: "patterns",
      patterns: ["fresh.example.com/*"],
    });

    // F-17: TopToolbar active badge counts ephemeral Agent rules even when map_local_enabled=false
    useAppStore.setState({
      rewriteRules: {
        map_local_enabled: false,
        map_remote_enabled: false,
        modify_enabled: false,
        map_local_rules: [
          {
            id: "eph-1",
            name: "Agent Ephemeral",
            url_pattern: "api.example.com/*",
            enabled: true,
            is_regex: false,
            methods: [],
            status_code: 200,
            content_type: "application/json",
            headers: [],
            source_type: "inline",
            body_text: "{}",
            file_path: "",
            ephemeral: true,
            source: "agent",
          },
        ],
        map_remote_rules: [],
        modify_rules: [],
        no_caching: { enabled: false, scope: "all", patterns: [] },
      },
    });

    const el = document.createElement("div");
    document.body.appendChild(el);
    const root = createRoot(el);
    try {
      await act(async () => root.render(<TopToolbar />));
      const trigger = el.querySelector<HTMLButtonElement>('[data-testid="debug-tools-trigger"]')!;
      expect(trigger.textContent).toContain("1");
    } finally {
      act(() => root.unmount());
      el.remove();
    }
  });

  it("guards clearAllEphemeralRules against clobbering newer saved rules and clears stale action value on type switch", async () => {
    // R2-16: Exact interleaved sequence:
    // clearAllEphemeralRules starts -> rewrite clear finishes -> newer save arrives -> ssl clear finishes -> newer rules MUST survive!
    const sslResolvers: Array<(res: { cleared: number; ssl_rules: unknown }) => void> = [];
    const oldClearedRules: RewriteRulesConfig = {
      map_local_enabled: true,
      map_remote_enabled: true,
      modify_enabled: true,
      map_local_rules: [],
      map_remote_rules: [],
      modify_rules: [],
      no_caching: { enabled: false, scope: "all", patterns: [] },
    };
    const newerSavedRules: RewriteRulesConfig = {
      ...oldClearedRules,
      modify_rules: [
        {
          id: "rw-fresh",
          name: "Freshly Saved",
          url_pattern: "fresh.example.com/*",
          enabled: true,
          is_regex: false,
          methods: [],
          actions: [
            {
              scope: "request",
              type: "header_set",
              name: "X-Fresh",
              value: "1",
              status_code: 200,
              match: "",
              replace: "",
              is_regex: false,
              replace_all: true,
            },
          ],
        },
      ],
    };

    const fakeApi = {
      clearEphemeralRewriteRules: vi.fn().mockResolvedValue({
        cleared: 1,
        rewrite_rules: oldClearedRules,
      }),
      clearEphemeralSslRules: vi.fn().mockImplementation(
        () =>
          new Promise<{ cleared: number; ssl_rules: unknown }>((resolve) => {
            sslResolvers.push(resolve);
          }),
      ),
      updateRewriteRules: vi.fn().mockResolvedValue(newerSavedRules),
    };

    useAppStore.setState({
      api: fakeApi as never,
      rewriteRules: oldClearedRules,
    });

    const clearPromise = useAppStore.getState().clearAllEphemeralRules();
    // Flush microtask so clearEphemeralRewriteRules finishes while clearEphemeralSslRules is still pending
    await Promise.resolve();
    expect(await useAppStore.getState().updateRewriteRules(newerSavedRules)).toBe(true);
    expect(useAppStore.getState().rewriteRules?.modify_rules?.map((r) => r.id)).toEqual(["rw-fresh"]);

    // Now clearEphemeralSslRules finishes -> clearAllEphemeralRules completes but MUST NOT overwrite newerSavedRules!
    expect(sslResolvers).toHaveLength(1);
    sslResolvers[0]({ cleared: 0, ssl_rules: { mode: "allowlist", include_rules: [], exclude_rules: [] } });
    await clearPromise;
    expect(useAppStore.getState().rewriteRules?.modify_rules?.map((r) => r.id)).toEqual(["rw-fresh"]);

    // R2-05 & R2-11 UI: switching header_set -> header_remove clears stale credential value, and status_set clamps 103 -> 200
    const saveSpy = vi.fn().mockResolvedValue(true);
    useAppStore.setState({
      rewriteRules: {
        ...oldClearedRules,
        modify_rules: [
          {
            id: "rw-switch",
            name: "Switch Action",
            url_pattern: "api.example.com/*",
            enabled: true,
            is_regex: false,
            methods: [],
            actions: [
              {
                scope: "request",
                type: "header_set",
                name: "Authorization",
                value: "Bearer ShouldBeCleared",
                status_code: 200,
                match: "",
                replace: "",
                is_regex: false,
                replace_all: true,
              },
              {
                scope: "response",
                type: "status_set",
                name: "",
                value: "",
                status_code: 200,
                match: "",
                replace: "",
                is_regex: false,
                replace_all: true,
              },
            ],
          },
        ],
      },
      updateRewriteRules: saveSpy,
    });
    useLayoutStore.getState().openRulesModal(null);

    const el = document.createElement("div");
    document.body.appendChild(el);
    const root = createRoot(el);
    try {
      await act(async () => root.render(<RulesModal />));
      const rewriteTab = Array.from(el.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find(
        (b) => b.textContent?.includes("Rewrite"),
      )!;
      await act(async () => rewriteTab.click());

      const type0 = el.querySelector<HTMLSelectElement>('[data-testid="modify-action-type-0"]')!;
      await act(async () => setNativeValue(type0, "header_remove"));

      const status1 = el.querySelector<HTMLInputElement>('[data-testid="modify-action-status-1"]')!;
      await act(async () => setNativeValue(status1, "103"));

      const saveBtn = Array.from(el.querySelectorAll<HTMLButtonElement>("button")).find((b) =>
        b.textContent?.includes("Save"),
      )!;
      await act(async () => saveBtn.click());

      expect(saveSpy).toHaveBeenCalledTimes(1);
      const payload = saveSpy.mock.calls[0][0] as RewriteRulesConfig;
      expect(payload.modify_rules![0].actions[0].type).toBe("header_remove");
      expect(payload.modify_rules![0].actions[0].value).toBe("");
      expect(payload.modify_rules![0].actions[1].status_code).toBe(200);
    } finally {
      act(() => root.unmount());
      el.remove();
    }
  });
});
