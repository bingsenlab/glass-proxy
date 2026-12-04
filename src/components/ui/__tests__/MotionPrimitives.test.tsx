import { act, StrictMode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Collapsible, TabPanel, Tabs, type TabOption } from "../MotionPrimitives";
import { PopoverPanel } from "../PopoverPanel";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const SAMPLE_ITEMS: readonly TabOption<"a" | "b" | "c">[] = [
  { id: "a", label: "General" },
  { id: "b", label: "Appearance", badge: 3 },
  { id: "c", label: "Shortcuts", badge: 0, tone: "violet" },
];

describe("MotionPrimitives", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => {
      root.unmount();
    });
    container.remove();
    vi.restoreAllMocks();
  });

  describe("Tabs", () => {
    it("renders ARIA tablist semantics, roving tabIndex, tabpanel linkage, and handles click", () => {
      const onChange = vi.fn();

      act(() => {
        root.render(
          <>
            <Tabs
              idPrefix="settings"
              items={SAMPLE_ITEMS}
              activeId="a"
              onChange={onChange}
              ariaLabel="Settings tabs"
            />
            <TabPanel idPrefix="settings" activeKey="a">
              <span>General Panel</span>
            </TabPanel>
          </>,
        );
      });

      const tablist = container.querySelector('[role="tablist"]');
      expect(tablist?.getAttribute("aria-label")).toBe("Settings tabs");

      const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
      expect(tabs).toHaveLength(3);
      expect(tabs[0].id).toBe("settings-tab-a");
      expect(tabs[0].getAttribute("aria-controls")).toBe("settings-panel-a");
      expect(tabs[0].getAttribute("aria-selected")).toBe("true");
      expect(tabs[0].tabIndex).toBe(0);
      expect(tabs[1].getAttribute("aria-selected")).toBe("false");
      expect(tabs[1].tabIndex).toBe(-1);

      const panel = container.querySelector('[role="tabpanel"]');
      expect(panel?.id).toBe("settings-panel-a");
      expect(panel?.getAttribute("aria-labelledby")).toBe("settings-tab-a");

      // Numeric badge > 0 renders; badge === 0 is hidden
      expect(tabs[1].textContent).toContain("3");
      expect(tabs[2].textContent).not.toContain("0");

      act(() => {
        tabs[2].click();
      });
      expect(onChange).toHaveBeenCalledWith("c");
    });

    it("supports asRadioGroup mode for segmented controls without a tabpanel", () => {
      const onChange = vi.fn();

      act(() => {
        root.render(
          <Tabs
            asRadioGroup
            ariaLabel="Background mode"
            items={SAMPLE_ITEMS}
            activeId="b"
            onChange={onChange}
          />,
        );
      });

      expect(container.querySelector('[role="radiogroup"]')).not.toBeNull();
      const radios = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="radio"]'));
      expect(radios).toHaveLength(3);
      expect(radios[1].getAttribute("aria-checked")).toBe("true");
      expect(radios[1].hasAttribute("aria-controls")).toBe(false);
    });

    it("supports ArrowRight, ArrowLeft wrap-around, Home, and End keyboard navigation", () => {
      const onChange = vi.fn();

      const renderTabs = (activeId: "a" | "b" | "c") => {
        act(() => {
          root.render(<Tabs items={SAMPLE_ITEMS} activeId={activeId} onChange={onChange} />);
        });
      };

      renderTabs("a");
      const tablist = container.querySelector<HTMLDivElement>('[role="tablist"]')!;
      const tabs = () => Array.from(container.querySelectorAll<HTMLButtonElement>('[role="tab"]'));

      act(() => {
        tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
      });
      expect(onChange).toHaveBeenLastCalledWith("b");
      expect(document.activeElement).toBe(tabs()[1]);

      renderTabs("a");
      act(() => {
        tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
      });
      expect(onChange).toHaveBeenLastCalledWith("c");
      expect(document.activeElement).toBe(tabs()[2]);

      renderTabs("b");
      act(() => {
        tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "End", bubbles: true }));
      });
      expect(onChange).toHaveBeenLastCalledWith("c");

      renderTabs("c");
      act(() => {
        tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
      });
      expect(onChange).toHaveBeenLastCalledWith("a");
    });

    it("recovers keyboard navigation when activeId is missing from rendered items", () => {
      const onChange = vi.fn();

      act(() => {
        root.render(
          <Tabs<"missing" | "a" | "b" | "c">
            items={SAMPLE_ITEMS}
            activeId="missing"
            onChange={onChange}
          />,
        );
      });

      const tablist = container.querySelector<HTMLDivElement>('[role="tablist"]')!;
      const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
      expect(tabs[0].tabIndex).toBe(0);

      act(() => {
        tabs[0].focus();
        tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
      });
      expect(onChange).toHaveBeenLastCalledWith("b");
      expect(document.activeElement).toBe(tabs[1]);

      act(() => {
        tabs[0].focus();
        tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
      });
      expect(onChange).toHaveBeenLastCalledWith("a");
    });

    it("enables sliding indicator animations even under React.StrictMode and skips ResizeObserver churn on unchanged items", () => {
      const rafCallbacks = new Map<number, FrameRequestCallback>();
      let nextRafId = 1;
      vi.spyOn(window, "requestAnimationFrame").mockImplementation((cb) => {
        const id = nextRafId++;
        rafCallbacks.set(id, cb);
        return id;
      });
      vi.spyOn(window, "cancelAnimationFrame").mockImplementation((id) => {
        rafCallbacks.delete(id);
      });

      let roInstances = 0;
      let roCallback: (() => void) | null = null;
      const OriginalRO = globalThis.ResizeObserver;
      class MockResizeObserver {
        constructor(cb: ResizeObserverCallback) {
          roInstances++;
          roCallback = () => cb([], this as unknown as ResizeObserver);
        }
        observe() {}
        unobserve() {}
        disconnect() {}
      }
      globalThis.ResizeObserver = MockResizeObserver as unknown as typeof ResizeObserver;

      const flushRafs = () => {
        act(() => {
          while (rafCallbacks.size > 0) {
            const entries = Array.from(rafCallbacks.entries());
            rafCallbacks.clear();
            for (const [, cb] of entries) {
              cb(16);
            }
          }
        });
      };

      try {
        act(() => {
          root.render(
            <StrictMode>
              <Tabs
                variant="underline"
                items={[
                  { id: "a", label: "General" },
                  { id: "b", label: "Appearance" },
                  { id: "c", label: "Shortcuts", tone: "violet" },
                ]}
                activeId="a"
                onChange={() => {}}
              />
            </StrictMode>,
          );
        });

        const tabs = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
        const mockGeom = (el: HTMLElement, left: number, width: number) => {
          Object.defineProperty(el, "offsetLeft", { configurable: true, value: left });
          Object.defineProperty(el, "offsetTop", { configurable: true, value: 8 });
          Object.defineProperty(el, "offsetWidth", { configurable: true, value: width });
          Object.defineProperty(el, "offsetHeight", { configurable: true, value: 34 });
        };
        mockGeom(tabs[0], 20, 80);
        mockGeom(tabs[1], 104, 110);
        mockGeom(tabs[2], 218, 96);

        act(() => {
          roCallback?.();
        });

        const indicator = container.querySelector<HTMLSpanElement>(".gp-tab-indicator");
        expect(indicator).not.toBeNull();
        expect(indicator?.getAttribute("data-animated")).toBe("false");
        expect(indicator?.style.transform).toMatch(/^translate3d\(20px,\s*40px,\s*0(?:px)?\)$/);
        expect(indicator?.style.width).toBe("80px");
        expect(indicator?.style.height).toBe("2px");

        flushRafs();
        expect(indicator?.getAttribute("data-animated")).toBe("true");

        // Re-render with a fresh items array holding identical labels/ids: ResizeObserver must NOT be recreated
        const roCountBefore = roInstances;
        act(() => {
          root.render(
            <StrictMode>
              <Tabs
                variant="underline"
                items={[
                  { id: "a", label: "General" },
                  { id: "b", label: "Appearance" },
                  { id: "c", label: "Shortcuts", tone: "violet" },
                ]}
                activeId="a"
                onChange={() => {}}
              />
            </StrictMode>,
          );
        });
        expect(roInstances).toBe(roCountBefore);

        // Switch active tab and verify indicator slides to new rect
        act(() => {
          root.render(
            <StrictMode>
              <Tabs
                variant="underline"
                items={[
                  { id: "a", label: "General" },
                  { id: "b", label: "Appearance" },
                  { id: "c", label: "Shortcuts", tone: "violet" },
                ]}
                activeId="c"
                onChange={() => {}}
              />
            </StrictMode>,
          );
        });

        const updatedIndicator = container.querySelector<HTMLSpanElement>(".gp-tab-indicator");
        expect(updatedIndicator?.getAttribute("data-animated")).toBe("true");
        expect(updatedIndicator?.style.transform).toMatch(/^translate3d\(218px,\s*40px,\s*0(?:px)?\)$/);
        expect(updatedIndicator?.style.width).toBe("96px");
        expect(updatedIndicator?.className).toContain("bg-violet");
      } finally {
        globalThis.ResizeObserver = OriginalRO;
      }
    });
  });

  describe("Collapsible", () => {
    it("toggles data-open, aria-hidden, inert, and blurs focused descendants on collapse", () => {
      act(() => {
        root.render(
          <Collapsible open={true}>
            <button type="button">Focusable Action</button>
          </Collapsible>,
        );
      });

      const wrapper = container.querySelector<HTMLDivElement>(".gp-collapsible")!;
      const inner = container.querySelector<HTMLDivElement>(".gp-collapsible-inner")!;
      const btn = container.querySelector<HTMLButtonElement>("button")!;
      btn.focus();
      expect(document.activeElement).toBe(btn);
      expect(wrapper.getAttribute("data-open")).toBe("true");
      expect(wrapper.getAttribute("aria-hidden")).toBe("false");

      act(() => {
        root.render(
          <Collapsible open={false}>
            <button type="button">Focusable Action</button>
          </Collapsible>,
        );
      });

      expect(wrapper.getAttribute("data-open")).toBe("false");
      expect(wrapper.getAttribute("aria-hidden")).toBe("true");
      expect(inner.hasAttribute("inert") || inner.inert).toBe(true);
      expect(document.activeElement).not.toBe(btn);
    });

    it("defers mounting children until first expanded when lazy=true", () => {
      const mountSpy = vi.fn();
      function HeavyChild() {
        mountSpy();
        return <div data-heavy="true">Editor</div>;
      }

      act(() => {
        root.render(
          <Collapsible open={false} lazy>
            <HeavyChild />
          </Collapsible>,
        );
      });

      expect(mountSpy).not.toHaveBeenCalled();
      expect(container.querySelector('[data-heavy="true"]')).toBeNull();

      act(() => {
        root.render(
          <Collapsible open={true} lazy>
            <HeavyChild />
          </Collapsible>,
        );
      });

      expect(mountSpy).toHaveBeenCalledTimes(1);
      expect(container.querySelector('[data-heavy="true"]')).not.toBeNull();

      // Stays mounted for smooth subsequent collapse animation
      act(() => {
        root.render(
          <Collapsible open={false} lazy>
            <HeavyChild />
          </Collapsible>,
        );
      });
      expect(container.querySelector('[data-heavy="true"]')).not.toBeNull();
    });
  });

  describe("TabPanel", () => {
    const order = ["general", "appearance", "capture", "shortcuts"] as const;

    it("skips entrance animation on initial mount and picks directional class on switches", () => {
      act(() => {
        root.render(
          <TabPanel activeKey="general" order={order}>
            <span>General Body</span>
          </TabPanel>,
        );
      });

      const firstPanel = container.firstElementChild as HTMLDivElement;
      expect(firstPanel.className).not.toContain("gp-tab-panel-");

      // Unrelated re-render keeps the exact same DOM node
      act(() => {
        root.render(
          <TabPanel activeKey="general" order={order}>
            <span>General Updated</span>
          </TabPanel>,
        );
      });
      expect(container.firstElementChild).toBe(firstPanel);

      // Moving right -> forward
      act(() => {
        root.render(
          <TabPanel activeKey="capture" order={order}>
            <span>Capture Body</span>
          </TabPanel>,
        );
      });
      expect(container.firstElementChild?.className).toContain("gp-tab-panel-forward");

      // Moving left -> backward
      act(() => {
        root.render(
          <TabPanel activeKey="appearance" order={order}>
            <span>Appearance Body</span>
          </TabPanel>,
        );
      });
      expect(container.firstElementChild?.className).toContain("gp-tab-panel-backward");
    });

    it("falls back to fade transition when order is omitted", () => {
      act(() => {
        root.render(
          <TabPanel activeKey="one">
            <span>One</span>
          </TabPanel>,
        );
      });
      expect(container.firstElementChild?.className).not.toContain("gp-tab-panel-");

      act(() => {
        root.render(
          <TabPanel activeKey="two">
            <span>Two</span>
          </TabPanel>,
        );
      });
      expect(container.firstElementChild?.className).toContain("gp-tab-panel-fade");
    });
  });

  describe("PopoverPanel fallback (non-Popover WebView)", () => {
    it("automatically toggles open via triggerRef click (without custom onClick) and dismisses on outside click and Escape when native Popover API is absent", () => {
      act(() => {
        root.render(
          <div>
            <PopoverPanel
              id="adb-fallback-pop"
              renderTrigger={({ popoverId, open, triggerRef }) => (
                <button
                  ref={triggerRef}
                  type="button"
                  popoverTarget={popoverId}
                  aria-expanded={open}
                >
                  ADB Devices
                </button>
              )}
            >
              {({ close }) => (
                <div>
                  <span>USB Actions</span>
                  <button type="button" data-testid="first-panel-btn">
                    Refresh
                  </button>
                  <button type="button" data-testid="last-panel-btn" onClick={close}>
                    Close
                  </button>
                </div>
              )}
            </PopoverPanel>
            <button type="button" tabIndex={-1} data-testid="roving-toolbar-btn">
              Roving Hidden Tab Stop
            </button>
            <button type="button" data-testid="after-trigger-btn">
              Settings
            </button>
          </div>,
        );
      });

      const trigger = container.querySelector<HTMLButtonElement>("button")!;
      const afterTriggerBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="after-trigger-btn"]',
      )!;
      const panel = document.getElementById("adb-fallback-pop") as HTMLDivElement;
      expect(panel).not.toBeNull();
      // Fallback popovers portal to document.body so viewport-fixed positioning is never offset
      // or clipped by ancestor `container-type: inline-size` + `overflow-hidden` shells.
      expect(panel.parentElement).toBe(document.body);
      expect(trigger.getAttribute("aria-expanded")).toBe("false");
      expect(panel.hidden).toBe(true);
      expect(panel.getAttribute("data-fallback-open")).toBe("false");

      // Click opens fallback panel
      act(() => {
        trigger.click();
      });
      expect(trigger.getAttribute("aria-expanded")).toBe("true");
      expect(panel.hidden).toBe(false);
      expect(panel.getAttribute("data-fallback-open")).toBe("true");

      // Escape dismisses fallback panel
      act(() => {
        document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
      });
      expect(trigger.getAttribute("aria-expanded")).toBe("false");
      expect(panel.hidden).toBe(true);

      // Re-open via mouse click (detail: 1), then pressing Tab from trigger enters first panel button!
      act(() => {
        trigger.focus();
        trigger.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 1 }));
      });
      expect(panel.hidden).toBe(false);
      const firstBtn = panel.querySelector<HTMLButtonElement>('[data-testid="first-panel-btn"]')!;
      const closeBtn = panel.querySelector<HTMLButtonElement>('[data-testid="last-panel-btn"]')!;
      act(() => {
        document.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", bubbles: true }));
      });
      expect(document.activeElement).toBe(firstBtn);

      // Shift+Tab from first panel button returns focus to trigger (not end of document.body).
      act(() => {
        document.dispatchEvent(
          new KeyboardEvent("keydown", { key: "Tab", shiftKey: true, bubbles: true }),
        );
      });
      expect(document.activeElement).toBe(trigger);
      expect(panel.hidden).toBe(false);

      // Tab from last panel button closes popover and moves focus to the button after trigger.
      act(() => {
        closeBtn.focus();
        document.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", bubbles: true }));
      });
      expect(panel.hidden).toBe(true);
      expect(document.activeElement).toBe(afterTriggerBtn);

      // Re-open, then closing from inside the panel returns focus to the trigger button.
      act(() => {
        trigger.click();
      });
      expect(panel.hidden).toBe(false);
      act(() => {
        closeBtn.focus();
        closeBtn.click();
      });
      expect(panel.hidden).toBe(true);
      expect(document.activeElement).toBe(trigger);

      // Re-open, then click outside dismisses fallback panel
      act(() => {
        trigger.click();
      });
      expect(panel.hidden).toBe(false);
      act(() => {
        document.body.dispatchEvent(new MouseEvent("mousedown", { bubbles: true }));
      });
      expect(panel.hidden).toBe(true);
    });

    it("auto-dismisses the previous fallback PopoverPanel when opening a sibling via keyboard", () => {
      act(() => {
        root.render(
          <div>
            <PopoverPanel
              id="fallback-pop-a"
              renderTrigger={({ popoverId, open, triggerRef }) => (
                <button
                  ref={triggerRef}
                  type="button"
                  data-testid="trigger-a"
                  popoverTarget={popoverId}
                  aria-expanded={open}
                >
                  Panel A
                </button>
              )}
            >
              {() => (
                <button type="button" data-testid="btn-a">
                  Action A
                </button>
              )}
            </PopoverPanel>
            <PopoverPanel
              id="fallback-pop-b"
              renderTrigger={({ popoverId, open, triggerRef }) => (
                <button
                  ref={triggerRef}
                  type="button"
                  data-testid="trigger-b"
                  popoverTarget={popoverId}
                  aria-expanded={open}
                >
                  Panel B
                </button>
              )}
            >
              {() => (
                <button type="button" data-testid="btn-b">
                  Action B
                </button>
              )}
            </PopoverPanel>
          </div>,
        );
      });

      const triggerA = container.querySelector<HTMLButtonElement>('[data-testid="trigger-a"]')!;
      const triggerB = container.querySelector<HTMLButtonElement>('[data-testid="trigger-b"]')!;
      const panelA = document.getElementById("fallback-pop-a") as HTMLDivElement;
      const panelB = document.getElementById("fallback-pop-b") as HTMLDivElement;

      // Keyboard open Panel A (detail: 0 simulates Enter/Space without any mousedown)
      act(() => {
        triggerA.focus();
        triggerA.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 0 }));
      });
      expect(panelA.hidden).toBe(false);
      expect(panelB.hidden).toBe(true);

      // Move keyboard focus to Trigger B and open Panel B via keyboard (no mousedown!)
      act(() => {
        triggerB.focus();
        triggerB.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: 0 }));
      });
      expect(panelA.hidden).toBe(true);
      expect(triggerA.getAttribute("aria-expanded")).toBe("false");
      expect(panelB.hidden).toBe(false);
      expect(triggerB.getAttribute("aria-expanded")).toBe("true");

      // Escape closes ONLY Panel B and returns focus to Trigger B (not Trigger A).
      act(() => {
        document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
      });
      expect(panelB.hidden).toBe(true);
      expect(document.activeElement).toBe(triggerB);

      // Re-open Panel B via ArrowDown while Panel A is open via ArrowDown
      act(() => {
        triggerA.focus();
        triggerA.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
      });
      expect(panelA.hidden).toBe(false);
      act(() => {
        triggerB.focus();
        triggerB.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
      });
      expect(panelA.hidden).toBe(true);
      expect(panelB.hidden).toBe(false);
    });

    it("stops double-click events inside fallback PopoverPanel from bubbling to a parent titlebar", () => {
      const onTitlebarDoubleClick = vi.fn();
      act(() => {
        root.render(
          <header onDoubleClick={onTitlebarDoubleClick}>
            <PopoverPanel
              id="fallback-dblclick-pop"
              renderTrigger={({ popoverId, open, triggerRef, toggle }) => (
                <button
                  ref={triggerRef}
                  type="button"
                  data-testid="dbl-trigger"
                  aria-controls={popoverId}
                  aria-expanded={open}
                  onClick={toggle}
                >
                  Devices
                </button>
              )}
            >
              {() => <span data-testid="dbl-text">Pixel 8 Pro</span>}
            </PopoverPanel>
          </header>,
        );
      });

      const trigger = container.querySelector<HTMLButtonElement>('[data-testid="dbl-trigger"]')!;
      act(() => {
        trigger.click();
      });

      const textEl = document.querySelector<HTMLSpanElement>('[data-testid="dbl-text"]')!;
      expect(textEl).toBeTruthy();
      expect(textEl.closest("[data-popover-panel]")).not.toBeNull();
      act(() => {
        textEl.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
      });
      expect(onTitlebarDoubleClick).not.toHaveBeenCalled();
    });

    it("positions panel adjacent to trigger and tracks top/bottom placement", () => {
      act(() => {
        root.render(
          <PopoverPanel
            id="origin-end-pop"
            align="end"
            renderTrigger={({ popoverId, open, triggerRef }) => (
              <button
                ref={triggerRef}
                type="button"
                data-testid="origin-trigger"
                aria-controls={popoverId}
                aria-expanded={open}
              >
                Debug Tools
              </button>
            )}
          >
            {() => <div>Tools Menu</div>}
          </PopoverPanel>,
        );
      });

      const trigger = container.querySelector<HTMLButtonElement>('[data-testid="origin-trigger"]')!;
      const panel = document.getElementById("origin-end-pop") as HTMLDivElement;

      vi.spyOn(trigger, "getBoundingClientRect").mockReturnValue({
        left: 900,
        right: 1000,
        top: 12,
        bottom: 40,
        width: 100,
        height: 28,
        x: 900,
        y: 12,
        toJSON: () => ({}),
      });
      vi.spyOn(panel, "getBoundingClientRect").mockReturnValue({
        left: 0,
        right: 292,
        top: 0,
        bottom: 300,
        width: 292,
        height: 300,
        x: 0,
        y: 0,
        toJSON: () => ({}),
      });

      act(() => {
        trigger.click();
      });

      expect(panel.style.left).toBe("708px");
      expect(panel.style.top).toBe("48px");
      expect(panel.dataset.placement).toBe("bottom");

      vi.spyOn(trigger, "getBoundingClientRect").mockReturnValue({
        left: 900,
        right: 1000,
        top: window.innerHeight - 40,
        bottom: window.innerHeight - 12,
        width: 100,
        height: 28,
        x: 900,
        y: window.innerHeight - 40,
        toJSON: () => ({}),
      });

      act(() => {
        window.dispatchEvent(new Event("resize"));
      });

      expect(panel.dataset.placement).toBe("top");
    });
  });
});
