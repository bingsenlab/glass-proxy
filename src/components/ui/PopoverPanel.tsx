import {
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";

function hasNativePopoverSupport(): boolean {
  return (
    typeof HTMLElement !== "undefined" &&
    typeof HTMLElement.prototype.showPopover === "function" &&
    typeof HTMLElement.prototype.hidePopover === "function"
  );
}

interface PopoverPanelProps {
  id?: string;
  align?: "start" | "end";
  className?: string;
  renderTrigger: (props: {
    popoverId: string;
    open: boolean;
    triggerRef: React.RefObject<HTMLButtonElement | null>;
    toggle: () => void;
  }) => ReactNode;
  children: (helpers: { close: () => void }) => ReactNode;
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function getTabbables(root: ParentNode, exclude?: Node | null): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((el) => {
    if (exclude?.contains(el)) return false;
    if (el.tabIndex < 0) return false;
    if (el.closest('[hidden], [inert], [aria-hidden="true"]')) return false;
    return true;
  });
}

const openFallbackClosers = new Map<string, () => void>();

function closeOtherFallbackPopovers(exceptKey: string): void {
  for (const [key, dismiss] of Array.from(openFallbackClosers.entries())) {
    if (key !== exceptKey) {
      openFallbackClosers.delete(key);
      dismiss();
    }
  }
}

export function PopoverPanel({
  id,
  align = "start",
  className = "w-72",
  renderTrigger,
  children,
}: PopoverPanelProps) {
  const autoId = useId();
  const popoverId = id ?? `gp-pop-${autoId.replace(/:/g, "")}`;
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const openedByKeyboardRef = useRef(false);
  const [open, setOpen] = useState(false);
  const openRef = useRef(open);
  openRef.current = open;
  const nativePopover = hasNativePopoverSupport();

  const focusFirstInPanel = useCallback(() => {
    const panel = panelRef.current;
    if (!panel) return;
    const first = panel.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
    if (first) {
      first.focus();
    } else {
      panel.focus();
    }
  }, []);

  const close = useCallback(() => {
    const el = panelRef.current;
    if (!el) return;
    const returnFocus =
      !nativePopover &&
      typeof document !== "undefined" &&
      document.activeElement instanceof Node &&
      el.contains(document.activeElement);
    try {
      if (typeof el.hidePopover === "function") {
        el.hidePopover();
      } else {
        setOpen(false);
      }
    } catch {
      setOpen(false);
    }
    if (returnFocus) {
      triggerRef.current?.focus();
    }
  }, [nativePopover]);

  const toggle = useCallback(() => {
    const el = panelRef.current;
    if (!el) return;
    try {
      if (typeof el.togglePopover === "function") {
        el.togglePopover();
      } else {
        const next = !openRef.current;
        if (next) closeOtherFallbackPopovers(autoId);
        setOpen(next);
      }
    } catch {
      const next = !openRef.current;
      if (next) closeOtherFallbackPopovers(autoId);
      setOpen(next);
    }
  }, [autoId]);

  // Automatically wire click-to-toggle + keyboard entry on ALL PopoverPanel triggers (TopToolbar,
  // SearchBar, FlowInspector, etc.) on older WebViews lacking native HTML Popover API (macOS 12 WKWebView).
  useEffect(() => {
    if (nativePopover) return;
    const trigger = triggerRef.current;
    if (!trigger) return;
    const onTriggerClick = (ev: MouseEvent) => {
      // `ev.detail === 0` indicates keyboard activation (Enter/Space) on a <button>.
      openedByKeyboardRef.current = ev.detail === 0;
      const next = !openRef.current;
      if (next) {
        closeOtherFallbackPopovers(autoId);
      }
      setOpen(next);
    };
    const onTriggerKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        openedByKeyboardRef.current = true;
        closeOtherFallbackPopovers(autoId);
        setOpen(true);
        requestAnimationFrame(focusFirstInPanel);
      }
    };
    trigger.addEventListener("click", onTriggerClick);
    trigger.addEventListener("keydown", onTriggerKeyDown);
    return () => {
      trigger.removeEventListener("click", onTriggerClick);
      trigger.removeEventListener("keydown", onTriggerKeyDown);
    };
  }, [nativePopover, autoId, focusFirstInPanel]);

  const syncPosition = useCallback(() => {
    const panel = panelRef.current;
    const trigger = triggerRef.current;
    if (!panel || !trigger) return;

    const usesCssAnchor =
      nativePopover &&
      typeof window !== "undefined" &&
      Boolean(window.CSS?.supports?.("position-area", "block-end"));

    const t = trigger.getBoundingClientRect();
    const p = panel.getBoundingClientRect();
    const panelWidth = panel.offsetWidth || p.width;
    const panelHeight = panel.offsetHeight || p.height;
    const gap = 8;
    const margin = 10;

    let fitsBelow: boolean;
    if (usesCssAnchor) {
      fitsBelow =
        p.height > 0
          ? p.top + p.height / 2 >= t.top + t.height / 2
          : t.bottom + gap + panelHeight <= window.innerHeight - margin;
    } else {
      fitsBelow = t.bottom + gap + panelHeight <= window.innerHeight - margin;
      const top = fitsBelow
        ? t.bottom + gap
        : Math.max(margin, t.top - gap - panelHeight);

      const rawLeft = align === "end" ? t.right - panelWidth : t.left;
      const left = Math.max(margin, Math.min(rawLeft, window.innerWidth - panelWidth - margin));

      panel.style.top = `${Math.round(top)}px`;
      panel.style.left = `${Math.round(left)}px`;
    }

    panel.dataset.placement = fitsBelow ? "bottom" : "top";
  }, [align, nativePopover]);

  useEffect(() => {
    const panel = panelRef.current;
    if (!panel) return;
    // Sync position & placement via microtask right after native popover opens (before first paint)
    const onBeforeToggle = (ev: Event) => {
      if ((ev as ToggleEvent).newState === "open") {
        queueMicrotask(() => {
          try {
            if (panel.matches(":popover-open")) {
              syncPosition();
            }
          } catch {
            // Ignore in environments without :popover-open selector support
          }
        });
      }
    };
    const onToggle = (ev: Event) => {
      const nextOpen = (ev as ToggleEvent).newState === "open";
      setOpen(nextOpen);
      if (nextOpen) {
        syncPosition();
      }
    };
    panel.addEventListener("beforetoggle", onBeforeToggle);
    panel.addEventListener("toggle", onToggle);
    return () => {
      panel.removeEventListener("beforetoggle", onBeforeToggle);
      panel.removeEventListener("toggle", onToggle);
    };
  }, [syncPosition]);

  // Synchronously position before browser paint when fallback popover opens.
  useLayoutEffect(() => {
    if (!open || nativePopover) return;
    syncPosition();
  }, [open, nativePopover, syncPosition]);

  // Reposition fallback on open & viewport resize, wire keyboard entry into the portaled panel,
  // and handle light-dismiss (outside click + Escape) for WebViews without native HTML Popover API.
  useEffect(() => {
    if (!open) return;
    if (!nativePopover) {
      closeOtherFallbackPopovers(autoId);
      openFallbackClosers.set(autoId, () => setOpen(false));
      requestAnimationFrame(() => {
        syncPosition();
        if (openedByKeyboardRef.current) {
          openedByKeyboardRef.current = false;
          focusFirstInPanel();
        }
      });
    }
    const onResize = () => syncPosition();
    window.addEventListener("resize", onResize);
    if (nativePopover) {
      return () => window.removeEventListener("resize", onResize);
    }
    window.addEventListener("scroll", onResize, true);
    const onPointerDown = (ev: MouseEvent) => {
      const target = ev.target as Node | null;
      if (!target) return;
      if (panelRef.current?.contains(target) || triggerRef.current?.contains(target)) {
        return;
      }
      setOpen(false);
    };
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        setOpen(false);
        triggerRef.current?.focus();
        return;
      }
      if (ev.key !== "Tab") return;

      const panel = panelRef.current;
      const trigger = triggerRef.current;
      const active = document.activeElement as HTMLElement | null;

      // Preserve logical keyboard focus order adjacent to the trigger button even though the
      // fallback panel portals to the end of `document.body`:
      // 1. Forward Tab from trigger enters the panel's first focusable control.
      if (!ev.shiftKey && trigger && active === trigger) {
        ev.preventDefault();
        focusFirstInPanel();
        return;
      }
      if (!panel || !active || !panel.contains(active)) return;

      const panelTabbables = getTabbables(panel);
      // 2. Shift+Tab from the panel's first focusable control (or container) returns to trigger.
      if (ev.shiftKey) {
        if (panelTabbables.length === 0 || active === panel || active === panelTabbables[0]) {
          ev.preventDefault();
          trigger?.focus();
        }
        return;
      }
      // 3. Forward Tab from the panel's last focusable control closes the popover and moves focus
      //    to the control immediately following the trigger in the page tab order.
      if (
        panelTabbables.length === 0 ||
        active === panel ||
        active === panelTabbables[panelTabbables.length - 1]
      ) {
        const pageTabbables = getTabbables(document, panel);
        const triggerIdx = trigger ? pageTabbables.indexOf(trigger) : -1;
        const nextTarget =
          triggerIdx >= 0 && triggerIdx + 1 < pageTabbables.length
            ? pageTabbables[triggerIdx + 1]
            : null;
        ev.preventDefault();
        setOpen(false);
        if (nextTarget) {
          nextTarget.focus();
        } else {
          trigger?.focus();
        }
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      openFallbackClosers.delete(autoId);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("scroll", onResize, true);
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open, nativePopover, autoId, syncPosition, focusFirstInPanel]);

  const anchorClass = align === "end" ? "gp-popover-end" : "gp-popover-start";
  const panelNode = (
    <div
      ref={panelRef}
      id={popoverId}
      popover={nativePopover ? "auto" : undefined}
      tabIndex={nativePopover ? undefined : -1}
      data-popover-panel="true"
      data-tauri-drag-region="false"
      data-fallback-open={nativePopover ? undefined : open ? "true" : "false"}
      hidden={!nativePopover && !open}
      onDoubleClick={(e) => e.stopPropagation()}
      className={`gp-popover ${anchorClass} ${className}`}
    >
      {children({ close })}
    </div>
  );

  return (
    <>
      {renderTrigger({ popoverId, open, triggerRef, toggle })}
      {!nativePopover && typeof document !== "undefined"
        ? createPortal(panelNode, document.body)
        : panelNode}
    </>
  );
}
