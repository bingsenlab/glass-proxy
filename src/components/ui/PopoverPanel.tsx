import { type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";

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
  const [open, setOpen] = useState(false);

  const close = useCallback(() => {
    const el = panelRef.current;
    if (!el) return;
    try {
      if (typeof el.hidePopover === "function") {
        el.hidePopover();
      } else {
        setOpen(false);
      }
    } catch {
      setOpen(false);
    }
  }, []);

  const toggle = useCallback(() => {
    const el = panelRef.current;
    if (!el) return;
    try {
      if (typeof el.togglePopover === "function") {
        el.togglePopover();
      } else {
        setOpen((v) => !v);
      }
    } catch {
      setOpen((v) => !v);
    }
  }, []);

  const positionFallback = useCallback(() => {
    const panel = panelRef.current;
    const trigger = triggerRef.current;
    if (!panel || !trigger) return;
    if (typeof window !== "undefined" && window.CSS?.supports?.("position-area", "block-end")) {
      return;
    }
    const t = trigger.getBoundingClientRect();
    const p = panel.getBoundingClientRect();
    const gap = 8;
    const margin = 10;

    const fitsBelow = t.bottom + gap + p.height <= window.innerHeight - margin;
    const top = fitsBelow
      ? t.bottom + gap
      : Math.max(margin, t.top - gap - p.height);

    const rawLeft = align === "end" ? t.right - p.width : t.left;
    const left = Math.max(margin, Math.min(rawLeft, window.innerWidth - p.width - margin));

    panel.style.top = `${Math.round(top)}px`;
    panel.style.left = `${Math.round(left)}px`;
  }, [align]);

  useEffect(() => {
    const panel = panelRef.current;
    if (!panel) return;
    const onToggle = (ev: Event) => {
      const nextOpen = (ev as ToggleEvent).newState === "open";
      setOpen(nextOpen);
      if (nextOpen) {
        requestAnimationFrame(positionFallback);
      }
    };
    panel.addEventListener("toggle", onToggle);
    return () => {
      panel.removeEventListener("toggle", onToggle);
    };
  }, [positionFallback]);

  // Reposition fallback on viewport resize while open
  useEffect(() => {
    if (!open) return;
    const onResize = () => positionFallback();
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [open, positionFallback]);

  const anchorClass = align === "end" ? "gp-popover-end" : "gp-popover-start";

  return (
    <>
      {renderTrigger({ popoverId, open, triggerRef, toggle })}
      <div
        ref={panelRef}
        id={popoverId}
        popover="auto"
        className={`gp-popover ${anchorClass} ${className}`}
      >
        {children({ close })}
      </div>
    </>
  );
}
