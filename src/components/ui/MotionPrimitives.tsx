import {
  type KeyboardEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";

/* ---------------- Stable ARIA ID Helpers for Tabs <-> TabPanel ---------------- */

export function getTabElementId(prefix: string, id: string): string {
  return `${prefix}-tab-${id}`;
}

export function getTabPanelId(prefix: string, id: string): string {
  return `${prefix}-panel-${id}`;
}

/* ---------------- Collapsible (CSS Grid 0fr <-> 1fr continuous disclosure) ---------------- */

export interface CollapsibleProps {
  open: boolean;
  /** Defer mounting children until the first time `open` becomes true (avoids heavy eager mounts) */
  lazy?: boolean;
  children: ReactNode;
  className?: string;
  innerClassName?: string;
}

export function Collapsible({
  open,
  lazy = false,
  children,
  className = "",
  innerClassName = "",
}: CollapsibleProps) {
  const innerRef = useRef<HTMLDivElement>(null);
  const [hasOpened, setHasOpened] = useState(open);

  if (open && !hasOpened) {
    setHasOpened(true);
  }

  useEffect(() => {
    const el = innerRef.current;
    if (!el) return;
    el.inert = !open;
    el.toggleAttribute("inert", !open);
    // Fallback for WebViews without native `inert` (e.g. macOS 12.0–12.3 WKWebView):
    // immediately blur active focus inside the collapsing region (CSS `visibility: hidden`
    // then removes descendants from tab order once collapsed).
    if (!open && el.contains(document.activeElement) && document.activeElement instanceof HTMLElement) {
      document.activeElement.blur();
    }
  }, [open]);

  const shouldRenderChildren = !lazy || open || hasOpened;

  return (
    <div data-open={open} aria-hidden={!open} className={`gp-collapsible ${className}`}>
      <div ref={innerRef} className={`gp-collapsible-inner ${innerClassName}`}>
        {shouldRenderChildren ? children : null}
      </div>
    </div>
  );
}

/* ---------------- TabPanel (Direction-aware subtle entrance on tab change) ---------------- */

export interface TabPanelProps {
  activeKey: string;
  order?: readonly string[];
  /** Shared prefix matching `<Tabs idPrefix={...} />` to wire `role="tabpanel"` + `aria-labelledby` */
  idPrefix?: string;
  /** Explicit panel DOM id (overrides `idPrefix`) */
  panelId?: string;
  /** Explicit `aria-labelledby` IDREF list (overrides `idPrefix`) */
  labelledBy?: string;
  className?: string;
  children: ReactNode;
}

type TransitionDir = "none" | "forward" | "backward" | "fade";

export function TabPanel({
  activeKey,
  order,
  idPrefix,
  panelId,
  labelledBy,
  className = "",
  children,
}: TabPanelProps) {
  const [transition, setTransition] = useState<{ key: string; dir: TransitionDir }>(() => ({
    key: activeKey,
    dir: "none",
  }));

  if (transition.key !== activeKey) {
    const prevIdx = order ? order.indexOf(transition.key) : -1;
    const nextIdx = order ? order.indexOf(activeKey) : -1;
    const dir: TransitionDir =
      prevIdx !== -1 && nextIdx !== -1 && prevIdx !== nextIdx
        ? nextIdx > prevIdx
          ? "forward"
          : "backward"
        : "fade";
    setTransition({ key: activeKey, dir });
  }

  const animClass =
    transition.dir === "forward"
      ? "gp-tab-panel-forward"
      : transition.dir === "backward"
        ? "gp-tab-panel-backward"
        : transition.dir === "fade"
          ? "gp-tab-panel-fade"
          : "";

  const resolvedId = panelId ?? (idPrefix ? getTabPanelId(idPrefix, activeKey) : undefined);
  const resolvedLabelledBy =
    labelledBy ?? (idPrefix ? getTabElementId(idPrefix, activeKey) : undefined);
  const isAccessibleTabPanel = Boolean(resolvedId || resolvedLabelledBy);

  return (
    <div
      key={activeKey}
      id={resolvedId}
      role={isAccessibleTabPanel ? "tabpanel" : undefined}
      aria-labelledby={resolvedLabelledBy}
      className={`${animClass} ${className}`}
    >
      {children}
    </div>
  );
}

/* ---------------- Tabs (Sliding indicator: pill track, underline, or borderless ghost) ---------------- */

export type TabTone = "default" | "cyan" | "success" | "violet";
export type TabVariant = "pill" | "underline" | "ghost";
export type TabSize = "xs" | "sm";

export interface TabOption<T extends string> {
  id: T;
  label: ReactNode;
  badge?: number | ReactNode;
  icon?: ReactNode;
  tone?: TabTone;
  /** Tint the inactive label with the option's tone color (useful for active signals like Protobuf/Hooks) */
  accentIdle?: boolean;
  title?: string;
}

const PILL_INDICATOR_TONE: Record<TabTone, string> = {
  default: "bg-accent-soft",
  cyan: "bg-cyan-soft",
  success: "bg-success-soft",
  violet: "bg-violet-soft",
};

const UNDERLINE_INDICATOR_TONE: Record<TabTone, string> = {
  default: "bg-accent",
  cyan: "bg-cyan",
  success: "bg-success",
  violet: "bg-violet",
};

const ACTIVE_TEXT_TONE: Record<TabTone, string> = {
  default: "text-fg",
  cyan: "text-cyan",
  success: "text-success",
  violet: "text-violet",
};

const IDLE_ACCENT_TEXT_TONE: Record<TabTone, string> = {
  default: "text-fg-muted hover:text-fg",
  cyan: "text-cyan hover:text-cyan",
  success: "text-success hover:text-success",
  violet: "text-violet hover:text-violet",
};

interface IndicatorRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface TabsProps<T extends string> {
  items: readonly TabOption<T>[];
  activeId: T;
  onChange: (id: T) => void;
  variant?: TabVariant;
  size?: TabSize;
  /** Shared prefix matching `<TabPanel idPrefix={...} />` for `id` + `aria-controls` linkage */
  idPrefix?: string;
  /** Optional custom `aria-controls` resolver for composite tabpanels (e.g. main + sub tabs) */
  getPanelId?: (id: T) => string;
  /** Render as WAI-ARIA `radiogroup`/`radio` for segmented selectors that do not own a tabpanel */
  asRadioGroup?: boolean;
  className?: string;
  buttonClassName?: string;
  ariaLabel?: string;
}

function computeItemsSignature<T extends string>(items: readonly TabOption<T>[]): string {
  return items
    .map((item) => {
      const labelPart =
        typeof item.label === "string" || typeof item.label === "number"
          ? String(item.label)
          : "#";
      const badgePart =
        typeof item.badge === "string" || typeof item.badge === "number"
          ? String(item.badge)
          : item.badge
            ? "1"
            : "0";
      return `${item.id}\x1f${labelPart}\x1f${badgePart}`;
    })
    .join("\x1e");
}

export function Tabs<T extends string>({
  items,
  activeId,
  onChange,
  variant = "pill",
  size = "sm",
  idPrefix,
  getPanelId,
  asRadioGroup = false,
  className = "",
  buttonClassName = "",
  ariaLabel,
}: TabsProps<T>) {
  const listRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const [rect, setRect] = useState<IndicatorRect | null>(null);
  const [animated, setAnimated] = useState(false);

  const itemsSignature = computeItemsSignature(items);

  const measure = useCallback(() => {
    const btn = btnRefs.current.get(activeId);
    if (!btn) {
      setRect(null);
      setAnimated(false);
      return;
    }
    const { offsetLeft: left, offsetTop: top, offsetWidth: width, offsetHeight: height } = btn;
    if (width <= 0 || height <= 0) {
      return;
    }
    setRect((prev) =>
      prev &&
      prev.left === left &&
      prev.top === top &&
      prev.width === width &&
      prev.height === height
        ? prev
        : { left, top, width, height },
    );
  }, [activeId]);

  useLayoutEffect(() => {
    measure();
  }, [measure, itemsSignature]);

  // Enable sliding transitions only after the initial measured position has painted.
  // Keeping this as a pure effect on `hasRect` ensures React StrictMode remounts
  // cleanly reschedule the rAF pair instead of getting stuck with `animated = false`.
  const hasRect = rect !== null;
  useEffect(() => {
    if (!hasRect || animated) return;
    let raf2: number | null = null;
    const raf1 = requestAnimationFrame(() => {
      raf2 = requestAnimationFrame(() => {
        setAnimated(true);
      });
    });
    return () => {
      cancelAnimationFrame(raf1);
      if (raf2 !== null) cancelAnimationFrame(raf2);
    };
  }, [hasRect, animated]);

  useEffect(() => {
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => {
      measure();
    });
    const listEl = listRef.current;
    if (listEl) ro.observe(listEl);
    for (const btn of btnRefs.current.values()) {
      ro.observe(btn);
    }
    return () => ro.disconnect();
  }, [measure, activeId, itemsSignature]);

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (items.length === 0) return;
    const activeItemIndex = items.findIndex((it) => it.id === activeId);
    let currentIdx = activeItemIndex;
    if (currentIdx === -1) {
      const focusedEl = document.activeElement;
      currentIdx = items.findIndex((it) => btnRefs.current.get(it.id) === focusedEl);
      if (currentIdx === -1) currentIdx = 0;
    }

    let nextIdx = -1;
    if (e.key === "ArrowRight") {
      nextIdx = (currentIdx + 1) % items.length;
    } else if (e.key === "ArrowLeft") {
      nextIdx = (currentIdx - 1 + items.length) % items.length;
    } else if (e.key === "Home") {
      nextIdx = 0;
    } else if (e.key === "End") {
      nextIdx = items.length - 1;
    }

    if (nextIdx !== -1 && (nextIdx !== currentIdx || items[nextIdx].id !== activeId)) {
      e.preventDefault();
      const target = items[nextIdx];
      onChange(target.id);
      btnRefs.current.get(target.id)?.focus();
    }
  };

  const activeItem = items.find((item) => item.id === activeId);
  const activeTone: TabTone = activeItem?.tone ?? "default";

  const containerClasses =
    variant === "pill"
      ? "gp-seg relative inline-flex items-center gap-0.5 rounded-[var(--gp-radius-tab-track)] border border-border bg-surface-subtle p-0.5"
      : variant === "underline"
        ? "relative flex items-center gap-1"
        : "relative inline-flex flex-wrap items-center gap-0.5";

  const sizeClasses =
    variant === "underline"
      ? "px-3 py-2 text-xs gap-1.5"
      : size === "xs"
        ? "gp-seg-btn rounded-[var(--gp-radius-tab-item)] px-2 py-0.5 text-[11px] gap-1"
        : "gp-seg-btn rounded-[var(--gp-radius-tab-item)] px-2.5 py-1 text-xs gap-1.5";

  return (
    <div
      ref={listRef}
      role={asRadioGroup ? "radiogroup" : "tablist"}
      aria-label={ariaLabel}
      onKeyDown={handleKeyDown}
      className={`${containerClasses} ${className}`}
    >
      {rect && (
        <span
          aria-hidden="true"
          data-animated={animated}
          style={
            variant === "underline"
              ? {
                  transform: `translate3d(${rect.left}px, ${rect.top + rect.height - 2}px, 0)`,
                  width: `${rect.width}px`,
                  height: "2px",
                }
              : {
                  transform: `translate3d(${rect.left}px, ${rect.top}px, 0)`,
                  width: `${rect.width}px`,
                  height: `${rect.height}px`,
                }
          }
          className={`gp-tab-indicator ${
            variant === "underline"
              ? `rounded-full ${UNDERLINE_INDICATOR_TONE[activeTone]}`
              : `rounded-[var(--gp-radius-tab-item)] ${PILL_INDICATOR_TONE[activeTone]}`
          }`}
        />
      )}

      {items.map((item, idx) => {
        const active = item.id === activeId;
        const hasActive = Boolean(activeItem);
        const tone: TabTone = item.tone ?? "default";
        const fallbackActiveBg =
          !rect && active && variant !== "underline" ? PILL_INDICATOR_TONE[tone] : "";
        const fallbackUnderline =
          !rect && active && variant === "underline"
            ? `border-b-2 ${
                tone === "success"
                  ? "border-success"
                  : tone === "violet"
                    ? "border-violet"
                    : tone === "cyan"
                      ? "border-cyan"
                      : "border-accent"
              }`
            : variant === "underline"
              ? "border-b-2 border-transparent"
              : "";

        const textClasses = active
          ? `${ACTIVE_TEXT_TONE[tone]} font-medium`
          : item.accentIdle
            ? `${IDLE_ACCENT_TEXT_TONE[tone]} ${variant !== "underline" ? "hover:bg-surface-hover" : ""}`
            : `text-fg-muted hover:text-fg ${variant !== "underline" ? "hover:bg-surface-hover" : ""}`;

        const buttonId = idPrefix ? getTabElementId(idPrefix, item.id) : undefined;
        const controlsId = asRadioGroup
          ? undefined
          : getPanelId
            ? getPanelId(item.id)
            : idPrefix
              ? getTabPanelId(idPrefix, item.id)
              : undefined;

        return (
          <button
            key={item.id}
            id={buttonId}
            ref={(el) => {
              if (el) btnRefs.current.set(item.id, el);
              else btnRefs.current.delete(item.id);
            }}
            type="button"
            role={asRadioGroup ? "radio" : "tab"}
            tabIndex={active || (!hasActive && idx === 0) ? 0 : -1}
            aria-selected={asRadioGroup ? undefined : active}
            aria-checked={asRadioGroup ? active : undefined}
            aria-controls={controlsId}
            title={item.title}
            onClick={() => onChange(item.id)}
            className={`relative z-[1] inline-flex cursor-pointer items-center transition-colors select-none ${sizeClasses} ${textClasses} ${fallbackActiveBg} ${fallbackUnderline} ${buttonClassName}`}
          >
            {item.icon}
            <span>{item.label}</span>
            {typeof item.badge === "number"
              ? item.badge > 0 && (
                  <span className="rounded-[4px] bg-accent px-1 font-mono-code text-[10px] text-accent-fg">
                    {item.badge}
                  </span>
                )
              : item.badge}
          </button>
        );
      })}
    </div>
  );
}
