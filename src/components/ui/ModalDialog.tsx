import { X } from "lucide-react";
import { type ReactNode, useCallback, useEffect, useId, useRef } from "react";
import { useT } from "@/i18n";

export type DialogSize = "sm" | "md" | "lg" | "xl" | "2xl";

const SIZE_CLASSES: Record<DialogSize, string> = {
  sm: "w-[min(420px,calc(100vw-2rem))]",
  md: "w-[min(560px,calc(100vw-2rem))]",
  lg: "w-[min(720px,calc(100vw-2rem))]",
  xl: "w-[min(920px,calc(100vw-2rem))]",
  "2xl": "w-[min(1120px,calc(100vw-2rem))]",
};

let cachedDisplayTransitionSupport: boolean | undefined;

function canTransitionDisplay(): boolean {
  if (cachedDisplayTransitionSupport !== undefined) return cachedDisplayTransitionSupport;
  if (typeof window === "undefined" || !window.CSS?.supports?.("transition-behavior", "allow-discrete") || !document.body) {
    return false;
  }
  const probe = document.createElement("div");
  probe.style.cssText = "transition: display 1s allow-discrete !important; display: block;";
  document.body.appendChild(probe);
  getComputedStyle(probe).display;
  probe.style.display = "none";
  cachedDisplayTransitionSupport = getComputedStyle(probe).display === "block";
  probe.remove();
  return cachedDisplayTransitionSupport;
}

function supportsTopLayerExit(): boolean {
  return (
    typeof window !== "undefined" &&
    Boolean(window.CSS?.supports?.("overlay", "auto")) &&
    canTransitionDisplay()
  );
}

interface ModalDialogProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  headerExtra?: ReactNode;
  footer?: ReactNode;
  size?: DialogSize;
  closeOnBackdrop?: boolean;
  preventClose?: boolean;
  bodyClassName?: string;
  children: ReactNode;
}

export function ModalDialog({
  open,
  onClose,
  title,
  subtitle,
  icon,
  headerExtra,
  footer,
  size = "md",
  closeOnBackdrop = true,
  preventClose = false,
  bodyClassName = "p-5",
  children,
}: ModalDialogProps) {
  const { t } = useT();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const preventCloseRef = useRef(preventClose);
  preventCloseRef.current = preventClose;
  const closingRef = useRef(false);

  const animateAndClose = useCallback(async () => {
    const el = dialogRef.current;
    if (!el || !el.open || closingRef.current) return;
    if (preventCloseRef.current) return;
    closingRef.current = true;

    try {
      if (!supportsTopLayerExit()) {
        el.setAttribute("data-closing", "");
        const anims = typeof el.getAnimations === "function" ? el.getAnimations({ subtree: true }) : [];
        if (anims.length > 0) {
          await Promise.race([
            Promise.allSettled(anims.map((a) => a.finished)),
            new Promise((resolve) => window.setTimeout(resolve, 220)),
          ]);
        }
        el.removeAttribute("data-closing");
      }
      if (el.open) {
        el.close();
      }
    } finally {
      closingRef.current = false;
    }
  }, []);

  // Synchronize React `open` prop with native top-layer `showModal()` / `close()`
  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;
    if (open) {
      el.removeAttribute("data-closing");
      if (!el.open) {
        try {
          el.showModal();
          el.focus({ preventScroll: true });
        } catch {
          // Already open or detached
        }
      }
    } else if (el.open) {
      el.close();
    }
  }, [open]);

  // Listen to native `cancel` (Esc / closedby light dismiss) and `close`
  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;

    const handleCancel = (e: Event) => {
      if (preventCloseRef.current) {
        e.preventDefault();
        return;
      }
      if (!supportsTopLayerExit()) {
        e.preventDefault();
        void animateAndClose();
      }
    };

    const handleClose = () => {
      el.returnValue = "";
      el.removeAttribute("data-closing");
      onCloseRef.current();
    };

    el.addEventListener("cancel", handleCancel);
    el.addEventListener("close", handleClose);
    return () => {
      el.removeEventListener("cancel", handleCancel);
      el.removeEventListener("close", handleClose);
    };
  }, [animateAndClose]);

  // Fallback for browsers without native `closedby` (e.g. Safari/WKWebView):
  // Require BOTH pointerdown and pointerup outside dialog rect so text-selection drags don't dismiss.
  useEffect(() => {
    const el = dialogRef.current;
    if (!el || !open || !closeOnBackdrop) return;
    if (typeof HTMLDialogElement !== "undefined" && "closedBy" in HTMLDialogElement.prototype) {
      return;
    }

    const isOutside = (e: PointerEvent) => {
      const r = el.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };

    let pressedOutside = false;
    const onDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e) && !preventCloseRef.current) {
        void animateAndClose();
      }
      pressedOutside = false;
    };

    el.addEventListener("pointerdown", onDown);
    el.addEventListener("pointerup", onUp);
    return () => {
      el.removeEventListener("pointerdown", onDown);
      el.removeEventListener("pointerup", onUp);
    };
  }, [open, closeOnBackdrop, animateAndClose]);

  const closedByAttr = preventClose ? "none" : closeOnBackdrop ? "any" : "closerequest";

  return (
    <dialog
      ref={dialogRef}
      tabIndex={-1}
      aria-labelledby={titleId}
      className={`gp-dialog focus:outline-none ${SIZE_CLASSES[size]}`}
      {...({ closedby: closedByAttr } as Record<string, string>)}
    >
      {open && (
        <>
          <div className="gp-dialog-header flex shrink-0 items-center justify-between gap-3 border-b border-border-subtle px-5 py-3.5 bg-surface-elevated">
            <div className="flex min-w-0 items-center gap-2.5">
              {icon && <span className="shrink-0 flex items-center">{icon}</span>}
              <div className="min-w-0">
                <h1 id={titleId} className="truncate text-[14px] font-medium tracking-[-0.005em] text-fg leading-snug">
                  {title}
                </h1>
                {subtitle && (
                  <p className="truncate text-[11px] text-fg-muted leading-tight mt-0.5">
                    {subtitle}
                  </p>
                )}
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              {headerExtra}
              <button
                type="button"
                disabled={preventClose}
                onClick={() => void animateAndClose()}
                aria-label={t("common.close")}
                title={t("common.close")}
                className="gp-dialog-close flex h-7 w-7 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg disabled:opacity-40"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div className={`gp-dialog-body flex-auto min-h-0 overflow-y-auto bg-surface-elevated ${bodyClassName}`}>
            {children}
          </div>

          {footer && (
            <div className="gp-dialog-footer flex shrink-0 items-center justify-between gap-3 border-t border-border-subtle bg-surface/80 px-5 py-3">
              {footer}
            </div>
          )}
        </>
      )}
    </dialog>
  );
}
