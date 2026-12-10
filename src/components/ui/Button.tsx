import { Loader2 } from "lucide-react";
import { type ButtonHTMLAttributes, forwardRef } from "react";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "subtle";
export type ButtonSize = "xs" | "sm" | "md";

const VARIANT_CLASSES: Record<ButtonVariant, string> = {
  primary:
    "border border-transparent bg-accent text-accent-fg font-medium hover:bg-accent-hover aria-pressed:bg-accent-hover disabled:border-border disabled:bg-accent-soft disabled:text-fg-muted disabled:opacity-100 aria-disabled:border-border aria-disabled:bg-accent-soft aria-disabled:text-fg-muted aria-disabled:opacity-100",
  secondary:
    "border border-border bg-field text-fg shadow-[var(--gp-shadow-low)] hover:bg-surface-hover hover:border-border-strong aria-pressed:border-border-strong aria-pressed:bg-accent-soft aria-pressed:text-fg",
  subtle:
    "border border-border-subtle bg-surface-subtle text-fg-secondary hover:bg-surface-hover hover:text-fg aria-pressed:border-border aria-pressed:bg-accent-soft aria-pressed:text-fg",
  ghost:
    "border border-transparent bg-transparent text-fg-secondary hover:bg-surface-hover hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg",
  danger:
    "border border-danger/30 bg-danger-soft text-danger font-medium hover:border-danger/55",
};

const SIZE_BASE: Record<ButtonSize, { minH: string; px: string; rest: string }> = {
  xs: { minH: "min-h-[26px]", px: "px-2.5", rest: "text-[11px] gap-1.5 rounded-[var(--gp-radius-control)]" },
  sm: { minH: "min-h-[28px]", px: "px-3", rest: "text-xs gap-1.5 rounded-[var(--gp-radius-control)]" },
  md: { minH: "min-h-[32px]", px: "px-4", rest: "text-xs gap-1.5 rounded-[var(--gp-radius-control)]" },
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  pressed?: boolean;
  loading?: boolean;
  /** In a role="toolbar", keep focusable with aria-disabled instead of native disabled */
  toolbarDisabled?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  {
    variant = "secondary",
    size = "sm",
    pressed,
    loading = false,
    toolbarDisabled = false,
    disabled,
    type = "button",
    className = "",
    onClick,
    children,
    ...rest
  },
  ref,
) {
  const effectivelyDisabled = Boolean(disabled || loading || toolbarDisabled);
  const sizeSpec = SIZE_BASE[size];
  const hasMinH = /(?:^|\s)(?:[a-z0-9-]+:)?(?:min-h-|h-)/.test(className);
  const hasPx = /(?:^|\s)(?:[a-z0-9-]+:)?(?:px-|p-)/.test(className);

  return (
    <button
      ref={ref}
      type={type}
      disabled={toolbarDisabled ? undefined : Boolean(disabled || loading)}
      aria-disabled={toolbarDisabled && effectivelyDisabled ? "true" : undefined}
      aria-pressed={pressed !== undefined ? pressed : undefined}
      onClick={(e) => {
        if (effectivelyDisabled) {
          e.preventDefault();
          return;
        }
        onClick?.(e);
      }}
      data-variant={variant}
      className={`gp-btn inline-flex cursor-pointer items-center justify-center whitespace-nowrap font-medium transition-colors select-none disabled:cursor-not-allowed disabled:opacity-45 aria-disabled:cursor-not-allowed aria-disabled:opacity-45 ${VARIANT_CLASSES[variant]} ${hasMinH ? "" : sizeSpec.minH} ${hasPx ? "" : sizeSpec.px} ${sizeSpec.rest} ${className}`}
      {...rest}
    >
      {loading && <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" aria-hidden="true" />}
      {children}
    </button>
  );
});
