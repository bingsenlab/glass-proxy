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

const SIZE_CLASSES: Record<ButtonSize, string> = {
  xs: "min-h-[26px] px-2.5 text-[11px] gap-1.5 rounded-[6px]",
  sm: "min-h-[28px] px-3 text-xs gap-1.5 rounded-[6px]",
  md: "min-h-[32px] px-4 text-xs gap-1.5 rounded-[6px]",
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
      className={`inline-flex cursor-pointer items-center justify-center whitespace-nowrap font-medium transition-colors select-none disabled:cursor-not-allowed disabled:opacity-45 aria-disabled:cursor-not-allowed aria-disabled:opacity-45 ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`}
      {...rest}
    >
      {loading && <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" aria-hidden="true" />}
      {children}
    </button>
  );
});
