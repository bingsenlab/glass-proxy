import {
  forwardRef,
  type InputHTMLAttributes,
  type KeyboardEvent,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
  useId,
} from "react";

/* ---------------- FormField (Gestalt proximity + accessible description) ---------------- */

interface FormFieldProps {
  label: ReactNode;
  htmlFor?: string;
  hint?: ReactNode;
  error?: ReactNode;
  required?: boolean;
  className?: string;
  children: ReactNode;
}

export function FormField({
  label,
  htmlFor,
  hint,
  error,
  required,
  className = "",
  children,
}: FormFieldProps) {
  const autoId = useId();
  const helpId = `${autoId}-help`;
  return (
    <div className={`flex flex-col gap-1.5 ${className}`}>
      <label htmlFor={htmlFor} className="text-xs font-medium text-fg-secondary">
        {label}
        {required && (
          <span aria-hidden="true" className="ml-0.5 text-danger">
            *
          </span>
        )}
      </label>
      {children}
      {error ? (
        <p id={helpId} role="alert" className="text-[11px] text-danger leading-snug">
          {error}
        </p>
      ) : hint ? (
        <p id={helpId} className="text-[11px] text-fg-muted leading-snug">
          {hint}
        </p>
      ) : null}
    </div>
  );
}

/* ---------------- Input (IME-safe Enter + technical field defaults) ---------------- */

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  /** Disables autocorrect/autocapitalize/spellcheck for URLs, hosts, ports, tokens */
  technical?: boolean;
  /** Fires on Enter only when IME composition is not active */
  onEnterPress?: () => void;
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { technical = false, onEnterPress, onKeyDown, className = "", ...rest },
  ref,
) {
  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (onEnterPress && e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
      e.preventDefault();
      onEnterPress();
    }
    onKeyDown?.(e);
  };

  const hasHeight = /(?:^|\s)(?:[a-z0-9-]+:)?h-/.test(className);
  const hasWidth = /(?:^|\s)(?:[a-z0-9-]+:)?(?:w-|flex-1\b)/.test(className);

  return (
    <input
      ref={ref}
      autoCorrect={technical ? "off" : rest.autoCorrect}
      autoCapitalize={technical ? "none" : rest.autoCapitalize}
      spellCheck={technical ? false : rest.spellCheck}
      onKeyDown={handleKeyDown}
      className={`gp-field gp-input ${hasHeight ? "" : "h-8"} ${hasWidth ? "min-w-0" : "w-full"} rounded-[var(--gp-radius-control)] border border-field-border bg-field px-2.5 text-xs text-fg placeholder:text-fg-muted shadow-[var(--gp-highlight)] transition-colors focus:border-accent focus:outline-none disabled:opacity-50 ${
        technical ? "font-mono-code" : ""
      } ${className}`}
      {...rest}
    />
  );
});

/* ---------------- Textarea ---------------- */

export interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  technical?: boolean;
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(function Textarea(
  { technical = false, className = "", ...rest },
  ref,
) {
  return (
    <textarea
      ref={ref}
      autoCorrect={technical ? "off" : rest.autoCorrect}
      autoCapitalize={technical ? "none" : rest.autoCapitalize}
      spellCheck={technical ? false : rest.spellCheck}
      className={`gp-field gp-textarea w-full resize-y rounded-[var(--gp-radius-sm)] border border-field-border bg-field px-2.5 py-2 text-xs text-fg placeholder:text-fg-muted shadow-[var(--gp-highlight)] transition-colors focus:border-accent focus:outline-none disabled:opacity-50 ${
        technical ? "font-mono-code" : ""
      } ${className}`}
      {...rest}
    />
  );
});

/* ---------------- Select ---------------- */

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(
  function Select({ className = "", ...rest }, ref) {
    const hasHeight = /(?:^|\s)(?:[a-z0-9-]+:)?h-/.test(className);
    const hasWidth = /(?:^|\s)(?:[a-z0-9-]+:)?(?:w-|flex-1\b)/.test(className);
    return (
      <select
        ref={ref}
        className={`gp-field gp-select ${hasHeight ? "" : "h-8"} ${hasWidth ? "min-w-0" : "w-full"} rounded-[var(--gp-radius-control)] border border-field-border bg-field px-2.5 text-xs text-fg shadow-[var(--gp-highlight)] transition-colors focus:border-accent focus:outline-none disabled:opacity-50 ${className}`}
        {...rest}
      />
    );
  },
);

/* ---------------- Switch (Native HTML switch attribute + cross-engine track) ---------------- */

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  label?: ReactNode;
  description?: ReactNode;
  id?: string;
  ariaLabel?: string;
}

export function Switch({
  checked,
  onChange,
  disabled = false,
  label,
  description,
  id,
  ariaLabel,
}: SwitchProps) {
  const autoId = useId();
  const inputId = id ?? autoId;

  const control = (
    <input
      id={inputId}
      type="checkbox"
      checked={checked}
      disabled={disabled}
      aria-label={!label ? ariaLabel : undefined}
      onChange={(e) => onChange(e.target.checked)}
      className="gp-switch"
      {...({ switch: "" } as Record<string, string>)}
    />
  );

  if (!label) {
    return control;
  }

  return (
    <label
      htmlFor={inputId}
      className={`flex items-start justify-between gap-4 ${disabled ? "cursor-not-allowed opacity-55" : "cursor-pointer"}`}
    >
      <span className="min-w-0 flex-1">
        <span className="block text-xs font-medium text-fg leading-snug">{label}</span>
        {description && (
          <span className="mt-1 block text-[11px] text-fg-muted leading-relaxed">{description}</span>
        )}
      </span>
      <span className="shrink-0 pt-0.5">{control}</span>
    </label>
  );
}

/* ---------------- Badge (Frosted Grid mono chip: 5px radius, 20px min-height, hairline) ---------------- */

export type BadgeTone = "neutral" | "accent" | "success" | "warning" | "danger" | "violet" | "cyan" | "orange";

const BADGE_TONES: Record<BadgeTone, string> = {
  neutral: "border-border bg-field text-fg-secondary",
  accent: "border-border-strong bg-accent-soft text-fg",
  success: "border-success/20 bg-success-soft text-success",
  warning: "border-warning/20 bg-warning-soft text-warning",
  danger: "border-danger/20 bg-danger-soft text-danger",
  violet: "border-violet/20 bg-violet-soft text-violet",
  cyan: "border-cyan/20 bg-cyan-soft text-cyan",
  orange: "border-orange/20 bg-orange-soft text-orange",
};

export function Badge({
  tone = "neutral",
  className = "",
  children,
}: {
  tone?: BadgeTone;
  className?: string;
  children: ReactNode;
}) {
  return (
    <span
      className={`gp-badge inline-flex min-h-[20px] items-center gap-1 rounded-[var(--gp-radius-badge)] border px-1.5 py-0.5 font-mono-code text-[10px] font-medium leading-none ${BADGE_TONES[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export {
  type TabOption,
  Tabs,
  type TabSize,
  type TabsProps,
  type TabTone,
  type TabVariant,
} from "./MotionPrimitives";
