import { useCallback } from "react";
import { type AppLocale, usePreferencesStore } from "@/store/usePreferencesStore";
import { en, type TranslationKey } from "./en";
import { zhCN } from "./zh-CN";

export type { TranslationKey };

const DICTIONARIES: Record<AppLocale, Record<TranslationKey, string>> = {
  en,
  "zh-CN": zhCN,
};

export function translate(
  locale: AppLocale,
  key: TranslationKey,
  params?: Record<string, string | number>,
): string {
  const dict = DICTIONARIES[locale] ?? en;
  const template = dict[key] ?? en[key] ?? key;
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (_match, name: string) => {
    const val = params[name];
    return val !== undefined ? String(val) : `{${name}}`;
  });
}

export function t(key: TranslationKey, params?: Record<string, string | number>): string {
  const locale = usePreferencesStore.getState().locale;
  return translate(locale, key, params);
}

export function useT() {
  const locale = usePreferencesStore((s) => s.locale);
  const fn = useCallback(
    (key: TranslationKey, params?: Record<string, string | number>) =>
      translate(locale, key, params),
    [locale],
  );
  return { t: fn, locale };
}

export function formatLocalizedNumber(value: number, locale?: AppLocale): string {
  const active = locale ?? usePreferencesStore.getState().locale;
  try {
    return new Intl.NumberFormat(active).format(value);
  } catch {
    return String(value);
  }
}

export function formatLocalizedDateTime(epochMs: number, locale?: AppLocale): string {
  const active = locale ?? usePreferencesStore.getState().locale;
  try {
    return new Intl.DateTimeFormat(active, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).format(new Date(epochMs));
  } catch {
    return new Date(epochMs).toLocaleString();
  }
}
