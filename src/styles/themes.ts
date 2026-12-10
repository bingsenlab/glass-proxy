import type { TranslationKey } from "@/i18n/en";

export type ThemePreset = "frosted-grid" | "prism-glass";
export type PrismAtmosphere = "sage-coral" | "neutral-aurora" | "frost-olive" | "rose-mint";

export const DEFAULT_THEME_PRESET: ThemePreset = "frosted-grid";
export const DEFAULT_PRISM_ATMOSPHERE: PrismAtmosphere = "sage-coral";

export interface PrismAtmosphereMeta {
  id: PrismAtmosphere;
  nameKey: TranslationKey;
  /** Backdrop tint swatch (Day) and Spectrum light swatch for the compact selector pill */
  backdropSwatch: { light: string; dark: string };
  spectrumSwatch: string;
  previewBackdrop: { light: string; dark: string };
  previewSpectrumLine: string;
}

/**
 * Four officially paired Backdrop x Spectrum combinations from Prism Glass v6
 * (contrasting hue between backdrop depth and state-light spectrum so live signals stand out).
 */
export const PRISM_ATMOSPHERES: readonly PrismAtmosphereMeta[] = [
  {
    id: "sage-coral",
    nameKey: "settings.prismAtmoSageCoral",
    backdropSwatch: { light: "#cfd7c2", dark: "#272d23" },
    spectrumSwatch: "linear-gradient(135deg, #ffc6a8, #ff7b6b 58%, #b14e3c)",
    previewBackdrop: {
      light:
        "radial-gradient(56% 50% at 16% 86%, rgba(155, 175, 136, 0.56), transparent 72%), radial-gradient(52% 48% at 86% 16%, rgba(232, 217, 193, 0.78), transparent 72%), linear-gradient(180deg, #efeee8, #e4e6db)",
      dark:
        "radial-gradient(56% 50% at 16% 86%, rgba(155, 175, 136, 0.24), transparent 72%), radial-gradient(52% 48% at 86% 16%, rgba(232, 217, 193, 0.16), transparent 72%), linear-gradient(180deg, #131512, #0d0e0d)",
    },
    previewSpectrumLine: "linear-gradient(90deg, #ffc6a8, #ff7b6b 55%, #b14e3c)",
  },
  {
    id: "neutral-aurora",
    nameKey: "settings.prismAtmoNeutralAurora",
    backdropSwatch: { light: "#e7e2d9", dark: "#222126" },
    spectrumSwatch: "linear-gradient(135deg, #ffe3e8, #c6cfff 55%, #8eb7ff)",
    previewBackdrop: {
      light:
        "radial-gradient(54% 48% at 82% 14%, rgba(250, 249, 246, 0.92), transparent 70%), radial-gradient(52% 46% at 14% 88%, rgba(230, 216, 200, 0.70), transparent 72%), linear-gradient(180deg, #f2f1ed, #e6e5e0)",
      dark:
        "radial-gradient(54% 48% at 82% 14%, rgba(142, 183, 255, 0.20), transparent 72%), radial-gradient(52% 46% at 14% 88%, rgba(231, 214, 255, 0.16), transparent 72%), linear-gradient(180deg, #141418, #0d0d10)",
    },
    previewSpectrumLine: "linear-gradient(90deg, #ffe3e8, #c6cfff 55%, #8eb7ff)",
  },
  {
    id: "frost-olive",
    nameKey: "settings.prismAtmoFrostOlive",
    backdropSwatch: { light: "#d4e2ef", dark: "#1d242e" },
    spectrumSwatch: "linear-gradient(135deg, #e8d9c1, #9baf88 55%, #3e4a22)",
    previewBackdrop: {
      light:
        "radial-gradient(54% 48% at 82% 14%, rgba(185, 216, 255, 0.52), transparent 72%), radial-gradient(50% 44% at 14% 86%, rgba(216, 248, 231, 0.60), transparent 72%), linear-gradient(180deg, #eef0f4, #e2e6ec)",
      dark:
        "radial-gradient(54% 48% at 82% 14%, rgba(185, 216, 255, 0.22), transparent 72%), radial-gradient(50% 44% at 14% 86%, rgba(155, 175, 136, 0.18), transparent 72%), linear-gradient(180deg, #11151b, #0c0e12)",
    },
    previewSpectrumLine: "linear-gradient(90deg, #e8d9c1, #9baf88 55%, #657644)",
  },
  {
    id: "rose-mint",
    nameKey: "settings.prismAtmoRoseMint",
    backdropSwatch: { light: "#f0d9cf", dark: "#2b1f20" },
    spectrumSwatch: "linear-gradient(135deg, #b8f2d6, #3ed3a4 55%, #0e8f6e)",
    previewBackdrop: {
      light:
        "radial-gradient(54% 46% at 18% 86%, rgba(255, 198, 168, 0.52), transparent 72%), radial-gradient(50% 46% at 82% 18%, rgba(255, 227, 232, 0.78), transparent 72%), linear-gradient(170deg, #f4efec, #eae2de)",
      dark:
        "radial-gradient(54% 46% at 18% 86%, rgba(255, 160, 135, 0.20), transparent 72%), radial-gradient(50% 46% at 82% 18%, rgba(255, 200, 212, 0.16), transparent 72%), linear-gradient(170deg, #171213, #0f0d0e)",
    },
    previewSpectrumLine: "linear-gradient(90deg, #b8f2d6, #3ed3a4 55%, #0e8f6e)",
  },
];

export interface ThemePreviewPalette {
  canvas: string;
  surface: string;
  surfaceSubtle: string;
  glass: string;
  glassRaised: string;
  border: string;
  glassEdge: string;
  fg: string;
  fgMuted: string;
  accent: string;
  accentFg: string;
  success: string;
  warning: string;
  danger: string;
  backdropStyle: "grid" | "prism";
  backdropGradient?: string;
  liveAccent?: string;
}

export interface ThemePresetMeta {
  id: ThemePreset;
  nameKey: TranslationKey;
  descKey: TranslationKey;
  preview: {
    light: ThemePreviewPalette;
    dark: ThemePreviewPalette;
  };
}

export const THEME_PRESETS: readonly ThemePresetMeta[] = [
  {
    id: "frosted-grid",
    nameKey: "settings.themePresetFrostedGrid",
    descKey: "settings.themePresetFrostedGridDesc",
    preview: {
      light: {
        canvas: "#f6f6f3",
        surface: "#f1f1ec",
        surfaceSubtle: "#ebebe6",
        glass: "rgba(240, 240, 235, 0.86)",
        glassRaised: "rgba(29, 30, 27, 0.08)",
        border: "rgba(28, 29, 26, 0.14)",
        glassEdge: "rgba(28, 29, 26, 0.14)",
        fg: "#1b1c19",
        fgMuted: "#5f605a",
        accent: "#1d1e1b",
        accentFg: "#f7f7f3",
        success: "#3d6a3b",
        warning: "#855816",
        danger: "#a3392d",
        backdropStyle: "grid",
      },
      dark: {
        canvas: "#121311",
        surface: "#181916",
        surfaceSubtle: "#1e1f1b",
        glass: "rgba(30, 31, 27, 0.86)",
        glassRaised: "rgba(233, 232, 225, 0.10)",
        border: "rgba(255, 255, 255, 0.11)",
        glassEdge: "rgba(255, 255, 255, 0.11)",
        fg: "#ecebe5",
        fgMuted: "#90918a",
        accent: "#e9e8e1",
        accentFg: "#161714",
        success: "#94ba8f",
        warning: "#d8b066",
        danger: "#e48a7d",
        backdropStyle: "grid",
      },
    },
  },
  {
    id: "prism-glass",
    nameKey: "settings.themePresetPrismGlass",
    descKey: "settings.themePresetPrismGlassDesc",
    preview: {
      light: {
        canvas: "#ebeae6",
        surface: "rgba(255, 255, 255, 0.56)",
        surfaceSubtle: "rgba(255, 255, 255, 0.42)",
        glass: "rgba(255, 255, 255, 0.62)",
        glassRaised: "rgba(255, 255, 255, 0.90)",
        border: "rgba(24, 24, 26, 0.09)",
        glassEdge: "rgba(255, 255, 255, 0.92)",
        fg: "#18181a",
        fgMuted: "#5c5c61",
        accent: "#18181a",
        accentFg: "#f5f4f1",
        success: "#27693a",
        warning: "#85500b",
        danger: "#b3303a",
        backdropStyle: "prism",
        backdropGradient: PRISM_ATMOSPHERES[0].previewBackdrop.light,
        liveAccent: PRISM_ATMOSPHERES[0].previewSpectrumLine,
      },
      dark: {
        canvas: "#0f0f11",
        surface: "rgba(36, 36, 42, 0.60)",
        surfaceSubtle: "rgba(255, 255, 255, 0.06)",
        glass: "rgba(36, 36, 42, 0.68)",
        glassRaised: "rgba(255, 255, 255, 0.15)",
        border: "rgba(255, 255, 255, 0.11)",
        glassEdge: "rgba(255, 255, 255, 0.22)",
        fg: "#f2f1ee",
        fgMuted: "#a4a4ab",
        accent: "#f2f1ee",
        accentFg: "#18181a",
        success: "#86d39f",
        warning: "#f0bd6a",
        danger: "#ff9a9a",
        backdropStyle: "prism",
        backdropGradient: PRISM_ATMOSPHERES[0].previewBackdrop.dark,
        liveAccent: PRISM_ATMOSPHERES[0].previewSpectrumLine,
      },
    },
  },
];

const THEME_PRESET_SET = new Set<string>(THEME_PRESETS.map((p) => p.id));
const PRISM_ATMO_SET = new Set<string>(PRISM_ATMOSPHERES.map((a) => a.id));

export function isThemePreset(value: string | null | undefined): value is ThemePreset {
  return typeof value === "string" && THEME_PRESET_SET.has(value);
}

export function isPrismAtmosphere(value: string | null | undefined): value is PrismAtmosphere {
  return typeof value === "string" && PRISM_ATMO_SET.has(value);
}

export function getPrismAtmosphereMeta(id: PrismAtmosphere): PrismAtmosphereMeta {
  return PRISM_ATMOSPHERES.find((a) => a.id === id) ?? PRISM_ATMOSPHERES[0];
}
