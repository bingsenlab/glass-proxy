import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { en } from "@/i18n/en";
import { zhCN } from "@/i18n/zh-CN";
import {
  DEFAULT_PRISM_ATMOSPHERE,
  DEFAULT_THEME_PRESET,
  getPrismAtmosphereMeta,
  isPrismAtmosphere,
  isThemePreset,
  PRISM_ATMOSPHERES,
  THEME_PRESETS,
} from "../themes";

describe("theme preset registry", () => {
  it("registers Frosted Grid (default) and Prism Glass with complete light/dark previews", () => {
    const ids = THEME_PRESETS.map((p) => p.id);
    expect(ids).toEqual(["frosted-grid", "prism-glass"]);
    expect(DEFAULT_THEME_PRESET).toBe("frosted-grid");

    for (const preset of THEME_PRESETS) {
      expect(isThemePreset(preset.id)).toBe(true);
      expect(en[preset.nameKey].trim().length).toBeGreaterThan(0);
      expect(zhCN[preset.nameKey].trim().length).toBeGreaterThan(0);
      expect(en[preset.descKey].trim().length).toBeGreaterThan(0);
      expect(zhCN[preset.descKey].trim().length).toBeGreaterThan(0);

      for (const mode of ["light", "dark"] as const) {
        const pal = preset.preview[mode];
        expect(pal.canvas).toBeTruthy();
        expect(pal.surface).toBeTruthy();
        expect(pal.glassRaised).toBeTruthy();
        expect(pal.glassEdge).toBeTruthy();
        expect(pal.fg).toBeTruthy();
        expect(pal.accent).toBeTruthy();
      }
    }
  });

  it("registers all 4 paired Prism atmospheres with localized labels and day/night backdrops", () => {
    const ids = PRISM_ATMOSPHERES.map((a) => a.id);
    expect(ids).toEqual(["sage-coral", "neutral-aurora", "frost-olive", "rose-mint"]);
    expect(DEFAULT_PRISM_ATMOSPHERE).toBe("sage-coral");

    for (const atmo of PRISM_ATMOSPHERES) {
      expect(isPrismAtmosphere(atmo.id)).toBe(true);
      expect(getPrismAtmosphereMeta(atmo.id)).toEqual(atmo);
      expect(en[atmo.nameKey].trim().length).toBeGreaterThan(0);
      expect(zhCN[atmo.nameKey].trim().length).toBeGreaterThan(0);
      expect(atmo.backdropSwatch.light).toBeTruthy();
      expect(atmo.backdropSwatch.dark).toBeTruthy();
      expect(atmo.spectrumSwatch).toBeTruthy();
      expect(atmo.previewBackdrop.light).toBeTruthy();
      expect(atmo.previewBackdrop.dark).toBeTruthy();
      expect(atmo.previewSpectrumLine).toBeTruthy();
    }
  });

  it("rejects unknown theme preset and atmosphere identifiers", () => {
    expect(isThemePreset("unknown")).toBe(false);
    expect(isThemePreset("")).toBe(false);
    expect(isThemePreset(null)).toBe(false);
    expect(isThemePreset(undefined)).toBe(false);

    expect(isPrismAtmosphere("unknown")).toBe(false);
    expect(isPrismAtmosphere("")).toBe(false);
    expect(isPrismAtmosphere(null)).toBe(false);
    expect(isPrismAtmosphere(undefined)).toBe(false);
  });

  it("resets Frosted 10px grid tiling on Prism full-screen surfaces and defines forced-colors Canvas fallbacks", () => {
    const css = fs.readFileSync(
      path.resolve(__dirname, "../themes/prism-glass.css"),
      "utf8",
    );
    expect(css).toMatch(/\.gp-grid-paper\.h-screen\s*\{[^}]*background-size:\s*100%\s+100%/s);
    expect(css).toMatch(/\.gp-grid-paper\.h-screen\s*\{[^}]*background-repeat:\s*no-repeat/s);
    expect(css).toMatch(/@media\s*\(forced-colors:\s*active\)[\s\S]*background-color:\s*Canvas;/);
    expect(css).not.toContain("fonts.googleapis.com");
  });
});
