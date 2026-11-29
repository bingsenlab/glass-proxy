import { describe, expect, it } from "vitest";
import { en } from "../en";
import { translate } from "../index";
import { zhCN } from "../zh-CN";

function extractPlaceholders(str: string): string[] {
  return Array.from(str.matchAll(/\{(\w+)\}/g), (m) => m[1]).sort();
}

describe("i18n dictionaries", () => {
  it("keeps exact key parity between en and zh-CN", () => {
    const enKeys = Object.keys(en).sort();
    const zhKeys = Object.keys(zhCN).sort();
    expect(zhKeys).toEqual(enKeys);
  });

  it("keeps interpolation placeholders consistent between en and zh-CN", () => {
    for (const key of Object.keys(en) as (keyof typeof en)[]) {
      expect(zhCN[key].trim().length).toBeGreaterThan(0);
      expect(extractPlaceholders(zhCN[key]), `placeholder mismatch for ${key}`).toEqual(
        extractPlaceholders(en[key]),
      );
    }
  });

  it("interpolates variables accurately", () => {
    expect(translate("en", "toast.exportHarSuccess", { count: 12 })).toBe(
      "Exported HAR archive (12 entries).",
    );
    expect(translate("zh-CN", "toast.exportHarSuccess", { count: 12 })).toContain("12");
  });
});
