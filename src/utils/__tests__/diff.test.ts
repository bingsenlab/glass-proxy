import { describe, expect, it } from "vitest";
import { computeHeaderDiff, computeLineDiff, prettyFormatJsonLossless } from "../diff";

describe("diff utilities", () => {
  it("pretty-formats JSON losslessly without rounding 64-bit integers", () => {
    const raw = '{"id":9007199254740993123,"empty":{},"arr":[],"nested":{"ok":true}}';
    const formatted = prettyFormatJsonLossless(raw);
    expect(formatted).not.toBeNull();
    expect(formatted).toContain("9007199254740993123");
    expect(formatted).toContain('"empty": {}');
    expect(formatted).toContain('"arr": []');
  });

  it("returns null for invalid JSON", () => {
    expect(prettyFormatJsonLossless("{invalid")).toBeNull();
  });

  it("diffs HTTP headers case-insensitively and tracks added/removed/changed", () => {
    const rows = computeHeaderDiff(
      [
        ["Content-Type", "application/json"],
        ["X-Remove", "old"],
        ["X-Change", "1"],
      ],
      [
        ["content-type", "application/json"],
        ["X-Change", "2"],
        ["X-Added", "new"],
      ],
    );
    const byKey = new Map(rows.map((r) => [r.key.toLowerCase(), r.status]));
    expect(byKey.get("content-type")).toBe("equal");
    expect(byKey.get("x-remove")).toBe("removed");
    expect(byKey.get("x-change")).toBe("changed");
    expect(byKey.get("x-added")).toBe("added");
  });

  it("computes accurate LCS line diff", () => {
    const res = computeLineDiff("a\nb\nc\nd", "a\nb2\nc\ne\nd");
    expect(res.equal).toBe(3);
    expect(res.removed).toBe(1);
    expect(res.added).toBe(2);
    expect(res.truncated).toBe(false);
  });
});
