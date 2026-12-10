// @vitest-environment node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const SCRIPT_PATH = path.resolve(process.cwd(), "scripts", "render-updater-manifest.mjs");
const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "glassproxy-updater-manifest-"));
  tempDirs.push(dir);
  return dir;
}

function runManifestScript(args: string[]) {
  return spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    encoding: "utf8",
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("render-updater-manifest CLI", () => {
  it("builds a complete 3-platform Tauri v2 latest.json with CHANGELOG notes", () => {
    const dir = createTempDir();
    const version = "0.3.1";
    const changelogPath = path.join(dir, "CHANGELOG.md");
    const outPath = path.join(dir, "latest.json");

    fs.writeFileSync(
      changelogPath,
      `# Changelog

## [0.3.1] - 2026-12-10

### Added
- In-app auto updater powered by Tauri v2.

## [0.3.0] - 2026-12-07

### Added
- Native CLI.
`,
      "utf8",
    );

    const files: Record<string, string> = {
      [`GlassProxy_${version}_aarch64.app.tar.gz`]: "arm64-tar",
      [`GlassProxy_${version}_aarch64.app.tar.gz.sig`]: "SIG_ARM64_CONTENT\n",
      [`GlassProxy_${version}_x64.app.tar.gz`]: "x64-tar",
      [`GlassProxy_${version}_x64.app.tar.gz.sig`]: "SIG_X64_CONTENT\n",
      [`GlassProxy_${version}_x64-setup.exe`]: "win-nsis",
      [`GlassProxy_${version}_x64-setup.exe.sig`]: "SIG_WIN_CONTENT\n",
    };
    for (const [name, content] of Object.entries(files)) {
      fs.writeFileSync(path.join(dir, name), content, "utf8");
    }

    const res = runManifestScript([
      "--version",
      version,
      "--repo",
      "bingsenlab/glass-proxy",
      "--artifacts-dir",
      dir,
      "--changelog",
      changelogPath,
      "--pub-date",
      "2026-12-10T05:00:00Z",
      "--out",
      outPath,
    ]);

    expect(res.status).toBe(0);
    const manifest = JSON.parse(fs.readFileSync(outPath, "utf8"));
    expect(manifest).toEqual({
      version: "0.3.1",
      notes: "### Added\n- In-app auto updater powered by Tauri v2.",
      pub_date: "2026-12-10T05:00:00Z",
      platforms: {
        "darwin-aarch64": {
          signature: "SIG_ARM64_CONTENT",
          url: "https://github.com/bingsenlab/glass-proxy/releases/download/v0.3.1/GlassProxy_0.3.1_aarch64.app.tar.gz",
        },
        "darwin-x86_64": {
          signature: "SIG_X64_CONTENT",
          url: "https://github.com/bingsenlab/glass-proxy/releases/download/v0.3.1/GlassProxy_0.3.1_x64.app.tar.gz",
        },
        "windows-x86_64": {
          signature: "SIG_WIN_CONTENT",
          url: "https://github.com/bingsenlab/glass-proxy/releases/download/v0.3.1/GlassProxy_0.3.1_x64-setup.exe",
        },
      },
    });
  });

  it("fails closed when any platform signature is missing or empty", () => {
    const dir = createTempDir();
    fs.writeFileSync(path.join(dir, "GlassProxy_0.3.1_aarch64.app.tar.gz"), "arm64");
    fs.writeFileSync(path.join(dir, "GlassProxy_0.3.1_aarch64.app.tar.gz.sig"), "SIG_ARM64");

    const partialFail = runManifestScript([
      "--version",
      "0.3.1",
      "--artifacts-dir",
      dir,
    ]);
    expect(partialFail.status).toBe(1);
    expect(partialFail.stderr).toMatch(/Incomplete updater artifacts/);

    fs.writeFileSync(path.join(dir, "GlassProxy_0.3.1_aarch64.app.tar.gz.sig"), "   \n");
    const emptySigFail = runManifestScript([
      "--version",
      "0.3.1",
      "--artifacts-dir",
      dir,
      "--allow-partial",
    ]);
    expect(emptySigFail.status).toBe(1);
    expect(emptySigFail.stderr).toMatch(/Signature file is empty/);
  });
});
