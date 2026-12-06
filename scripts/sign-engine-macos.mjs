#!/usr/bin/env node
/**
 * Recursively sign all Mach-O binaries inside `src-tauri/resources/engine/`
 * (PyInstaller `--onedir` sidecar) with Developer ID + Hardened Runtime + secure timestamp
 * BEFORE Tauri bundles and signs `GlassProxy.app`.
 *
 * Strictly skips archive files such as `Mitmproxy Redirector.app.tar` (already signed upstream).
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const engineDir = path.join(rootDir, "src-tauri", "resources", "engine");
const binariesDir = path.join(rootDir, "src-tauri", "binaries");
const mainExecutable = path.join(engineDir, "glass-engine");
const engineEntitlements = path.join(rootDir, "src-tauri", "entitlements.engine.plist");

const SKIP_ARCHIVE_EXTS = new Set([".tar", ".tgz", ".gz", ".zip", ".xz", ".bz2", ".dmg"]);

function getArgValue(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < process.argv.length) {
    return process.argv[idx + 1];
  }
  return null;
}

function collectFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      continue;
    }
    if (entry.isDirectory()) {
      collectFiles(fullPath, out);
    } else if (entry.isFile()) {
      out.push(fullPath);
    }
  }
  return out;
}

function isMachO(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (SKIP_ARCHIVE_EXTS.has(ext)) {
    return false;
  }
  const output = execFileSync("file", ["-b", filePath], { encoding: "utf8" });
  return output.includes("Mach-O");
}

function codesign(filePath, identity, entitlementsPath = null) {
  const args = ["--force", "--timestamp", "--options", "runtime", "--sign", identity];
  if (entitlementsPath) {
    args.push("--entitlements", entitlementsPath);
  }
  args.push(filePath);
  execFileSync("codesign", args, { stdio: "inherit" });
}

function verifyCodesign(filePath) {
  execFileSync("codesign", ["--verify", "--strict", "--verbose=2", filePath], {
    stdio: "pipe",
  });
}

function collectFrameworks(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink() || !entry.isDirectory()) {
      continue;
    }
    const fullPath = path.join(dir, entry.name);
    if (entry.name.endsWith(".framework")) {
      out.push(fullPath);
    } else {
      collectFrameworks(fullPath, out);
    }
  }
  return out;
}

function main() {
  if (process.platform !== "darwin") {
    console.log("[sign-engine] Non-macOS platform detected; skipping.");
    return;
  }

  const requireSigning = process.argv.includes("--require-signing");
  const identity = (getArgValue("--identity") || process.env.APPLE_SIGNING_IDENTITY || "").trim();

  if (!identity) {
    if (requireSigning) {
      throw new Error(
        "APPLE_SIGNING_IDENTITY is required when --require-signing is passed.",
      );
    }
    console.log(
      "[sign-engine] APPLE_SIGNING_IDENTITY is not set; skipping sidecar signing (ad-hoc mode).",
    );
    return;
  }

  if (!fs.existsSync(mainExecutable)) {
    throw new Error(
      `Expected PyInstaller sidecar executable at ${mainExecutable}. Run \`pnpm engine:build\` first.`,
    );
  }
  if (!fs.existsSync(engineEntitlements)) {
    throw new Error(`Missing engine entitlements file at ${engineEntitlements}`);
  }

  const allFiles = collectFiles(engineDir);
  const machOFiles = allFiles.filter(isMachO);
  const frameworks = collectFrameworks(engineDir).sort(
    (a, b) => b.split(path.sep).length - a.split(path.sep).length || a.localeCompare(b),
  );
  const mainResolved = path.resolve(mainExecutable);

  // Sign deepest nested shared libraries first (inside-out), then any .framework bundles, then main executable.
  const nestedBinaries = machOFiles
    .filter((f) => path.resolve(f) !== mainResolved)
    .sort((a, b) => b.split(path.sep).length - a.split(path.sep).length || a.localeCompare(b));

  console.log(
    `[sign-engine] Signing ${nestedBinaries.length} nested Mach-O libraries, ${frameworks.length} frameworks + glass-engine with "${identity}"`,
  );

  for (const bin of nestedBinaries) {
    const rel = path.relative(engineDir, bin);
    console.log(`  signing ${rel}`);
    codesign(bin, identity);
    verifyCodesign(bin);
  }

  for (const fw of frameworks) {
    const rel = path.relative(engineDir, fw);
    console.log(`  signing framework ${rel}`);
    codesign(fw, identity);
    verifyCodesign(fw);
  }

  console.log("  signing glass-engine (with entitlements.engine.plist)");
  codesign(mainExecutable, identity, engineEntitlements);
  verifyCodesign(mainExecutable);

  let signedCliCount = 0;
  if (fs.existsSync(binariesDir)) {
    const cliBins = collectFiles(binariesDir).filter(isMachO);
    for (const cliBin of cliBins) {
      const rel = path.relative(rootDir, cliBin);
      console.log(`  signing bundled CLI ${rel}`);
      codesign(cliBin, identity);
      verifyCodesign(cliBin);
      signedCliCount += 1;
    }
  }

  console.log(
    `[sign-engine] Successfully signed and verified ${nestedBinaries.length + 1} engine Mach-O binaries, ${frameworks.length} frameworks, and ${signedCliCount} bundled CLI binary(ies).`,
  );
}

try {
  main();
} catch (err) {
  console.error("[sign-engine] FAILED:", err.message || err);
  process.exit(1);
}
