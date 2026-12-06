#!/usr/bin/env node
/**
 * Build the native Rust `glassproxy` CLI (`crates/glass-cli`) in release mode,
 * stage it into `src-tauri/binaries/glassproxy-<target-triple>[.exe]` for Tauri
 * `externalBin` bundling, and run a `--version` smoke check.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

function getArgValue(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < process.argv.length) {
    return process.argv[idx + 1];
  }
  return null;
}

function detectHostTriple() {
  const out = execFileSync("rustc", ["-vV"], { encoding: "utf8", cwd: rootDir });
  const match = out.match(/^host:\s*(.+)$/m);
  if (!match) {
    throw new Error("Could not determine rustc host triple from `rustc -vV`.");
  }
  return match[1].trim();
}

function main() {
  const explicitTarget = getArgValue("--target");
  const triple = explicitTarget || detectHostTriple();
  const isWindows = triple.includes("windows");
  const ext = isWindows ? ".exe" : "";

  const cargoArgs = ["build", "--release", "-p", "glass-cli"];
  if (explicitTarget) {
    cargoArgs.push("--target", explicitTarget);
  }
  console.log(`[build-cli] Running: cargo ${cargoArgs.join(" ")}`);
  execFileSync("cargo", cargoArgs, { stdio: "inherit", cwd: rootDir });

  const builtBin = explicitTarget
    ? path.join(rootDir, "target", explicitTarget, "release", `glassproxy${ext}`)
    : path.join(rootDir, "target", "release", `glassproxy${ext}`);
  if (!fs.existsSync(builtBin)) {
    throw new Error(`Expected built CLI binary at ${builtBin}`);
  }

  const binariesDir = path.join(rootDir, "src-tauri", "binaries");
  fs.mkdirSync(binariesDir, { recursive: true });
  const stagedBin = path.join(binariesDir, `glassproxy-${triple}${ext}`);
  fs.copyFileSync(builtBin, stagedBin);
  if (!isWindows) {
    fs.chmodSync(stagedBin, 0o755);
  }
  console.log(`[build-cli] Staged ${path.relative(rootDir, stagedBin)}`);

  if (!explicitTarget || explicitTarget === detectHostTriple()) {
    const versionOut = execFileSync(stagedBin, ["--version"], { encoding: "utf8" }).trim();
    console.log(`[build-cli] Smoke test OK: ${versionOut}`);
  }
}

try {
  main();
} catch (err) {
  console.error("[build-cli] FAILED:", err.message || err);
  process.exit(1);
}
