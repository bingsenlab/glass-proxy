#!/usr/bin/env node
/**
 * Verify that GlassProxy version numbers stay strictly synchronized across:
 *   - package.json
 *   - src-tauri/tauri.conf.json
 *   - src-tauri/Cargo.toml
 *   - engine/pyproject.toml
 * Optionally validates against a release tag via `--tag vX.Y.Z`.
 */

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

function readTomlSectionVersion(filePath, sectionName) {
  const text = fs.readFileSync(filePath, "utf8");
  const lines = text.split(/\r?\n/);
  let inSection = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("[")) {
      inSection = trimmed === `[${sectionName}]`;
      continue;
    }
    if (inSection) {
      const m = trimmed.match(/^version\s*=\s*"([^"]+)"/);
      if (m) {
        return m[1];
      }
    }
  }
  throw new Error(`Could not find version under [${sectionName}] in ${filePath}`);
}

function main() {
  const pkgVersion = JSON.parse(
    fs.readFileSync(path.join(rootDir, "package.json"), "utf8"),
  ).version;
  const tauriVersion = JSON.parse(
    fs.readFileSync(path.join(rootDir, "src-tauri", "tauri.conf.json"), "utf8"),
  ).version;
  const cargoVersion = readTomlSectionVersion(
    path.join(rootDir, "src-tauri", "Cargo.toml"),
    "package",
  );
  const pyVersion = readTomlSectionVersion(
    path.join(rootDir, "engine", "pyproject.toml"),
    "project",
  );

  const versions = {
    "package.json": pkgVersion,
    "src-tauri/tauri.conf.json": tauriVersion,
    "src-tauri/Cargo.toml": cargoVersion,
    "engine/pyproject.toml": pyVersion,
  };

  const unique = new Set(Object.values(versions));
  if (unique.size !== 1) {
    console.error("[check-version] Version mismatch detected across manifests:");
    for (const [file, ver] of Object.entries(versions)) {
      console.error(`  ${file}: ${ver}`);
    }
    process.exit(1);
  }

  const unified = pkgVersion;
  const tagArg = getArgValue("--tag");
  if (tagArg) {
    const normalizedTag = tagArg.replace(/^refs\/tags\//, "").replace(/^v/, "");
    if (normalizedTag !== unified) {
      console.error(
        `[check-version] Release tag '${tagArg}' (${normalizedTag}) does not match manifest version '${unified}'.`,
      );
      process.exit(1);
    }
    console.log(`[check-version] OK: all manifests match release tag v${unified}`);
    return;
  }

  console.log(`[check-version] OK: all 4 manifests synchronized at v${unified}`);
}

main();
