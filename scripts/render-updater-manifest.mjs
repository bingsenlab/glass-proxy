#!/usr/bin/env node
/**
 * Generate Tauri v2 static updater manifest (`latest.json`) by combining:
 *   - Multi-platform signed updater bundles & `.sig` files collected during Release CI
 *   - Pure release notes section extracted from CHANGELOG.md
 *
 * Expected artifact filenames inside `--artifacts-dir`:
 *   - darwin-aarch64 : GlassProxy_<ver>_aarch64.app.tar.gz (+ .sig)
 *   - darwin-x86_64  : GlassProxy_<ver>_x64.app.tar.gz (+ .sig)
 *   - windows-x86_64 : GlassProxy_<ver>_x64-setup.exe (+ .sig)
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

function getArgValue(argv, flag) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) {
    return argv[idx + 1];
  }
  return null;
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function extractChangelogSection(markdown, version) {
  const lines = markdown.split(/\r?\n/);
  const headingPattern = new RegExp(
    `^##\\s+\\[?v?${escapeRegExp(version)}\\]?(?:\\s+-\\s+.*)?\\s*$`,
  );

  let startIdx = -1;
  for (let i = 0; i < lines.length; i += 1) {
    if (headingPattern.test(lines[i])) {
      startIdx = i + 1;
      break;
    }
  }
  if (startIdx === -1) {
    return null;
  }

  let endIdx = lines.length;
  for (let i = startIdx; i < lines.length; i += 1) {
    if (/^##\s+/.test(lines[i])) {
      endIdx = i;
      break;
    }
  }

  const section = lines.slice(startIdx, endIdx).join("\n").trim();
  return section || null;
}

export function resolvePlatformArtifacts(artifactsDir, version, productName = "GlassProxy") {
  const entries = fs.readdirSync(artifactsDir);
  const findExactOrMatch = (exactName, regex) => {
    if (entries.includes(exactName)) return exactName;
    return entries.find((name) => regex.test(name)) || null;
  };

  const specs = [
    {
      target: "darwin-aarch64",
      file: findExactOrMatch(
        `${productName}_${version}_aarch64.app.tar.gz`,
        /_(aarch64|arm64)\.app\.tar\.gz$/i,
      ),
    },
    {
      target: "darwin-x86_64",
      file: findExactOrMatch(
        `${productName}_${version}_x64.app.tar.gz`,
        /_(x64|x86_64)\.app\.tar\.gz$/i,
      ),
    },
    {
      target: "windows-x86_64",
      file: findExactOrMatch(
        `${productName}_${version}_x64-setup.exe`,
        /_x64-setup\.exe$/i,
      ),
    },
  ];

  return specs;
}

export function buildUpdaterManifest({
  version,
  repo = "bingsenlab/glass-proxy",
  artifactsDir,
  notes,
  pubDate = new Date().toISOString(),
  productName = "GlassProxy",
  allowPartial = false,
}) {
  const cleanVersion = String(version || "").replace(/^v/, "").trim();
  if (!cleanVersion || !/^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$/.test(cleanVersion)) {
    throw new Error(`Invalid version '${version}'`);
  }
  if (!artifactsDir || !fs.existsSync(artifactsDir)) {
    throw new Error(`Artifacts directory not found: ${artifactsDir}`);
  }

  const specs = resolvePlatformArtifacts(artifactsDir, cleanVersion, productName);
  const platforms = {};
  const missing = [];

  for (const spec of specs) {
    if (!spec.file) {
      missing.push(`${spec.target} (missing bundle artifact)`);
      continue;
    }
    const sigFile = `${spec.file}.sig`;
    const sigPath = path.join(artifactsDir, sigFile);
    if (!fs.existsSync(sigPath)) {
      missing.push(`${spec.target} (missing signature ${sigFile})`);
      continue;
    }
    const signature = fs.readFileSync(sigPath, "utf8").trim();
    if (!signature) {
      throw new Error(`Signature file is empty: ${sigPath}`);
    }
    const url = `https://github.com/${repo}/releases/download/v${cleanVersion}/${encodeURIComponent(spec.file)}`;
    platforms[spec.target] = {
      signature,
      url,
    };
  }

  if (missing.length > 0 && !allowPartial) {
    throw new Error(
      `Incomplete updater artifacts for v${cleanVersion}: ${missing.join("; ")}`,
    );
  }
  if (Object.keys(platforms).length === 0) {
    throw new Error(`No signed updater artifacts found in ${artifactsDir}`);
  }

  return {
    version: cleanVersion,
    notes: (notes || "").trim() || `GlassProxy v${cleanVersion}`,
    pub_date: pubDate,
    platforms,
  };
}

function main() {
  const argv = process.argv.slice(2);
  const version = (getArgValue(argv, "--version") || "").replace(/^v/, "").trim();
  const repo = (getArgValue(argv, "--repo") || "bingsenlab/glass-proxy").trim();
  const artifactsDir = path.resolve(getArgValue(argv, "--artifacts-dir") || "dist-artifacts");
  const changelogPath = path.resolve(
    getArgValue(argv, "--changelog") || path.join(rootDir, "CHANGELOG.md"),
  );
  const pubDate = (getArgValue(argv, "--pub-date") || new Date().toISOString()).trim();
  const outPath = getArgValue(argv, "--out");
  const allowPartial = argv.includes("--allow-partial");

  let notes = null;
  if (fs.existsSync(changelogPath)) {
    const markdown = fs.readFileSync(changelogPath, "utf8");
    notes = extractChangelogSection(markdown, version);
  }

  const manifest = buildUpdaterManifest({
    version,
    repo,
    artifactsDir,
    notes,
    pubDate,
    allowPartial,
  });

  const json = `${JSON.stringify(manifest, null, 2)}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, json, "utf8");
    console.log(
      `[render-updater-manifest] Wrote ${resolved} (v${manifest.version}, targets=${Object.keys(manifest.platforms).join(",")})`,
    );
  } else {
    process.stdout.write(json);
  }
}

const isCliEntry =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isCliEntry) {
  try {
    main();
  } catch (err) {
    console.error("[render-updater-manifest] FAILED:", err.message || err);
    process.exit(1);
  }
}
