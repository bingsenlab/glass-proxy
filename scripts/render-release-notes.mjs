#!/usr/bin/env node
/**
 * Extract the release section for a specific version from CHANGELOG.md and render
 * formatted GitHub Release notes (with installation instructions and Full Changelog link).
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

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractChangelogSection(markdown, version) {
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

function renderReleaseNotes({ version, section, repo, prevTag }) {
  const fullChangelogUrl = prevTag
    ? `https://github.com/${repo}/compare/${prevTag}...v${version}`
    : `https://github.com/${repo}/commits/v${version}`;

  return `${section}

## Installation

### macOS (Homebrew)

\`\`\`bash
brew upgrade --cask glass-proxy
# First-time install:
brew install --cask bingsenlab/tap/glass-proxy
\`\`\`

### Direct Download

- **macOS (Apple Silicon)**: \`GlassProxy_${version}_aarch64.dmg\` (Developer ID signed & Apple notarized)
- **macOS (Intel)**: \`GlassProxy_${version}_x64.dmg\` (Developer ID signed & Apple notarized)
- **Windows (x64)**: \`GlassProxy_${version}_x64_en-US.msi\` or \`GlassProxy_${version}_x64-setup.exe\`
- **Checksums**: verify downloads with \`SHA256SUMS.txt\`

**Full Changelog**: ${fullChangelogUrl}
`;
}

function main() {
  const version = (getArgValue("--version") || "").replace(/^v/, "").trim();
  const changelogPath = path.resolve(
    getArgValue("--changelog") || path.join(rootDir, "CHANGELOG.md"),
  );
  const repo = (getArgValue("--repo") || "bingsenlab/glass-proxy").trim();
  const prevTag = (getArgValue("--prev-tag") || "").trim();
  const outPath = getArgValue("--out");
  const allowMissing = process.argv.includes("--allow-missing");

  if (!version || !/^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`Invalid --version '${version}'`);
  }
  if (!fs.existsSync(changelogPath)) {
    throw new Error(`Changelog file not found: ${changelogPath}`);
  }

  const markdown = fs.readFileSync(changelogPath, "utf8");
  const section = extractChangelogSection(markdown, version);
  if (!section) {
    if (allowMissing) {
      console.log(
        `[render-release-notes] No CHANGELOG.md section found for v${version}; falling back to auto-generated notes.`,
      );
      return;
    }
    throw new Error(`Could not find a non-empty '## [${version}]' section in ${changelogPath}`);
  }

  const notes = renderReleaseNotes({ version, section, repo, prevTag });
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, notes, "utf8");
    console.log(`[render-release-notes] Wrote ${resolved} (v${version})`);
  } else {
    process.stdout.write(notes);
  }
}

try {
  main();
} catch (err) {
  console.error("[render-release-notes] FAILED:", err.message || err);
  process.exit(1);
}
