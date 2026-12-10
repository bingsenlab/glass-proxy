#!/usr/bin/env node
/**
 * Generate Tauri v2 static updater manifest (`latest.json`) by combining:
 *   - Exact version-matched multi-platform signed updater bundles & `.sig` files
 *   - Cryptographic Minisign signature verification against the client-trusted public key
 *   - Pure release notes section extracted from CHANGELOG.md
 *
 * Expected artifact filenames inside `--artifacts-dir`:
 *   - darwin-aarch64     : GlassProxy_<ver>_aarch64.app.tar.gz (+ .sig) [required]
 *   - darwin-x86_64      : GlassProxy_<ver>_x64.app.tar.gz (+ .sig)     [required]
 *   - windows-x86_64     : GlassProxy_<ver>_x64-setup.exe (+ .sig)      [required]
 *   - windows-x86_64-msi : GlassProxy_<ver>_x64_en-US.msi (+ .sig)      [included when MSI exists]
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

// ASN.1 SPKI DER prefix for raw 32-byte Ed25519 public keys
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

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

function decodeBase64Strict(b64, label) {
  const clean = String(b64 || "").trim();
  if (!clean || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 !== 0) {
    throw new Error(`Invalid base64 encoding in ${label}`);
  }
  return Buffer.from(clean, "base64");
}

/**
 * Decode a Tauri updater base64-wrapped Minisign public key (`plugins.updater.pubkey`).
 */
export function decodeMinisignPublicKey(pubkeyBase64) {
  const text = decodeBase64Strict(pubkeyBase64, "Minisign public key").toString("utf8");
  const lines = text.split(/\r?\n/).filter((l) => l.length > 0);
  if (lines.length < 2) {
    throw new Error("Invalid Minisign public key format (expected comment + key line)");
  }
  const raw = decodeBase64Strict(lines[1], "Minisign public key payload");
  if (raw.length !== 42) {
    throw new Error(`Invalid Minisign public key length (${raw.length}, expected 42)`);
  }
  const alg0 = raw[0];
  const alg1 = raw[1];
  if (alg0 !== 0x45 || (alg1 !== 0x64 && alg1 !== 0x44)) {
    throw new Error("Unsupported Minisign public key algorithm");
  }
  const keyId = raw.subarray(2, 10);
  const rawKey = raw.subarray(10, 42);
  const keyObject = crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, rawKey]),
    format: "der",
    type: "spki",
  });
  return { keyId, keyObject };
}

/**
 * Extract the `version:<semver>` tab-separated field from a Minisign trusted comment,
 * matching `tauri-plugin-updater`'s `signed_version()` parser.
 */
export function extractSignedVersion(trustedComment) {
  for (const field of String(trustedComment || "").split("\t")) {
    if (field.startsWith("version:")) {
      const value = field.slice("version:".length).trim();
      return value || null;
    }
  }
  return null;
}

/**
 * Cryptographically verify a Tauri `.sig` file (base64-wrapped 4-line Minisign signature)
 * against artifact bytes and the client-trusted public key — matching `minisign-verify`
 * and `verify_signed_version` in `tauri-plugin-updater` byte-for-byte.
 */
export function verifyMinisignSignature(
  artifactBytes,
  signatureBase64,
  pubkeyBase64,
  expectedVersion = null,
) {
  const { keyId: pubKeyId, keyObject } = decodeMinisignPublicKey(pubkeyBase64);
  const sigText = decodeBase64Strict(signatureBase64, "Minisign signature").toString("utf8");
  const lines = sigText.split(/\r?\n/).filter((l) => l.length > 0);
  if (lines.length < 4) {
    throw new Error("Invalid Minisign signature format (expected 4 lines)");
  }
  const bin1 = decodeBase64Strict(lines[1], "Minisign primary signature");
  if (bin1.length !== 74) {
    throw new Error(`Invalid Minisign primary signature length (${bin1.length}, expected 74)`);
  }
  const trustedLine = lines[2];
  if (!trustedLine.startsWith("trusted comment: ")) {
    throw new Error("Invalid Minisign trusted comment header");
  }
  const trustedComment = trustedLine.slice("trusted comment: ".length);
  const globalSig = decodeBase64Strict(lines[3], "Minisign global signature");
  if (globalSig.length !== 64) {
    throw new Error(`Invalid Minisign global signature length (${globalSig.length}, expected 64)`);
  }

  const alg0 = bin1[0];
  const alg1 = bin1[1];
  let isPrehashed;
  if (alg0 === 0x45 && alg1 === 0x44) {
    isPrehashed = true;
  } else if (alg0 === 0x45 && alg1 === 0x64) {
    isPrehashed = false;
  } else {
    throw new Error("Unsupported Minisign signature algorithm");
  }

  const sigKeyId = bin1.subarray(2, 10);
  if (!sigKeyId.equals(pubKeyId)) {
    throw new Error("Minisign signature KeyID does not match configured public key");
  }

  const primarySig = bin1.subarray(10, 74);
  const message = isPrehashed
    ? crypto.createHash("blake2b512").update(artifactBytes).digest()
    : artifactBytes;

  if (!crypto.verify(null, message, keyObject, primarySig)) {
    throw new Error("Minisign artifact signature verification failed");
  }

  const globalPayload = Buffer.concat([primarySig, Buffer.from(trustedComment, "utf8")]);
  if (!crypto.verify(null, globalPayload, keyObject, globalSig)) {
    throw new Error("Minisign global signature verification failed");
  }

  const signedVersion = extractSignedVersion(trustedComment);
  if (expectedVersion && signedVersion) {
    const cleanSigned = signedVersion.replace(/^v/, "");
    const cleanExpected = String(expectedVersion).replace(/^v/, "").trim();
    if (cleanSigned !== cleanExpected) {
      throw new Error(
        `Minisign signed version mismatch (signed=${signedVersion}, expected=${cleanExpected})`,
      );
    }
  }

  return { trustedComment, signedVersion, isPrehashed };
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
  const findExact = (exactName) => (entries.includes(exactName) ? exactName : null);

  // Match version-specific MSI installers such as `GlassProxy_<ver>_x64_en-US.msi`
  const msiPattern = new RegExp(
    `^${escapeRegExp(productName)}_${escapeRegExp(version)}_x64(?:_[A-Za-z0-9-]+)?\\.msi$`,
  );
  const msiMatches = entries.filter((name) => msiPattern.test(name)).sort();
  if (msiMatches.length > 1) {
    throw new Error(
      `Multiple matching MSI installers found for v${version}: ${msiMatches.join(", ")}`,
    );
  }
  const msiFile = msiMatches[0] || null;

  const specs = [
    {
      target: "darwin-aarch64",
      file: findExact(`${productName}_${version}_aarch64.app.tar.gz`),
      required: true,
    },
    {
      target: "darwin-x86_64",
      file: findExact(`${productName}_${version}_x64.app.tar.gz`),
      required: true,
    },
    {
      target: "windows-x86_64",
      file: findExact(`${productName}_${version}_x64-setup.exe`),
      required: true,
    },
    {
      target: "windows-x86_64-msi",
      file: msiFile,
      required: Boolean(msiFile),
    },
  ];

  return specs;
}

export function loadDefaultUpdaterPubkey(configPath = path.join(rootDir, "src-tauri", "tauri.conf.json")) {
  if (!fs.existsSync(configPath)) return null;
  const conf = JSON.parse(fs.readFileSync(configPath, "utf8"));
  const key = conf?.plugins?.updater?.pubkey;
  return typeof key === "string" && key.trim() ? key.trim() : null;
}

export function buildUpdaterManifest({
  version,
  repo = "bingsenlab/glass-proxy",
  artifactsDir,
  notes,
  pubDate = new Date().toISOString(),
  productName = "GlassProxy",
  allowPartial = false,
  pubkey = null,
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
      if (spec.required) {
        missing.push(`${spec.target} (missing exact v${cleanVersion} bundle artifact)`);
      }
      continue;
    }
    const artifactPath = path.join(artifactsDir, spec.file);
    const sigFile = `${spec.file}.sig`;
    const sigPath = path.join(artifactsDir, sigFile);
    if (!fs.existsSync(sigPath)) {
      if (spec.required) {
        missing.push(`${spec.target} (missing signature ${sigFile})`);
      }
      continue;
    }
    const signature = fs.readFileSync(sigPath, "utf8").trim();
    if (!signature) {
      throw new Error(`Signature file is empty: ${sigPath}`);
    }
    if (pubkey) {
      const artifactBytes = fs.readFileSync(artifactPath);
      try {
        verifyMinisignSignature(artifactBytes, signature, pubkey, cleanVersion);
      } catch (err) {
        throw new Error(
          `Signature verification failed for ${spec.target} (${spec.file}): ${err.message || err}`,
        );
      }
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
  const skipVerify = argv.includes("--no-verify");
  const explicitPubkey = getArgValue(argv, "--pubkey");
  const pubkeyConfig = getArgValue(argv, "--pubkey-config");

  const pubkey = skipVerify
    ? null
    : explicitPubkey?.trim() ||
      loadDefaultUpdaterPubkey(
        pubkeyConfig ? path.resolve(pubkeyConfig) : path.join(rootDir, "src-tauri", "tauri.conf.json"),
      );

  if (!skipVerify && !pubkey) {
    throw new Error(
      "Updater public key not found in src-tauri/tauri.conf.json; pass --pubkey or --no-verify.",
    );
  }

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
    pubkey,
  });

  const json = `${JSON.stringify(manifest, null, 2)}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, json, "utf8");
    console.log(
      `[render-updater-manifest] Verified & wrote ${resolved} (v${manifest.version}, targets=${Object.keys(manifest.platforms).join(",")})`,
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
