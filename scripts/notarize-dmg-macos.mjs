#!/usr/bin/env node
/**
 * Normalize macOS DMG filename, sign/notarize/staple the DMG (when credentials are present),
 * verify Gatekeeper acceptance on both GlassProxy.app and the DMG, and write SHA-256 checksums.
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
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

function run(cmd, args) {
  console.log(`> ${cmd} ${args.join(" ")}`);
  execFileSync(cmd, args, { stdio: "inherit", cwd: rootDir });
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function main() {
  if (process.platform !== "darwin") {
    console.log("[notarize-dmg] Non-macOS platform detected; skipping.");
    return;
  }

  const requireSigning = process.argv.includes("--require-signing");
  const skipNotarize = process.argv.includes("--skip-notarize");
  const archArg = getArgValue("--arch") || (process.arch === "arm64" ? "aarch64" : "x64");
  if (archArg !== "aarch64" && archArg !== "x64") {
    throw new Error(`Unsupported --arch '${archArg}'. Expected 'aarch64' or 'x64'.`);
  }
  const platformLabel = archArg === "aarch64" ? "macos-arm64" : "macos-x64";
  const targetTriple = getArgValue("--target");
  const outDir = path.resolve(rootDir, getArgValue("--out-dir") || "release-artifacts");

  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(rootDir, "src-tauri", "tauri.conf.json"), "utf8"),
  );
  const version = tauriConf.version;
  const productName = tauriConf.productName || "GlassProxy";

  const candidateTargetRoots = [
    path.join(rootDir, "target"),
    path.join(rootDir, "src-tauri", "target"),
  ];
  const targetBase =
    candidateTargetRoots
      .map((root) =>
        targetTriple
          ? path.join(root, targetTriple, "release", "bundle")
          : path.join(root, "release", "bundle"),
      )
      .find((dir) => fs.existsSync(path.join(dir, "dmg"))) ||
    (targetTriple
      ? path.join(rootDir, "target", targetTriple, "release", "bundle")
      : path.join(rootDir, "target", "release", "bundle"));
  const dmgDir = path.join(targetBase, "dmg");
  const appPath = path.join(targetBase, "macos", `${productName}.app`);

  if (!fs.existsSync(dmgDir)) {
    throw new Error(`DMG bundle directory not found: ${dmgDir}`);
  }
  const dmgFiles = fs.readdirSync(dmgDir).filter((f) => f.endsWith(".dmg"));
  if (dmgFiles.length === 0) {
    throw new Error(`No .dmg file found in ${dmgDir}`);
  }

  const sourceDmg = path.join(dmgDir, dmgFiles[0]);
  const normalizedName = `${productName}_${version}_${archArg}.dmg`;
  fs.mkdirSync(outDir, { recursive: true });
  const targetDmg = path.join(outDir, normalizedName);
  fs.copyFileSync(sourceDmg, targetDmg);
  console.log(`[notarize-dmg] Staged DMG -> ${path.relative(rootDir, targetDmg)}`);

  const identity = (process.env.APPLE_SIGNING_IDENTITY || "").trim();
  const apiKey = (process.env.APPLE_API_KEY || "").trim();
  const apiIssuer = (process.env.APPLE_API_ISSUER || "").trim();
  const apiKeyPath = (process.env.APPLE_API_KEY_PATH || "").trim();

  if (identity) {
    if (fs.existsSync(appPath)) {
      run("codesign", ["--verify", "--deep", "--strict", "--verbose=2", appPath]);
    }
    run("codesign", ["--force", "--timestamp", "--sign", identity, targetDmg]);
    run("codesign", ["--verify", "--verbose=2", targetDmg]);

    if (!skipNotarize && apiKey && apiIssuer && apiKeyPath) {
      if (!fs.existsSync(apiKeyPath)) {
        throw new Error(`APPLE_API_KEY_PATH does not exist: ${apiKeyPath}`);
      }
      run("xcrun", [
        "notarytool",
        "submit",
        targetDmg,
        "--key",
        apiKeyPath,
        "--key-id",
        apiKey,
        "--issuer",
        apiIssuer,
        "--wait",
      ]);
      run("xcrun", ["stapler", "staple", targetDmg]);
      run("xcrun", ["stapler", "validate", targetDmg]);
      run("spctl", ["-a", "-t", "open", "--context", "context:primary-signature", "-vv", targetDmg]);
      if (fs.existsSync(appPath)) {
        run("spctl", ["-a", "-t", "exec", "-vv", appPath]);
      }
    } else if (requireSigning && !skipNotarize) {
      throw new Error(
        "App Store Connect API Key env vars (APPLE_API_KEY, APPLE_API_ISSUER, APPLE_API_KEY_PATH) are required when --require-signing is passed.",
      );
    } else {
      console.log("[notarize-dmg] API Key not set or --skip-notarize passed; skipping DMG notarization.");
    }
  } else if (requireSigning) {
    throw new Error("APPLE_SIGNING_IDENTITY is required when --require-signing is passed.");
  } else {
    console.log("[notarize-dmg] APPLE_SIGNING_IDENTITY not set; keeping unsigned ad-hoc DMG.");
  }

  const checksumLines = [];
  const dmgHash = sha256File(targetDmg);
  checksumLines.push(`${dmgHash}  ${normalizedName}`);
  console.log(`[notarize-dmg] SHA-256: ${dmgHash}  ${normalizedName}`);

  // Stage & normalize Tauri updater archive (`*.app.tar.gz` + matching `.sig`) with architecture
  // suffix so macOS arm64 and x64 artifacts never collide when uploaded to a single GitHub Release.
  const macosBundleDir = path.join(targetBase, "macos");
  if (fs.existsSync(macosBundleDir)) {
    const macosFiles = fs.readdirSync(macosBundleDir);
    const updaterTars = macosFiles.filter((f) => f.endsWith(".app.tar.gz"));
    const expectedDefaultTar = `${productName}.app.tar.gz`;
    let updaterTar = null;
    if (updaterTars.includes(expectedDefaultTar)) {
      updaterTar = expectedDefaultTar;
    } else if (updaterTars.length === 1) {
      updaterTar = updaterTars[0];
    } else if (updaterTars.length > 1) {
      throw new Error(
        `Multiple .app.tar.gz updater archives found in ${macosBundleDir}: ${updaterTars.join(", ")}`,
      );
    }

    const orphanSigs = macosFiles.filter(
      (f) => f.endsWith(".app.tar.gz.sig") && f !== (updaterTar ? `${updaterTar}.sig` : ""),
    );
    if (!updaterTar && orphanSigs.length > 0) {
      throw new Error(
        `Found updater signature ${orphanSigs[0]} in ${macosBundleDir} without matching .app.tar.gz archive.`,
      );
    }
    if (updaterTar) {
      const updaterSig = `${updaterTar}.sig`;
      const sigFullPath = path.join(macosBundleDir, updaterSig);
      if (!fs.existsSync(sigFullPath)) {
        throw new Error(
          `Found updater archive ${updaterTar} in ${macosBundleDir} without matching ${updaterSig} file.`,
        );
      }
      const normalizedTarName = `${productName}_${version}_${archArg}.app.tar.gz`;
      const normalizedSigName = `${normalizedTarName}.sig`;
      const targetTar = path.join(outDir, normalizedTarName);
      const targetSig = path.join(outDir, normalizedSigName);
      fs.copyFileSync(path.join(macosBundleDir, updaterTar), targetTar);
      fs.copyFileSync(sigFullPath, targetSig);
      console.log(
        `[notarize-dmg] Staged updater bundle -> ${path.relative(rootDir, targetTar)} (+ .sig)`,
      );
      const tarHash = sha256File(targetTar);
      checksumLines.push(`${tarHash}  ${normalizedTarName}`);
      console.log(`[notarize-dmg] SHA-256: ${tarHash}  ${normalizedTarName}`);
    }
  }

  const checksumPath = path.join(outDir, `SHA256SUMS-${platformLabel}.txt`);
  fs.writeFileSync(checksumPath, `${checksumLines.join("\n")}\n`, "utf8");
}

try {
  main();
} catch (err) {
  console.error("[notarize-dmg] FAILED:", err.message || err);
  process.exit(1);
}
