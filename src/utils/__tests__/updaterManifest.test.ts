// @vitest-environment node
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error -- ESM Node script exported for unit verification
import { buildUpdaterManifest, extractChangelogSection, verifyMinisignSignature } from "../../../scripts/render-updater-manifest.mjs";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gp-updater-manifest-"));
  tempDirs.push(dir);
  return dir;
}

/**
 * Generate a real Ed25519 Minisign keypair + base64-wrapped Tauri pubkey string.
 */
function generateMinisignTestKeypair(keyIdHex = "0102030405060708") {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPub = spki.subarray(spki.length - 32);
  const keyId = Buffer.from(keyIdHex, "hex");
  const pubPayload = Buffer.concat([Buffer.from("RW", "utf8"), keyId, rawPub]);
  // Minisign pubkey header uses 0x45 0x64 ("Ed")
  pubPayload[0] = 0x45;
  pubPayload[1] = 0x64;
  const pubFileText = `untrusted comment: minisign public key: ${keyIdHex.toUpperCase()}\n${pubPayload.toString("base64")}\n`;
  const pubkeyBase64 = Buffer.from(pubFileText, "utf8").toString("base64");
  return { keyId, privateKey, pubkeyBase64 };
}

/**
 * Produce a real prehashed Minisign `.sig` payload (Tauri base64-wrapped 4-line format).
 */
function signMinisignPrehashed(
  artifactBytes: Buffer,
  privateKey: crypto.KeyObject,
  keyId: Buffer,
  fileName: string,
  version: string,
): string {
  const digest = crypto.createHash("blake2b512").update(artifactBytes).digest();
  const primarySig = crypto.sign(null, digest, privateKey);
  const bin1 = Buffer.concat([Buffer.from([0x45, 0x44]), keyId, primarySig]);
  const trustedComment = `timestamp:1760000000\tfile:${fileName}\tversion:${version}\tprehashed`;
  const globalPayload = Buffer.concat([primarySig, Buffer.from(trustedComment, "utf8")]);
  const globalSig = crypto.sign(null, globalPayload, privateKey);
  const sigText = [
    "untrusted comment: signature from minisign secret key",
    bin1.toString("base64"),
    `trusted comment: ${trustedComment}`,
    globalSig.toString("base64"),
    "",
  ].join("\n");
  return Buffer.from(sigText, "utf8").toString("base64");
}

function writeSignedArtifact(
  dir: string,
  fileName: string,
  content: string,
  keypair: ReturnType<typeof generateMinisignTestKeypair>,
  version: string,
) {
  const bytes = Buffer.from(content, "utf8");
  const sig = signMinisignPrehashed(bytes, keypair.privateKey, keypair.keyId, fileName, version);
  fs.writeFileSync(path.join(dir, fileName), bytes);
  fs.writeFileSync(path.join(dir, `${fileName}.sig`), sig, "utf8");
  return { bytes, sig };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("render-updater-manifest", () => {
  it("extracts the exact version section from CHANGELOG.md", () => {
    const md = [
      "# Changelog",
      "",
      "## [0.3.2] - 2026-12-10",
      "",
      "### Added",
      "- Multi-theme support (Frosted Grid & Prism Glass).",
      "",
      "## [0.3.1] - 2026-12-09",
      "",
      "### Added",
      "- In-app auto-updater.",
      "",
    ].join("\n");

    expect(extractChangelogSection(md, "0.3.2")).toBe(
      "### Added\n- Multi-theme support (Frosted Grid & Prism Glass).",
    );
    expect(extractChangelogSection(md, "0.3.1")).toBe("### Added\n- In-app auto-updater.");
    expect(extractChangelogSection(md, "9.9.9")).toBeNull();
  });

  it("builds & cryptographically verifies 3-platform + Windows MSI manifest", () => {
    const dir = createTempDir();
    const kp = generateMinisignTestKeypair();

    const arm64 = writeSignedArtifact(dir, "GlassProxy_0.3.2_aarch64.app.tar.gz", "arm64-tar", kp, "0.3.2");
    const x64 = writeSignedArtifact(dir, "GlassProxy_0.3.2_x64.app.tar.gz", "x64-tar", kp, "0.3.2");
    const nsis = writeSignedArtifact(dir, "GlassProxy_0.3.2_x64-setup.exe", "win-nsis-exe", kp, "0.3.2");
    const msi = writeSignedArtifact(dir, "GlassProxy_0.3.2_x64_en-US.msi", "win-msi-pkg", kp, "0.3.2");

    const manifest = buildUpdaterManifest({
      version: "v0.3.2",
      repo: "bingsenlab/glass-proxy",
      artifactsDir: dir,
      notes: "### Added\n- Prism Glass theme.",
      pubDate: "2026-12-10T00:00:00Z",
      pubkey: kp.pubkeyBase64,
    });

    expect(manifest.version).toBe("0.3.2");
    expect(manifest.pub_date).toBe("2026-12-10T00:00:00Z");
    expect(manifest.notes).toBe("### Added\n- Prism Glass theme.");
    expect(manifest.platforms).toEqual({
      "darwin-aarch64": {
        signature: arm64.sig,
        url: "https://github.com/bingsenlab/glass-proxy/releases/download/v0.3.2/GlassProxy_0.3.2_aarch64.app.tar.gz",
      },
      "darwin-x86_64": {
        signature: x64.sig,
        url: "https://github.com/bingsenlab/glass-proxy/releases/download/v0.3.2/GlassProxy_0.3.2_x64.app.tar.gz",
      },
      "windows-x86_64": {
        signature: nsis.sig,
        url: "https://github.com/bingsenlab/glass-proxy/releases/download/v0.3.2/GlassProxy_0.3.2_x64-setup.exe",
      },
      "windows-x86_64-msi": {
        signature: msi.sig,
        url: "https://github.com/bingsenlab/glass-proxy/releases/download/v0.3.2/GlassProxy_0.3.2_x64_en-US.msi",
      },
    });

    // Reject stale-version artifacts (0.3.1 bundles MUST NOT satisfy 0.3.2)
    const staleDir = createTempDir();
    writeSignedArtifact(staleDir, "GlassProxy_0.3.1_aarch64.app.tar.gz", "old-arm64", kp, "0.3.1");
    writeSignedArtifact(staleDir, "GlassProxy_0.3.1_x64.app.tar.gz", "old-x64", kp, "0.3.1");
    writeSignedArtifact(staleDir, "GlassProxy_0.3.1_x64-setup.exe", "old-win", kp, "0.3.1");
    expect(() =>
      buildUpdaterManifest({
        version: "0.3.2",
        artifactsDir: staleDir,
        pubkey: kp.pubkeyBase64,
      }),
    ).toThrow(/Incomplete updater artifacts/);
  });

  it("rejects tampered artifact bytes, swapped signatures, or mismatched public keys", () => {
    const dir = createTempDir();
    const kp = generateMinisignTestKeypair("1111222233334444");
    const otherKp = generateMinisignTestKeypair("9999888877776666");

    const arm64 = writeSignedArtifact(dir, "GlassProxy_0.3.2_aarch64.app.tar.gz", "arm64-tar", kp, "0.3.2");
    const x64 = writeSignedArtifact(dir, "GlassProxy_0.3.2_x64.app.tar.gz", "x64-tar", kp, "0.3.2");
    writeSignedArtifact(dir, "GlassProxy_0.3.2_x64-setup.exe", "win-exe", kp, "0.3.2");

    // 1. Mismatched public key fails immediately
    expect(() =>
      buildUpdaterManifest({
        version: "0.3.2",
        artifactsDir: dir,
        pubkey: otherKp.pubkeyBase64,
      }),
    ).toThrow(/KeyID does not match/);

    // 2. Swapping signatures between arm64 and x64 fails cryptographic verification
    fs.writeFileSync(path.join(dir, "GlassProxy_0.3.2_aarch64.app.tar.gz.sig"), x64.sig, "utf8");
    expect(() =>
      buildUpdaterManifest({
        version: "0.3.2",
        artifactsDir: dir,
        pubkey: kp.pubkeyBase64,
      }),
    ).toThrow(/Signature verification failed/);

    // 3. Restoring signature then tampering artifact bytes fails verification
    fs.writeFileSync(path.join(dir, "GlassProxy_0.3.2_aarch64.app.tar.gz.sig"), arm64.sig, "utf8");
    fs.writeFileSync(path.join(dir, "GlassProxy_0.3.2_aarch64.app.tar.gz"), "tampered-tar");
    expect(() =>
      verifyMinisignSignature(Buffer.from("tampered-tar"), arm64.sig, kp.pubkeyBase64, "0.3.2"),
    ).toThrow(/signature verification failed/i);

    // 4. Artifact renamed to 0.3.2 but signed for version 0.3.1 MUST be rejected (prevents client SignedVersionMismatch)
    const renamedDir = createTempDir();
    writeSignedArtifact(renamedDir, "GlassProxy_0.3.2_aarch64.app.tar.gz", "arm64-old", kp, "0.3.1");
    writeSignedArtifact(renamedDir, "GlassProxy_0.3.2_x64.app.tar.gz", "x64-new", kp, "0.3.2");
    writeSignedArtifact(renamedDir, "GlassProxy_0.3.2_x64-setup.exe", "win-new", kp, "0.3.2");
    expect(() =>
      buildUpdaterManifest({
        version: "0.3.2",
        artifactsDir: renamedDir,
        pubkey: kp.pubkeyBase64,
      }),
    ).toThrow(/signed version mismatch/i);
  });
});
