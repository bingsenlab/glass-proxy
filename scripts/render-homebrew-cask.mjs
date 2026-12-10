#!/usr/bin/env node
/**
 * Render `Casks/glass-proxy.rb` for `bingsenlab/homebrew-tap` with dual-arch
 * Apple Silicon (aarch64) + Intel (x64) SHA-256 digests.
 */

import fs from "node:fs";
import path from "node:path";

function getArgValue(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < process.argv.length) {
    return process.argv[idx + 1];
  }
  return null;
}

function assertSha256(name, value) {
  if (!value || !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error(`Invalid ${name} SHA-256 digest: '${value || ""}' (expected 64 lowercase hex chars)`);
  }
}

function renderCask({ version, arm64Sha, x64Sha }) {
  return `cask "glass-proxy" do
  arch arm: "aarch64", intel: "x64"

  version "${version}"
  sha256 arm:   "${arm64Sha}",
         intel: "${x64Sha}"

  url "https://github.com/bingsenlab/glass-proxy/releases/download/v#{version}/GlassProxy_#{version}_#{arch}.dmg"
  name "GlassProxy"
  desc "Modern cross-platform network debugging proxy powered by mitmproxy"
  homepage "https://github.com/bingsenlab/glass-proxy"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :monterey"

  app "GlassProxy.app"
  binary "#{appdir}/GlassProxy.app/Contents/MacOS/glassproxy"

  zap trash: [
    "~/Library/Application Support/com.bingsenlab.glassproxy",
    "~/Library/Caches/com.bingsenlab.glassproxy",
    "~/Library/Preferences/com.bingsenlab.glassproxy.plist",
    "~/Library/Saved Application State/com.bingsenlab.glassproxy.savedState",
    "~/Library/WebKit/com.bingsenlab.glassproxy",
  ]
end
`;
}

function main() {
  const version = (getArgValue("--version") || "").replace(/^v/, "").trim();
  const arm64Sha = (getArgValue("--arm64-sha") || "").trim().toLowerCase();
  const x64Sha = (getArgValue("--x64-sha") || "").trim().toLowerCase();
  const outPath = getArgValue("--out");

  if (!version || !/^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`Invalid --version '${version}'`);
  }
  assertSha256("--arm64-sha", arm64Sha);
  assertSha256("--x64-sha", x64Sha);

  const content = renderCask({ version, arm64Sha, x64Sha });

  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, content, "utf8");
    console.log(`[render-homebrew-cask] Wrote ${resolved} (v${version})`);
  } else {
    process.stdout.write(content);
  }
}

try {
  main();
} catch (err) {
  console.error("[render-homebrew-cask] FAILED:", err.message || err);
  process.exit(1);
}
