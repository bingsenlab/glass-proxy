#!/usr/bin/env node
/**
 * Build standalone PyInstaller `--onedir` Python sidecar and run an isolated smoke test
 * (stdin handshake -> HTTP /health -> frozen --hook-worker -> clean shutdown).
 */

import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const engineDir = path.join(rootDir, "engine");
const specPath = path.join(engineDir, "packaging", "glass_engine.spec");
const distDir = path.join(engineDir, "dist");
const workDir = path.join(engineDir, "build");
const builtBundleDir = path.join(distDir, "glass-engine");
const targetResourceDir = path.join(rootDir, "src-tauri", "resources", "engine");
const isWin = process.platform === "win32";
const binName = isWin ? "glass-engine.exe" : "glass-engine";

function runSync(cmd, args, opts = {}) {
  console.log(`> ${cmd} ${args.join(" ")}`);
  const env = {
    // Prefer uv-managed standalone Python so macOS builds never accidentally pick
    // `/Library/Frameworks/Python.framework` (which causes symlink notarization issues
    // and OpenSSL dylib version collisions on Intel runners).
    UV_PYTHON_PREFERENCE: process.env.UV_PYTHON_PREFERENCE || "only-managed",
    ...process.env,
    ...(opts.env || {}),
  };
  execFileSync(cmd, args, { stdio: "inherit", cwd: rootDir, ...opts, env });
}

async function smokeTest(binaryPath) {
  console.log(`\n[smoke] Testing standalone frozen sidecar: ${binaryPath}`);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "glass-engine-smoke-"));
  const dataDir = path.join(tmpDir, "data");
  const certsDir = path.join(tmpDir, "certs");
  const guardPath = path.join(tmpDir, "proxy_guard_state.json");
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(certsDir, { recursive: true });

  const token = crypto.randomBytes(32).toString("hex");
  const cleanEnv = { ...process.env };
  delete cleanEnv.PYTHONPATH;
  delete cleanEnv.PYTHONHOME;
  delete cleanEnv.VIRTUAL_ENV;

  const child = spawn(binaryPath, [], {
    cwd: path.dirname(binaryPath),
    env: cleanEnv,
    stdio: ["pipe", "pipe", "pipe"],
  });

  const stderrLines = [];
  child.stderr.on("data", (chunk) => {
    stderrLines.push(chunk.toString("utf8"));
  });

  try {
    const handshake = {
      protocol_version: 1,
      parent_pid: process.pid,
      session_token: token,
      data_dir: dataDir,
      certs_dir: certsDir,
      proxy_guard_state_path: guardPath,
      proxy_host: "127.0.0.1",
      proxy_port: 0,
      stream_large_bodies: "5m",
      blob_threshold_bytes: 262144,
      max_sessions: 5,
      max_storage_mb: 256,
      allowed_origins: ["http://localhost:1420"],
    };

    const readyPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Timed out waiting for ready event. stderr:\n${stderrLines.join("")}`));
      }, 20000);
      const rl = readline.createInterface({ input: child.stdout });
      rl.on("line", (line) => {
        const trimmed = line.trim();
        if (!trimmed) return;
        clearTimeout(timer);
        rl.close();
        try {
          resolve(JSON.parse(trimmed));
        } catch (err) {
          reject(new Error(`Invalid stdout JSON '${trimmed}': ${err.message}`));
        }
      });
      child.once("exit", (code, signal) => {
        clearTimeout(timer);
        reject(
          new Error(
            `Sidecar exited early (code=${code}, signal=${signal}). stderr:\n${stderrLines.join("")}`,
          ),
        );
      });
    });

    child.stdin.write(`${JSON.stringify(handshake)}\n`);
    const ready = await readyPromise;
    if (ready.event !== "ready") {
      throw new Error(`Expected ready event, got: ${JSON.stringify(ready)}`);
    }
    console.log(
      `[smoke] Ready: control=127.0.0.1:${ready.control_port} proxy=${ready.proxy_host}:${ready.proxy_port}`,
    );

    const baseUrl = `http://127.0.0.1:${ready.control_port}/api/v1`;
    const headers = { Authorization: `Bearer ${token}` };

    // 1. Verify /health
    const healthResp = await fetch(`${baseUrl}/health`, { headers });
    if (!healthResp.ok) {
      throw new Error(`/health returned HTTP ${healthResp.status}`);
    }
    const health = await healthResp.json();
    if (health.status !== "ok") {
      throw new Error(`Unexpected health payload: ${JSON.stringify(health)}`);
    }
    console.log(`[smoke] /health OK (mitmproxy ${health.mitmproxy_version})`);

    // 2. Verify frozen --hook-worker subprocess execution
    const hookResp = await fetch(`${baseUrl}/hooks/test`, {
      method: "POST",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify({
        code: 'def decrypt(ctx):\n    return {"ok": True, "upper": ctx["body_text"].upper()}\n',
        sample_body_text: "glassproxy",
        timeout_ms: 4000,
      }),
    });
    if (!hookResp.ok) {
      throw new Error(`/hooks/test returned HTTP ${hookResp.status}: ${await hookResp.text()}`);
    }
    const hookResult = await hookResp.json();
    if (!hookResult.ok || !String(hookResult.output).includes("GLASSPROXY")) {
      throw new Error(`Frozen hook worker test failed: ${JSON.stringify(hookResult)}`);
    }
    console.log(`[smoke] Frozen --hook-worker OK (${hookResult.duration_ms} ms)`);

    // 3. Cooperative shutdown
    const exitPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for graceful shutdown")), 8000);
      child.once("exit", (code, signal) => {
        clearTimeout(timer);
        resolve({ code, signal });
      });
    });
    child.stdin.write('{"command":"shutdown"}\n');
    child.stdin.end();
    const { code, signal } = await exitPromise;
    if (code !== 0) {
      throw new Error(`Expected exit code 0 on graceful shutdown, got code=${code}, signal=${signal}`);
    }
    console.log("[smoke] Graceful shutdown OK (exit 0)\n");
  } finally {
    if (!child.killed && child.exitCode === null) {
      child.kill("SIGKILL");
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  const skipSmoke = process.argv.includes("--skip-smoke");

  runSync("uv", ["sync", "--project", "engine", "--group", "build"]);
  runSync("uv", [
    "run",
    "--project",
    "engine",
    "--group",
    "build",
    "pyinstaller",
    "--noconfirm",
    "--clean",
    "--distpath",
    distDir,
    "--workpath",
    workDir,
    specPath,
  ]);

  const builtBin = path.join(builtBundleDir, binName);
  if (!fs.existsSync(builtBin)) {
    throw new Error(`Expected PyInstaller binary at ${builtBin}`);
  }

  // Copy cleanly to src-tauri/resources/engine/ while keeping .gitkeep
  fs.rmSync(targetResourceDir, { recursive: true, force: true });
  fs.mkdirSync(targetResourceDir, { recursive: true });
  fs.cpSync(builtBundleDir, targetResourceDir, { recursive: true });
  fs.writeFileSync(path.join(targetResourceDir, ".gitkeep"), "");

  // Defensive macOS cleanup: ensure unused executable-less cert-truster bundle never enters the .app
  if (process.platform === "darwin") {
    const unusedTruster = path.join(
      targetResourceDir,
      "_internal",
      "mitmproxy_macos",
      "macos-certificate-truster.app",
    );
    if (fs.existsSync(unusedTruster)) {
      fs.rmSync(unusedTruster, { recursive: true, force: true });
      console.log(`[build-engine] Removed unused ${unusedTruster}`);
    }
    const redirectorTar = path.join(
      targetResourceDir,
      "_internal",
      "mitmproxy_macos",
      "Mitmproxy Redirector.app.tar",
    );
    if (!fs.existsSync(redirectorTar)) {
      throw new Error(`Expected upstream Mitmproxy Redirector archive at ${redirectorTar}`);
    }
  }

  const packagedBin = path.join(targetResourceDir, binName);
  if (!isWin) {
    fs.chmodSync(packagedBin, 0o755);
  }
  console.log(`[build-engine] Packaged bundle ready at ${targetResourceDir}`);

  if (!skipSmoke) {
    await smokeTest(packagedBin);
  }
}

main().catch((err) => {
  console.error("[build-engine] FAILED:", err);
  process.exit(1);
});
