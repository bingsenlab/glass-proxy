import { describe, expect, it } from "vitest";
import {
  buildLanMcpEndpoint,
  buildLanMcpSnippet,
  buildLocalMcpSnippet,
} from "../mcpConfig";

describe("mcpConfig", () => {
  it("builds LAN MCP endpoints for IPv4, mDNS hostnames, and IPv6 literals", () => {
    expect(buildLanMcpEndpoint("192.168.1.42", 8889)).toBe("http://192.168.1.42:8889/mcp");
    expect(buildLanMcpEndpoint("macbook.local", 9001)).toBe("http://macbook.local:9001/mcp");
    expect(buildLanMcpEndpoint("fe80::1", 8889)).toBe("http://[fe80::1]:8889/mcp");
    expect(buildLanMcpEndpoint("[fd00::1]", 8889)).toBe("http://[fd00::1]:8889/mcp");
    expect(buildLanMcpEndpoint("  ", 8889)).toBe("http://127.0.0.1:8889/mcp");
  });

  it("generates valid local stdio MCP configs for supported clients", () => {
    expect(buildLocalMcpSnippet("claude-cli")).toBe("claude mcp add glassproxy -- glassproxy mcp");
    expect(buildLocalMcpSnippet("claude-cli", "/Applications/Glass Proxy/glassproxy")).toBe(
      'claude mcp add glassproxy -- "/Applications/Glass Proxy/glassproxy" mcp',
    );

    const jsonCfg = JSON.parse(buildLocalMcpSnippet("antigravity"));
    expect(jsonCfg).toEqual({
      mcpServers: {
        glassproxy: {
          command: "glassproxy",
          args: ["mcp"],
        },
      },
    });

    const codexCfg = buildLocalMcpSnippet("codex", "C:\\Tools\\glassproxy.exe");
    expect(codexCfg).toContain('command = "C:\\\\Tools\\\\glassproxy.exe"');
    expect(codexCfg).toContain('args = ["mcp"]');
  });

  it("generates valid LAN Streamable HTTP configs across all clients", () => {
    const endpoint = "http://192.168.1.50:8889/mcp";
    const token = "tok_secret_123";

    const claudeCli = buildLanMcpSnippet("claude-cli", endpoint, token);
    expect(claudeCli).toContain("--transport http glassproxy");
    expect(claudeCli).toContain(`'${endpoint}'`);
    expect(claudeCli).toContain("'Authorization: Bearer tok_secret_123'");

    const claudeJson = JSON.parse(buildLanMcpSnippet("claude-json", endpoint, token));
    expect(claudeJson.mcpServers.glassproxy).toEqual({
      type: "http",
      url: endpoint,
      headers: { Authorization: "Bearer tok_secret_123" },
    });

    const cursorJson = JSON.parse(buildLanMcpSnippet("cursor", endpoint, token));
    expect(cursorJson.mcpServers.glassproxy).toEqual({
      url: endpoint,
      headers: { Authorization: "Bearer tok_secret_123" },
    });

    const antigravityJson = JSON.parse(buildLanMcpSnippet("antigravity", endpoint, token));
    expect(antigravityJson.mcpServers.glassproxy.url).toBe(endpoint);
    expect(antigravityJson.mcpServers.glassproxy.headers.Authorization).toBe("Bearer tok_secret_123");

    const codexToml = buildLanMcpSnippet("codex", endpoint, token);
    expect(codexToml).toContain(`url = "${endpoint}"`);
    expect(codexToml).toContain('Authorization = "Bearer tok_secret_123"');

    const bridgeJson = JSON.parse(buildLanMcpSnippet("bridge", endpoint, token));
    expect(bridgeJson.mcpServers.glassproxy).toEqual({
      command: "glassproxy",
      args: ["mcp", "--connect", endpoint],
      env: { GLASSPROXY_MCP_TOKEN: token },
    });

    const curlSnippet = buildLanMcpSnippet("curl", endpoint, token);
    expect(curlSnippet).toContain("curl --noproxy '*'");
    expect(curlSnippet).toContain(endpoint);
    expect(curlSnippet).toContain("Authorization: Bearer tok_secret_123");
    expect(curlSnippet).toContain('"method":"initialize"');
  });

  it("falls back to placeholder token when token is empty", () => {
    const cursorJson = JSON.parse(buildLanMcpSnippet("cursor", "http://10.0.0.2:8889/mcp", ""));
    expect(cursorJson.mcpServers.glassproxy.headers.Authorization).toBe(
      "Bearer <YOUR_LAN_MCP_TOKEN>",
    );
  });
});
