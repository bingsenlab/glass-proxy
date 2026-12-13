export type LocalMcpClientId = "claude-cli" | "claude-json" | "cursor" | "antigravity" | "codex";
export type LanMcpClientId =
  | "claude-cli"
  | "claude-json"
  | "cursor"
  | "antigravity"
  | "codex"
  | "bridge"
  | "curl";

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function tomlEscape(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

export function buildLanMcpEndpoint(host: string, port: number): string {
  const cleanHost = host.trim() || "127.0.0.1";
  const bracketed =
    cleanHost.includes(":") && !cleanHost.startsWith("[") ? `[${cleanHost}]` : cleanHost;
  return `http://${bracketed}:${port}/mcp`;
}

export function buildLocalMcpSnippet(client: LocalMcpClientId, command = "glassproxy"): string {
  const cmd = command.trim() || "glassproxy";
  switch (client) {
    case "claude-cli":
      return `claude mcp add glassproxy -- ${cmd.includes(" ") ? `"${cmd}"` : cmd} mcp`;
    case "claude-json":
    case "cursor":
    case "antigravity":
      return JSON.stringify(
        {
          mcpServers: {
            glassproxy: {
              command: cmd,
              args: ["mcp"],
            },
          },
        },
        null,
        2,
      );
    case "codex":
      return `[mcp_servers.glassproxy]\ncommand = "${tomlEscape(cmd)}"\nargs = ["mcp"]`;
  }
}

export function buildLanMcpSnippet(
  client: LanMcpClientId,
  endpointUrl: string,
  token: string,
): string {
  const tok = token.trim() || "<YOUR_LAN_MCP_TOKEN>";
  const authHeader = `Bearer ${tok}`;

  switch (client) {
    case "claude-cli":
      return `claude mcp add --transport http glassproxy ${shellQuote(endpointUrl)} --header ${shellQuote(`Authorization: ${authHeader}`)}`;
    case "claude-json":
      return JSON.stringify(
        {
          mcpServers: {
            glassproxy: {
              type: "http",
              url: endpointUrl,
              headers: {
                Authorization: authHeader,
              },
            },
          },
        },
        null,
        2,
      );
    case "cursor":
    case "antigravity":
      return JSON.stringify(
        {
          mcpServers: {
            glassproxy: {
              url: endpointUrl,
              headers: {
                Authorization: authHeader,
              },
            },
          },
        },
        null,
        2,
      );
    case "codex":
      return [
        "[mcp_servers.glassproxy]",
        `url = "${tomlEscape(endpointUrl)}"`,
        `http_headers = { Authorization = "${tomlEscape(authHeader)}" }`,
      ].join("\n");
    case "bridge":
      return JSON.stringify(
        {
          mcpServers: {
            glassproxy: {
              command: "glassproxy",
              args: ["mcp", "--connect", endpointUrl],
              env: {
                GLASSPROXY_MCP_TOKEN: tok,
              },
            },
          },
        },
        null,
        2,
      );
    case "curl":
      return [
        `curl --noproxy '*' -i -X POST ${shellQuote(endpointUrl)} \\`,
        `  -H ${shellQuote(`Authorization: ${authHeader}`)} \\`,
        `  -H 'Content-Type: application/json' \\`,
        `  -H 'Accept: application/json, text/event-stream' \\`,
        `  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl-check","version":"1.0"}}}'`,
      ].join("\n");
  }
}
