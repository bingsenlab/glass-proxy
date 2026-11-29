import type { FlowFilterState } from "@/types/filter";
import type { FlowState, FlowSummary, TlsErrorCategory } from "@/types/flow";

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms == null) return "—";
  if (ms < 1) return "<1 ms";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatClockTime(epochMs: number): string {
  const d = new Date(epochMs);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function shortContentType(ct: string | null): string {
  if (!ct) return "—";
  const mime = ct.split(";")[0]?.trim().toLowerCase() ?? "";
  if (mime.includes("json")) return "JSON";
  if (mime.startsWith("application/grpc")) return "gRPC";
  if (mime.includes("protobuf")) return "PB";
  if (mime.includes("event-stream")) return "SSE";
  if (mime.includes("html")) return "HTML";
  if (mime.includes("javascript") || mime.includes("ecmascript")) return "JS";
  if (mime.includes("css")) return "CSS";
  if (mime.includes("xml")) return "XML";
  if (mime.startsWith("image/")) return mime.replace("image/", "").toUpperCase();
  if (mime.startsWith("text/")) return mime.replace("text/", "").toUpperCase();
  if (mime.includes("octet-stream")) return "BIN";
  if (mime.includes("form-urlencoded")) return "FORM";
  if (mime.includes("multipart")) return "MULTI";
  return mime.split("/")[1]?.slice(0, 8).toUpperCase() || mime;
}

export function methodBadgeClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "text-cyan bg-cyan-soft border-cyan/20";
    case "POST":
      return "text-success bg-success-soft border-success/20";
    case "PUT":
      return "text-warning bg-warning-soft border-warning/20";
    case "PATCH":
      return "text-violet bg-violet-soft border-violet/20";
    case "DELETE":
      return "text-danger bg-danger-soft border-danger/20";
    default:
      return "text-fg-secondary bg-surface-subtle border-border";
  }
}

export function statusColorClass(
  status: number | null,
  state: FlowState,
  tlsError: TlsErrorCategory | null,
): string {
  if (state === "passthrough") return "text-fg-muted";
  if (state === "paused") return "text-warning";
  if (state === "error" || tlsError) return "text-danger";
  if (state === "streaming") return "text-accent";
  if (status == null) return "text-fg-muted";
  if (status >= 200 && status < 300) return "text-success";
  if (status >= 300 && status < 400) return "text-warning";
  if (status >= 400 && status < 500) return "text-orange";
  if (status >= 500) return "text-danger";
  return "text-accent";
}

export function tlsErrorLabel(cat: TlsErrorCategory): string {
  switch (cat) {
    case "untrusted_ca":
      return "Untrusted CA";
    case "ssl_pinning":
      return "SSL Pinning";
    case "protocol_error":
      return "TLS Error";
  }
}

export function isLoopbackClientIp(ip: string | null | undefined): boolean {
  if (!ip) return true;
  const clean = ip.trim().toLowerCase();
  return clean === "127.0.0.1" || clean === "::1" || clean === "localhost";
}

export function formatClientLabel(ip: string): {
  title: string;
  subtitle: string;
  kind: "local" | "wireguard" | "lan";
} {
  const clean = ip.trim();
  if (isLoopbackClientIp(clean)) {
    return { title: "This Machine", subtitle: clean, kind: "local" };
  }
  if (clean === "10.0.0.1" || clean.startsWith("10.0.0.")) {
    return { title: "WireGuard Device", subtitle: clean, kind: "wireguard" };
  }
  return { title: clean, subtitle: "LAN Device", kind: "lan" };
}

export function hasFreeTextQuery(query: string): boolean {
  const trimmed = query.trim();
  if (!trimmed) return false;
  const tokens = trimmed.split(/\s+/);
  return tokens.some((tok) => !/^(host|method|status|proto|protocol|client):.+$/i.test(tok));
}

export function matchesStructuredFilter(flow: FlowSummary, filter: FlowFilterState): boolean {
  if (filter.host && flow.host.toLowerCase() !== filter.host.toLowerCase()) {
    return false;
  }
  if (filter.clientIp && flow.client_ip.toLowerCase() !== filter.clientIp.toLowerCase()) {
    return false;
  }
  if (filter.protocol !== "all") {
    if (filter.protocol === "ws") {
      if (flow.protocol !== "ws" && flow.protocol !== "wss") return false;
    } else if (flow.protocol !== filter.protocol) {
      return false;
    }
  }
  if (filter.statusGroup !== "all") {
    const st = flow.status_code;
    if (filter.statusGroup === "error") {
      if (flow.state !== "error" && !flow.tls_error_category && (st == null || st < 500)) {
        return false;
      }
    } else if (filter.statusGroup === "2xx" && (st == null || st < 200 || st >= 300)) {
      return false;
    } else if (filter.statusGroup === "3xx" && (st == null || st < 300 || st >= 400)) {
      return false;
    } else if (filter.statusGroup === "4xx" && (st == null || st < 400 || st >= 500)) {
      return false;
    } else if (filter.statusGroup === "5xx" && (st == null || st < 500 || st >= 600)) {
      return false;
    }
  }

  const trimmed = filter.query.trim();
  if (!trimmed) return true;
  for (const tok of trimmed.split(/\s+/)) {
    const m = tok.match(/^(host|method|status|proto|protocol|client):(.+)$/i);
    if (!m) {
      // Quick client-side match on URL/host/path for non-FTS instant feedback
      const low = tok.toLowerCase();
      if (
        !flow.host.toLowerCase().includes(low) &&
        !flow.path.toLowerCase().includes(low) &&
        !(flow.url ?? "").toLowerCase().includes(low) &&
        !flow.method.toLowerCase().includes(low)
      ) {
        return false;
      }
      continue;
    }
    const key = m[1].toLowerCase();
    const val = m[2].toLowerCase();
    if (key === "host" && !flow.host.toLowerCase().includes(val)) return false;
    if (key === "client" && !flow.client_ip.toLowerCase().includes(val)) return false;
    if (key === "method" && flow.method.toLowerCase() !== val) return false;
    if ((key === "proto" || key === "protocol")) {
      if (val === "ws" && flow.protocol !== "ws" && flow.protocol !== "wss") return false;
      if (val !== "ws" && flow.protocol !== val) return false;
    }
    if (key === "status") {
      const st = flow.status_code;
      if (val === "1xx" && (st == null || st < 100 || st >= 200)) return false;
      else if (val === "2xx" && (st == null || st < 200 || st >= 300)) return false;
      else if (val === "3xx" && (st == null || st < 300 || st >= 400)) return false;
      else if (val === "4xx" && (st == null || st < 400 || st >= 500)) return false;
      else if (val === "5xx" && (st == null || st < 500 || st >= 600)) return false;
      else if (
        val === "error" &&
        flow.state !== "error" &&
        !flow.tls_error_category &&
        (st == null || st < 500)
      ) {
        return false;
      } else if (/^\d+$/.test(val) && st !== Number(val)) return false;
    }
  }
  return true;
}
