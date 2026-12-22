export type StatusGroupFilter = "all" | "2xx" | "3xx" | "4xx" | "5xx" | "error";
export type ProtocolFilter = "all" | "http" | "https" | "ws" | "sse";

export interface FlowFilterState {
  protocol: ProtocolFilter;
  statusGroup: StatusGroupFilter;
  host: string | null;
  clientIp: string | null;
  query: string;
}

export interface FlowScopeFilter {
  excludePatterns: readonly string[];
  focusPatterns: readonly string[];
}
