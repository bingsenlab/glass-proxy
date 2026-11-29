import { AlertCircle, Braces } from "lucide-react";
import { Badge } from "@/components/ui";
import { useT } from "@/i18n";
import { CodeEditorView } from "./CodeEditorView";

export interface ParsedGraphQLRequestItem {
  operationType: "query" | "mutation" | "subscription" | "operation";
  operationName: string | null;
  query: string;
  variables: unknown;
}

export interface ParsedGraphQLResponse {
  kind: "response";
  errors: Array<{
    message: string;
    path?: unknown[];
    locations?: Array<{ line?: number; column?: number }>;
    extensions?: Record<string, unknown>;
  }>;
  data: unknown;
  extensions?: unknown;
}

export type ParsedGraphQL =
  | { kind: "request"; items: ParsedGraphQLRequestItem[] }
  | ParsedGraphQLResponse;

function inferOperationMeta(query: string, explicitName: unknown): {
  type: ParsedGraphQLRequestItem["operationType"];
  name: string | null;
} {
  const m = /^\s*(query|mutation|subscription)\b\s*([A-Za-z_][A-Za-z0-9_]*)?/i.exec(query);
  const type = (m?.[1]?.toLowerCase() as ParsedGraphQLRequestItem["operationType"]) ?? "query";
  const name =
    typeof explicitName === "string" && explicitName.trim()
      ? explicitName.trim()
      : m?.[2] ?? null;
  return { type, name };
}

/** Lightweight GraphQL query pretty-formatter for compact/single-line queries. */
export function formatGraphQLQuery(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  // If query is already multi-line formatted, preserve original indentation
  if (trimmed.includes("\n")) {
    return trimmed;
  }
  let out = "";
  let indent = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
    } else if (ch === "{") {
      indent += 2;
      out = `${out.trimEnd()} {\n${" ".repeat(indent)}`;
    } else if (ch === "}") {
      indent = Math.max(0, indent - 2);
      out = `${out.trimEnd()}\n${" ".repeat(indent)}}`;
      const next = trimmed[i + 1];
      if (next && next !== "}" && next !== ")") {
        out += `\n${" ".repeat(indent)}`;
      }
    } else if (ch === "," && indent > 0) {
      out += `\n${" ".repeat(indent)}`;
    } else {
      out += ch;
    }
  }
  return out.trim();
}

export function detectGraphQLPayload(
  rawText: string | null | undefined,
  side: "request" | "response",
): ParsedGraphQL | null {
  if (!rawText) return null;
  const trimmed = rawText.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }

  if (side === "request") {
    const list = Array.isArray(parsed) ? parsed : [parsed];
    if (list.length === 0) return null;
    const items: ParsedGraphQLRequestItem[] = [];
    for (const entry of list) {
      if (!entry || typeof entry !== "object") return null;
      const rec = entry as Record<string, unknown>;
      if (typeof rec.query !== "string" || !rec.query.trim()) return null;
      const meta = inferOperationMeta(rec.query, rec.operationName);
      items.push({
        operationType: meta.type,
        operationName: meta.name,
        query: formatGraphQLQuery(rec.query),
        variables: rec.variables ?? null,
      });
    }
    return { kind: "request", items };
  }

  // Response detection: standard GraphQL envelope `{ data?, errors?, extensions? }`
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const rec = parsed as Record<string, unknown>;
    const keys = Object.keys(rec);
    const hasGqlKeys =
      keys.length > 0 &&
      keys.every((k) => k === "data" || k === "errors" || k === "extensions") &&
      ("data" in rec || Array.isArray(rec.errors));
    if (hasGqlKeys) {
      const errors = Array.isArray(rec.errors)
        ? rec.errors
            .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === "object"))
            .map((e) => ({
              message: String(e.message ?? "GraphQL Error"),
              path: Array.isArray(e.path) ? e.path : undefined,
              locations: Array.isArray(e.locations)
                ? (e.locations as Array<{ line?: number; column?: number }>)
                : undefined,
              extensions:
                e.extensions && typeof e.extensions === "object"
                  ? (e.extensions as Record<string, unknown>)
                  : undefined,
            }))
        : [];
      return {
        kind: "response",
        errors,
        data: rec.data ?? null,
        extensions: rec.extensions,
      };
    }
  }
  return null;
}

export function GraphQLViewer({ parsed }: { parsed: ParsedGraphQL }) {
  const { t } = useT();
  if (parsed.kind === "request") {
    return (
      <div className="flex h-full flex-col gap-3 overflow-auto p-3.5">
        {parsed.items.map((item, idx) => (
          <div
            key={`${item.operationName ?? "op"}-${idx}`}
            className="flex flex-col gap-2.5 rounded-[10px] border border-border bg-surface p-3.5"
          >
            <div className="flex items-center gap-2">
              <Badge
                tone={
                  item.operationType === "mutation"
                    ? "warning"
                    : item.operationType === "subscription"
                      ? "violet"
                      : "cyan"
                }
              >
                {item.operationType.toUpperCase()}
              </Badge>
              <span className="font-mono-code text-xs font-medium text-fg">
                {item.operationName ?? t("graphql.anonymous")}
              </span>
              {parsed.items.length > 1 && (
                <span className="ms-auto font-mono-code text-[10px] text-fg-muted">
                  {t("graphql.batchItem", { index: idx + 1 })}
                </span>
              )}
            </div>

            <div className="min-h-[120px] max-h-[340px] overflow-hidden rounded-[8px] border border-border-subtle">
              <CodeEditorView value={item.query} language="plain" wrapLines />
            </div>

            {item.variables != null && (
              <div className="space-y-1.5">
                <div className="flex items-center gap-1.5 text-[11px] font-medium text-fg-muted">
                  <Braces className="h-3 w-3" aria-hidden="true" />
                  <span>{t("graphql.variables")}</span>
                </div>
                <div className="max-h-[200px] overflow-hidden rounded-[8px] border border-border-subtle">
                  <CodeEditorView
                    value={JSON.stringify(item.variables, null, 2)}
                    language="json"
                    wrapLines
                  />
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className="flex h-full flex-col gap-3 overflow-auto p-3.5">
      {parsed.errors.length > 0 && (
        <div className="space-y-1.5">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-danger">
            <AlertCircle className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{t("graphql.errorsTitle", { count: parsed.errors.length })}</span>
          </div>
          {parsed.errors.map((err, i) => (
            <div
              key={`${err.message}-${i}`}
              className="rounded-[10px] border border-danger/25 bg-danger-soft p-3 text-xs text-danger space-y-1"
            >
              <p className="font-medium">{err.message}</p>
              <div className="flex flex-wrap gap-3 font-mono-code text-[10px] opacity-85">
                {err.path && <span>path: {err.path.join(".")}</span>}
                {err.locations && err.locations.length > 0 && (
                  <span>
                    loc:{" "}
                    {err.locations.map((l) => `${l.line ?? "?"}:${l.column ?? "?"}`).join(", ")}
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="flex flex-1 min-h-[160px] flex-col gap-1.5">
        <div className="text-[11px] font-medium text-fg-muted">
          {t("graphql.dataTitle")}
        </div>
        <div className="flex-1 overflow-hidden rounded-[8px] border border-border">
          <CodeEditorView
            value={JSON.stringify(parsed.data, null, 2)}
            language="json"
            wrapLines
          />
        </div>
      </div>
    </div>
  );
}
