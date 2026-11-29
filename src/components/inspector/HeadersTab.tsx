import { Check, Copy, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { useT } from "@/i18n";

interface KeyValueTableProps {
  entries: [string, string][];
  emptyLabel: string;
}

export function KeyValueTable({ entries, emptyLabel }: KeyValueTableProps) {
  const { t } = useT();
  const [filter, setFilter] = useState("");
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      ([k, v]) => k.toLowerCase().includes(q) || v.toLowerCase().includes(q),
    );
  }, [entries, filter]);

  const copyRow = async (idx: number, k: string, v: string) => {
    try {
      await navigator.clipboard.writeText(`${k}: ${v}`);
      setCopiedIdx(idx);
      window.setTimeout(() => setCopiedIdx(null), 1200);
    } catch {
      // Ignore
    }
  };

  if (entries.length === 0) {
    return (
      <div className="flex h-full items-center justify-center text-xs text-fg-muted">
        {emptyLabel}
      </div>
    );
  }

  return (
    <div className="flex h-full flex-col overflow-hidden bg-canvas">
      <div className="flex h-8 shrink-0 items-center border-b border-border bg-surface-subtle/60 px-3">
        <div className="relative flex w-64 items-center">
          <Search
            aria-hidden="true"
            className="pointer-events-none absolute start-2 h-3 w-3 text-fg-muted"
          />
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={t("headers.filterPlaceholder")}
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            className="h-6 w-full rounded-[6px] border border-field-border bg-field ps-6 pe-2 text-[11px] text-fg placeholder:text-fg-muted focus:border-accent focus:outline-none"
          />
        </div>
        <span className="ms-auto text-[11px] text-fg-muted font-mono-code">
          {filtered.length} / {entries.length}
        </span>
      </div>

      <div className="flex-1 overflow-auto">
        <table className="w-full border-collapse text-left font-mono-code text-[11px]">
          <tbody>
            {filtered.map(([k, v], idx) => (
              <tr
                key={`${k}-${idx}`}
                className="group border-b border-border-subtle hover:bg-surface-hover"
              >
                <td className="w-52 align-top px-3 py-1.5 text-cyan font-medium break-all select-text">
                  {k}
                </td>
                <td className="align-top px-3 py-1.5 text-fg break-all select-text">{v}</td>
                <td className="w-10 align-top px-2 py-1 text-right">
                  <button
                    type="button"
                    onClick={() => void copyRow(idx, k, v)}
                    className="opacity-0 group-hover:opacity-100 focus-visible:opacity-100 cursor-pointer rounded-[5px] p-1 text-fg-muted hover:bg-surface-hover hover:text-fg transition-opacity"
                    title={t("headers.copyHeader")}
                  >
                    {copiedIdx === idx ? (
                      <Check className="h-3 w-3 text-success" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3 w-3" aria-hidden="true" />
                    )}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
