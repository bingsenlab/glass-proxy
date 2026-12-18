import { useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Button, Input } from "@/components/ui";
import { useT } from "@/i18n";
import { useFlowStore } from "@/store/useFlowStore";
import type { FlowSummary } from "@/types/flow";

const PAGE_SIZE = 50;

export function isComparableFlow(flow: FlowSummary) {
  return flow.state !== "passthrough";
}

export function flowLabel(flow: FlowSummary) {
  return `#${flow.seq_id} [${flow.status_code ?? flow.state}] ${flow.method} ${flow.host}${flow.path}`;
}

export function DiffPicker({ onSelect, selected }: {
  onSelect: (id: string) => void;
  selected: string;
}) {
  const { t } = useT();
  const listId = useId();
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  // Store batches are immutable. Keep the opening order until explicit refresh.
  const [snapshot, setSnapshot] = useState(() => useFlowStore.getState().items);
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const [active, setActive] = useState(0);
  const [stale, setStale] = useState(false);
  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    const exact = /^#\d+$/.test(q);
    return snapshot.filter((flow) => {
      if (!isComparableFlow(flow)) return false;
      if (exact) return String(flow.seq_id) === q.slice(1);
      return !q || flow.method.toLowerCase().includes(q) ||
        flow.host.toLowerCase().includes(q) || flow.path.toLowerCase().includes(q);
    });
  }, [snapshot, query]);
  const rows = matches.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  const pages = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));

  useLayoutEffect(() => {
    input.current?.focus();
  }, []);
  useLayoutEffect(() => {
    list.current?.children[active]?.scrollIntoView?.({ block: "nearest" });
  }, [page, active, query, snapshot]);

  function move(next: number) {
    setPage(next);
    setActive(0);
    setStale(false);
    input.current?.focus();
  }

  function choose(id: string) {
    const current = useFlowStore.getState().items.find((row) => row.id === id);
    if (!current || !isComparableFlow(current)) {
      setStale(true);
      return;
    }
    onSelect(id);
  }

  return (
    <div className="shrink-0 border-b border-border bg-surface px-4 py-2 text-xs">
      <div className="flex items-center gap-2">
        <Input
          ref={input}
          role="combobox"
          aria-label={t("diff.search")}
          aria-expanded="true"
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={rows[active] ? listId + "-" + active : undefined}
          className="h-7 min-w-0 flex-1 text-xs"
          placeholder={t("diff.search")}
          value={query}
          onChange={(e) => { setQuery(e.target.value); move(0); }}
          onEnterPress={() => { if (rows[active]) choose(rows[active].id); }}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing || e.keyCode === 229 || !rows.length) return;
            if (e.key === "ArrowDown" || e.key === "ArrowUp") {
              e.preventDefault();
              const delta = e.key === "ArrowDown" ? 1 : -1;
              setActive(Math.max(0, Math.min(rows.length - 1, active + delta)));
            }
          }}
        />
        <Button size="xs" onClick={() => { setQuery(""); move(0); }}>{t("diff.clear")}</Button>
        <Button size="xs" onClick={() => { setSnapshot(useFlowStore.getState().items); move(0); }}>
          {t("common.refresh")}
        </Button>
        <span role="status" className="text-fg-secondary">{t("diff.matches", { count: matches.length })}</span>
        <Button size="xs" disabled={!page} onClick={() => move(page - 1)}>{t("body.prevPage")}</Button>
        <span className="tabular-nums">{page + 1} / {pages}</span>
        <Button size="xs" data-next="" disabled={page + 1 >= pages} onClick={() => move(page + 1)}>
          {t("body.nextPage")}
        </Button>
      </div>
      {stale && <p className="mt-2 text-danger" role="alert">{t("diff.stale")}</p>}
      {!rows.length && <p className="py-3 text-center text-fg-muted">{t("diff.empty")}</p>}
      <div ref={list} id={listId} role="listbox" aria-label={t("diff.search")}
        className="mt-2 max-h-[25vh] overflow-y-auto">
        {rows.map((flow, index) => (
          <button
            type="button"
            role="option"
            key={flow.id}
            id={listId + "-" + index}
            aria-selected={selected === flow.id}
            tabIndex={-1}
            title={flowLabel(flow)}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => choose(flow.id)}
            className={`block w-full cursor-pointer truncate rounded-[var(--gp-radius-control)] px-2 py-1.5 text-left font-mono-code text-[11px] hover:bg-surface-hover aria-selected:font-semibold ${
              active === index ? "bg-accent-soft text-fg" : "text-fg-secondary"
            }`}
          >
            {flowLabel(flow)}
          </button>
        ))}
      </div>
    </div>
  );
}
