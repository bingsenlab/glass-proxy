import { HelpCircle, Search, X } from "lucide-react";
import { useRef } from "react";
import { Button, PopoverPanel } from "@/components/ui";
import { useT } from "@/i18n";
import { useFlowStore } from "@/store/useFlowStore";

const QUICK_PREFIXES = [
  { prefix: "host:", sample: "host:api." },
  { prefix: "-host:", sample: "-host:analytics" },
  { prefix: "path:", sample: "path:/v1/" },
  { prefix: "-path:", sample: "-path:/health" },
  { prefix: "method:", sample: "method:POST" },
  { prefix: "status:", sample: "status:4xx" },
  { prefix: "proto:", sample: "proto:ws" },
  { prefix: "client:", sample: "client:10.0.0." },
];

export function SearchBar() {
  const { t } = useT();
  const query = useFlowStore((s) => s.filter.query);
  const setQuery = useFlowStore((s) => s.setQuery);
  const isLoading = useFlowStore((s) => s.queryStatus === "loading");
  const inputRef = useRef<HTMLInputElement>(null);

  const insertPrefix = (token: string, close: () => void) => {
    const trimmed = query.trim();
    const next = trimmed ? `${trimmed} ${token}` : token;
    setQuery(next);
    close();
    requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
  };

  return (
    <search className="relative flex flex-1 min-w-[160px] max-w-xl items-center">
      <Search
        aria-hidden="true"
        className="pointer-events-none absolute start-2.5 h-3.5 w-3.5 text-fg-muted"
      />
      <input
        ref={inputRef}
        id="gp-search-input"
        type="search"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        placeholder={t("search.placeholder")}
        autoCorrect="off"
        autoCapitalize="none"
        spellCheck={false}
        aria-label={t("common.search")}
        className="gp-search-input h-7.5 w-full rounded-[var(--gp-radius-control)] border border-field-border bg-field ps-8 pe-14 text-xs text-fg placeholder:text-fg-muted shadow-[var(--gp-highlight)] transition-colors focus:border-accent focus:outline-none font-mono-code"
      />

      <div className="absolute end-1.5 flex items-center gap-1">
        {isLoading && (
          <span
            aria-hidden="true"
            className="me-0.5 h-1.5 w-1.5 animate-pulse rounded-full bg-accent"
          />
        )}
        {query ? (
          <button
            type="button"
            onClick={() => setQuery("")}
            aria-label={t("search.clear")}
            title={t("search.clear")}
            className="flex h-5 w-5 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] text-fg-muted hover:bg-surface-hover hover:text-fg"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        ) : (
          <kbd aria-hidden="true" className="gp-kbd hidden sm:inline-flex">
            ⌘F
          </kbd>
        )}

        <PopoverPanel
          align="end"
          className="w-80 p-4"
          renderTrigger={({ popoverId, triggerRef }) => (
            <button
              ref={triggerRef}
              type="button"
              popoverTarget={popoverId}
              aria-label={t("search.syntaxTip")}
              title={t("search.syntaxTip")}
              className="flex h-5 w-5 cursor-pointer items-center justify-center rounded-[var(--gp-radius-control)] text-fg-muted hover:bg-surface-hover hover:text-fg"
            >
              <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        >
          {({ close }) => (
            <div className="space-y-3 text-xs">
              <div>
                <div className="font-medium text-fg">{t("search.syntaxTitle")}</div>
                <p className="mt-1 text-[11px] leading-relaxed text-fg-muted">
                  {t("search.syntaxDesc")}
                </p>
              </div>
              <div className="h-px bg-border-subtle" />
              <div className="flex flex-wrap gap-1.5">
                {QUICK_PREFIXES.map((item) => (
                  <Button
                    key={item.prefix}
                    variant="secondary"
                    size="xs"
                    onClick={() => insertPrefix(item.prefix, close)}
                    className="font-mono-code font-normal"
                  >
                    {item.sample}
                  </Button>
                ))}
              </div>
            </div>
          )}
        </PopoverPanel>
      </div>
    </search>
  );
}
