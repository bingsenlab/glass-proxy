import { useEffect } from "react";
import { shallow } from "zustand/vanilla/shallow";
import { useAppStore } from "@/store/useAppStore";
import { trackLiveUpdates, useFlowStore } from "@/store/useFlowStore";
import type { FlowSummary } from "@/types/flow";
import { hasFreeTextQuery } from "@/utils/format";

/** One list reader per filter/view. Sidebar reads have their own scheduler. */
export function useSearchQuerySync(): void {
  const api = useAppStore((s) => s.api);
  const viewRevision = useFlowStore((s) => s.viewRevision);
  const filter = useFlowStore((s) => s.filter);
  const scopeFilter = useFlowStore((s) => s.scopeFilter);

  useEffect(() => {
    if (!api) {
      useFlowStore.setState({ queryStatus: "idle" });
      return;
    }
    const sessionId = useFlowStore.getState().viewingSessionId;
    const fts = hasFreeTextQuery(filter.query);
    const params = {
      sessionId,
      limit: 500,
      q: filter.query || undefined,
      host: filter.host,
      clientIp: filter.clientIp,
      protocol: filter.protocol,
      statusGroup: filter.statusGroup,
      ...(scopeFilter.excludePatterns.length > 0 ? { exclude: scopeFilter.excludePatterns } : {}),
      ...(scopeFilter.focusPatterns.length > 0 ? { focus: scopeFilter.focusPatterns } : {}),
    };
    let disposed = false;
    let running = true;
    let pendingRefresh = false;
    let pendingBackfill: number | null = null;
    let overflowed = false;
    let request: AbortController | undefined;
    let tracking: ReturnType<typeof trackLiveUpdates> | undefined;
    const current = () =>
      !disposed && useAppStore.getState().api === api &&
      useFlowStore.getState().viewRevision === viewRevision &&
      useFlowStore.getState().filter === filter &&
      useFlowStore.getState().scopeFilter === scopeFilter;

    const read = async (gapStart: number | null) => {
      if (!current()) return;
      if (running) {
        if (gapStart === null) pendingRefresh = true;
        else pendingBackfill ??= gapStart;
        return;
      }
      running = true;
      // Merge against the pre-request table, then replay WS changes once.
      const backfill = gapStart !== null;
      const base = sessionId === null && !fts ? useFlowStore.getState().items : undefined;
      const preserveLive = overflowed || (!backfill && !!base?.length);
      const liveTotal = preserveLive ? useFlowStore.getState().totalMatched : 0;
      overflowed = false;
      const collected: FlowSummary[] = [];
      let cursorSeq: number | null = null;
      let total = 0;
      const controller = new AbortController();
      request = controller;
      if (sessionId === null) {
        const start = gapStart ?? useFlowStore.getState().items.at(-1)?.seq_id ?? 0;
        tracking = trackLiveUpdates(() => {
          // The store already holds the newest live window. Discard the stale
          // snapshot and backfill against that window rather than truncating it.
          if (fts) pendingRefresh = true;
          else {
            overflowed = true;
            pendingBackfill = Math.min(start, pendingBackfill ?? start);
          }
          controller.abort();
        });
      }
      try {
        for (let i = 0; i < (backfill ? 5 : 1); i++) {
          const page = await api.listFlows({ ...params, cursorSeq, signal: controller.signal });
          if (!current() || controller.signal.aborted) return;
          // Every cursor page counts the entire session. Later counts can
          // already include arrivals that will be replayed below.
          if (i === 0) total = page.total_matched;
          collected.push(...page.items);
          cursorSeq = page.next_cursor;
          if (!cursorSeq || gapStart === null || (page.items.at(-1)?.seq_id ?? 0) <= gapStart) break;
        }
        const updates = tracking?.finish();
        const store = useFlowStore.getState();
        if (base?.length) {
          // Cursor pages cover the newest sequence range, even when earlier
          // history remains unloaded. A recovery read may lag live arrivals.
          const complete = !cursorSeq && collected.length === total;
          const coveredFrom = preserveLive ? undefined : complete ? 0 : collected.at(-1)?.seq_id;
          store.mergeServerResults(collected, Math.max(total, liveTotal), base, coveredFrom);
        } else {
          store.setServerResults(collected, total);
        }
        if (updates?.length) store.applyLiveBatch(updates);
        if (preserveLive || (!fts && updates?.length)) {
          useAppStore.getState().refreshFacets("recount");
        }
      } catch {
        if (current() && !controller.signal.aborted) {
          useFlowStore.setState({ queryStatus: "error" });
        }
      } finally {
        tracking?.stop();
        tracking = undefined;
        request = undefined;
        running = false;
        if (current() && (pendingRefresh || pendingBackfill !== null)) {
          const reconnect = pendingBackfill;
          pendingRefresh = false;
          pendingBackfill = null;
          void read(reconnect);
        }
      }
    };

    useFlowStore.setState({ queryStatus: "loading" });
    const filterPending = !shallow(useFlowStore.getState().appliedFilter, filter);
    const timer = window.setTimeout(() => {
      if (!current()) return;
      running = false;
      pendingRefresh = false;
      // Apply a debounced free-text change only when its read starts.
      if (!shallow(useFlowStore.getState().appliedFilter, filter)) {
        useFlowStore.setState({ items: [], totalMatched: 0, appliedFilter: filter });
        if (pendingBackfill !== null) pendingBackfill = 0;
      }
      useAppStore.getState().refreshFacets();
      void read(null);
    }, fts && filterPending ? 220 : 0);
    const unsubscribe = useAppStore.subscribe((next, prev) => {
      if (sessionId !== null || !current()) return;
      if (next.reconnectRevision !== prev.reconnectRevision) {
        void read(useFlowStore.getState().items.at(-1)?.seq_id ?? 0);
      } else if (fts && next.liveFtsTick !== prev.liveFtsTick) {
        void read(null);
      }
    });
    return () => {
      disposed = true;
      request?.abort();
      tracking?.stop();
      unsubscribe();
      window.clearTimeout(timer);
    };
  }, [api, viewRevision, filter, scopeFilter]);
}
