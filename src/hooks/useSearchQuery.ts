import { useEffect } from "react";
import { useAppStore } from "@/store/useAppStore";
import { trackLiveUpdates, useFlowStore } from "@/store/useFlowStore";
import type { FlowSummary } from "@/types/flow";
import { hasFreeTextQuery } from "@/utils/format";

/** One list reader per filter/view. Sidebar reads have their own scheduler. */
export function useSearchQuerySync(): void {
  const api = useAppStore((s) => s.api);
  const viewRevision = useFlowStore((s) => s.viewRevision);
  const filter = useFlowStore((s) => s.filter);

  useEffect(() => {
    if (!api) return;
    const store = useFlowStore.getState();
    const sessionId = store.viewingSessionId;
    const fts = hasFreeTextQuery(filter.query);
    const params = {
      sessionId, limit: 500, q: filter.query || undefined, host: filter.host,
      clientIp: filter.clientIp, protocol: filter.protocol, statusGroup: filter.statusGroup,
    };
    let disposed = false;
    let running = true;
    let pendingRefresh = false;
    let pendingBackfill = false;
    let tracking: ReturnType<typeof trackLiveUpdates> | undefined;
    const current = () =>
      !disposed && useAppStore.getState().api === api &&
      useFlowStore.getState().viewRevision === viewRevision &&
      useFlowStore.getState().filter === filter;

    const read = async (backfill: boolean) => {
      if (!current()) return;
      if (running) {
        pendingBackfill ||= backfill;
        pendingRefresh ||= !backfill;
        return;
      }
      running = true;
      const highest = useFlowStore.getState().items.at(-1)?.seq_id ?? 0;
      const collected: FlowSummary[] = [];
      let cursorSeq: number | null = null;
      let total = 0;
      tracking = sessionId === null ? trackLiveUpdates() : undefined;
      try {
        for (let i = 0; i < (backfill ? 5 : 1); i++) {
          const page = await api.listFlows({ ...params, cursorSeq });
          if (!current()) return;
          total = page.total_matched;
          collected.push(...page.items);
          cursorSeq = page.next_cursor;
          if (!cursorSeq || !highest || (page.items.at(-1)?.seq_id ?? 0) <= highest) break;
        }
        const updates = tracking?.finish();
        if (backfill && !fts) store.mergeServerResults(collected, total);
        else store.setServerResults(collected, total);
        if (updates?.length) store.applyLiveBatch(updates);
      } catch {
        if (current()) store.setQueryLoading(false);
      } finally {
        tracking?.stop();
        tracking = undefined;
        running = false;
        if (current() && (pendingRefresh || pendingBackfill)) {
          const reconnect = pendingBackfill;
          pendingRefresh = pendingBackfill = false;
          void read(reconnect);
        }
      }
    };

    store.setQueryLoading(true);
    const timer = window.setTimeout(() => {
      if (!current()) return;
      running = false;
      pendingRefresh = false;
      useAppStore.getState().refreshFacets();
      void read(false);
    }, fts ? 220 : 0);
    const unsubscribe = useAppStore.subscribe((next, prev) => {
      if (sessionId !== null || !current()) return;
      if (next.reconnectRevision !== prev.reconnectRevision) void read(true);
      else if (fts && next.liveFtsTick !== prev.liveFtsTick) void read(false);
    });
    return () => {
      disposed = true;
      tracking?.stop();
      unsubscribe();
      window.clearTimeout(timer);
    };
  }, [api, viewRevision, filter]);
}
