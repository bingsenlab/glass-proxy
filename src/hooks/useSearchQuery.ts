import { useEffect, useRef } from "react";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { hasFreeTextQuery } from "@/utils/format";

/** Synchronizes sidebar & search filters with the engine's SQLite WAL + FTS5 query API. */
export function useSearchQuerySync(): void {
  const api = useAppStore((s) => s.api);
  const sessionRevision = useAppStore((s) => s.sessionRevision);
  const reconnectRevision = useAppStore((s) => s.reconnectRevision);
  const liveFtsTick = useAppStore((s) => s.liveFtsTick);
  const filter = useFlowStore((s) => s.filter);
  const viewingSessionId = useFlowStore((s) => s.viewingSessionId);
  const setServerResults = useFlowStore((s) => s.setServerResults);
  const mergeServerResults = useFlowStore((s) => s.mergeServerResults);
  const setFacets = useFlowStore((s) => s.setFacets);
  const setQueryLoading = useFlowStore((s) => s.setQueryLoading);

  const ftsActive = hasFreeTextQuery(filter.query);

  // Separate filter/session epoch from live FTS refreshes & WS reconnect merges:
  // - Only filter/session changes invalidate in-flight queries and replace the table.
  // - Live FTS ticks coalesce into a single in-flight query + 1 pending rerun (zero starvation).
  // - Same-session WS reconnects backfill & merge missed rows without dropping loaded history.
  const epochRef = useRef(0);
  const inFlightFtsRef = useRef(false);
  const pendingFtsRef = useRef(false);
  const lastReconnectRevRef = useRef(reconnectRevision);
  const lastLiveFtsTickRef = useRef(liveFtsTick);

  // 1. Filter or session change → replace table cleanly
  useEffect(() => {
    if (!api) return;
    const epoch = ++epochRef.current;
    inFlightFtsRef.current = false;
    pendingFtsRef.current = false;
    setQueryLoading(true);

    const delay = ftsActive ? 220 : 0;
    const timer = window.setTimeout(async () => {
      try {
        const [page, facets] = await Promise.all([
          api.listFlows({
            sessionId: viewingSessionId,
            limit: 500,
            q: filter.query || undefined,
            host: filter.host,
            clientIp: filter.clientIp,
            protocol: filter.protocol,
            statusGroup: filter.statusGroup,
          }),
          api.getFacets(viewingSessionId),
        ]);
        if (epochRef.current === epoch) {
          setServerResults(page.items, page.total_matched);
          setFacets(facets);
        }
      } catch {
        if (epochRef.current === epoch) {
          setQueryLoading(false);
        }
      }
    }, delay);

    return () => {
      window.clearTimeout(timer);
    };
  }, [
    api,
    sessionRevision,
    viewingSessionId,
    ftsActive,
    filter.host,
    filter.clientIp,
    filter.protocol,
    filter.statusGroup,
    filter.query,
    setServerResults,
    setFacets,
    setQueryLoading,
  ]);

  // 2. Live FTS refresh during continuous traffic — never cancel an in-flight same-filter query
  useEffect(() => {
    if (!api || !ftsActive || viewingSessionId !== null) return;
    if (liveFtsTick === lastLiveFtsTickRef.current) return;
    lastLiveFtsTickRef.current = liveFtsTick;

    const runFtsRefresh = async () => {
      const epoch = epochRef.current;
      if (inFlightFtsRef.current) {
        pendingFtsRef.current = true;
        return;
      }
      inFlightFtsRef.current = true;
      try {
        do {
          pendingFtsRef.current = false;
          const page = await api.listFlows({
            limit: 500,
            q: filter.query || undefined,
            host: filter.host,
            clientIp: filter.clientIp,
            protocol: filter.protocol,
            statusGroup: filter.statusGroup,
          });
          if (epochRef.current !== epoch) return;
          setServerResults(page.items, page.total_matched);
        } while (pendingFtsRef.current && epochRef.current === epoch);
      } catch {
        // Ignore transient FTS refresh failure
      } finally {
        if (epochRef.current === epoch) {
          inFlightFtsRef.current = false;
        }
      }
    };

    void runFtsRefresh();
  }, [
    api,
    viewingSessionId,
    ftsActive,
    liveFtsTick,
    filter.host,
    filter.clientIp,
    filter.protocol,
    filter.statusGroup,
    filter.query,
    setServerResults,
  ]);

  // 3. Same-session WS reconnect → paginate missed gap and merge without losing loaded rows
  useEffect(() => {
    if (!api || viewingSessionId !== null) return;
    if (reconnectRevision === lastReconnectRevRef.current) return;
    lastReconnectRevRef.current = reconnectRevision;

    const epoch = epochRef.current;
    const existingItems = useFlowStore.getState().items;
    const highestLoadedSeq =
      existingItems.length > 0 ? existingItems[existingItems.length - 1].seq_id : 0;

    const backfill = async () => {
      try {
        let cursorSeq: number | null = null;
        let totalMatched = 0;
        const collected = [];
        for (let pageIdx = 0; pageIdx < 5; pageIdx++) {
          const page = await api.listFlows({
            cursorSeq,
            limit: 500,
            q: filter.query || undefined,
            host: filter.host,
            clientIp: filter.clientIp,
            protocol: filter.protocol,
            statusGroup: filter.statusGroup,
          });
          if (epochRef.current !== epoch) return;
          totalMatched = page.total_matched;
          collected.push(...page.items);
          const oldestInPage =
            page.items.length > 0 ? page.items[page.items.length - 1].seq_id : 0;
          if (!page.next_cursor || highestLoadedSeq === 0 || oldestInPage <= highestLoadedSeq) {
            break;
          }
          cursorSeq = page.next_cursor;
        }
        if (epochRef.current === epoch) {
          if (ftsActive) {
            setServerResults(collected, totalMatched);
          } else {
            mergeServerResults(collected, totalMatched);
          }
        }
      } catch {
        // Ignore transient reconnect sync failure
      }
    };

    void backfill();
  }, [
    api,
    reconnectRevision,
    ftsActive,
    filter.host,
    filter.clientIp,
    filter.protocol,
    filter.statusGroup,
    filter.query,
    mergeServerResults,
    setServerResults,
  ]);
}
