import { create } from "zustand";
import type { FlowFilterState, ProtocolFilter, StatusGroupFilter } from "@/types/filter";
import type { FlowEvent, FlowFacets, FlowSummary } from "@/types/flow";
import { hasFreeTextQuery, matchesStructuredFilter } from "@/utils/format";

const EMPTY_FACETS: FlowFacets = {
  total: 0,
  protocols: {},
  status_groups: { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, error: 0 },
  hosts: [],
  clients: [],
};

const MAX_IN_MEMORY_SUMMARIES = 50_000;

interface FlowStoreState {
  /** Lightweight summaries ONLY — never store request/response bodies here. */
  items: FlowSummary[];
  totalMatched: number;
  facets: FlowFacets;
  selectedFlowId: string | null;
  /** When non-null, viewing a read-only archived or imported HAR session instead of live capture. */
  viewingSessionId: string | null;
  filter: FlowFilterState;
  autoScroll: boolean;
  isQueryLoading: boolean;

  /** Live SSE/WS events strictly for the currently selected flow only. */
  liveEventsFlowId: string | null;
  liveEvents: FlowEvent[];

  setServerResults: (items: FlowSummary[], totalMatched: number) => void;
  mergeServerResults: (items: FlowSummary[], totalMatched: number) => void;
  setFacets: (facets: FlowFacets) => void;
  setViewingSessionId: (sessionId: string | null) => void;
  applyLiveBatch: (upserts: FlowSummary[]) => void;
  appendLiveEvents: (flowId: string, events: FlowEvent[]) => void;
  setLiveEventsSnapshot: (flowId: string, events: FlowEvent[]) => void;
  mergeLiveEvents: (flowId: string, events: FlowEvent[]) => void;
  clearAll: () => void;
  selectFlow: (flowId: string | null) => void;
  setProtocolFilter: (protocol: ProtocolFilter) => void;
  setStatusGroupFilter: (statusGroup: StatusGroupFilter) => void;
  setHostFilter: (host: string | null) => void;
  setClientIpFilter: (clientIp: string | null) => void;
  setQuery: (query: string) => void;
  resetFilters: () => void;
  setAutoScroll: (enabled: boolean) => void;
  setQueryLoading: (loading: boolean) => void;
}

export const useFlowStore = create<FlowStoreState>((set) => ({
  items: [],
  totalMatched: 0,
  facets: EMPTY_FACETS,
  selectedFlowId: null,
  viewingSessionId: null,
  filter: {
    protocol: "all",
    statusGroup: "all",
    host: null,
    clientIp: null,
    query: "",
  },
  autoScroll: true,
  isQueryLoading: false,
  liveEventsFlowId: null,
  liveEvents: [],

  setServerResults: (items, totalMatched) => {
    // Server returns newest-first (seq_id DESC); display chronological order (seq_id ASC)
    const chronological = [...items].reverse();
    set({ items: chronological, totalMatched, isQueryLoading: false });
  },

  mergeServerResults: (items, totalMatched) =>
    set((state) => {
      if (items.length === 0) {
        return { totalMatched, isQueryLoading: false };
      }
      const byId = new Map<string, FlowSummary>();
      for (const existing of state.items) {
        byId.set(existing.id, existing);
      }
      for (const incoming of items) {
        byId.set(incoming.id, incoming);
      }
      const merged = Array.from(byId.values()).sort((a, b) => a.seq_id - b.seq_id);
      if (merged.length > MAX_IN_MEMORY_SUMMARIES) {
        merged.splice(0, merged.length - MAX_IN_MEMORY_SUMMARIES);
      }
      return { items: merged, totalMatched, isQueryLoading: false };
    }),

  setFacets: (facets) => set({ facets }),

  setViewingSessionId: (sessionId) =>
    set({
      viewingSessionId: sessionId,
      items: [],
      totalMatched: 0,
      facets: EMPTY_FACETS,
      selectedFlowId: null,
      liveEventsFlowId: null,
      liveEvents: [],
      autoScroll: sessionId === null,
    }),

  applyLiveBatch: (upserts) =>
    set((state) => {
      if (state.viewingSessionId !== null) return state;
      if (upserts.length === 0) return state;

      // When user has an FTS free-text search active, update existing visible items in-place
      // and let debounced server query reconcile newly matching body hits.
      const ftsActive = hasFreeTextQuery(state.filter.query);
      const nextItems = [...state.items];
      const indexById = new Map<string, number>();
      for (let i = 0; i < nextItems.length; i++) {
        indexById.set(nextItems[i].id, i);
      }

      let deltaMatched = 0;
      let needsSort = false;
      for (const summary of upserts) {
        const existingIdx = indexById.get(summary.id);
        const matches = !ftsActive && matchesStructuredFilter(summary, state.filter);

        if (existingIdx !== undefined) {
          if (ftsActive || matches) {
            nextItems[existingIdx] = summary;
          } else {
            nextItems.splice(existingIdx, 1);
            deltaMatched -= 1;
            indexById.clear();
            for (let i = 0; i < nextItems.length; i++) {
              indexById.set(nextItems[i].id, i);
            }
          }
        } else if (matches) {
          const last = nextItems[nextItems.length - 1];
          if (last && summary.seq_id < last.seq_id) {
            needsSort = true;
          }
          indexById.set(summary.id, nextItems.length);
          nextItems.push(summary);
          deltaMatched += 1;
        }
      }

      if (needsSort) {
        nextItems.sort((a, b) => a.seq_id - b.seq_id);
      }

      if (nextItems.length > MAX_IN_MEMORY_SUMMARIES) {
        nextItems.splice(0, nextItems.length - MAX_IN_MEMORY_SUMMARIES);
      }

      return {
        items: nextItems,
        totalMatched: ftsActive ? state.totalMatched : Math.max(0, state.totalMatched + deltaMatched),
      };
    }),

  appendLiveEvents: (flowId, events) =>
    set((state) => {
      if (state.viewingSessionId !== null) return state;
      if (state.selectedFlowId !== flowId || events.length === 0) return state;
      const base = state.liveEventsFlowId === flowId ? state.liveEvents : [];
      const bySeq = new Map<number, FlowEvent>();
      for (const e of base) bySeq.set(e.seq, e);
      let added = false;
      for (const evt of events) {
        if (!bySeq.has(evt.seq)) {
          bySeq.set(evt.seq, evt);
          added = true;
        }
      }
      if (!added && state.liveEventsFlowId === flowId) return state;
      const merged = Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
      return { liveEventsFlowId: flowId, liveEvents: merged };
    }),

  setLiveEventsSnapshot: (flowId, events) =>
    set((state) => {
      if (state.selectedFlowId !== flowId) return state;
      return { liveEventsFlowId: flowId, liveEvents: events };
    }),

  mergeLiveEvents: (flowId, events) =>
    set((state) => {
      if (state.selectedFlowId !== flowId) return state;
      const base = state.liveEventsFlowId === flowId ? state.liveEvents : [];
      const bySeq = new Map<number, FlowEvent>();
      for (const e of base) bySeq.set(e.seq, e);
      for (const evt of events) {
        // Server snapshots include DB `id` and fuller inline payload than WS 4 KiB previews
        const existing = bySeq.get(evt.seq);
        if (
          !existing ||
          (evt.id !== undefined && existing.id === undefined) ||
          (evt.id !== undefined && evt.payload_text.length >= existing.payload_text.length)
        ) {
          bySeq.set(evt.seq, evt);
        }
      }
      const merged = Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
      return { liveEventsFlowId: flowId, liveEvents: merged };
    }),

  clearAll: () =>
    set({
      items: [],
      totalMatched: 0,
      facets: EMPTY_FACETS,
      selectedFlowId: null,
      liveEventsFlowId: null,
      liveEvents: [],
    }),

  selectFlow: (flowId) =>
    set((state) => ({
      selectedFlowId: flowId,
      liveEventsFlowId: flowId === state.liveEventsFlowId ? state.liveEventsFlowId : null,
      liveEvents: flowId === state.liveEventsFlowId ? state.liveEvents : [],
    })),

  setProtocolFilter: (protocol) =>
    set((s) => ({ filter: { ...s.filter, protocol } })),

  setStatusGroupFilter: (statusGroup) =>
    set((s) => ({ filter: { ...s.filter, statusGroup } })),

  setHostFilter: (host) =>
    set((s) => ({ filter: { ...s.filter, host } })),

  setClientIpFilter: (clientIp) =>
    set((s) => ({ filter: { ...s.filter, clientIp } })),

  setQuery: (query) =>
    set((s) => ({ filter: { ...s.filter, query } })),

  resetFilters: () =>
    set({
      filter: { protocol: "all", statusGroup: "all", host: null, clientIp: null, query: "" },
    }),

  setAutoScroll: (enabled) => set({ autoScroll: enabled }),
  setQueryLoading: (loading) => set({ isQueryLoading: loading }),
}));
