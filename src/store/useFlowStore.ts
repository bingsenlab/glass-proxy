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

// Retain only changes received during an outstanding REST snapshot, so an
// older page cannot overwrite a WS completion or drop a just-arrived row.
let duringRead: Map<string, FlowSummary> | undefined;

export function trackLiveUpdates() {
  const updates = new Map<string, FlowSummary>();
  duringRead = updates;
  const stop = () => {
    if (duringRead === updates) duringRead = undefined;
  };
  return {
    stop,
    finish() {
      stop();
      return Array.from(updates.values());
    },
  };
}

interface FlowStoreState {
  /** Lightweight summaries ONLY — never store request/response bodies here. */
  items: FlowSummary[];
  totalMatched: number;
  facets: FlowFacets;
  selectedFlowId: string | null;
  viewRevision: number;
  /** When non-null, viewing a read-only archived or imported HAR session instead of live capture. */
  viewingSessionId: string | null;
  filter: FlowFilterState;
  appliedFilter: FlowFilterState | null;
  autoScroll: boolean;
  isQueryLoading: boolean;

  /** Live SSE/WS events strictly for the currently selected flow only. */
  liveEventsFlowId: string | null;
  liveEvents: FlowEvent[];

  setServerResults: (items: FlowSummary[], totalMatched: number) => void;
  mergeServerResults: (items: FlowSummary[], totalMatched: number, base?: FlowSummary[]) => void;
  setFacets: (facets: FlowFacets) => void;
  setViewingSessionId: (sessionId: string | null) => void;
  applyLiveBatch: (upserts: FlowSummary[]) => void;
  appendLiveEvents: (flowId: string, events: FlowEvent[]) => void;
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
  viewRevision: 0,
  viewingSessionId: null,
  appliedFilter: null,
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
    set((s) => ({ items: chronological, totalMatched, appliedFilter: s.filter, isQueryLoading: false }));
  },

  mergeServerResults: (items, totalMatched, base) =>
    set((state) => {
      if (items.length === 0) {
        return { items: base ?? state.items, totalMatched, isQueryLoading: false };
      }
      const byId = new Map<string, FlowSummary>();
      for (const existing of base ?? state.items) {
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
    set((state) => ({
      viewRevision: state.viewRevision + 1,
      viewingSessionId: sessionId,
      items: [],
      totalMatched: 0,
      facets: EMPTY_FACETS,
      selectedFlowId: null,
      liveEventsFlowId: null,
      liveEvents: [],
      autoScroll: sessionId === null,
    })),

  applyLiveBatch: (upserts) =>
    set((state) => {
      if (state.viewingSessionId !== null) return state;
      if (upserts.length === 0) return state;

      // Match EngineWsClient: the last upsert wins, including filter transitions.
      const pending = new Map<string, FlowSummary>();
      for (const item of upserts) {
        pending.set(item.id, item);
        duringRead?.set(item.id, item);
      }

      const ftsActive = hasFreeTextQuery(state.filter.query);
      const previous = state.items;
      let nextItems: FlowSummary[] | undefined;
      let removed = 0;
      let needsSort = false;
      for (let i = 0; i < previous.length; i++) {
        const current = previous[i];
        const update = pending.get(current.id);
        if (update) {
          pending.delete(current.id);
          if (update !== current) {
            nextItems ??= previous.slice();
            if (ftsActive || matchesStructuredFilter(update, state.filter)) {
              nextItems[i - removed] = update;
              if (update.seq_id !== current.seq_id) needsSort = true;
            } else {
              removed++;
            }
            if (!pending.size && !removed) break;
            continue;
          }
        }
        if (removed && nextItems) nextItems[i - removed] = current;
      }
      if (nextItems) nextItems.length -= removed;

      // Only server queries can determine membership for body searches.
      if (!ftsActive) {
        for (const summary of pending.values()) {
          if (!matchesStructuredFilter(summary, state.filter)) continue;
          nextItems ??= previous.slice();
          const last = nextItems[nextItems.length - 1];
          if (last && summary.seq_id < last.seq_id) needsSort = true;
          nextItems.push(summary);
        }
      }
      if (!nextItems) return state;
      const deltaMatched = nextItems.length - previous.length;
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
        if (evt.flow_id === flowId && !bySeq.has(evt.seq)) {
          bySeq.set(evt.seq, evt);
          added = true;
        }
      }
      if (!added && state.liveEventsFlowId === flowId) return state;
      const merged = Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
      return { liveEventsFlowId: flowId, liveEvents: merged };
    }),

  mergeLiveEvents: (flowId, events) =>
    set((state) => {
      if (state.selectedFlowId !== flowId) return state;
      const base = state.liveEventsFlowId === flowId ? state.liveEvents : [];
      const bySeq = new Map<number, FlowEvent>();
      for (const e of base) bySeq.set(e.seq, e);
      for (const evt of events) {
        if (evt.flow_id !== flowId) continue;
        // Server snapshots include DB `id` and fuller inline payload than WS 4 KiB previews
        const existing = bySeq.get(evt.seq);
        if (existing && evt.id === undefined) continue;
        if (existing?.id !== undefined && evt.is_preview && !existing.is_preview) continue;
        if (!existing || existing.id === undefined || evt.payload_text.length >= existing.payload_text.length) {
          bySeq.set(evt.seq, evt);
        }
      }
      const merged = Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
      return { liveEventsFlowId: flowId, liveEvents: merged };
    }),

  clearAll: () =>
    set((state) => ({
      viewRevision: state.viewRevision + 1,
      items: [],
      totalMatched: 0,
      facets: EMPTY_FACETS,
      selectedFlowId: null,
      liveEventsFlowId: null,
      liveEvents: [],
    })),

  selectFlow: (flowId) =>
    set((state) => ({
      selectedFlowId: flowId,
      liveEventsFlowId: flowId === state.liveEventsFlowId ? state.liveEventsFlowId : null,
      liveEvents: flowId === state.liveEventsFlowId ? state.liveEvents : [],
    })),

  setProtocolFilter: (protocol) =>
    set((s) => s.filter.protocol === protocol ? s : { filter: { ...s.filter, protocol } }),

  setStatusGroupFilter: (statusGroup) =>
    set((s) => s.filter.statusGroup === statusGroup ? s : { filter: { ...s.filter, statusGroup } }),

  setHostFilter: (host) =>
    set((s) => s.filter.host === host ? s : { filter: { ...s.filter, host } }),

  setClientIpFilter: (clientIp) =>
    set((s) => s.filter.clientIp === clientIp ? s : { filter: { ...s.filter, clientIp } }),

  setQuery: (query) =>
    set((s) => s.filter.query === query ? s : { filter: { ...s.filter, query } }),

  resetFilters: () =>
    set((s) => {
      const { protocol, statusGroup, host, clientIp, query } = s.filter;
      if (protocol === "all" && statusGroup === "all" && !host && !clientIp && !query) return s;
      return { filter: { protocol: "all", statusGroup: "all", host: null, clientIp: null, query: "" } };
    }),

  setAutoScroll: (enabled) => set({ autoScroll: enabled }),
  setQueryLoading: (loading) => set({ isQueryLoading: loading }),
}));
