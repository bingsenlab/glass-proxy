import { create } from "zustand";
import { shallow } from "zustand/vanilla/shallow";
import { type FlowViewMode, usePreferencesStore } from "@/store/usePreferencesStore";
import type {
  FlowFilterState,
  FlowScopeFilter,
  ProtocolFilter,
  StatusGroupFilter,
} from "@/types/filter";
import type { FlowEvent, FlowFacets, FlowSummary } from "@/types/flow";
import { hasFreeTextQuery, matchesStructuredFilter } from "@/utils/format";

const EMPTY_PATTERNS: readonly string[] = Object.freeze([]);

export function getEffectiveScopeFilter(prefs: {
  flowViewMode: FlowViewMode;
  focusEnabled: boolean;
  focusPatterns: readonly string[];
  excludeEnabled: boolean;
  excludePatterns: readonly string[];
  sequenceFocusOnly: boolean;
}): FlowScopeFilter {
  const excludePatterns =
    prefs.excludeEnabled && prefs.excludePatterns.length > 0 ? prefs.excludePatterns : EMPTY_PATTERNS;
  const focusPatterns =
    prefs.flowViewMode === "sequence" &&
    prefs.focusEnabled &&
    prefs.sequenceFocusOnly &&
    prefs.focusPatterns.length > 0
      ? prefs.focusPatterns
      : EMPTY_PATTERNS;
  return { excludePatterns, focusPatterns };
}

function stringArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function scopeFiltersEqual(a: FlowScopeFilter, b: FlowScopeFilter): boolean {
  return (
    stringArraysEqual(a.excludePatterns, b.excludePatterns) &&
    stringArraysEqual(a.focusPatterns, b.focusPatterns)
  );
}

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
let duringRead: ((row: FlowSummary) => void) | undefined;

export function trackLiveUpdates(onOverflow: () => void) {
  const updates = new Map<string, FlowSummary>();
  const record = (row: FlowSummary) => {
    if (updates.size === MAX_IN_MEMORY_SUMMARIES && !updates.has(row.id)) {
      stop();
      onOverflow();
      return;
    }
    updates.set(row.id, row);
  };
  const stop = () => {
    if (duringRead === record) duringRead = undefined;
    updates.clear();
  };
  duringRead = record;
  return {
    stop,
    finish() {
      const rows = Array.from(updates.values());
      stop();
      return rows;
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
  appliedFilter: FlowFilterState;
  scopeFilter: FlowScopeFilter;
  appliedScopeFilter: FlowScopeFilter;
  autoScroll: boolean;
  queryStatus: "idle" | "loading" | "error";

  /** Live SSE/WS events strictly for the currently selected flow only. */
  liveEventsFlowId: string | null;
  liveEvents: FlowEvent[];

  setServerResults: (items: FlowSummary[], totalMatched: number) => void;
  mergeServerResults: (
    items: FlowSummary[], totalMatched: number, base?: FlowSummary[], coveredFrom?: number,
  ) => void;
  setFacets: (facets: FlowFacets) => void;
  setViewingSessionId: (sessionId: string | null) => void;
  /** True if a historical update may have changed membership beyond the loaded rows. */
  applyLiveBatch: (upserts: FlowSummary[]) => boolean;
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
  syncScopeFilter: (nextScope: FlowScopeFilter) => void;
  setAutoScroll: (enabled: boolean) => void;
}

const DEFAULT_FILTER: FlowFilterState = {
  protocol: "all", statusGroup: "all", host: null, clientIp: null, query: "",
};

function changeFilter(patch: Partial<FlowFilterState>) {
  return (state: FlowStoreState) => {
    const filter = { ...state.filter, ...patch };
    // A repeated selection retries a failed read without resetting a healthy table.
    if (shallow(state.filter, filter)) return state.queryStatus === "error" ? { filter } : state;
    // Structured filters apply to WS batches immediately, before the REST
    // timer runs. Free text stays debounced until the server query starts.
    if (hasFreeTextQuery(filter.query)) return { filter };
    return { filter, appliedFilter: filter, items: [], totalMatched: 0, queryStatus: "loading" as const };
  };
}

function isFinished(row: FlowSummary) {
  return row.state === "completed" || row.state === "error" || row.state === "passthrough";
}

const INITIAL_SCOPE_FILTER: FlowScopeFilter = getEffectiveScopeFilter(usePreferencesStore.getState());

export const useFlowStore = create<FlowStoreState>((set) => ({
  items: [],
  totalMatched: 0,
  facets: EMPTY_FACETS,
  selectedFlowId: null,
  viewRevision: 0,
  viewingSessionId: null,
  appliedFilter: DEFAULT_FILTER,
  filter: DEFAULT_FILTER,
  scopeFilter: INITIAL_SCOPE_FILTER,
  appliedScopeFilter: INITIAL_SCOPE_FILTER,
  autoScroll: true,
  queryStatus: "idle",
  liveEventsFlowId: null,
  liveEvents: [],

  setServerResults: (items, totalMatched) => {
    // Server returns newest-first (seq_id DESC); display chronological order (seq_id ASC)
    const chronological = [...items].reverse();
    set((s) => ({
      items: chronological,
      totalMatched,
      appliedFilter: s.filter,
      appliedScopeFilter: s.scopeFilter,
      queryStatus: "idle",
    }));
  },

  mergeServerResults: (items, totalMatched, base, coveredFrom) =>
    set((state) => {
      const byId = new Map<string, FlowSummary>();
      for (const row of items) byId.set(row.id, row);
      for (const live of base ?? state.items) {
        const server = byId.get(live.id);
        if (!server) {
          // Missing within a fetched range means the row left the filter.
          if (coveredFrom === undefined || live.seq_id < coveredFrom) byId.set(live.id, live);
        } else if (!isFinished(server) && (isFinished(live) || live.event_count > server.event_count)) {
          // WS can finish a response before SQLite commits the corresponding write.
          byId.set(live.id, live);
        }
      }
      const merged = Array.from(byId.values()).sort((a, b) => a.seq_id - b.seq_id);
      if (merged.length > MAX_IN_MEMORY_SUMMARIES) {
        merged.splice(0, merged.length - MAX_IN_MEMORY_SUMMARIES);
      }
      return {
        items: merged,
        totalMatched: Math.max(totalMatched, merged.length),
        appliedFilter: state.filter,
        appliedScopeFilter: state.scopeFilter,
        queryStatus: "idle",
      };
    }),

  setFacets: (facets) => set({ facets }),

  setViewingSessionId: (sessionId) =>
    set((state) => ({
      viewRevision: state.viewRevision + 1,
      appliedFilter: state.filter,
      appliedScopeFilter: state.scopeFilter,
      queryStatus: "idle",
      viewingSessionId: sessionId,
      items: [],
      totalMatched: 0,
      facets: EMPTY_FACETS,
      selectedFlowId: null,
      liveEventsFlowId: null,
      liveEvents: [],
      autoScroll: sessionId === null,
    })),

  applyLiveBatch: (upserts) => {
    let recount = false;
    set((state) => {
      if (state.viewingSessionId !== null) return state;
      if (upserts.length === 0) return state;

      // Match EngineWsClient: the last upsert wins, including filter transitions.
      const pending = new Map<string, FlowSummary>();
      for (const item of upserts) {
        pending.set(item.id, item);
        duringRead?.(item);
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
            if (ftsActive || matchesStructuredFilter(update, state.filter, state.scopeFilter)) {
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
        const incomplete = state.totalMatched > previous.length;
        const newest = previous.at(-1)?.seq_id;
        for (const summary of pending.values()) {
          // An unseen ID can be in a gap between previously backfilled rows.
          // Even a nonmatch may have just left a structured filter.
          if (incomplete && (newest === undefined || summary.seq_id <= newest)) recount = true;
          if (!matchesStructuredFilter(summary, state.filter, state.scopeFilter)) continue;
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
    });
    return recount;
  },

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
      appliedFilter: state.filter,
      appliedScopeFilter: state.scopeFilter,
      queryStatus: "idle",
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

  setProtocolFilter: (protocol) => set(changeFilter({ protocol })),
  setStatusGroupFilter: (statusGroup) => set(changeFilter({ statusGroup })),
  setHostFilter: (host) => set(changeFilter({ host })),
  setClientIpFilter: (clientIp) => set(changeFilter({ clientIp })),
  setQuery: (query) => set(changeFilter({ query })),
  resetFilters: () => set(changeFilter(DEFAULT_FILTER)),
  syncScopeFilter: (nextScope) =>
    set((state) => {
      if (scopeFiltersEqual(state.scopeFilter, nextScope)) return state;
      return {
        scopeFilter: nextScope,
        appliedScopeFilter: nextScope,
        items: [],
        totalMatched: 0,
        queryStatus: "loading" as const,
      };
    }),

  setAutoScroll: (enabled) => set({ autoScroll: enabled }),
}));

usePreferencesStore.subscribe((next) => {
  useFlowStore.getState().syncScopeFilter(getEffectiveScopeFilter(next));
});
