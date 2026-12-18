import { useEffect, useRef, useState } from "react";
import { t as tr } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import type { FlowDetail } from "@/types/flow";

const MAX_DETAIL_LRU = 5;
const detailLru = new Map<string, FlowDetail>();

function putDetailLru(id: string, detail: FlowDetail): void {
  if (detailLru.has(id)) {
    detailLru.delete(id);
  }
  detailLru.set(id, detail);
  if (detailLru.size > MAX_DETAIL_LRU) {
    const oldest = detailLru.keys().next().value;
    if (oldest) detailLru.delete(oldest);
  }
}

export function clearDetailCache(): void {
  detailLru.clear();
}

/**
 * Fetches full FlowDetail metadata on demand for the currently selected flow ONLY,
 * with a tiny 5-entry metadata LRU (bodies are NEVER cached here).
 */
export function useSelectedFlowDetail(): {
  detail: FlowDetail | null;
  loading: boolean;
  error: string | null;
} {
  const api = useAppStore((s) => s.api);
  const reconnectRevision = useAppStore((s) => s.reconnectRevision);
  const selectedFlowId = useFlowStore((s) => s.selectedFlowId);
  const selectedSummary = useFlowStore((s) =>
    s.selectedFlowId ? s.items.find((i) => i.id === s.selectedFlowId) ?? null : null,
  );
  const mergeLiveEvents = useFlowStore((s) => s.mergeLiveEvents);

  // Trigger metadata re-fetch when the selected flow transitions state/size/status
  const revisionKey = selectedSummary
    ? `${selectedSummary.id}:${selectedSummary.state}:${selectedSummary.status_code ?? ""}:${selectedSummary.res_size_bytes}:${selectedSummary.event_count}`
    : "";

  const [detail, setDetail] = useState<FlowDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Track the highest event seq confirmed via REST per flow independently of live WS pushes,
  // so receiving WS event #801 never causes REST backfill to skip DB events 501..800.
  const restConfirmedSeqRef = useRef<{ flowId: string; seq: number }>({ flowId: "", seq: 0 });

  useEffect(() => {
    if (!api || !selectedFlowId) {
      restConfirmedSeqRef.current = { flowId: "", seq: 0 };
      setDetail(null);
      setLoading(false);
      setError(null);
      return;
    }

    if (restConfirmedSeqRef.current.flowId !== selectedFlowId) {
      restConfirmedSeqRef.current = { flowId: selectedFlowId, seq: 0 };
    }

    let cancelled = false;
    const cached = detailLru.get(selectedFlowId);
    if (cached && cached.state === "completed") {
      setDetail(cached);
      setLoading(false);
    } else {
      // Never expose previous flow's detail while loading a newly selected flow
      setDetail((prev) => (prev?.id === selectedFlowId ? prev : null));
      setLoading(true);
    }
    setError(null);

    const run = async () => {
      try {
        const fetched = await api.getFlowDetail(selectedFlowId);
        if (cancelled) return;
        putDetailLru(selectedFlowId, fetched);
        setDetail(fetched);
        setLoading(false);

        if (
          fetched.protocol === "sse" ||
          fetched.protocol === "ws" ||
          fetched.protocol === "wss" ||
          fetched.event_count > 0
        ) {
          const PAGE_SIZE = 500;
          const MAX_PAGES = 20;
          let afterSeq =
            restConfirmedSeqRef.current.flowId === selectedFlowId
              ? restConfirmedSeqRef.current.seq
              : 0;
          for (let pageIdx = 0; pageIdx < MAX_PAGES; pageIdx++) {
            const events = await api.getFlowEvents(selectedFlowId, {
              afterSeq,
              limit: PAGE_SIZE,
            });
            if (cancelled) return;
            if (events.length === 0) break;
            const lastSeq = events[events.length - 1].seq;
            if (lastSeq > afterSeq) {
              afterSeq = lastSeq;
              restConfirmedSeqRef.current = { flowId: selectedFlowId, seq: afterSeq };
            }
            mergeLiveEvents(selectedFlowId, events);
            if (events.length < PAGE_SIZE) break;
          }
        }
      } catch (err) {
        if (!cancelled) {
          setLoading(false);
          setError(err instanceof Error ? err.message : tr("diff.loadDetailFailed"));
        }
      }
    };

    void run();
    return () => {
      cancelled = true;
    };
  }, [api, selectedFlowId, revisionKey, reconnectRevision, mergeLiveEvents]);

  const safeDetail = detail && detail.id === selectedFlowId ? detail : null;
  return { detail: safeDetail, loading, error };
}
