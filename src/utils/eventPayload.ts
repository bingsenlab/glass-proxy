import type { EngineApiClient } from "@/services/engineApi";
import type { FlowEvent } from "@/types/flow";
import { formatBytes } from "@/utils/format";

export const EVENT_PAGE_LIMIT = 2 * 1024 * 1024;
export const MAX_FULL_EVENT_TEXT_BYTES = 4 * 1024 * 1024;
const LIVE_PREVIEW_CHAR_LIMIT = 4096;

export class PayloadBudgetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PayloadBudgetError";
  }
}

export class IncompleteEventError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IncompleteEventError";
  }
}

/**
 * Single source of truth for whether an event's inline `payload_text` may be incomplete
 * (truncated preview, spilled disk blob, capture-time truncation, or an unpersisted live
 * stream chunk larger than the 4 KiB live preview cap).
 */
export function isEventPayloadIncomplete(evt: FlowEvent): boolean {
  if (evt.is_preview || evt.is_blob || evt.is_truncated) {
    return true;
  }
  if (
    evt.id == null &&
    evt.is_preview === undefined &&
    !evt.is_binary &&
    evt.size_bytes > LIVE_PREVIEW_CHAR_LIMIT &&
    evt.payload_text.length <= LIVE_PREVIEW_CHAR_LIMIT
  ) {
    return true;
  }
  return false;
}

/**
 * Fetch the complete raw UTF-8 text of a single event across `getEventPayload` pages.
 * All completeness/truncation guards (`is_truncated`, unpersisted preview, missing disk
 * blob, premature EOF, stalled pagination, and byte budget) run in this single entrypoint
 * before any cached or paged content is returned.
 */
export async function fetchCompleteEventText(
  api: EngineApiClient | null,
  evt: FlowEvent,
  maxBytes: number = MAX_FULL_EVENT_TEXT_BYTES,
  cachedFullText?: string,
): Promise<string> {
  if (evt.is_truncated) {
    throw new IncompleteEventError(`Event #${evt.seq} was truncated at capture time`);
  }
  if (!isEventPayloadIncomplete(evt)) {
    return evt.payload_text;
  }
  if (cachedFullText !== undefined) {
    if (evt.size_bytes > maxBytes || cachedFullText.length > maxBytes) {
      throw new PayloadBudgetError(`Event #${evt.id ?? evt.seq} exceeds ${formatBytes(maxBytes)} limit`);
    }
    return cachedFullText;
  }
  if (evt.id == null || !api) {
    throw new IncompleteEventError(`Event #${evt.seq} is not yet persisted for full payload loading`);
  }
  if (evt.size_bytes > maxBytes) {
    throw new PayloadBudgetError(`Event #${evt.id} exceeds ${formatBytes(maxBytes)} limit`);
  }

  const parts: string[] = [];
  let offset = 0;
  let fetchedBytes = 0;

  while (true) {
    const remaining = maxBytes - fetchedBytes;
    if (remaining <= 0) {
      throw new PayloadBudgetError(`Event #${evt.id} exceeds ${formatBytes(maxBytes)} limit`);
    }
    const pageLimit = Math.min(EVENT_PAGE_LIMIT, remaining);
    const res = await api.getEventPayload(evt.id, {
      offset,
      limit: pageLimit,
      decode: "none",
      view: "text",
    });
    if (res.total_bytes > maxBytes) {
      throw new PayloadBudgetError(`Event #${evt.id} exceeds ${formatBytes(maxBytes)} limit`);
    }
    if (evt.size_bytes > 0 && offset === 0 && res.returned_bytes === 0 && res.total_bytes === 0) {
      throw new IncompleteEventError(`Stored payload missing for event #${evt.id}`);
    }
    parts.push(res.content);
    fetchedBytes += res.returned_bytes;
    if (!res.has_more) {
      if (res.total_bytes > 0 && offset + res.returned_bytes < res.total_bytes) {
        throw new IncompleteEventError(`Truncated payload response for event #${evt.id}`);
      }
      return parts.join("");
    }
    if (res.returned_bytes <= 0) {
      throw new IncompleteEventError(`Incomplete paged payload for event #${evt.id}`);
    }
    if (fetchedBytes >= maxBytes) {
      throw new PayloadBudgetError(`Event #${evt.id} exceeds ${formatBytes(maxBytes)} limit`);
    }
    offset += res.returned_bytes;
  }
}
