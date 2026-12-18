import { AlertTriangle, ArrowLeftRight, Columns2, GitCompare, Loader2, RefreshCw, Rows2 } from "lucide-react";
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, ModalDialog, TabPanel, Tabs } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { FlowBodyPayload, FlowDetail, FlowSummary } from "@/types/flow";
import { computeHeaderDiff, computeLineDiff, prettyFormatForDiff } from "@/utils/diff";
import { formatBytes, formatDuration } from "@/utils/format";
import { DiffPicker, flowLabel } from "./DiffPicker";

type DiffTab = "overview" | "request" | "response";
const DIFF_TAB_ORDER: readonly DiffTab[] = ["overview", "request", "response"];

interface LoadedSide {
  detail: FlowDetail | null;
  reqBody: FlowBodyPayload | null;
  resBody: FlowBodyPayload | null;
  detailError: string | null;
  reqBodyError: string | null;
  resBodyError: string | null;
}

type Side = "A" | "B";

function revision(row?: FlowSummary) {
  return row ? `${row.state}:${row.status_code ?? ""}:${row.res_size_bytes}` : "";
}

const EMPTY_SIDE: LoadedSide = {
  detail: null,
  reqBody: null,
  resBody: null,
  detailError: null,
  reqBodyError: null,
  resBodyError: null,
};

export function DiffModal() {
  const { t } = useT();
  const tabsId = useId();
  const open = useLayoutStore((s) => s.diffModalOpen);
  const baseId = useLayoutStore((s) => s.diffBaseFlowId);
  const compareId = useLayoutStore((s) => s.diffCompareFlowId);
  const closeDiffModal = useLayoutStore((s) => s.closeDiffModal);

  const api = useAppStore((s) => s.api);
  const [picker, setPicker] = useState<Side | null>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const dismissPicker = () => {
    setPicker(null);
    trigger.current?.focus();
  };

  // Escape belongs to the picker even after Tab moves to the dialog header.
  useEffect(() => {
    if (!picker) return;
    const escape = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.isComposing || e.keyCode === 229) return;
      e.preventDefault();
      dismissPicker();
    };
    document.addEventListener("keydown", escape);
    return () => document.removeEventListener("keydown", escape);
  }, [picker]);

  const [leftId, setLeftId] = useState<string>("");
  const [rightId, setRightId] = useState<string>("");
  const [tab, setTab] = useState<DiffTab>("response");
  const [prettyJson, setPrettyJson] = useState(true);
  const [onlyDiffs, setOnlyDiffs] = useState(false);
  const [sideBySide, setSideBySide] = useState(false);
  const [loading, setLoading] = useState(false);
  const [reloadNonce, setReloadNonce] = useState(0);
  const [leftData, setLeftData] = useState<LoadedSide>(EMPTY_SIDE);
  const [rightData, setRightData] = useState<LoadedSide>(EMPTY_SIDE);
  const left = useFlowStore((s) => open && leftId ? s.items.find((f) => f.id === leftId) : undefined);
  const right = useFlowStore((s) => open && rightId ? s.items.find((f) => f.id === rightId) : undefined);
  const leftRev = revision(left);
  const rightRev = revision(right);

  useLayoutEffect(() => {
    setPicker(null);
    if (!open) {
      setLeftId("");
      setRightId("");
      return;
    }
    const { items } = useFlowStore.getState();
    const eligible = (flow: FlowSummary) => flow.state !== "passthrough";
    const base = baseId ? items.find((f) => f.id === baseId && eligible(f)) : undefined;
    const compare = compareId ? items.find((f) => f.id === compareId && eligible(f)) : undefined;
    const needed = 2 - Number(Boolean(base)) - Number(Boolean(compare));
    const recent: string[] = [];
    for (let i = items.length - 1; i >= 0 && recent.length < needed; i--) {
      const flow = items[i];
      if (eligible(flow) && flow.id !== base?.id && flow.id !== compare?.id) recent.push(flow.id);
    }
    if (base || compare) {
      setLeftId(base?.id ?? recent[0] ?? "");
      setRightId(compare?.id ?? recent[0] ?? "");
    } else {
      setLeftId(recent[1] ?? recent[0] ?? "");
      setRightId(recent.length === 2 ? recent[0] : "");
    }
    return useFlowStore.subscribe((next, prev) => {
      if (next.viewRevision !== prev.viewRevision) closeDiffModal();
    });
  }, [open, baseId, compareId, closeDiffModal]);

  useLayoutEffect(() => {
    setLeftData(EMPTY_SIDE);
    setRightData(EMPTY_SIDE);
    setLoading(false);
  }, [api, leftId, rightId]);

  useEffect(() => {
    if (!open || !api || (!leftId && !rightId)) return;
    let cancelled = false;
    setLoading(true);

    const loadOne = async (id: string): Promise<LoadedSide> => {
      if (!id) return EMPTY_SIDE;
      let detail: FlowDetail;
      try {
        detail = await api.getFlowDetail(id);
        if (cancelled) return EMPTY_SIDE;
      } catch (err) {
        return {
          ...EMPTY_SIDE,
          detailError: err instanceof Error ? err.message : t("diff.loadDetailFailed"),
        };
      }

      const expectReqBody =
        !detail.is_req_streamed &&
        (detail.req_size_bytes > 0 ||
          (detail.request_body_meta != null &&
            (detail.request_body_meta.size_bytes > 0 ||
              detail.request_body_meta.decoded_size_bytes > 0)));
      const expectResBody =
        !detail.is_res_streamed &&
        (detail.res_size_bytes > 0 ||
          (detail.response_body_meta != null &&
            (detail.response_body_meta.size_bytes > 0 ||
              detail.response_body_meta.decoded_size_bytes > 0)));

      const [reqResult, resResult] = await Promise.all([
        expectReqBody
          ? api
              .getFlowBody(id, "request", { view: "text" })
              .then((payload) => ({ payload, error: null as string | null }))
              .catch((err) => ({
                payload: null as FlowBodyPayload | null,
                error: err instanceof Error ? err.message : t("diff.loadReqBodyFailed"),
              }))
          : Promise.resolve({ payload: null as FlowBodyPayload | null, error: null as string | null }),
        expectResBody
          ? api
              .getFlowBody(id, "response", { view: "text" })
              .then((payload) => ({ payload, error: null as string | null }))
              .catch((err) => ({
                payload: null as FlowBodyPayload | null,
                error: err instanceof Error ? err.message : t("diff.loadResBodyFailed"),
              }))
          : Promise.resolve({ payload: null as FlowBodyPayload | null, error: null as string | null }),
      ]);
      return {
        detail,
        reqBody: reqResult.payload,
        resBody: resResult.payload,
        detailError: null,
        reqBodyError: reqResult.error,
        resBodyError: resResult.error,
      };
    };

    Promise.all([loadOne(leftId), loadOne(rightId)]).then(([l, r]) => {
      if (cancelled) return;
      setLeftData(l);
      setRightData(r);
      setLoading(false);
    });

    return () => {
      cancelled = true;
    };
  }, [open, api, leftId, rightId, leftRev, rightRev, reloadNonce, t]);

  const reqHeaderDiff = useMemo(
    () => computeHeaderDiff(leftData.detail?.req_headers ?? [], rightData.detail?.req_headers ?? []),
    [leftData.detail, rightData.detail],
  );
  const resHeaderDiff = useMemo(
    () => computeHeaderDiff(leftData.detail?.res_headers ?? [], rightData.detail?.res_headers ?? []),
    [leftData.detail, rightData.detail],
  );

  const bodyDiffMeta = useMemo(() => {
    const lPayload = tab === "request" ? leftData.reqBody : leftData.resBody;
    const rPayload = tab === "request" ? rightData.reqBody : rightData.resBody;
    const lStreamed = tab === "request" ? leftData.detail?.is_req_streamed : leftData.detail?.is_res_streamed;
    const rStreamed = tab === "request" ? rightData.detail?.is_req_streamed : rightData.detail?.is_res_streamed;
    const isBinary = Boolean(lPayload?.is_binary || rPayload?.is_binary);
    const isPartial = Boolean(
      lStreamed ||
        rStreamed ||
        lPayload?.is_truncated ||
        rPayload?.is_truncated ||
        lPayload?.has_more ||
        rPayload?.has_more,
    );
    return { isBinary, isPartial };
  }, [tab, leftData, rightData]);

  const bodyDiff = useMemo(() => {
    const lPayload = tab === "request" ? leftData.reqBody : leftData.resBody;
    const rPayload = tab === "request" ? rightData.reqBody : rightData.resBody;
    const lRaw = lPayload?.content ?? "";
    const rRaw = rPayload?.content ?? "";
    const lText = prettyJson ? prettyFormatForDiff(lRaw, lPayload?.content_type ?? null) : lRaw;
    const rText = prettyJson ? prettyFormatForDiff(rRaw, rPayload?.content_type ?? null) : rRaw;
    return computeLineDiff(lText, rText);
  }, [tab, leftData, rightData, prettyJson]);

  const activeBodyErrors = useMemo(() => {
    const errors: string[] = [];
    if (tab === "request") {
      if (leftData.reqBodyError) errors.push(t("diff.errBaseReqBody", { error: leftData.reqBodyError }));
      if (rightData.reqBodyError) errors.push(t("diff.errCompareReqBody", { error: rightData.reqBodyError }));
    } else if (tab === "response") {
      if (leftData.resBodyError) errors.push(t("diff.errBaseResBody", { error: leftData.resBodyError }));
      if (rightData.resBodyError) errors.push(t("diff.errCompareResBody", { error: rightData.resBodyError }));
    }
    return errors;
  }, [tab, leftData, rightData, t]);

  const detailErrors = useMemo(() => {
    const errors: string[] = [];
    if (leftData.detailError) errors.push(t("diff.errBaseDetail", { error: leftData.detailError }));
    if (rightData.detailError) errors.push(t("diff.errCompareDetail", { error: rightData.detailError }));
    return errors;
  }, [leftData.detailError, rightData.detailError, t]);

  const swapSides = () => {
    setPicker(null);
    setLeftId(rightId);
    setRightId(leftId);
  };

  const renderSide = (side: Side, id: string, row?: FlowSummary) => {
    const isBase = side === "A";
    const badge = t(isBase ? "diff.baseBadge" : "diff.compareBadge");
    const label = row && row.state !== "passthrough"
      ? flowLabel(row)
      : id ? t("diff.unavailable") : t(isBase ? "diff.selectBasePlaceholder" : "diff.selectComparePlaceholder");
    return (
      <div className="flex min-w-0 flex-1 items-center gap-2">
        <Badge tone={isBase ? "danger" : "success"} className="shrink-0">{badge}</Badge>
        <Button
          size="xs"
          data-side={side}
          data-flow={id}
          title={label}
          aria-label={badge + " " + label}
          aria-expanded={picker === side}
          pressed={picker === side}
          className="h-7 min-w-0 flex-1 font-mono-code"
          onClick={(e) => {
            trigger.current = e.currentTarget;
            setPicker(picker === side ? null : side);
          }}
        >
          <span className="w-full truncate text-left">{label}</span>
        </Button>
      </div>
    );
  };

  const visibleLines = onlyDiffs
    ? bodyDiff.lines.filter((l) => l.kind !== "equal")
    : bodyDiff.lines;

  return (
    <ModalDialog
      open={open}
      onClose={closeDiffModal}
      size="2xl"
      title={t("modal.diffTitle")}
      icon={<GitCompare className="h-4 w-4 text-cyan" aria-hidden="true" />}
      bodyClassName="p-0 flex flex-col h-[78vh]"
    >
      <div className="flex flex-1 min-h-0 flex-col overflow-hidden">
        <div className="flex shrink-0 items-center gap-2 border-b border-border bg-surface-subtle px-4 py-2.5 text-xs">
          {renderSide("A", leftId, left)}
          <Button
            size="xs"
            data-swap=""
            onClick={swapSides}
            title={t("diff.swapTitle")}
            aria-label={t("diff.swapTitle")}
            className="min-h-0 h-7 w-7 shrink-0 px-0"
          >
            <ArrowLeftRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
          {renderSide("B", rightId, right)}
        </div>
        {picker && (
          <DiffPicker
            key={picker}
            selected={picker === "A" ? leftId : rightId}
            onSelect={(id) => {
              if (picker === "A") setLeftId(id);
              else setRightId(id);
              dismissPicker();
            }}
          />
        )}

        {/* Sub-toolbar */}
        <div className="flex h-9 shrink-0 items-center justify-between border-b border-border bg-canvas px-4 text-xs">
          <Tabs<DiffTab>
            variant="ghost"
            size="sm"
            idPrefix={tabsId}
            ariaLabel={t("modal.diffTitle")}
            activeId={tab}
            onChange={setTab}
            items={[
              { id: "overview", label: t("diff.tabOverview") },
              { id: "request", label: t("diff.tabRequestBody") },
              { id: "response", label: t("diff.tabResponseBody") },
            ]}
          />

          {tab !== "overview" && (
            <div className="flex items-center gap-3 text-[11px]">
              <span className="font-mono-code">
                <span className="text-success">+{bodyDiff.added}</span>{" "}
                <span className="text-danger">-{bodyDiff.removed}</span>
                <span className="ml-1.5 text-fg-muted">
                  {t("diff.unchangedCount", { count: bodyDiff.equal })}
                </span>
              </span>
              <label className="flex cursor-pointer items-center gap-1.5 text-fg-secondary">
                <input
                  type="checkbox"
                  checked={prettyJson}
                  onChange={(e) => setPrettyJson(e.target.checked)}
                  className="accent-accent"
                />
                <span>{t("diff.prettyJson")}</span>
              </label>
              <label className="flex cursor-pointer items-center gap-1.5 text-fg-secondary">
                <input
                  type="checkbox"
                  checked={onlyDiffs}
                  onChange={(e) => setOnlyDiffs(e.target.checked)}
                  className="accent-accent"
                />
                <span>{t("diff.changesOnly")}</span>
              </label>
              <Button
                variant="secondary"
                size="xs"
                pressed={sideBySide}
                onClick={() => setSideBySide(!sideBySide)}
              >
                {sideBySide ? (
                  <Rows2 className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <Columns2 className="h-3 w-3" aria-hidden="true" />
                )}
                <span>{sideBySide ? t("diff.viewUnified") : t("diff.viewSplit")}</span>
              </Button>
            </div>
          )}
        </div>

        {/* Main Diff Viewport */}
        <div className="flex-1 min-h-0 overflow-auto bg-canvas text-xs">
          {loading ? (
            <div className="flex h-full items-center justify-center gap-2 text-fg-muted">
              <Loader2 className="h-4 w-4 animate-spin text-fg-secondary" />
              <span>{t("diff.loading")}</span>
            </div>
          ) : detailErrors.length > 0 ? (
            <div className="flex h-full flex-col items-center justify-center gap-3 p-6 text-center">
              <AlertTriangle className="h-6 w-6 text-danger" />
              <div className="space-y-1">
                <p className="font-medium text-danger">{t("diff.loadFailedTitle")}</p>
                {detailErrors.map((err, i) => (
                  <p key={i} className="font-mono-code text-[11px] text-fg-muted">
                    {err}
                  </p>
                ))}
              </div>
              <Button variant="secondary" size="sm" onClick={() => setReloadNonce((n) => n + 1)}>
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("bpEditor.retry")}</span>
              </Button>
            </div>
          ) : !leftData.detail || !rightData.detail ? (
            <div className="flex h-full items-center justify-center text-fg-muted">
              {t("diff.selectTwoPrompt")}
            </div>
          ) : (
            <TabPanel activeKey={tab} order={DIFF_TAB_ORDER} idPrefix={tabsId}>
              {tab === "overview" ? (
            <div className="space-y-4 p-5">
              {/* Metadata table */}
              <div className="overflow-hidden rounded-[10px] border border-border bg-surface">
                <div className="border-b border-border bg-surface-subtle px-3.5 py-2 text-[11px] font-medium text-fg-muted">
                  {t("diff.metaTitle")}
                </div>
                <table className="w-full border-collapse font-mono-code text-[11px]">
                  <tbody>
                    {(
                      [
                        [t("diff.metaMethod"), leftData.detail.method, rightData.detail.method],
                        [t("diff.metaUrl"), leftData.detail.url, rightData.detail.url],
                        [
                          t("diff.metaStatus"),
                          String(leftData.detail.status_code ?? leftData.detail.state),
                          String(rightData.detail.status_code ?? rightData.detail.state),
                        ],
                        [
                          t("diff.metaDuration"),
                          formatDuration(leftData.detail.duration_ms),
                          formatDuration(rightData.detail.duration_ms),
                        ],
                        [
                          t("diff.metaReqSize"),
                          formatBytes(leftData.detail.req_size_bytes),
                          formatBytes(rightData.detail.req_size_bytes),
                        ],
                        [
                          t("diff.metaResSize"),
                          formatBytes(leftData.detail.res_size_bytes),
                          formatBytes(rightData.detail.res_size_bytes),
                        ],
                      ] as const
                    ).map(([label, a, b]) => {
                      const diff = a !== b;
                      return (
                        <tr
                          key={label}
                          className={`border-b border-border-subtle last:border-b-0 ${
                            diff ? "bg-warning-soft" : ""
                          }`}
                        >
                          <td className="w-28 bg-surface-subtle/60 px-3.5 py-1.5 font-sans text-fg-muted">
                            {label}
                          </td>
                          <td
                            className={`w-[44%] px-3.5 py-1.5 break-all ${
                              diff ? "text-danger" : "text-fg-secondary"
                            }`}
                          >
                            {a}
                          </td>
                          <td
                            className={`w-[44%] border-l border-border-subtle px-3.5 py-1.5 break-all ${
                              diff ? "text-success" : "text-fg-secondary"
                            }`}
                          >
                            {b}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Request & Response Headers Diff */}
              {(
                [
                  { title: t("diff.reqHeadersDiff"), rows: reqHeaderDiff },
                  { title: t("diff.resHeadersDiff"), rows: resHeaderDiff },
                ] as const
              ).map(({ title, rows }) => (
                <div key={title} className="overflow-hidden rounded-[10px] border border-border bg-surface">
                  <div className="border-b border-border bg-surface-subtle px-3.5 py-2 text-[11px] font-medium text-fg-muted">
                    {title}
                  </div>
                  <table className="w-full border-collapse font-mono-code text-[11px]">
                    <tbody>
                      {rows.map((row) => (
                        <tr
                          key={row.key}
                          className={`border-b border-border-subtle last:border-b-0 ${
                            row.status === "added"
                              ? "bg-success-soft"
                              : row.status === "removed"
                                ? "bg-danger-soft"
                                : row.status === "changed"
                                  ? "bg-warning-soft"
                                  : ""
                          }`}
                        >
                          <td className="w-48 bg-surface-subtle/60 px-3.5 py-1.5 text-cyan break-all">
                            {row.key}
                          </td>
                          <td
                            className={`w-[40%] px-3.5 py-1.5 break-all ${
                              row.status === "removed" || row.status === "changed"
                                ? "text-danger"
                                : "text-fg-muted"
                            }`}
                          >
                            {row.leftValue ?? <span className="text-fg-muted italic">—</span>}
                          </td>
                          <td
                            className={`w-[40%] border-l border-border-subtle px-3.5 py-1.5 break-all ${
                              row.status === "added" || row.status === "changed"
                                ? "text-success"
                                : "text-fg-muted"
                            }`}
                          >
                            {row.rightValue ?? <span className="text-fg-muted italic">—</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ))}
            </div>
          ) : activeBodyErrors.length > 0 ? (
            <div className="flex h-full flex-col items-center justify-center gap-3 p-6 text-center">
              <AlertTriangle className="h-6 w-6 text-danger" />
              <div className="space-y-1">
                <p className="font-medium text-danger">
                  {tab === "request"
                    ? t("diff.bodyCompareFailedReq")
                    : t("diff.bodyCompareFailedRes")}
                </p>
                {activeBodyErrors.map((err, i) => (
                  <p key={i} className="font-mono-code text-[11px] text-fg-muted">
                    {err}
                  </p>
                ))}
              </div>
              <Button variant="secondary" size="sm" onClick={() => setReloadNonce((n) => n + 1)}>
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{t("bpEditor.retry")}</span>
              </Button>
            </div>
          ) : visibleLines.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center gap-1.5 text-center p-4">
              {bodyDiffMeta.isPartial || bodyDiffMeta.isBinary ? (
                <>
                  <span className="text-warning font-medium">
                    {t("diff.partialTitle")}
                  </span>
                  <span className="text-[11px] text-fg-muted">
                    {t("diff.partialDesc")}
                  </span>
                </>
              ) : (
                <span className="text-success">{t("diff.identical")}</span>
              )}
            </div>
          ) : sideBySide ? (
            <div>
              {(bodyDiffMeta.isPartial || bodyDiffMeta.isBinary || bodyDiff.truncated) && (
                <div className="border-b border-warning/40 bg-warning-soft px-3 py-1.5 text-[11px] text-warning">
                  {t("diff.previewOnlyNote")}
                </div>
              )}
              <div className="font-mono-code text-[11px] leading-5">
              {visibleLines.map((line, idx) => (
                <div key={idx} className="grid grid-cols-2 border-b border-border-subtle">
                  <div
                    className={`flex gap-2 px-2 ${
                      line.kind === "remove"
                        ? "bg-danger-soft text-danger"
                        : line.kind === "add"
                          ? "bg-surface-subtle text-fg-muted"
                          : "text-fg-muted"
                    }`}
                  >
                    <span className="w-8 shrink-0 select-none text-right text-fg-muted">
                      {line.leftLine ?? ""}
                    </span>
                    <span className="whitespace-pre-wrap break-all">
                      {line.kind === "add" ? "" : line.text}
                    </span>
                  </div>
                  <div
                    className={`flex gap-2 border-l border-border px-2 ${
                      line.kind === "add"
                        ? "bg-success-soft text-success"
                        : line.kind === "remove"
                          ? "bg-surface-subtle text-fg-muted"
                          : "text-fg-muted"
                    }`}
                  >
                    <span className="w-8 shrink-0 select-none text-right text-fg-muted">
                      {line.rightLine ?? ""}
                    </span>
                    <span className="whitespace-pre-wrap break-all">
                      {line.kind === "remove" ? "" : line.text}
                    </span>
                  </div>
                </div>
              ))}
              </div>
            </div>
          ) : (
            <div>
              {(bodyDiffMeta.isPartial || bodyDiffMeta.isBinary || bodyDiff.truncated) && (
                <div className="border-b border-warning/40 bg-warning-soft px-3 py-1.5 text-[11px] text-warning">
                  {t("diff.previewOnlyNote")}
                </div>
              )}
              <div className="font-mono-code text-[11px] leading-5">
                {visibleLines.map((line, idx) => (
                  <div
                    key={idx}
                    className={`flex gap-2 px-3 ${
                      line.kind === "add"
                        ? "bg-success-soft text-success"
                        : line.kind === "remove"
                          ? "bg-danger-soft text-danger"
                          : "text-fg-muted"
                    }`}
                  >
                    <span className="w-8 shrink-0 select-none text-right text-fg-muted">
                      {line.leftLine ?? ""}
                    </span>
                    <span className="w-8 shrink-0 select-none text-right text-fg-muted">
                      {line.rightLine ?? ""}
                    </span>
                    <span className="w-3 shrink-0 select-none font-bold">
                      {line.kind === "add" ? "+" : line.kind === "remove" ? "-" : " "}
                    </span>
                    <span className="whitespace-pre-wrap break-all">{line.text}</span>
                  </div>
                ))}
              </div>
            </div>
              )}
            </TabPanel>
          )}
        </div>
      </div>
    </ModalDialog>
  );
}
