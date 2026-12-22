import {
  ArrowRightLeft,
  Bot,
  Code2,
  Copy,
  Crosshair,
  Download,
  EyeOff,
  Filter,
  FolderOpen,
  GitCompare,
  Lock,
  LockOpen,
  OctagonPause,
  RotateCw,
  Send,
  SlidersHorizontal,
  Terminal,
  XCircle,
} from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useT } from "@/i18n";
import type { CodeExportLang } from "@/services/engineApi";
import type { FlowSummary } from "@/types/flow";
import { canUseWildcardForHost, wildcardForHost } from "@/utils/sslRules";

const CODE_EXPORT_LANGS: { id: CodeExportLang; label: string }[] = [
  { id: "curl", label: "cURL" },
  { id: "fetch", label: "JavaScript fetch" },
  { id: "axios", label: "JavaScript axios" },
  { id: "python_requests", label: "Python requests" },
  { id: "dart_dio", label: "Dart Dio" },
  { id: "go_http", label: "Go net/http" },
  { id: "httpie", label: "HTTPie" },
];

interface FlowContextMenuProps {
  x: number;
  y: number;
  flow: FlowSummary;
  isDecrypted: boolean;
  isFocusedHost?: boolean;
  diffBaseSeqId: number | null;
  onClose: () => void;
  onCopyUrl: (flow: FlowSummary) => void;
  onCopyCurl: (flow: FlowSummary) => void;
  onCopyAgentContext: (flow: FlowSummary) => void;
  onCopyCode: (flow: FlowSummary, lang: CodeExportLang, label: string) => void;
  onExportHar: (flow: FlowSummary) => void;
  onFilterHost: (host: string) => void;
  onToggleFocusHost?: (flow: FlowSummary) => void;
  onExcludeHost?: (flow: FlowSummary) => void;
  onExcludePath?: (flow: FlowSummary) => void;
  onToggleSsl: (host: string, enable: boolean, wildcard?: boolean, port?: number) => void;
  onRepeat: (flow: FlowSummary) => void;
  onCompose: (flow: FlowSummary) => void;
  onAddBreakpoint: (flow: FlowSummary) => void;
  onInspectPaused: (flow: FlowSummary) => void;
  onMapLocal: (flow: FlowSummary) => void;
  onMapRemote: (flow: FlowSummary) => void;
  onRewrite?: (flow: FlowSummary) => void;
  onSetDiffBase: (flow: FlowSummary) => void;
  onCompareWithBase: (flow: FlowSummary) => void;
  onClearSelection: () => void;
}

export function FlowContextMenu({
  x,
  y,
  flow,
  isDecrypted,
  isFocusedHost = false,
  diffBaseSeqId,
  onClose,
  onCopyUrl,
  onCopyCurl,
  onCopyAgentContext,
  onCopyCode,
  onExportHar,
  onFilterHost,
  onToggleFocusHost,
  onExcludeHost,
  onExcludePath,
  onToggleSsl,
  onRepeat,
  onCompose,
  onAddBreakpoint,
  onInspectPaused,
  onMapLocal,
  onMapRemote,
  onRewrite,
  onSetDiffBase,
  onCompareWithBase,
  onClearSelection,
}: FlowContextMenuProps) {
  const { t } = useT();
  const menuRef = useRef<HTMLDivElement>(null);
  const [showCodeMenu, setShowCodeMenu] = useState(false);

  useEffect(() => {
    const onMouseDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        onClose();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("mousedown", onMouseDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [onClose]);

  const isHttps = flow.scheme === "https" || flow.protocol === "https" || flow.protocol === "wss";
  const isPassthrough = flow.state === "passthrough";
  const targetPort = flow.port ?? 443;
  const hostLabel =
    targetPort !== 443
      ? flow.host.includes(":") && !flow.host.startsWith("[")
        ? `[${flow.host}]:${targetPort}`
        : `${flow.host}:${targetPort}`
      : flow.host;
  const allowWildcard = canUseWildcardForHost(flow.host);
  const wildcard = wildcardForHost(flow.host);
  const wildcardLabel = targetPort !== 443 ? `${wildcard}:${targetPort}` : wildcard;
  const cleanPath = (flow.path || "/").split("?")[0];
  const hasSpecificPath = cleanPath.length > 1 && cleanPath !== "/";
  const [pos, setPos] = useState({
    left: Math.max(8, Math.min(x, window.innerWidth - 270)),
    top: Math.max(8, Math.min(y, window.innerHeight - 480)),
  });

  useLayoutEffect(() => {
    const el = menuRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const width = rect.width || 256;
    const height = rect.height || 440;
    const nextLeft = Math.max(8, Math.min(x, window.innerWidth - width - 8));
    const nextTop = Math.max(8, Math.min(y, window.innerHeight - height - 8));
    setPos((prev) =>
      prev.left === nextLeft && prev.top === nextTop ? prev : { left: nextLeft, top: nextTop },
    );
  }, [x, y, showCodeMenu]);

  const menuNode = (
    <div
      ref={menuRef}
      style={{ left: pos.left, top: pos.top }}
      className="gp-glass-floating fixed z-50 w-64 rounded-[12px] p-1.5 text-xs text-fg"
    >
      {flow.state === "paused" && (
        <>
          <button
            type="button"
            onClick={() => {
              onInspectPaused(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 font-medium text-warning hover:bg-warning-soft"
          >
            <OctagonPause className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{t("ctx.editBreakpoint")}</span>
          </button>
          <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
        </>
      )}

      {isHttps && (
        <>
          {!isDecrypted ? (
            <>
              <button
                type="button"
                onClick={() => {
                  onToggleSsl(flow.host, true, false, targetPort);
                  onClose();
                }}
                className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 text-success hover:bg-success-soft"
              >
                <LockOpen className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{t("ctx.enableSsl", { host: hostLabel })}</span>
              </button>
              {allowWildcard && (
                <button
                  type="button"
                  onClick={() => {
                    onToggleSsl(flow.host, true, true, targetPort);
                    onClose();
                  }}
                  className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 text-success hover:bg-success-soft"
                >
                  <LockOpen className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span className="truncate">
                    {t("ctx.enableSslWildcard", { wildcard: wildcardLabel })}
                  </span>
                </button>
              )}
            </>
          ) : (
            <button
              type="button"
              onClick={() => {
                onToggleSsl(flow.host, false, false, targetPort);
                onClose();
              }}
              className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 text-warning hover:bg-warning-soft"
            >
              <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="truncate">{t("ctx.bypassSsl", { host: hostLabel })}</span>
            </button>
          )}
          <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
        </>
      )}

      {!isPassthrough && (
        <>
          <button
            type="button"
            onClick={() => {
              onRepeat(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <RotateCw className="h-3.5 w-3.5 text-success" aria-hidden="true" />
            <span>{t("ctx.repeat")}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              onCompose(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <Send className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />
            <span>{t("ctx.compose")}</span>
          </button>
          <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
          <button
            type="button"
            onClick={() => {
              onAddBreakpoint(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <OctagonPause className="h-3.5 w-3.5 text-warning" aria-hidden="true" />
            <span>{t("ctx.addBreakpoint")}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              onMapLocal(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <FolderOpen className="h-3.5 w-3.5 text-violet" aria-hidden="true" />
            <span>{t("ctx.mapLocal")}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              onMapRemote(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <ArrowRightLeft className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />
            <span>{t("ctx.mapRemote")}</span>
          </button>
          {onRewrite && (
            <button
              type="button"
              onClick={() => {
                onRewrite(flow);
                onClose();
              }}
              className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
            >
              <SlidersHorizontal className="h-3.5 w-3.5 text-orange" aria-hidden="true" />
              <span>{t("ctx.rewrite")}</span>
            </button>
          )}
          <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
          <button
            type="button"
            onClick={() => {
              onSetDiffBase(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <GitCompare className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
            <span>{t("ctx.setDiffBase", { seq: flow.seq_id })}</span>
          </button>
          {diffBaseSeqId != null && (
            <button
              type="button"
              onClick={() => {
                onCompareWithBase(flow);
                onClose();
              }}
              className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 font-medium text-fg hover:bg-accent-soft"
            >
              <GitCompare className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />
              <span>{t("ctx.compareWithBase", { seq: diffBaseSeqId })}</span>
            </button>
          )}
          <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
        </>
      )}

      <button
        type="button"
        onClick={() => {
          onCopyUrl(flow);
          onClose();
        }}
        className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
      >
        <Copy className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
        <span>{t("ctx.copyUrl")}</span>
      </button>
      {!isPassthrough && (
        <>
          <button
            type="button"
            onClick={() => {
              onCopyCurl(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <Terminal className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
            <span>{t("ctx.copyCurl")}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              onCopyAgentContext(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <Bot className="h-3.5 w-3.5 text-cyan" aria-hidden="true" />
            <span>{t("ctx.copyAgentContext")}</span>
          </button>
          <button
            type="button"
            onClick={() => setShowCodeMenu((v) => !v)}
            className="flex w-full cursor-pointer items-center justify-between gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <span className="flex items-center gap-2.5">
              <Code2 className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
              <span>{t("ctx.copyAs")}</span>
            </span>
            <span className="text-[10px] text-fg-muted">{showCodeMenu ? "▾" : "▸"}</span>
          </button>
          {showCodeMenu && (
            <div className="my-1 space-y-0.5 rounded-[8px] border border-border-subtle bg-surface-subtle/80 p-1 ps-3">
              {CODE_EXPORT_LANGS.map((lang) => (
                <button
                  key={lang.id}
                  type="button"
                  onClick={() => {
                    onCopyCode(flow, lang.id, lang.label);
                    onClose();
                  }}
                  className="flex w-full cursor-pointer items-center rounded-[5px] px-2 py-1 text-[11px] text-fg-secondary hover:bg-surface-hover hover:text-fg"
                >
                  {lang.label}
                </button>
              ))}
            </div>
          )}
          <button
            type="button"
            onClick={() => {
              onExportHar(flow);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <Download className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
            <span>{t("ctx.exportHar")}</span>
          </button>
        </>
      )}
      <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
      <button
        type="button"
        onClick={() => {
          onFilterHost(flow.host);
          onClose();
        }}
        className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
      >
        <Filter className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
        <span className="truncate">{t("ctx.filterHost", { host: flow.host })}</span>
      </button>
      {onToggleFocusHost && (
        <button
          type="button"
          onClick={() => {
            onToggleFocusHost(flow);
            onClose();
          }}
          className={`flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 ${
            isFocusedHost ? "text-cyan hover:bg-cyan-soft" : "hover:bg-surface-hover"
          }`}
        >
          <Crosshair className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
          <span className="truncate">
            {isFocusedHost ? t("ctx.unfocusHost") : t("ctx.focusHost")}
          </span>
        </button>
      )}
      {onExcludeHost && (
        <button
          type="button"
          onClick={() => {
            onExcludeHost(flow);
            onClose();
          }}
          className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 text-warning hover:bg-warning-soft"
        >
          <EyeOff className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="truncate">{t("ctx.excludeHost")}</span>
        </button>
      )}
      {onExcludePath && hasSpecificPath && (
        <button
          type="button"
          onClick={() => {
            onExcludePath(flow);
            onClose();
          }}
          className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 text-warning hover:bg-warning-soft"
        >
          <EyeOff className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="truncate">{t("ctx.excludePath")}</span>
        </button>
      )}
      <button
        type="button"
        onClick={() => {
          onClearSelection();
          onClose();
        }}
        className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 text-fg-muted hover:bg-surface-hover hover:text-fg"
      >
        <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>{t("ctx.clearSelection")}</span>
      </button>
    </div>
  );

  // Portal to `document.body` so viewport-based `position: fixed` coordinates are never offset
  // or clipped by ancestors with `backdrop-filter` + `overflow: hidden` (e.g. Prism Glass panes).
  return typeof document !== "undefined" ? createPortal(menuNode, document.body) : menuNode;
}
