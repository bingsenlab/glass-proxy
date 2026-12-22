import {
  ArrowRightLeft,
  BarChart3,
  Crosshair,
  Download,
  EyeOff,
  Filter,
  FolderOpen,
  Lock,
  LockOpen,
  OctagonPause,
  SlidersHorizontal,
  XCircle,
} from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useT } from "@/i18n";
import type { StructureTreeNode } from "@/utils/flowTree";
import { canUseWildcardForHost, wildcardForHost } from "@/utils/sslRules";

export interface TreeNodeContextMenuProps {
  x: number;
  y: number;
  node: StructureTreeNode;
  isDecrypted: boolean;
  isFocused: boolean;
  onClose: () => void;
  onShowSummary: (node: StructureTreeNode) => void;
  onToggleFocus: (node: StructureTreeNode) => void;
  onDisableFocus: () => void;
  onExclude: (node: StructureTreeNode) => void;
  onFilterNode: (node: StructureTreeNode) => void;
  onToggleSsl: (host: string, enable: boolean, wildcard?: boolean, port?: number) => void;
  onMapLocal: (node: StructureTreeNode) => void;
  onMapRemote: (node: StructureTreeNode) => void;
  onRewrite?: (node: StructureTreeNode) => void;
  onAddBreakpoint: (node: StructureTreeNode) => void;
  onExportHar: (node: StructureTreeNode) => void;
}

export function TreeNodeContextMenu({
  x,
  y,
  node,
  isDecrypted,
  isFocused,
  onClose,
  onShowSummary,
  onToggleFocus,
  onDisableFocus,
  onExclude,
  onFilterNode,
  onToggleSsl,
  onMapLocal,
  onMapRemote,
  onRewrite,
  onAddBreakpoint,
  onExportHar,
}: TreeNodeContextMenuProps) {
  const { t } = useT();
  const menuRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({
    left: Math.max(8, Math.min(x, window.innerWidth - 272)),
    top: Math.max(8, Math.min(y, window.innerHeight - 360)),
  });

  useLayoutEffect(() => {
    const el = menuRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const width = rect.width || 256;
    const height = rect.height || 300;
    const nextLeft = Math.max(8, Math.min(x, window.innerWidth - width - 8));
    const nextTop = Math.max(8, Math.min(y, window.innerHeight - height - 8));
    setPos((prev) =>
      prev.left === nextLeft && prev.top === nextTop ? prev : { left: nextLeft, top: nextTop },
    );
  }, [x, y]);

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

  const isOrigin = node.kind === "origin";
  const isDirectory = node.kind === "directory";
  const isOtherGroup = node.kind === "other_group";
  const isHttpsOrigin =
    isOrigin && (node.originScheme === "https" || node.originScheme === "wss");
  const targetPort = node.port ?? 443;
  const hostLabel =
    targetPort !== 443
      ? node.host.includes(":") && !node.host.startsWith("[")
        ? `[${node.host}]:${targetPort}`
        : `${node.host}:${targetPort}`
      : node.host;
  const allowWildcard = isOrigin && canUseWildcardForHost(node.host);
  const wildcard = isOrigin ? wildcardForHost(node.host) : "";
  const wildcardLabel = targetPort !== 443 ? `${wildcard}:${targetPort}` : wildcard;

  const menuNode = (
    <div
      ref={menuRef}
      role="menu"
      data-testid="tree-node-context-menu"
      style={{ left: pos.left, top: pos.top }}
      className="gp-glass-floating fixed z-50 w-64 rounded-[12px] p-1.5 text-xs text-fg"
    >
      <button
        type="button"
        onClick={() => {
          onShowSummary(node);
          onClose();
        }}
        className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
      >
        <BarChart3 className="h-3.5 w-3.5 text-cyan shrink-0" aria-hidden="true" />
        <span className="truncate">{t("ctx.treeSummary")}</span>
      </button>

      {isOtherGroup ? (
        <>
          <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
          <button
            type="button"
            onClick={() => {
              onExportHar(node);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <Download className="h-3.5 w-3.5 text-fg-muted shrink-0" aria-hidden="true" />
            <span className="truncate">{t("ctx.treeExportHar")}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              onDisableFocus();
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 text-fg-muted hover:bg-surface-hover hover:text-fg"
          >
            <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="truncate">{t("ctx.disableFocus")}</span>
          </button>
        </>
      ) : (
        <>
          <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />

          {/* Focus / Exclude */}
          <button
            type="button"
            onClick={() => {
              onToggleFocus(node);
              onClose();
            }}
            className={`flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 ${
              isFocused ? "text-cyan hover:bg-cyan-soft" : "hover:bg-surface-hover"
            }`}
          >
            <Crosshair className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
            <span className="truncate">
              {isFocused
                ? isDirectory
                  ? t("ctx.unfocusPath")
                  : t("ctx.unfocusHost")
                : isDirectory
                  ? t("ctx.focusPath")
                  : t("ctx.focusHost")}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              onExclude(node);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 text-warning hover:bg-warning-soft"
          >
            <EyeOff className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="truncate">
              {isDirectory ? t("ctx.excludePath") : t("ctx.excludeHost")}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              onFilterNode(node);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <Filter className="h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
            <span className="truncate">
              {isDirectory
                ? t("ctx.filterPath", { path: node.fullPath })
                : t("ctx.filterHost", { host: node.host })}
            </span>
          </button>

          {/* SSL Proxying (HTTPS/WSS domain origins only) */}
          {isHttpsOrigin && (
            <>
              <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
              {!isDecrypted ? (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      onToggleSsl(node.host, true, false, targetPort);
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
                        onToggleSsl(node.host, true, true, targetPort);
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
                    onToggleSsl(node.host, false, false, targetPort);
                    onClose();
                  }}
                  className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 text-warning hover:bg-warning-soft"
                >
                  <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span className="truncate">{t("ctx.bypassSsl", { host: hostLabel })}</span>
                </button>
              )}
            </>
          )}

          {/* Interception & Rewrite rules */}
          <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
          <button
            type="button"
            onClick={() => {
              onMapLocal(node);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <FolderOpen className="h-3.5 w-3.5 shrink-0 text-violet" aria-hidden="true" />
            <span className="truncate">{t("ctx.mapLocal")}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              onMapRemote(node);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <ArrowRightLeft className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
            <span className="truncate">{t("ctx.mapRemote")}</span>
          </button>
          {onRewrite && (
            <button
              type="button"
              onClick={() => {
                onRewrite(node);
                onClose();
              }}
              className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
            >
              <SlidersHorizontal className="h-3.5 w-3.5 shrink-0 text-orange" aria-hidden="true" />
              <span className="truncate">{t("ctx.rewrite")}</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              onAddBreakpoint(node);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <OctagonPause className="h-3.5 w-3.5 shrink-0 text-warning" aria-hidden="true" />
            <span className="truncate">{t("ctx.addBreakpoint")}</span>
          </button>

          {/* Export HAR */}
          <div className="my-1.5 mx-1.5 h-px bg-border-subtle" />
          <button
            type="button"
            onClick={() => {
              onExportHar(node);
              onClose();
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-[6px] px-2.5 py-1.5 hover:bg-surface-hover"
          >
            <Download className="h-3.5 w-3.5 shrink-0 text-fg-muted" aria-hidden="true" />
            <span className="truncate">{t("ctx.treeExportHar")}</span>
          </button>
        </>
      )}
    </div>
  );

  return typeof document !== "undefined" ? createPortal(menuNode, document.body) : menuNode;
}
