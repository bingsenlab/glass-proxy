import { QrCode } from "lucide-react";
import QRCode from "qrcode";
import { useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { ModalDialog } from "@/components/ui";
import { useT } from "@/i18n";

export type QrErrorCorrectionLevel = "L" | "M" | "Q" | "H";

// ISO/IEC 18004 requires a minimum 4-module pure-white quiet zone around all sides
// for reliable detection by strict camera decoders (e.g. ZXing in WireGuard Android).
const QUIET_ZONE_MODULES = 4;

interface QrVectorData {
  totalModules: number;
  path: string;
}

function buildQrVector(
  value: string,
  errorCorrectionLevel: QrErrorCorrectionLevel,
): QrVectorData {
  const qr = QRCode.create(value, { errorCorrectionLevel });
  const n = qr.modules.size;
  const total = n + QUIET_ZONE_MODULES * 2;
  const parts: string[] = [];

  for (let row = 0; row < n; row++) {
    let col = 0;
    while (col < n) {
      if (!qr.modules.get(row, col)) {
        col++;
        continue;
      }
      const start = col;
      while (col < n && qr.modules.get(row, col)) {
        col++;
      }
      const runLen = col - start;
      parts.push(
        `M${start + QUIET_ZONE_MODULES} ${row + QUIET_ZONE_MODULES}h${runLen}v1h-${runLen}z`,
      );
    }
  }

  return {
    totalModules: total,
    path: parts.join(""),
  };
}

interface QrCodeBoxProps {
  value: string;
  size?: number;
  alt?: string;
  errorCorrectionLevel?: QrErrorCorrectionLevel;
  zoomable?: boolean;
}

export function QrCodeBox({
  value,
  size = 160,
  alt,
  errorCorrectionLevel = "M",
  zoomable = true,
}: QrCodeBoxProps) {
  const { t } = useT();
  const resolvedAlt = alt ?? t("qr.defaultAlt");
  const [zoomed, setZoomed] = useState(false);

  const { vector, error } = useMemo<{
    vector: QrVectorData | null;
    error: string | null;
  }>(() => {
    if (!value) {
      return { vector: null, error: null };
    }
    try {
      return {
        vector: buildQrVector(value, errorCorrectionLevel),
        error: null,
      };
    } catch (err: unknown) {
      return {
        vector: null,
        error: err instanceof Error ? err.message : t("qr.renderFailed"),
      };
    }
  }, [value, errorCorrectionLevel, t]);

  const renderSvg = (px: number) =>
    vector ? (
      <svg
        role="img"
        aria-label={resolvedAlt}
        width={px}
        height={px}
        viewBox={`0 0 ${vector.totalModules} ${vector.totalModules}`}
        shapeRendering="crispEdges"
        className="block h-full w-full"
      >
        <rect
          width={vector.totalModules}
          height={vector.totalModules}
          fill="#ffffff"
        />
        <path d={vector.path} fill="#000000" />
      </svg>
    ) : null;

  const canZoom = zoomable && vector !== null;

  return (
    <>
      {canZoom ? (
        <button
          type="button"
          onClick={() => setZoomed(true)}
          title={t("qr.zoomHint")}
          aria-label={`${resolvedAlt} — ${t("qr.zoomHint")}`}
          style={{ width: size, height: size }}
          className="flex shrink-0 cursor-zoom-in items-center justify-center overflow-hidden rounded-[10px] border border-border-strong bg-white shadow-[var(--gp-shadow-low)] transition-shadow hover:shadow-[var(--gp-shadow-mid)] focus:outline-none focus-visible:ring-2 focus-visible:ring-accent"
        >
          {renderSvg(size)}
        </button>
      ) : (
        <div
          style={{ width: size, height: size }}
          className="flex shrink-0 items-center justify-center overflow-hidden rounded-[10px] border border-border-strong bg-white shadow-[var(--gp-shadow-low)]"
        >
          {error ? (
            <span className="px-2 text-center text-[10px] text-danger">{error}</span>
          ) : vector ? (
            renderSvg(size)
          ) : (
            <span className="text-[10px] text-fg-muted">{t("qr.generating")}</span>
          )}
        </div>
      )}

      {canZoom &&
        typeof document !== "undefined" &&
        createPortal(
          <ModalDialog
            open={zoomed}
            onClose={() => setZoomed(false)}
            size="sm"
            title={resolvedAlt}
            icon={<QrCode className="h-4 w-4 text-cyan" aria-hidden="true" />}
            bodyClassName="flex flex-col items-center justify-center p-6 bg-white"
          >
            <div className="w-[min(320px,calc(100vw-5rem))] aspect-square overflow-hidden rounded-[10px] bg-white">
              {renderSvg(320)}
            </div>
          </ModalDialog>,
          document.body,
        )}
    </>
  );
}
