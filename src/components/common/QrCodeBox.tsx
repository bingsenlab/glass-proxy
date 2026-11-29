import QRCode from "qrcode";
import { useEffect, useState } from "react";
import { useT } from "@/i18n";

interface QrCodeBoxProps {
  value: string;
  size?: number;
  alt?: string;
}

export function QrCodeBox({ value, size = 160, alt }: QrCodeBoxProps) {
  const { t } = useT();
  const resolvedAlt = alt ?? t("qr.defaultAlt");
  const [dataUrl, setDataUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    if (!value) {
      setDataUrl(null);
      return;
    }
    QRCode.toDataURL(value, {
      width: size * 2,
      margin: 2,
      errorCorrectionLevel: "M",
      color: {
        dark: "#1b1c19",
        light: "#ffffff",
      },
    })
      .then((url) => {
        if (!cancelled) {
          setDataUrl(url);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : t("qr.renderFailed"));
        }
      });

    return () => {
      cancelled = true;
    };
  }, [value, size, t]);

  return (
    <div
      style={{ width: size, height: size }}
      className="flex shrink-0 items-center justify-center overflow-hidden rounded-[10px] border border-border-strong bg-white p-1.5 shadow-[var(--gp-shadow-low)]"
    >
      {error ? (
        <span className="px-2 text-center text-[10px] text-danger">{error}</span>
      ) : dataUrl ? (
        <img
          src={dataUrl}
          alt={resolvedAlt}
          width={size - 12}
          height={size - 12}
          className="h-full w-full object-contain"
          style={{ imageRendering: "pixelated" }}
        />
      ) : (
        <span className="text-[10px] text-fg-muted">{t("qr.generating")}</span>
      )}
    </div>
  );
}
