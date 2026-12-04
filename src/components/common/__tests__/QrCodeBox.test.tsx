import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { QrCodeBox } from "../QrCodeBox";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const SAMPLE_WG_CONF = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.0.0.1/32
DNS = 10.0.0.53

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 0.0.0.0/0
Endpoint = 192.168.3.6:51820
PersistentKeepalive = 25`;

describe("QrCodeBox", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);

    // jsdom lacks native HTMLDialogElement.showModal / close implementations
    if (!HTMLDialogElement.prototype.showModal) {
      HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
        this.setAttribute("open", "");
      };
    }
    if (!HTMLDialogElement.prototype.close) {
      HTMLDialogElement.prototype.close = function close(this: HTMLDialogElement) {
        this.removeAttribute("open");
        this.dispatchEvent(new Event("close"));
      };
    }
  });

  afterEach(() => {
    act(() => {
      root.unmount();
    });
    container.remove();
  });

  it("renders crisp vector SVG with ISO 4-module quiet zone and pure black/white contrast", () => {
    act(() => {
      root.render(
        <QrCodeBox
          value={SAMPLE_WG_CONF}
          size={220}
          errorCorrectionLevel="L"
          alt="WireGuard Tunnel QR Code"
        />,
      );
    });

    // Must render pure vector SVG (never a pixelated downscaled PNG <img>)
    expect(container.querySelector("img")).toBeNull();
    const svg = container.querySelector("svg");
    expect(svg).not.toBeNull();
    // Version 9 (53x53 modules) + 4-module quiet zone on each side = 61x61 integer viewBox
    expect(svg?.getAttribute("viewBox")).toBe("0 0 61 61");
    expect(svg?.getAttribute("shape-rendering")).toBe("crispEdges");

    const bgRect = svg?.querySelector("rect");
    expect(bgRect?.getAttribute("fill")).toBe("#ffffff");
    expect(bgRect?.getAttribute("width")).toBe("61");
    expect(bgRect?.getAttribute("height")).toBe("61");

    const path = svg?.querySelector("path");
    expect(path?.getAttribute("fill")).toBe("#000000");
    // Top-left finder pattern starts cleanly at (4, 4) after the 4-module quiet zone
    expect(path?.getAttribute("d")).toContain("M4 4h7v1h-7z");
  });

  it("opens an enlarged portal dialog when clicked and closes cleanly", () => {
    act(() => {
      root.render(
        <QrCodeBox
          value={SAMPLE_WG_CONF}
          size={220}
          errorCorrectionLevel="L"
          alt="WireGuard Tunnel QR Code"
        />,
      );
    });

    const trigger = container.querySelector<HTMLButtonElement>("button");
    expect(trigger).not.toBeNull();

    act(() => {
      trigger?.click();
    });

    const dialogs = Array.from(document.body.querySelectorAll<HTMLDialogElement>("dialog[open]"));
    expect(dialogs).toHaveLength(1);
    const zoomedSvg = dialogs[0].querySelector('svg[role="img"]');
    expect(zoomedSvg?.getAttribute("width")).toBe("320");
    expect(zoomedSvg?.getAttribute("viewBox")).toBe("0 0 61 61");

    const closeBtn = dialogs[0].querySelector<HTMLButtonElement>("button");
    expect(closeBtn).not.toBeNull();
    act(() => {
      closeBtn?.click();
    });
    expect(document.body.querySelectorAll("dialog[open]")).toHaveLength(0);
  });
});
