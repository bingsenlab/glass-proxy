import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { EngineApiClient } from "@/services/engineApi";
import { useAppStore } from "@/store/useAppStore";
import { makeDetail, makeFlow } from "@/store/__tests__/makeFlow";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { DiffModal } from "../DiffModal";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
const store = useFlowStore.getState();
const layout = useLayoutStore.getState();
const div = document.createElement("div");
let root: ReturnType<typeof createRoot>;
const find = (selector: string) => div.querySelector<HTMLElement>(selector)!;
const side = (id: string) => find('[data-side="' + id + '"]');
const options = () => div.querySelectorAll('[role="option"]');
const click = (el: HTMLElement) => act(() => el.click());
const key = (key: string, isComposing = false) => act(() => {
  find('[role="combobox"]').dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, key, isComposing }));
});
const search = (text: string) => act(() => {
  const input = find('[role="combobox"]');
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, text);
  input.dispatchEvent(new Event("input", { bubbles: true }));
});
beforeEach(() => {
  // jsdom lacks native dialog top-layer behavior.
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
  document.body.appendChild(div);
  root = createRoot(div);
  store.setViewingSessionId(null);
  layout.openDiffModal(null, null);
});
afterEach(() => {
  act(() => root.unmount());
  layout.closeDiffModal();
  useAppStore.setState({ api: null });
  div.remove();
});

it.each([0, 1, 2, 51, 50_000])("defaults and pages %i summaries on demand", (n) => {
  store.setServerResults(Array.from({ length: n }, (_, i) => makeFlow(n - i)), n);
  act(() => root.render(<DiffModal />));
  expect(options()).toHaveLength(0);
  expect(side("A").dataset.flow).toBe(n ? String(Math.max(1, n - 1)) : "");
  expect(side("B").dataset.flow).toBe(n >= 2 ? String(n) : "");
  click(side("A"));
  expect(options()).toHaveLength(Math.min(50, n));
  if (n > 50) {
    click(find("[data-next]"));
    expect(options()[0].textContent).toContain("#51 ");
    search("#1");
    expect(options()).toHaveLength(1);
    key("Enter", true);
    expect(options()).toHaveLength(1);
    key("Enter");
    expect(side("A").dataset.flow).toBe("1");
    expect(document.activeElement).toBe(side("A"));
    click(side("B"));
    search("API.EXAMPLE");
    key("ArrowDown");
    key("Enter");
    expect(side("B").dataset.flow).toBe("2");
    click(find("[data-swap]"));
    act(() => store.applyLiveBatch([makeFlow(n + 1)]));
    expect(side("A").dataset.flow).toBe("2");
    expect(side("B").dataset.flow).toBe("1");
    click(side("B"));
    search("#" + (n + 1));
    key("Escape");
    expect(options()).toHaveLength(0);
    expect(document.activeElement).toBe(side("B"));
  }
});

it("freezes candidates and rejects a stale choice without replacing the other side", () => {
  store.setServerResults([makeFlow(2), makeFlow(1)], 2);
  act(() => root.render(<DiffModal />));
  click(side("B"));
  act(() => store.applyLiveBatch([{ ...makeFlow(1), state: "passthrough" }, makeFlow(3)]));
  expect(options()[0].textContent).toContain("#1 ");
  key("Enter");
  expect(find('[role="alert"]')).toBeTruthy();
  expect(side("B").dataset.flow).toBe("2");
  act(() => store.clearAll());
  expect(options()).toHaveLength(0);
});

it("excludes passthrough even on reopen", () => {
  store.applyLiveBatch([{ ...makeFlow(1), state: "passthrough" }]);
  act(() => root.render(<DiffModal />));
  click(side("A"));
  expect(options()).toHaveLength(0);
  act(() => layout.closeDiffModal());
  act(() => store.applyLiveBatch([makeFlow(2), makeFlow(3)]));
  act(() => layout.openDiffModal());
  expect(side("A").dataset.flow).toBe("2");
  expect(side("B").dataset.flow).toBe("3");
});

it("keeps late details out of a new pair, including across session switches", async () => {
  const api = new EngineApiClient({ controlBaseUrl: "http://localhost", sessionToken: "" });
  useAppStore.setState({ api });
  store.setServerResults([makeFlow(3), makeFlow(2), makeFlow(1)], 3);
  let rejectOld!: (reason: Error) => void;
  const details = vi.spyOn(api, "getFlowDetail")
    .mockImplementationOnce(() => new Promise((_, reject) => { rejectOld = reject; }))
    .mockImplementation(async (id) => makeDetail(Number(id)));
  await act(async () => root.render(<DiffModal />));
  click(side("A"));
  search("GET");
  expect(details).toHaveBeenCalledTimes(2);
  search("/ITEM/1");
  expect(options()).toHaveLength(1);
  key("Enter");
  await act(async () => rejectOld(new Error("stale detail")));
  expect(div.textContent).not.toContain("stale detail");
  expect(side("A").dataset.flow).toBe("1");
  expect(side("B").dataset.flow).toBe("3");
  act(() => store.setViewingSessionId("har"));
  expect(useLayoutStore.getState().diffModalOpen).toBe(false);
  expect(side("A")).toBeNull();
});

it("reaches a middle page in the full window without building more than 50 rows", () => {
  store.setServerResults(Array.from({ length: 50_000 }, (_, i) => makeFlow(50_000 - i)), 50_000);
  act(() => root.render(<DiffModal />));
  click(side("B"));
  for (let i = 0; i < 4; i++) click(find("[data-next]"));
  expect(options()).toHaveLength(50);
  key("Enter");
  expect(side("B").dataset.flow).toBe("201");
  click(side("B"));
  search("#50000");
  key("Enter");
  expect(side("B").dataset.flow).toBe("50000");
});
