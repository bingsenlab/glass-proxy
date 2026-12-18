import { act, Profiler } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { makeFlow } from "@/store/__tests__/makeFlow";
import { useFlowStore } from "@/store/useFlowStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import { DiffModal } from "@/components/modals/DiffModal";
import { TopToolbar } from "@/components/toolbar/TopToolbar";
import { AppShell } from "../AppShell";

vi.mock("@/components/toolbar/TopToolbar", () => ({ TopToolbar: vi.fn(() => null) }));
vi.mock("@/components/flows/FlowTable", () => ({ FlowTable: () => null }));
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

it.each([null, "1"])("keeps unrelated batches out of the shell and closed Diff (base %s)", (id) => {
  const el = document.createElement("div");
  const root = createRoot(el);
  const store = useFlowStore.getState();
  store.setServerResults([makeFlow(2), makeFlow(1)], 2);
  useLayoutStore.getState().setDiffBaseFlowId(id);
  const renders = vi.fn();
  try {
    act(() => root.render(<><AppShell /><Profiler id="diff" onRender={renders}><DiffModal /></Profiler></>));
    renders.mockClear();
    vi.mocked(TopToolbar).mockClear();
    for (let i = 0; i < 25; i++) {
      act(() => store.applyLiveBatch([{ ...makeFlow(2), duration_ms: i }]));
    }
    expect(useFlowStore.getState().items[1].duration_ms).toBe(24);
    expect(TopToolbar).not.toHaveBeenCalled();
    expect(renders).not.toHaveBeenCalled();
    if (id) {
      act(() => store.applyLiveBatch([makeFlow(1, id, "changed.test")]));
      expect(el.textContent).toContain("changed.test");
      act(() => store.clearAll());
      expect(el.textContent).not.toContain("changed.test");
    }
  } finally {
    act(() => root.unmount());
  }
});
