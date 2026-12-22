import { create } from "zustand";

export type SplitDirection = "vertical" | "horizontal";
export type MobileModalTab = "wifi" | "wireguard" | "devtools";
export type AgentHubModalTab = "overview" | "mcp" | "setup";

export interface RulesModalPrefill {
  tab: "local" | "remote" | "modify";
  urlPattern: string;
  name?: string;
  method?: string;
}

interface LayoutState {
  sidebarOpen: boolean;
  sidebarWidth: number;
  splitDirection: SplitDirection;
  inspectorRatio: number;
  summaryPanelOpen: boolean;
  selectedTreeNodeKey: string | null;
  treeExpandedKeys: Record<string, true>;
  certModalOpen: boolean;
  mobileModalOpen: boolean;
  mobileModalTab: MobileModalTab;
  upstreamModalOpen: boolean;
  localCaptureModalOpen: boolean;
  sslRulesModalOpen: boolean;

  // Phase 3 modals & debugging workflows
  rulesModalOpen: boolean;
  rulesModalPrefill: RulesModalPrefill | null;
  breakpointsModalOpen: boolean;
  activePausedFlowId: string | null;
  composeModalOpen: boolean;
  composeSourceFlowId: string | null;
  diffModalOpen: boolean;
  diffBaseFlowId: string | null;
  diffCompareFlowId: string | null;
  protoModalOpen: boolean;
  hooksModalOpen: boolean;

  // P1 & P2 modals
  settingsModalOpen: boolean;
  updateModalOpen: boolean;
  sessionsModalOpen: boolean;
  hostMappingModalOpen: boolean;
  networkModalOpen: boolean;
  rulesBundleModalOpen: boolean;
  agentHubModalOpen: boolean;
  agentHubModalTab: AgentHubModalTab;

  toggleSidebar: () => void;
  setSidebarWidth: (width: number) => void;
  toggleSplitDirection: () => void;
  setInspectorRatio: (ratio: number) => void;
  setSummaryPanelOpen: (open: boolean) => void;
  toggleSummaryPanel: () => void;
  setSelectedTreeNodeKey: (key: string | null) => void;
  toggleTreeNodeExpanded: (key: string) => void;
  setTreeNodeExpanded: (key: string, expanded: boolean) => void;
  setTreeExpandedKeys: (keys: readonly string[]) => void;
  clearTreeExpandedKeys: () => void;
  setCertModalOpen: (open: boolean) => void;
  setMobileModalOpen: (open: boolean) => void;
  setMobileModalTab: (tab: MobileModalTab) => void;
  openMobileModal: (tab?: MobileModalTab) => void;
  setUpstreamModalOpen: (open: boolean) => void;
  setLocalCaptureModalOpen: (open: boolean) => void;
  setSslRulesModalOpen: (open: boolean) => void;

  openRulesModal: (prefill?: RulesModalPrefill | null) => void;
  closeRulesModal: () => void;
  setBreakpointsModalOpen: (open: boolean) => void;
  setActivePausedFlowId: (flowId: string | null) => void;
  openComposeModal: (sourceFlowId?: string | null) => void;
  closeComposeModal: () => void;
  setDiffBaseFlowId: (flowId: string | null) => void;
  openDiffModal: (leftId?: string | null, rightId?: string | null) => void;
  closeDiffModal: () => void;
  setProtoModalOpen: (open: boolean) => void;
  setHooksModalOpen: (open: boolean) => void;

  setSettingsModalOpen: (open: boolean) => void;
  setUpdateModalOpen: (open: boolean) => void;
  setSessionsModalOpen: (open: boolean) => void;
  setHostMappingModalOpen: (open: boolean) => void;
  setNetworkModalOpen: (open: boolean) => void;
  setRulesBundleModalOpen: (open: boolean) => void;
  setAgentHubModalOpen: (open: boolean) => void;
  setAgentHubModalTab: (tab: AgentHubModalTab) => void;
  openAgentHubModal: (tab?: AgentHubModalTab) => void;
}

export function isAnyModalOpenState(s: LayoutState): boolean {
  return (
    s.certModalOpen ||
    s.mobileModalOpen ||
    s.upstreamModalOpen ||
    s.localCaptureModalOpen ||
    s.sslRulesModalOpen ||
    s.rulesModalOpen ||
    s.breakpointsModalOpen ||
    s.activePausedFlowId !== null ||
    s.composeModalOpen ||
    s.diffModalOpen ||
    s.protoModalOpen ||
    s.hooksModalOpen ||
    s.settingsModalOpen ||
    s.updateModalOpen ||
    s.sessionsModalOpen ||
    s.hostMappingModalOpen ||
    s.networkModalOpen ||
    s.rulesBundleModalOpen ||
    s.agentHubModalOpen
  );
}

export const useLayoutStore = create<LayoutState>((set) => ({
  sidebarOpen: true,
  sidebarWidth: 236,
  splitDirection: "vertical",
  inspectorRatio: 0.46,
  summaryPanelOpen: false,
  selectedTreeNodeKey: null,
  treeExpandedKeys: {},
  certModalOpen: false,
  mobileModalOpen: false,
  mobileModalTab: "wifi",
  upstreamModalOpen: false,
  localCaptureModalOpen: false,
  sslRulesModalOpen: false,

  rulesModalOpen: false,
  rulesModalPrefill: null,
  breakpointsModalOpen: false,
  activePausedFlowId: null,
  composeModalOpen: false,
  composeSourceFlowId: null,
  diffModalOpen: false,
  diffBaseFlowId: null,
  diffCompareFlowId: null,
  protoModalOpen: false,
  hooksModalOpen: false,

  settingsModalOpen: false,
  updateModalOpen: false,
  sessionsModalOpen: false,
  hostMappingModalOpen: false,
  networkModalOpen: false,
  rulesBundleModalOpen: false,
  agentHubModalOpen: false,
  agentHubModalTab: "overview",

  toggleSidebar: () => set((s) => ({ sidebarOpen: !s.sidebarOpen })),
  setSidebarWidth: (width) => set({ sidebarWidth: Math.max(176, Math.min(380, width)) }),
  toggleSplitDirection: () =>
    set((s) => ({
      splitDirection: s.splitDirection === "vertical" ? "horizontal" : "vertical",
    })),
  setInspectorRatio: (ratio) => set({ inspectorRatio: Math.max(0.22, Math.min(0.75, ratio)) }),
  setSummaryPanelOpen: (open) => set({ summaryPanelOpen: open }),
  toggleSummaryPanel: () => set((s) => ({ summaryPanelOpen: !s.summaryPanelOpen })),
  setSelectedTreeNodeKey: (key) => set({ selectedTreeNodeKey: key }),
  toggleTreeNodeExpanded: (key) =>
    set((s) => {
      const next = { ...s.treeExpandedKeys };
      if (next[key]) {
        delete next[key];
      } else {
        next[key] = true;
      }
      return { treeExpandedKeys: next };
    }),
  setTreeNodeExpanded: (key, expanded) =>
    set((s) => {
      const currently = Boolean(s.treeExpandedKeys[key]);
      if (currently === expanded) return s;
      const next = { ...s.treeExpandedKeys };
      if (expanded) next[key] = true;
      else delete next[key];
      return { treeExpandedKeys: next };
    }),
  setTreeExpandedKeys: (keys) => {
    const next: Record<string, true> = {};
    for (const k of keys) next[k] = true;
    set({ treeExpandedKeys: next });
  },
  clearTreeExpandedKeys: () => set({ treeExpandedKeys: {} }),
  setCertModalOpen: (open) => set({ certModalOpen: open }),
  setMobileModalOpen: (open) => set({ mobileModalOpen: open }),
  setMobileModalTab: (tab) => set({ mobileModalTab: tab }),
  openMobileModal: (tab) =>
    set((s) => ({
      mobileModalOpen: true,
      mobileModalTab: tab ?? s.mobileModalTab,
    })),
  setUpstreamModalOpen: (open) => set({ upstreamModalOpen: open }),
  setLocalCaptureModalOpen: (open) => set({ localCaptureModalOpen: open }),
  setSslRulesModalOpen: (open) => set({ sslRulesModalOpen: open }),

  openRulesModal: (prefill = null) =>
    set({ rulesModalOpen: true, rulesModalPrefill: prefill }),
  closeRulesModal: () => set({ rulesModalOpen: false, rulesModalPrefill: null }),
  setBreakpointsModalOpen: (open) => set({ breakpointsModalOpen: open }),
  setActivePausedFlowId: (flowId) => set({ activePausedFlowId: flowId }),
  openComposeModal: (sourceFlowId = null) =>
    set({ composeModalOpen: true, composeSourceFlowId: sourceFlowId }),
  closeComposeModal: () => set({ composeModalOpen: false, composeSourceFlowId: null }),
  setDiffBaseFlowId: (flowId) => set({ diffBaseFlowId: flowId }),
  openDiffModal: (leftId, rightId) =>
    set((s) => ({
      diffModalOpen: true,
      diffBaseFlowId: leftId !== undefined ? leftId : s.diffBaseFlowId,
      diffCompareFlowId: rightId !== undefined ? rightId : s.diffCompareFlowId,
    })),
  closeDiffModal: () => set({ diffModalOpen: false, diffCompareFlowId: null }),
  setProtoModalOpen: (open) => set({ protoModalOpen: open }),
  setHooksModalOpen: (open) => set({ hooksModalOpen: open }),

  setSettingsModalOpen: (open) => set({ settingsModalOpen: open }),
  setUpdateModalOpen: (open) => set({ updateModalOpen: open }),
  setSessionsModalOpen: (open) => set({ sessionsModalOpen: open }),
  setHostMappingModalOpen: (open) => set({ hostMappingModalOpen: open }),
  setNetworkModalOpen: (open) => set({ networkModalOpen: open }),
  setRulesBundleModalOpen: (open) => set({ rulesBundleModalOpen: open }),
  setAgentHubModalOpen: (open) => set({ agentHubModalOpen: open }),
  setAgentHubModalTab: (tab) => set({ agentHubModalTab: tab }),
  openAgentHubModal: (tab) =>
    set((s) => ({
      agentHubModalOpen: true,
      agentHubModalTab: tab ?? s.agentHubModalTab,
    })),
}));
