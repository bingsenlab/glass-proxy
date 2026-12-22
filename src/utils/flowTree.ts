import type { FlowSummary } from "@/types/flow";
import {
  getCompiledScopePatterns,
  matchesAnyCompiledScopePattern,
  normalizeScopePattern,
} from "@/utils/format";

export const OTHER_HOSTS_NODE_KEY = "__other_hosts__";
export const MAX_TREE_DIR_DEPTH = 32;

export type TreeNodeKind = "origin" | "directory" | "other_group";

export interface StructureLeafItem {
  key: string;
  flow: FlowSummary;
  label: string;
  isFocused: boolean;
}

export interface StructureTreeNode {
  key: string;
  kind: TreeNodeKind;
  label: string;
  originKey: string;
  originScheme: string;
  host: string;
  port: number | null;
  isNonDefaultPort: boolean;
  fullPath: string;
  /** Normalized Focus/Exclude scope pattern (e.g. `api.example.com`, `localhost:3000/api/v1`). */
  scopePattern: string;
  count: number;
  errorCount: number;
  activeCount: number;
  hasFocusedFlow: boolean;
  isExactFocusMatch: boolean;
  children: StructureTreeNode[];
  leaves: StructureLeafItem[];
}

export interface StructureTreeResult {
  roots: StructureTreeNode[];
  nodeMap: Map<string, StructureTreeNode>;
  parentMap: Map<string, string | null>;
  focusActive: boolean;
  focusedOriginCount: number;
  otherOriginCount: number;
  totalFlows: number;
}

export type FlatTreeRow =
  | {
      rowType: "node";
      key: string;
      depth: number;
      node: StructureTreeNode;
      expanded: boolean;
      hasChildren: boolean;
    }
  | {
      rowType: "leaf";
      key: string;
      depth: number;
      leaf: StructureLeafItem;
      parentKey: string;
    };

export interface OriginInfo {
  originScheme: string;
  host: string;
  port: number;
  defaultPort: number;
  isNonDefaultPort: boolean;
  authority: string;
  originKey: string;
}

export function buildOriginInfo(
  flow: Pick<FlowSummary, "protocol" | "scheme" | "host" | "port">,
): OriginInfo {
  const originScheme =
    flow.protocol === "ws"
      ? "ws"
      : flow.protocol === "wss"
        ? "wss"
        : flow.scheme
          ? flow.scheme.toLowerCase()
          : flow.protocol === "https"
            ? "https"
            : "http";
  const defaultPort = originScheme === "https" || originScheme === "wss" ? 443 : 80;
  const port = typeof flow.port === "number" && flow.port > 0 ? flow.port : defaultPort;
  const host = (flow.host || "").toLowerCase();
  const formattedHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const isNonDefaultPort = port !== defaultPort;
  const authority = isNonDefaultPort ? `${formattedHost}:${port}` : formattedHost;
  return {
    originScheme,
    host,
    port,
    defaultPort,
    isNonDefaultPort,
    authority,
    originKey: `${originScheme}://${authority}`,
  };
}

interface MutableNode {
  key: string;
  kind: TreeNodeKind;
  label: string;
  originKey: string;
  originScheme: string;
  host: string;
  port: number | null;
  isNonDefaultPort: boolean;
  fullPath: string;
  scopePattern: string;
  count: number;
  errorCount: number;
  activeCount: number;
  hasFocusedFlow: boolean;
  isExactFocusMatch: boolean;
  childMap: Map<string, MutableNode>;
  selfLeaves: StructureLeafItem[];
  segLeaves: Map<string, StructureLeafItem[]>;
}

function isErrorFlow(flow: FlowSummary): boolean {
  return (
    flow.state === "error" ||
    flow.tls_error_category != null ||
    (flow.status_code != null && flow.status_code >= 500)
  );
}

function isActiveFlow(flow: FlowSummary): boolean {
  return flow.state === "pending" || flow.state === "streaming" || flow.state === "paused";
}

function extractQuerySuffix(rawPath: string): string {
  const qIdx = rawPath.indexOf("?");
  return qIdx >= 0 ? rawPath.slice(qIdx) : "";
}

function scanPathSegments(cleanPath: string, out: string[], maxSegments: number): number {
  out.length = 0;
  const n = cleanPath.length;
  let start = 0;
  while (start < n) {
    while (start < n && cleanPath.charCodeAt(start) === 47 /* '/' */) start++;
    if (start >= n) break;
    if (out.length === maxSegments) {
      // Preserve remaining deep tail on the leaf so directory depth stays strictly bounded
      let end = n;
      while (end > start && cleanPath.charCodeAt(end - 1) === 47 /* '/' */) end--;
      if (end > start) out.push(cleanPath.slice(start, end));
      break;
    }
    let end = start;
    while (end < n && cleanPath.charCodeAt(end) !== 47 /* '/' */) end++;
    out.push(cleanPath.slice(start, end));
    start = end + 1;
  }
  return out.length;
}

function compareAscii(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function compareNodes(a: StructureTreeNode, b: StructureTreeNode, focusActive: boolean): number {
  if (focusActive && a.hasFocusedFlow !== b.hasFocusedFlow) {
    return a.hasFocusedFlow ? -1 : 1;
  }
  return compareAscii(a.label, b.label);
}

function createMutableNode(
  base: Omit<
    MutableNode,
    | "count"
    | "errorCount"
    | "activeCount"
    | "hasFocusedFlow"
    | "childMap"
    | "selfLeaves"
    | "segLeaves"
  >,
): MutableNode {
  return {
    ...base,
    count: 0,
    errorCount: 0,
    activeCount: 0,
    hasFocusedFlow: false,
    childMap: new Map(),
    selfLeaves: [],
    segLeaves: new Map(),
  };
}

function ensureChildDir(
  parent: MutableNode,
  seg: string,
  originAuthority: string,
  exactFocusSet: ReadonlySet<string>,
): MutableNode {
  let child = parent.childMap.get(seg);
  if (child) return child;

  const fullPath = parent.fullPath ? `${parent.fullPath}/${seg}` : `/${seg}`;
  const scopePattern = `${originAuthority}${fullPath.toLowerCase()}`;
  child = createMutableNode({
    key: `${parent.originKey}|${fullPath}`,
    kind: "directory",
    label: seg,
    originKey: parent.originKey,
    originScheme: parent.originScheme,
    host: parent.host,
    port: parent.port,
    isNonDefaultPort: parent.isNonDefaultPort,
    fullPath,
    scopePattern,
    isExactFocusMatch: exactFocusSet.has(scopePattern),
  });
  parent.childMap.set(seg, child);

  // If earlier flows had this exact path as a leaf (e.g. `/api/v1` before `/api/v1/users`),
  // promote them into this new directory as self-leaves so tree shape is insertion-order independent.
  const promoted = parent.segLeaves.get(seg);
  if (promoted && promoted.length > 0) {
    parent.segLeaves.delete(seg);
    for (let i = 0; i < promoted.length; i++) {
      const leaf = promoted[i];
      leaf.label = `/${extractQuerySuffix(leaf.flow.path || "/")}`;
      child.selfLeaves.push(leaf);
      child.count++;
      if (isErrorFlow(leaf.flow)) child.errorCount++;
      if (isActiveFlow(leaf.flow)) child.activeCount++;
      if (leaf.isFocused) child.hasFocusedFlow = true;
    }
  }
  return child;
}

function finalizeNode(
  mut: MutableNode,
  focusActive: boolean,
  nodeMap: Map<string, StructureTreeNode>,
  parentMap: Map<string, string | null>,
  parentKey: string | null,
): StructureTreeNode {
  const children: StructureTreeNode[] = [];
  for (const childMut of mut.childMap.values()) {
    children.push(finalizeNode(childMut, focusActive, nodeMap, parentMap, mut.key));
  }
  if (children.length > 1) {
    children.sort((a, b) => compareNodes(a, b, focusActive));
  }

  let leaves: StructureLeafItem[];
  const segBucketCount = mut.segLeaves.size;
  if (segBucketCount === 0) {
    leaves = mut.selfLeaves;
  } else if (mut.selfLeaves.length === 0 && segBucketCount === 1) {
    leaves = mut.segLeaves.values().next().value!;
  } else {
    leaves = mut.selfLeaves.slice();
    for (const bucket of mut.segLeaves.values()) {
      for (let i = 0; i < bucket.length; i++) {
        leaves.push(bucket[i]);
      }
    }
    leaves.sort((a, b) => a.flow.seq_id - b.flow.seq_id);
  }

  if (focusActive && leaves.length > 1) {
    let hasFocused = false;
    let hasUnfocused = false;
    for (let i = 0; i < leaves.length; i++) {
      if (leaves[i].isFocused) hasFocused = true;
      else hasUnfocused = true;
      if (hasFocused && hasUnfocused) break;
    }
    if (hasFocused && hasUnfocused) {
      leaves = leaves.slice().sort((a, b) => {
        if (a.isFocused !== b.isFocused) return a.isFocused ? -1 : 1;
        return a.flow.seq_id - b.flow.seq_id;
      });
    }
  }

  const node: StructureTreeNode = {
    key: mut.key,
    kind: mut.kind,
    label: mut.label,
    originKey: mut.originKey,
    originScheme: mut.originScheme,
    host: mut.host,
    port: mut.port,
    isNonDefaultPort: mut.isNonDefaultPort,
    fullPath: mut.fullPath,
    scopePattern: mut.scopePattern,
    count: mut.count,
    errorCount: mut.errorCount,
    activeCount: mut.activeCount,
    hasFocusedFlow: mut.hasFocusedFlow,
    isExactFocusMatch: mut.isExactFocusMatch,
    children,
    leaves,
  };
  nodeMap.set(node.key, node);
  parentMap.set(node.key, parentKey);
  return node;
}

export interface BuildStructureTreeOptions {
  focusEnabled?: boolean;
  focusPatterns?: readonly string[];
}

export function buildFlowStructureTree(
  flows: readonly FlowSummary[],
  opts: BuildStructureTreeOptions = {},
): StructureTreeResult {
  const compiledFocus =
    opts.focusEnabled && opts.focusPatterns && opts.focusPatterns.length > 0
      ? getCompiledScopePatterns(opts.focusPatterns)
      : [];
  const focusActive = compiledFocus.length > 0;
  const exactFocusSet = new Set<string>();
  if (focusActive && opts.focusPatterns) {
    for (const raw of opts.focusPatterns) {
      const norm = normalizeScopePattern(raw);
      if (norm) exactFocusSet.add(norm);
    }
  }

  const origins = new Map<string, { node: MutableNode; authority: string }>();
  const segmentsBuf: string[] = [];

  for (let idx = 0; idx < flows.length; idx++) {
    const flow = flows[idx];
    const origin = buildOriginInfo(flow);
    let entry = origins.get(origin.originKey);
    if (!entry) {
      const originNode = createMutableNode({
        key: origin.originKey,
        kind: "origin",
        label: origin.originKey,
        originKey: origin.originKey,
        originScheme: origin.originScheme,
        host: origin.host,
        port: origin.port,
        isNonDefaultPort: origin.isNonDefaultPort,
        fullPath: "",
        scopePattern: origin.authority,
        isExactFocusMatch: exactFocusSet.has(origin.authority),
      });
      entry = { node: originNode, authority: origin.authority };
      origins.set(origin.originKey, entry);
    }

    const err = isErrorFlow(flow);
    const active = isActiveFlow(flow);
    const focused = focusActive ? matchesAnyCompiledScopePattern(flow, compiledFocus) : false;

    const originNode = entry.node;
    originNode.count++;
    if (err) originNode.errorCount++;
    if (active) originNode.activeCount++;
    if (focused) originNode.hasFocusedFlow = true;

    const rawPath = flow.path || "/";
    const qIdx = rawPath.indexOf("?");
    const cleanPath = qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath;
    const querySuffix = qIdx >= 0 ? rawPath.slice(qIdx) : "";
    const segLen = scanPathSegments(cleanPath, segmentsBuf, MAX_TREE_DIR_DEPTH);

    if (segLen === 0) {
      originNode.selfLeaves.push({
        key: `leaf:${flow.id}`,
        flow,
        label: `/${querySuffix}`,
        isFocused: focused,
      });
      continue;
    }

    let parent = originNode;
    for (let s = 0; s < segLen - 1; s++) {
      const dir = ensureChildDir(parent, segmentsBuf[s], entry.authority, exactFocusSet);
      dir.count++;
      if (err) dir.errorCount++;
      if (active) dir.activeCount++;
      if (focused) dir.hasFocusedFlow = true;
      parent = dir;
    }

    const lastSeg = segmentsBuf[segLen - 1];
    const existingDir = parent.childMap.get(lastSeg);
    if (existingDir) {
      existingDir.count++;
      if (err) existingDir.errorCount++;
      if (active) existingDir.activeCount++;
      if (focused) existingDir.hasFocusedFlow = true;
      existingDir.selfLeaves.push({
        key: `leaf:${flow.id}`,
        flow,
        label: `/${querySuffix}`,
        isFocused: focused,
      });
    } else {
      const trailingSlash =
        cleanPath.length > 1 && cleanPath.charCodeAt(cleanPath.length - 1) === 47 ? "/" : "";
      const leafLabel =
        parent.kind === "origin"
          ? `/${lastSeg}${trailingSlash}${querySuffix}`
          : `${lastSeg}${trailingSlash}${querySuffix}`;
      let bucket = parent.segLeaves.get(lastSeg);
      if (!bucket) {
        bucket = [];
        parent.segLeaves.set(lastSeg, bucket);
      }
      bucket.push({
        key: `leaf:${flow.id}`,
        flow,
        label: leafLabel,
        isFocused: focused,
      });
    }
  }

  const nodeMap = new Map<string, StructureTreeNode>();
  const parentMap = new Map<string, string | null>();
  const focusedOrigins: StructureTreeNode[] = [];
  const otherOrigins: StructureTreeNode[] = [];

  for (const { node: originMut } of origins.values()) {
    const isOther = focusActive && !originMut.hasFocusedFlow;
    const finalized = finalizeNode(
      originMut,
      focusActive,
      nodeMap,
      parentMap,
      isOther ? OTHER_HOSTS_NODE_KEY : null,
    );
    if (isOther) {
      otherOrigins.push(finalized);
    } else {
      focusedOrigins.push(finalized);
    }
  }

  focusedOrigins.sort((a, b) => compareAscii(a.originKey, b.originKey));
  otherOrigins.sort((a, b) => compareAscii(a.originKey, b.originKey));

  const roots: StructureTreeNode[] = [...focusedOrigins];
  if (focusActive && otherOrigins.length > 0) {
    let totalCount = 0;
    let totalErrors = 0;
    let totalActive = 0;
    for (let i = 0; i < otherOrigins.length; i++) {
      totalCount += otherOrigins[i].count;
      totalErrors += otherOrigins[i].errorCount;
      totalActive += otherOrigins[i].activeCount;
    }
    const otherGroupNode: StructureTreeNode = {
      key: OTHER_HOSTS_NODE_KEY,
      kind: "other_group",
      label: "Other Hosts",
      originKey: "",
      originScheme: "",
      host: "",
      port: null,
      isNonDefaultPort: false,
      fullPath: "",
      scopePattern: "",
      count: totalCount,
      errorCount: totalErrors,
      activeCount: totalActive,
      hasFocusedFlow: false,
      isExactFocusMatch: false,
      children: otherOrigins,
      leaves: [],
    };
    nodeMap.set(OTHER_HOSTS_NODE_KEY, otherGroupNode);
    parentMap.set(OTHER_HOSTS_NODE_KEY, null);
    roots.push(otherGroupNode);
  }

  return {
    roots,
    nodeMap,
    parentMap,
    focusActive,
    focusedOriginCount: focusActive ? focusedOrigins.length : 0,
    otherOriginCount: otherOrigins.length,
    totalFlows: flows.length,
  };
}

function isKeyExpanded(
  key: string,
  expandedKeys: ReadonlySet<string> | Readonly<Record<string, boolean>>,
): boolean {
  if (expandedKeys instanceof Set) return expandedKeys.has(key);
  return Boolean((expandedKeys as Readonly<Record<string, boolean>>)[key]);
}

export function flattenStructureTree(
  tree: StructureTreeResult,
  expandedKeys: ReadonlySet<string> | Readonly<Record<string, boolean>>,
): FlatTreeRow[] {
  const rows: FlatTreeRow[] = [];

  const visit = (node: StructureTreeNode, depth: number) => {
    const hasChildren = node.children.length > 0 || node.leaves.length > 0;
    const expanded = hasChildren && isKeyExpanded(node.key, expandedKeys);
    rows.push({
      rowType: "node",
      key: node.key,
      depth,
      node,
      expanded,
      hasChildren,
    });
    if (!expanded) return;

    const childDepth = depth + 1;
    for (let i = 0; i < node.children.length; i++) {
      visit(node.children[i], childDepth);
    }
    for (let i = 0; i < node.leaves.length; i++) {
      const leaf = node.leaves[i];
      rows.push({
        rowType: "leaf",
        key: leaf.key,
        depth: childDepth,
        leaf,
        parentKey: node.key,
      });
    }
  };

  for (let i = 0; i < tree.roots.length; i++) {
    visit(tree.roots[i], 0);
  }
  return rows;
}

/** Collect all descendant flows of a tree node in chronological `seq_id` order. */
export function collectNodeFlows(node: StructureTreeNode): FlowSummary[] {
  const out: FlowSummary[] = [];
  const stack: StructureTreeNode[] = [node];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    for (let i = 0; i < cur.leaves.length; i++) {
      out.push(cur.leaves[i].flow);
    }
    for (let i = cur.children.length - 1; i >= 0; i--) {
      stack.push(cur.children[i]);
    }
  }
  if (out.length > 1) {
    out.sort((a, b) => a.seq_id - b.seq_id);
  }
  return out;
}

/** Collect keys of all expandable nodes (optionally keeping `Other Hosts` collapsed). */
export function collectExpandableNodeKeys(
  tree: StructureTreeResult,
  opts: { includeOtherHosts?: boolean } = {},
): string[] {
  const keys: string[] = [];
  const includeOther = opts.includeOtherHosts ?? false;
  const visit = (node: StructureTreeNode) => {
    if (node.kind === "other_group" && !includeOther) return;
    if (node.children.length > 0 || node.leaves.length > 0) {
      keys.push(node.key);
    }
    for (let i = 0; i < node.children.length; i++) {
      visit(node.children[i]);
    }
  };
  for (let i = 0; i < tree.roots.length; i++) {
    visit(tree.roots[i]);
  }
  return keys;
}

/** Build a Rewrite / Map Local / Map Remote / Breakpoint URL glob pattern for a tree node. */
export function buildRulePatternForNode(node: StructureTreeNode): string {
  if (node.kind === "other_group") return "*";
  let prefix = node.host;
  if (node.isNonDefaultPort) {
    // Engine intercepts WebSocket upgrade requests using their HTTP(S) handshake scheme.
    const ruleScheme =
      node.originScheme === "wss"
        ? "https"
        : node.originScheme === "ws"
          ? "http"
          : node.originScheme;
    const formattedHost =
      node.host.includes(":") && !node.host.startsWith("[") ? `[${node.host}]` : node.host;
    prefix = `${ruleScheme}://${formattedHost}:${node.port}`;
  }
  if (node.kind === "directory" && node.fullPath) {
    return `${prefix}${node.fullPath}/*`;
  }
  return `${prefix}/*`;
}

interface CachedTreeEntry {
  focusEnabled: boolean;
  focusPatterns: readonly string[];
  result: StructureTreeResult;
}

const cachedTreesByFlows = new WeakMap<readonly FlowSummary[], CachedTreeEntry>();

/**
 * WeakMap-backed referential cache so `FlowStructureTree` and `TreeNodeSummaryPane`
 * share a single tree build without retaining old sessions after `items` is replaced.
 */
export function getCachedStructureTree(
  flows: readonly FlowSummary[],
  focusEnabled: boolean,
  focusPatterns: readonly string[],
): StructureTreeResult {
  const cached = cachedTreesByFlows.get(flows);
  if (
    cached &&
    cached.focusEnabled === focusEnabled &&
    cached.focusPatterns === focusPatterns
  ) {
    return cached.result;
  }
  const result = buildFlowStructureTree(flows, { focusEnabled, focusPatterns });
  cachedTreesByFlows.set(flows, { focusEnabled, focusPatterns, result });
  return result;
}

