/**
 * PHI Leak Path Analyzer - Path Enumerator
 * Implements BFS/DFS algorithms for enumerating PHI propagation paths
 */

import type {
  DataNode,
  DataEdge,
  PHIGraph,
  NodeType,
  PropagationPath,
  PathNode
} from './data-model.js';

/**
 * Configuration for path enumeration
 */
export interface EnumeratorConfig {
  maxDepth: number;
  sourceNodeTypes: NodeType[];
  externalNodeTypes: NodeType[];
  includeCyclicPaths: boolean;
}

/**
 * Default enumerator configuration
 */
export const DEFAULT_ENUMERATOR_CONFIG: EnumeratorConfig = {
  maxDepth: 10,
  sourceNodeTypes: ['database'],
  externalNodeTypes: ['external', 'export_point'],
  includeCyclicPaths: false
};

/**
 * Result of path enumeration
 */
export interface EnumerationResult {
  paths: PropagationPath[];
  totalNodesVisited: number;
  enumerationTimeMs: number;
}

/**
 * Find all paths from source nodes to external nodes using BFS
 * BFS finds shortest paths first
 */
export function findAllPathsBFS(
  graph: PHIGraph,
  config: EnumeratorConfig
): EnumerationResult {
  const startTime = performance.now();
  const paths: PathNode[][] = [];
  const sourceNodeIds = findSourceNodes(graph, config.sourceNodeTypes);
  const visitedNodes = new Set<string>();

  // Build edge cache once for O(1) edge lookup
  const edgeCache = buildEdgeLookupCache(graph);

  let totalNodesVisited = 0;

  for (const sourceId of sourceNodeIds) {
    const discoveredPaths = bfsFromNode(graph, sourceId, config, visitedNodes, edgeCache);
    paths.push(...discoveredPaths);
    totalNodesVisited += visitedNodes.size;
  }

  const endTime = performance.now();

  return {
    paths: convertToPropagationPaths(paths),
    totalNodesVisited,
    enumerationTimeMs: endTime - startTime
  };
}

/**
 * Find all paths from source nodes to external nodes using DFS
 * DFS explores all possible paths regardless of length
 */
export function findAllPathsDFS(
  graph: PHIGraph,
  config: EnumeratorConfig
): EnumerationResult {
  const startTime = performance.now();
  const paths: PathNode[][] = [];
  const sourceNodeIds = findSourceNodes(graph, config.sourceNodeTypes);
  const visitedNodes = new Set<string>();

  // Build edge cache once for O(1) edge lookup
  const edgeCache = buildEdgeLookupCache(graph);

  let totalNodesVisited = 0;

  for (const sourceId of sourceNodeIds) {
    const discoveredPaths = dfsFromNode(graph, sourceId, [], 0, config, visitedNodes, edgeCache);
    paths.push(...discoveredPaths);
    totalNodesVisited += visitedNodes.size;
  }

  const endTime = performance.now();

  return {
    paths: convertToPropagationPaths(paths),
    totalNodesVisited,
    enumerationTimeMs: endTime - startTime
  };
}

/**
 * Find all paths using both BFS and DFS, return combined results
 */
export function findAllPaths(
  graph: PHIGraph,
  config: EnumeratorConfig
): EnumerationResult {
  const bfsResult = findAllPathsBFS(graph, config);
  const dfsResult = findAllPathsDFS(graph, config);

  // Combine and deduplicate paths
  const pathSet = new Set<string>();
  const combinedPaths: PropagationPath[] = [];

  for (const path of [...bfsResult.paths, ...dfsResult.paths]) {
    const pathSignature = path.nodes.map(p => p.node.id).join('->');
    if (!pathSet.has(pathSignature)) {
      pathSet.add(pathSignature);
      combinedPaths.push(path);
    }
  }

  return {
    paths: combinedPaths,
    totalNodesVisited: Math.max(bfsResult.totalNodesVisited, dfsResult.totalNodesVisited),
    enumerationTimeMs: bfsResult.enumerationTimeMs + dfsResult.enumerationTimeMs
  };
}

/**
 * Find source nodes (internal nodes containing PHI)
 */
function findSourceNodes(graph: PHIGraph, sourceNodeTypes: NodeType[]): string[] {
  const sourceIds: string[] = [];

  for (const node of graph.nodes.values()) {
    if (
      node.containsPHI &&
      sourceNodeTypes.includes(node.type) &&
      !node.isExternal
    ) {
      sourceIds.push(node.id);
    }
  }

  return sourceIds;
}

/**
 * BFS path discovery from a single source node
 * Uses early termination and optimized visited tracking
 */
function bfsFromNode(
  graph: PHIGraph,
  startNodeId: string,
  config: EnumeratorConfig,
  globalVisited: Set<string>,
  edgeCache: Map<string, Map<string, DataEdge>>
): PathNode[][] {
  const result: PathNode[][] = [];
  const startNode = graph.nodes.get(startNodeId);

  if (!startNode) {
    return result;
  }

  const queue: { nodeId: string; path: PathNode[]; depth: number }[] = [];
  const localVisited = new Map<string, number>();

  queue.push({
    nodeId: startNodeId,
    path: [{ node: startNode, sequence: 0 }],
    depth: 0
  });

  localVisited.set(startNodeId, 0);

  // Cache for node lookups (optimization)
  const nodeCache = graph.nodes;
  const adjacencyCache = graph.adjacencyList;
  const externalTypes = config.externalNodeTypes;
  const maxDepth = config.maxDepth;
  const includeCyclicPaths = config.includeCyclicPaths;

  while (queue.length > 0) {
    const { nodeId, path, depth } = queue.shift()!;

    // Early termination: if reached external node, record path
    const currentNode = nodeCache.get(nodeId)!;
    if (externalTypes.includes(currentNode.type)) {
      result.push(path);
      continue;
    }

    // Early pruning: skip if max depth exceeded
    if (depth >= maxDepth) {
      continue;
    }

    // Early pruning: skip nodes with no outgoing edges (unless external)
    const neighbors = adjacencyCache.get(nodeId);
    if (!neighbors || neighbors.length === 0) {
      continue;
    }

    for (const neighborId of neighbors) {
      const prevDepth = localVisited.get(neighborId);

      // Skip if we've visited this node at a shallower or equal depth
      // (unless we're including cyclic paths)
      if (!includeCyclicPaths && prevDepth !== undefined && prevDepth <= depth) {
        continue;
      }

      localVisited.set(neighborId, depth + 1);
      globalVisited.add(neighborId);

      const neighborNode = nodeCache.get(neighborId);
      if (!neighborNode) continue;

      const incomingEdge = findEdgeBetween(edgeCache, nodeId, neighborId);
      queue.push({
        nodeId: neighborId,
        path: [
          ...path,
          { node: neighborNode, incomingEdge, sequence: path.length }
        ],
        depth: depth + 1
      });
    }
  }

  return result;
}

/**
 * DFS path discovery from a single source node
 * Uses early termination and path set for cycle detection
 */
function dfsFromNode(
  graph: PHIGraph,
  currentNodeId: string,
  currentPath: PathNode[],
  depth: number,
  config: EnumeratorConfig,
  globalVisited: Set<string>,
  edgeCache: Map<string, Map<string, DataEdge>>
): PathNode[][] {
  const result: PathNode[][] = [];
  const currentNode = graph.nodes.get(currentNodeId);

  if (!currentNode) {
    return result;
  }

  globalVisited.add(currentNodeId);

  // Early termination: if reached external node, record path
  if (config.externalNodeTypes.includes(currentNode.type)) {
    result.push(currentPath);
    return result;
  }

  // Early pruning: skip if max depth exceeded
  if (depth >= config.maxDepth) {
    return result;
  }

  // Cache configuration for performance
  const adjacencyCache = graph.adjacencyList;
  const nodeCache = graph.nodes;
  const includeCyclicPaths = config.includeCyclicPaths;

  // Early pruning: skip nodes with no outgoing edges
  const neighbors = adjacencyCache.get(currentNodeId);
  if (!neighbors || neighbors.length === 0) {
    return result;
  }

  // Use a Set for O(1) cycle detection instead of O(n) array lookup
  const pathNodeIds = new Set(currentPath.map(p => p.node.id));

  for (const neighborId of neighbors) {
    // Skip if already in path (unless including cyclic paths)
    if (!includeCyclicPaths && pathNodeIds.has(neighborId)) {
      continue;
    }

    const neighborNode = nodeCache.get(neighborId);
    if (!neighborNode) continue;

    const incomingEdge = findEdgeBetween(edgeCache, currentNodeId, neighborId);
    const newPath: PathNode[] = [
      ...currentPath,
      { node: neighborNode, incomingEdge, sequence: currentPath.length }
    ];

    const subPaths = dfsFromNode(
      graph,
      neighborId,
      newPath,
      depth + 1,
      config,
      globalVisited,
      edgeCache
    );

    result.push(...subPaths);
  }

  return result;
}

/**
 * Build an edge lookup cache for O(1) edge lookup
 * Maps sourceId->targetId->edge
 */
function buildEdgeLookupCache(graph: PHIGraph): Map<string, Map<string, DataEdge>> {
  const cache = new Map<string, Map<string, DataEdge>>();
  for (const edge of graph.edges.values()) {
    if (!cache.has(edge.sourceId)) {
      cache.set(edge.sourceId, new Map());
    }
    cache.get(edge.sourceId)!.set(edge.targetId, edge);
  }
  return cache;
}

/**
 * Find edge between two nodes (optimized with cache)
 */
function findEdgeBetween(
  edgeCache: Map<string, Map<string, DataEdge>>,
  sourceId: string,
  targetId: string
): DataEdge | undefined {
  return edgeCache.get(sourceId)?.get(targetId);
}

/**
 * Create a unique signature for a path (for deduplication)
 */
function createPathSignature(path: PathNode[]): string {
  return path.map(p => p.node.id).join('->');
}

/**
 * Calculate risk score for a path
 */
export function calculatePathRiskScore(path: PathNode[]): number {
  if (path.length === 0) return 0;

  let totalScore = 0;
  let unmaskedCount = 0;

  for (const pathNode of path) {
    const nodeScore = calculateNodeRiskScore(pathNode.node);
    totalScore += nodeScore;

    // Count unmasked nodes
    if (!pathNode.node.deidentificationRules || pathNode.node.deidentificationRules.length === 0) {
      unmaskedCount++;
    }
  }

  // Average node score
  const avgScore = totalScore / path.length;

  // Penalty for unmasked PHI
  const unmaskedPenalty = (unmaskedCount / path.length) * 0.3;

  // Longer paths are slightly riskier
  const lengthBonus = Math.min(path.length * 0.02, 0.2);

  return Math.min(avgScore + unmaskedPenalty + lengthBonus, 1.0);
}

/**
 * Calculate risk score for a single node
 */
function calculateNodeRiskScore(node: DataNode): number {
  let score = 0.5; // Base score

  // External nodes are higher risk
  if (node.isExternal) {
    score += 0.3;
  }

  // Nodes without deidentification rules are higher risk
  if (!node.deidentificationRules || node.deidentificationRules.length === 0) {
    score += 0.2;
  }

  // Nodes with PHI are higher risk
  if (node.containsPHI) {
    score += 0.15;
  }

  // Nodes without access control are higher risk
  if (!node.accessControl || node.accessControl.length === 0) {
    score += 0.1;
  }

  return Math.min(score, 1.0);
}

/**
 * Get risk level from score
 */
export function getRiskLevel(score: number): 'low' | 'medium' | 'high' | 'critical' {
  if (score >= 0.8) return 'critical';
  if (score >= 0.6) return 'high';
  if (score >= 0.4) return 'medium';
  return 'low';
}

/**
 * Convert raw paths to PropagationPath objects
 */
export function convertToPropagationPaths(rawPaths: PathNode[][]): PropagationPath[] {
  return rawPaths.map((path, index) => {
    const riskScore = calculatePathRiskScore(path);
    return {
      id: `path-${index + 1}`,
      nodes: path,
      length: path.length,
      riskScore,
      riskLevel: getRiskLevel(riskScore),
      hasUnmaskedPHI: path.some(p => !p.node.deidentificationRules || p.node.deidentificationRules.length === 0),
      unmaskedSteps: path
        .filter(p => !p.node.deidentificationRules || p.node.deidentificationRules.length === 0)
        .map(p => p.node.id)
    };
  });
}

/**
 * Sort paths by risk score (descending)
 */
export function sortPathsByRisk(paths: PropagationPath[]): PropagationPath[] {
  return [...paths].sort((a, b) => b.riskScore - a.riskScore);
}

/**
 * Filter paths by risk threshold
 */
export function filterPathsByRiskThreshold(paths: PropagationPath[], threshold: number): PropagationPath[] {
  return paths.filter(p => p.riskScore >= threshold);
}

/**
 * Get summary statistics
 */
export function getPathStatistics(paths: PropagationPath[]): {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  withoutDeidentification: number;
} {
  return {
    total: paths.length,
    critical: paths.filter(p => p.riskLevel === 'critical').length,
    high: paths.filter(p => p.riskLevel === 'high').length,
    medium: paths.filter(p => p.riskLevel === 'medium').length,
    low: paths.filter(p => p.riskLevel === 'low').length,
    withoutDeidentification: paths.filter(p => p.hasUnmaskedPHI).length
  };
}