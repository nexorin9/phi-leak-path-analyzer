/**
 * PHI Leak Path Analyzer - Graph Engine
 * Core graph data structure and operations
 */

import type {
  DataNode,
  DataEdge,
  PHIGraph,
  NodeType,
  RiskLevel,
  PropagationPath,
  PathNode,
  AnalyzerConfig
} from './data-model.js';
import {
  loadTopology,
  loadTopologyFromFile,
  validateTopology,
  type TopologyConfig
} from './config-loader.js';

/**
 * Create an empty PHI graph
 */
export function createGraph(): PHIGraph {
  return {
    nodes: new Map(),
    edges: new Map(),
    adjacencyList: new Map(),
    reverseAdjacencyList: new Map()
  };
}

/**
 * Add a node to the graph
 */
export function addNode(graph: PHIGraph, node: DataNode): void {
  graph.nodes.set(node.id, node);
  if (!graph.adjacencyList.has(node.id)) {
    graph.adjacencyList.set(node.id, []);
  }
  if (!graph.reverseAdjacencyList.has(node.id)) {
    graph.reverseAdjacencyList.set(node.id, []);
  }
}

/**
 * Add an edge to the graph
 */
export function addEdge(graph: PHIGraph, edge: DataEdge): void {
  graph.edges.set(edge.id, edge);

  // Update adjacency list
  const targets = graph.adjacencyList.get(edge.sourceId) || [];
  if (!targets.includes(edge.targetId)) {
    targets.push(edge.targetId);
    graph.adjacencyList.set(edge.sourceId, targets);
  }

  // Update reverse adjacency list
  const sources = graph.reverseAdjacencyList.get(edge.targetId) || [];
  if (!sources.includes(edge.sourceId)) {
    sources.push(edge.sourceId);
    graph.reverseAdjacencyList.set(edge.targetId, sources);
  }
}

/**
 * Get a node by ID
 */
export function getNode(graph: PHIGraph, nodeId: string): DataNode | undefined {
  return graph.nodes.get(nodeId);
}

/**
 * Get all nodes of a specific type
 */
export function getNodesByType(graph: PHIGraph, type: NodeType): DataNode[] {
  const result: DataNode[] = [];
  for (const node of graph.nodes.values()) {
    if (node.type === type) {
      result.push(node);
    }
  }
  return result;
}

/**
 * Get nodes that contain PHI
 */
export function getPHIContainingNodes(graph: PHIGraph): DataNode[] {
  const result: DataNode[] = [];
  for (const node of graph.nodes.values()) {
    if (node.containsPHI) {
      result.push(node);
    }
  }
  return result;
}

/**
 * Get external nodes (potential leak points)
 */
export function getExternalNodes(graph: PHIGraph): DataNode[] {
  const result: DataNode[] = [];
  for (const node of graph.nodes.values()) {
    if (node.isExternal) {
      result.push(node);
    }
  }
  return result;
}

/**
 * Get outgoing edges from a node
 */
export function getOutgoingEdges(graph: PHIGraph, nodeId: string): DataEdge[] {
  const edges: DataEdge[] = [];
  for (const edge of graph.edges.values()) {
    if (edge.sourceId === nodeId) {
      edges.push(edge);
    }
  }
  return edges;
}

/**
 * Get incoming edges to a node
 */
export function getIncomingEdges(graph: PHIGraph, nodeId: string): DataEdge[] {
  const edges: DataEdge[] = [];
  for (const edge of graph.edges.values()) {
    if (edge.targetId === nodeId) {
      edges.push(edge);
    }
  }
  return edges;
}

/**
 * Get adjacent nodes (targets of outgoing edges)
 */
export function getAdjacentNodes(graph: PHIGraph, nodeId: string): DataNode[] {
  const targets = graph.adjacencyList.get(nodeId) || [];
  return targets
    .map(id => graph.nodes.get(id))
    .filter((n): n is DataNode => n !== undefined);
}

/**
 * Get source nodes (nodes that point to this node)
 */
export function getSourceNodes(graph: PHIGraph, nodeId: string): DataNode[] {
  const sources = graph.reverseAdjacencyList.get(nodeId) || [];
  return sources
    .map(id => graph.nodes.get(id))
    .filter((n): n is DataNode => n !== undefined);
}

/**
 * Calculate risk score for a node
 */
export function calculateNodeRiskScore(node: DataNode): number {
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
 * Determine risk level from score
 */
export function getRiskLevel(score: number): RiskLevel {
  if (score >= 0.8) return 'critical';
  if (score >= 0.6) return 'high';
  if (score >= 0.4) return 'medium';
  return 'low';
}

/**
 * Build graph from nodes and edges arrays
 */
export function buildGraph(nodes: DataNode[], edges: DataEdge[]): PHIGraph {
  const graph = createGraph();

  // Add all nodes
  for (const node of nodes) {
    addNode(graph, node);
  }

  // Add all edges
  for (const edge of edges) {
    addEdge(graph, edge);
  }

  return graph;
}

/**
 * Validate graph integrity
 */
export function validateGraph(graph: PHIGraph): { valid: boolean; errors: string[] } {
  const errors: string[] = [];

  // Check that all edge references point to existing nodes
  for (const edge of graph.edges.values()) {
    if (!graph.nodes.has(edge.sourceId)) {
      errors.push(`Edge ${edge.id} references non-existent source node: ${edge.sourceId}`);
    }
    if (!graph.nodes.has(edge.targetId)) {
      errors.push(`Edge ${edge.id} references non-existent target node: ${edge.targetId}`);
    }
  }

  // Check for orphan nodes (nodes with no connections)
  const connectedNodes = new Set<string>();
  for (const edge of graph.edges.values()) {
    connectedNodes.add(edge.sourceId);
    connectedNodes.add(edge.targetId);
  }

  for (const nodeId of graph.nodes.keys()) {
    if (!connectedNodes.has(nodeId)) {
      errors.push(`Node ${nodeId} is isolated (no connections)`);
    }
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

/**
 * Find all paths from source nodes to external nodes
 */
export function findAllPaths(
  graph: PHIGraph,
  config: AnalyzerConfig
): PropagationPath[] {
  const rawPaths: PathNode[][] = [];
  const sourceNodes = graph.nodes.values();
  const sourceNodeIds = new Set<string>();

  // Find source nodes (internal databases containing PHI)
  for (const node of sourceNodes) {
    if (
      node.containsPHI &&
      config.sourceNodeTypes.includes(node.type) &&
      !node.isExternal
    ) {
      sourceNodeIds.add(node.id);
    }
  }

  // BFS from each source node
  for (const sourceId of sourceNodeIds) {
    const discoveredPaths = bfsPaths(graph, sourceId, config.maxDepth, config.externalNodeTypes);
    rawPaths.push(...discoveredPaths);
  }

  // Assign path IDs and calculate risk scores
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
 * BFS to find all paths from source to any external node
 * Uses early pruning and optimized lookups
 */
function bfsPaths(
  graph: PHIGraph,
  startNodeId: string,
  maxDepth: number,
  externalNodeTypes: NodeType[]
): PathNode[][] {
  const result: PathNode[][] = [];
  const queue: { nodeId: string; path: PathNode[]; depth: number }[] = [];

  const startNode = graph.nodes.get(startNodeId);
  if (!startNode) return result;

  queue.push({
    nodeId: startNodeId,
    path: [{ node: startNode, sequence: 0 }],
    depth: 0
  });

  const visited = new Map<string, number>(); // nodeId -> min depth visited

  // Cache graph data for performance
  const nodeCache = graph.nodes;
  const adjacencyCache = graph.adjacencyList;
  const edgeCache = buildEdgeLookupCache(graph);

  while (queue.length > 0) {
    const { nodeId, path, depth } = queue.shift()!;

    // Early termination: if reached external node, record path
    const currentNode = nodeCache.get(nodeId)!;
    if (externalNodeTypes.includes(currentNode.type)) {
      result.push(path);
      continue;
    }

    // Early pruning: skip if max depth exceeded
    if (depth >= maxDepth) {
      continue;
    }

    // Early pruning: skip nodes with no outgoing edges
    const neighbors = adjacencyCache.get(nodeId);
    if (!neighbors || neighbors.length === 0) {
      continue;
    }

    for (const neighborId of neighbors) {
      // Skip if we've visited this node at a shallower depth
      const prevDepth = visited.get(neighborId);
      if (prevDepth !== undefined && prevDepth <= depth) {
        continue;
      }
      visited.set(neighborId, depth + 1);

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
 * Build an edge lookup cache for O(1) edge lookup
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
 * Calculate risk score for a path
 */
function calculatePathRiskScore(path: PathNode[]): number {
  if (path.length === 0) return 0;

  let totalScore = 0;
  let unmaskedCount = 0;

  for (const pathNode of path) {
    const nodeScore = calculateNodeRiskScore(pathNode.node);
    totalScore += nodeScore;

    // Penalty for unmasked PHI
    if (!pathNode.node.deidentificationRules || pathNode.node.deidentificationRules.length === 0) {
      unmaskedCount++;
    }
  }

  // Average node score
  const avgScore = totalScore / path.length;

  // Increase score based on unmasked steps
  const unmaskedPenalty = (unmaskedCount / path.length) * 0.3;

  // Longer paths are riskier
  const lengthBonus = Math.min(path.length * 0.02, 0.2);

  return Math.min(avgScore + unmaskedPenalty + lengthBonus, 1.0);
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
 * Get summary statistics for paths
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

/**
 * Print graph summary to console
 */
export function printGraphSummary(graph: PHIGraph): void {
  const nodeTypes = new Map<NodeType, number>();
  for (const node of graph.nodes.values()) {
    nodeTypes.set(node.type, (nodeTypes.get(node.type) || 0) + 1);
  }

  console.log('\n=== Graph Summary ===');
  console.log(`Total nodes: ${graph.nodes.size}`);
  console.log(`Total edges: ${graph.edges.size}`);
  console.log('\nNode types:');
  for (const [type, count] of nodeTypes) {
    console.log(`  ${type}: ${count}`);
  }

  const phiNodes = getPHIContainingNodes(graph);
  const externalNodes = getExternalNodes(graph);
  console.log(`\nPHI-containing nodes: ${phiNodes.length}`);
  console.log(`External nodes: ${externalNodes.length}`);
}

/**
 * Build graph from separate nodes and edges configuration files
 */
export function buildGraphFromFiles(
  nodesFilePath: string,
  edgesFilePath: string,
  options?: { skipValidation?: boolean }
): PHIGraph {
  const topology = loadTopology(nodesFilePath, edgesFilePath);

  if (!options?.skipValidation) {
    const validation = validateTopology(topology);
    if (!validation.valid) {
      throw new Error(`Invalid topology configuration:\n  ${validation.errors.join('\n  ')}`);
    }
    if (validation.warnings.length > 0) {
      console.warn('Topology warnings:');
      for (const warning of validation.warnings) {
        console.warn(`  - ${warning}`);
      }
    }
  }

  return buildGraph(topology.nodes, topology.edges);
}

/**
 * Build graph from a combined topology configuration file
 */
export function buildGraphFromTopologyFile(
  filePath: string,
  options?: { skipValidation?: boolean }
): PHIGraph {
  const topology = loadTopologyFromFile(filePath);

  if (!options?.skipValidation) {
    const validation = validateTopology(topology);
    if (!validation.valid) {
      throw new Error(`Invalid topology configuration:\n  ${validation.errors.join('\n  ')}`);
    }
    if (validation.warnings.length > 0) {
      console.warn('Topology warnings:');
      for (const warning of validation.warnings) {
        console.warn(`  - ${warning}`);
      }
    }
  }

  return buildGraph(topology.nodes, topology.edges);
}

/**
 * Get analyzer configuration from topology file (with defaults)
 */
export function getAnalyzerConfigFromFile(filePath: string): AnalyzerConfig {
  const topology = loadTopologyFromFile(filePath);
  return {
    maxDepth: topology.analyzer?.maxDepth ?? 10,
    riskThreshold: topology.analyzer?.riskThreshold ?? 0.5,
    sourceNodeTypes: topology.analyzer?.sourceNodeTypes ?? ['database'],
    externalNodeTypes: topology.analyzer?.externalNodeTypes ?? ['external', 'export_point']
  };
}