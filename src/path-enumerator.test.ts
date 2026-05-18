/**
 * PHI Leak Path Analyzer - Path Enumerator Tests
 */

import { describe, it, expect, beforeEach } from 'vitest';
import type { PHIGraph, DataNode, DataEdge, NodeType } from './data-model.js';
import {
  findAllPathsBFS,
  findAllPathsDFS,
  findAllPaths,
  calculatePathRiskScore,
  getRiskLevel,
  convertToPropagationPaths,
  sortPathsByRisk,
  filterPathsByRiskThreshold,
  getPathStatistics,
  EnumeratorConfig,
  DEFAULT_ENUMERATOR_CONFIG
} from './path-enumerator.js';

// Helper to build a simple graph for testing
function createTestGraph(
  nodes: DataNode[],
  edges: DataEdge[]
): PHIGraph {
  const graph: PHIGraph = {
    nodes: new Map(),
    edges: new Map(),
    adjacencyList: new Map(),
    reverseAdjacencyList: new Map()
  };

  for (const node of nodes) {
    graph.nodes.set(node.id, node);
    graph.adjacencyList.set(node.id, []);
    graph.reverseAdjacencyList.set(node.id, []);
  }

  for (const edge of edges) {
    graph.edges.set(edge.id, edge);
    const targets = graph.adjacencyList.get(edge.sourceId) || [];
    if (!targets.includes(edge.targetId)) {
      targets.push(edge.targetId);
      graph.adjacencyList.set(edge.sourceId, targets);
    }
    const sources = graph.reverseAdjacencyList.get(edge.targetId) || [];
    if (!sources.includes(edge.sourceId)) {
      sources.push(edge.sourceId);
      graph.reverseAdjacencyList.set(edge.targetId, sources);
    }
  }

  return graph;
}

describe('PathEnumerator', () => {
  // Test graph: db -> app -> user -> usb_export (high risk path)
  const testNodes: DataNode[] = [
    {
      id: 'db1',
      name: 'Test Database',
      type: 'database',
      containsPHI: true,
      isExternal: false,
      deidentificationRules: ['name masking']
    },
    {
      id: 'app1',
      name: 'Test Application',
      type: 'application',
      containsPHI: true,
      isExternal: false
    },
    {
      id: 'user1',
      name: 'Test User',
      type: 'user',
      containsPHI: true,
      isExternal: false,
      accessControl: ['doctor']
    },
    {
      id: 'usb1',
      name: 'USB Export',
      type: 'export_point',
      containsPHI: true,
      isExternal: true,
      accessControl: []
    }
  ];

  const testEdges: DataEdge[] = [
    { id: 'e1', sourceId: 'db1', targetId: 'app1', method: 'query', isMonitored: true, requiresAuth: true },
    { id: 'e2', sourceId: 'app1', targetId: 'user1', method: 'query', isMonitored: true, requiresAuth: true },
    { id: 'e3', sourceId: 'user1', targetId: 'usb1', method: 'export', isMonitored: false, requiresAuth: false }
  ];

  const testGraph = createTestGraph(testNodes, testEdges);

  describe('findAllPathsBFS', () => {
    it('should find paths from database to external node', () => {
      const config: EnumeratorConfig = {
        ...DEFAULT_ENUMERATOR_CONFIG,
        maxDepth: 10,
        sourceNodeTypes: ['database'],
        externalNodeTypes: ['export_point']
      };

      const result = findAllPathsBFS(testGraph, config);

      expect(result.paths.length).toBeGreaterThan(0);
      expect(result.totalNodesVisited).toBeGreaterThan(0);
      expect(result.enumerationTimeMs).toBeGreaterThanOrEqual(0);
    });

    it('should respect max depth constraint', () => {
      const config: EnumeratorConfig = {
        ...DEFAULT_ENUMERATOR_CONFIG,
        maxDepth: 2,
        sourceNodeTypes: ['database'],
        externalNodeTypes: ['export_point']
      };

      const result = findAllPathsBFS(testGraph, config);

      // With max depth 2, path length would be limited
      for (const path of result.paths) {
        expect(path.length).toBeLessThanOrEqual(config.maxDepth + 1);
      }
    });

    it('should return empty for unreachable sources', () => {
      const isolatedNodes: DataNode[] = [
        {
          id: 'isolated',
          name: 'Isolated Node',
          type: 'database',
          containsPHI: true,
          isExternal: false
        }
      ];

      const isolatedGraph = createTestGraph(isolatedNodes, []);

      const config: EnumeratorConfig = {
        ...DEFAULT_ENUMERATOR_CONFIG,
        sourceNodeTypes: ['database'],
        externalNodeTypes: ['export_point']
      };

      const result = findAllPathsBFS(isolatedGraph, config);
      expect(result.paths.length).toBe(0);
    });
  });

  describe('findAllPathsDFS', () => {
    it('should find paths using DFS', () => {
      const config: EnumeratorConfig = {
        ...DEFAULT_ENUMERATOR_CONFIG,
        maxDepth: 10,
        sourceNodeTypes: ['database'],
        externalNodeTypes: ['export_point']
      };

      const result = findAllPathsDFS(testGraph, config);

      expect(result.paths.length).toBeGreaterThan(0);
    });

    it('should respect max depth constraint', () => {
      const config: EnumeratorConfig = {
        ...DEFAULT_ENUMERATOR_CONFIG,
        maxDepth: 2,
        sourceNodeTypes: ['database'],
        externalNodeTypes: ['export_point']
      };

      const result = findAllPathsDFS(testGraph, config);

      for (const path of result.paths) {
        expect(path.length).toBeLessThanOrEqual(config.maxDepth + 1);
      }
    });
  });

  describe('findAllPaths (combined)', () => {
    it('should combine BFS and DFS results', () => {
      const config: EnumeratorConfig = {
        ...DEFAULT_ENUMERATOR_CONFIG,
        maxDepth: 10,
        sourceNodeTypes: ['database'],
        externalNodeTypes: ['export_point']
      };

      const result = findAllPaths(testGraph, config);

      expect(result.paths.length).toBeGreaterThan(0);
    });

    it('should deduplicate paths', () => {
      const config: EnumeratorConfig = {
        ...DEFAULT_ENUMERATOR_CONFIG,
        maxDepth: 10,
        sourceNodeTypes: ['database'],
        externalNodeTypes: ['export_point']
      };

      const result = findAllPaths(testGraph, config);

      // Check for duplicate path signatures (each path is PathNode[])
      const signatures = new Set<string>();
      for (const path of result.paths) {
        const sig = path.nodes.map(p => p.node.id).join('->');
        expect(signatures.has(sig)).toBe(false);
        signatures.add(sig);
      }
    });
  });

  describe('calculatePathRiskScore', () => {
    it('should return 0 for empty paths', () => {
      const score = calculatePathRiskScore([]);
      expect(score).toBe(0);
    });

    it('should calculate risk score for a path', () => {
      const score = calculatePathRiskScore([
        { node: testNodes[0], sequence: 0 },
        { node: testNodes[3], sequence: 1 }
      ]);
      expect(score).toBeGreaterThan(0);
      expect(score).toBeLessThanOrEqual(1);
    });

    it('should return higher score for paths without deidentification', () => {
      // Path with unmasked node
      const unmaskedPath = [
        { node: testNodes[0], sequence: 0 },
        { node: testNodes[2], sequence: 1 }, // user1 has no deidentification
        { node: testNodes[3], sequence: 2 }
      ];

      // Path where all nodes have deidentification
      const maskedPath = [
        { node: testNodes[0], sequence: 0 },
        { node: testNodes[3], sequence: 1 }
      ];

      const unmaskedScore = calculatePathRiskScore(unmaskedPath);
      const maskedScore = calculatePathRiskScore(maskedPath);

      // Unmasked path should have higher risk
      expect(unmaskedScore).toBeGreaterThanOrEqual(maskedScore);
    });
  });

  describe('getRiskLevel', () => {
    it('should return critical for score >= 0.8', () => {
      expect(getRiskLevel(0.8)).toBe('critical');
      expect(getRiskLevel(0.9)).toBe('critical');
      expect(getRiskLevel(1.0)).toBe('critical');
    });

    it('should return high for score >= 0.6', () => {
      expect(getRiskLevel(0.6)).toBe('high');
      expect(getRiskLevel(0.7)).toBe('high');
    });

    it('should return medium for score >= 0.4', () => {
      expect(getRiskLevel(0.4)).toBe('medium');
      expect(getRiskLevel(0.5)).toBe('medium');
    });

    it('should return low for score < 0.4', () => {
      expect(getRiskLevel(0.0)).toBe('low');
      expect(getRiskLevel(0.3)).toBe('low');
    });
  });

  describe('convertToPropagationPaths', () => {
    it('should convert raw paths to PropagationPath objects', () => {
      const rawPaths = [
        [
          { node: testNodes[0], sequence: 0 },
          { node: testNodes[3], sequence: 1 }
        ]
      ];

      const propagationPaths = convertToPropagationPaths(rawPaths);

      expect(propagationPaths.length).toBe(1);
      expect(propagationPaths[0]).toHaveProperty('id');
      expect(propagationPaths[0]).toHaveProperty('riskScore');
      expect(propagationPaths[0]).toHaveProperty('riskLevel');
      expect(propagationPaths[0]).toHaveProperty('hasUnmaskedPHI');
    });

    it('should set correct path length', () => {
      const rawPaths = [
        [
          { node: testNodes[0], sequence: 0 },
          { node: testNodes[1], sequence: 1 },
          { node: testNodes[3], sequence: 2 }
        ]
      ];

      const propagationPaths = convertToPropagationPaths(rawPaths);

      expect(propagationPaths[0].length).toBe(3);
    });

    it('should identify unmasked PHI steps', () => {
      const rawPaths = [
        [
          { node: testNodes[0], sequence: 0 }, // has deidentification
          { node: testNodes[2], sequence: 1 }, // no deidentification
          { node: testNodes[3], sequence: 2 } // no deidentification
        ]
      ];

      const propagationPaths = convertToPropagationPaths(rawPaths);

      expect(propagationPaths[0].hasUnmaskedPHI).toBe(true);
      expect(propagationPaths[0].unmaskedSteps).toContain('user1');
      expect(propagationPaths[0].unmaskedSteps).toContain('usb1');
    });
  });

  describe('sortPathsByRisk', () => {
    it('should sort paths in descending risk order', () => {
      const paths = convertToPropagationPaths([
        [{ node: testNodes[0], sequence: 0 }, { node: testNodes[3], sequence: 1 }]
      ]);

      const sorted = sortPathsByRisk(paths);

      for (let i = 0; i < sorted.length - 1; i++) {
        expect(sorted[i].riskScore).toBeGreaterThanOrEqual(sorted[i + 1].riskScore);
      }
    });
  });

  describe('filterPathsByRiskThreshold', () => {
    it('should filter paths below threshold', () => {
      const paths = convertToPropagationPaths([
        [{ node: testNodes[0], sequence: 0 }, { node: testNodes[3], sequence: 1 }]
      ]);

      const filtered = filterPathsByRiskThreshold(paths, 0.9);

      for (const path of filtered) {
        expect(path.riskScore).toBeGreaterThanOrEqual(0.9);
      }
    });
  });

  describe('getPathStatistics', () => {
    it('should calculate correct statistics', () => {
      const paths = convertToPropagationPaths([
        [{ node: testNodes[0], sequence: 0 }, { node: testNodes[3], sequence: 1 }]
      ]);

      const stats = getPathStatistics(paths);

      expect(stats).toHaveProperty('total');
      expect(stats).toHaveProperty('critical');
      expect(stats).toHaveProperty('high');
      expect(stats).toHaveProperty('medium');
      expect(stats).toHaveProperty('low');
      expect(stats).toHaveProperty('withoutDeidentification');
      expect(stats.total).toBe(paths.length);
    });
  });

  describe('edge cases', () => {
    it('should handle graph with no nodes', () => {
      const emptyGraph = createTestGraph([], []);
      const config: EnumeratorConfig = { ...DEFAULT_ENUMERATOR_CONFIG };

      const result = findAllPathsBFS(emptyGraph, config);
      expect(result.paths.length).toBe(0);
    });

    it('should handle graph with no edges', () => {
      const nodesOnly: DataNode[] = [
        {
          id: 'db1',
          name: 'Test Database',
          type: 'database',
          containsPHI: true,
          isExternal: false
        }
      ];

      const graph = createTestGraph(nodesOnly, []);
      const config: EnumeratorConfig = { ...DEFAULT_ENUMERATOR_CONFIG };

      const result = findAllPathsBFS(graph, config);
      expect(result.paths.length).toBe(0);
    });

    it('should handle cyclic paths when includeCyclicPaths is false', () => {
      // Create a cyclic graph: db -> app -> user -> db (cycle back)
      const cyclicNodes: DataNode[] = [
        {
          id: 'db1',
          name: 'Test Database',
          type: 'database',
          containsPHI: true,
          isExternal: false
        },
        {
          id: 'app1',
          name: 'Test Application',
          type: 'application',
          containsPHI: true,
          isExternal: false
        },
        {
          id: 'user1',
          name: 'Test User',
          type: 'user',
          containsPHI: true,
          isExternal: false
        }
      ];

      const cyclicEdges: DataEdge[] = [
        { id: 'e1', sourceId: 'db1', targetId: 'app1', method: 'query', isMonitored: true, requiresAuth: true },
        { id: 'e2', sourceId: 'app1', targetId: 'user1', method: 'query', isMonitored: true, requiresAuth: true },
        { id: 'e3', sourceId: 'user1', targetId: 'db1', method: 'query', isMonitored: false, requiresAuth: false }
      ];

      const graph = createTestGraph(cyclicNodes, cyclicEdges);
      const config: EnumeratorConfig = {
        ...DEFAULT_ENUMERATOR_CONFIG,
        includeCyclicPaths: false
      };

      const result = findAllPathsBFS(graph, config);

      // Should not include cyclic paths
      for (const path of result.paths) {
        const nodeIds = path.nodes.map(p => p.node.id);
        const uniqueIds = new Set(nodeIds);
        expect(nodeIds.length).toBe(uniqueIds.size);
      }
    });
  });
});