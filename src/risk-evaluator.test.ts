/**
 * PHI Leak Path Analyzer - Risk Evaluator Tests
 */

import { describe, it, expect } from 'vitest';
import type { DataNode, PropagationPath, PathNode } from './data-model.js';
import {
  evaluateNodeRisk,
  evaluatePathRisk,
  evaluateGraphRisk,
  getRiskLevelFromScore,
  filterByRiskLevel,
  getTopRiskyPaths,
  getTopRiskyNodes,
  type RiskEvaluatorConfig,
  DEFAULT_RISK_EVALUATOR_CONFIG
} from './risk-evaluator.js';

describe('Risk Evaluator', () => {
  describe('evaluateNodeRisk', () => {
    it('should return critical risk for external node without deidentification', () => {
      const node: DataNode = {
        id: 'test-node',
        name: '测试节点',
        type: 'external',
        containsPHI: true,
        isExternal: true,
        deidentificationRules: [],
        accessControl: []
      };

      const result = evaluateNodeRisk(node);

      expect(result.riskLevel).toBe('critical');
      expect(result.issues.length).toBeGreaterThan(0);
    });

    it('should return critical risk for internal node with protection but contains PHI', () => {
      const node: DataNode = {
        id: 'test-node-2',
        name: '受保护节点',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        deidentificationRules: ['masking', 'tokenization'],
        accessControl: ['admin', 'data_owner']
      };

      const result = evaluateNodeRisk(node);

      // Contains PHI with protection -> critical risk (PHI content is always an issue)
      expect(result.riskLevel).toBe('critical');
      expect(result.issues.length).toBeGreaterThan(0);
    });

    it('should identify missing deidentification rules', () => {
      const node: DataNode = {
        id: 'test-node-3',
        name: '无脱敏节点',
        type: 'file_share',
        containsPHI: true,
        isExternal: false
      };

      const result = evaluateNodeRisk(node);

      expect(result.deidentificationScore).toBe(1.0);
      expect(result.issues.some(i => i.includes('脱敏规则'))).toBe(true);
    });

    it('should respect custom config weights', () => {
      const node: DataNode = {
        id: 'test-node-4',
        name: '测试节点',
        type: 'api_endpoint',
        containsPHI: true,
        isExternal: true
      };

      const customConfig: RiskEvaluatorConfig = {
        ...DEFAULT_RISK_EVALUATOR_CONFIG,
        externalWeight: 0.5
      };

      const result = evaluateNodeRisk(node, customConfig);

      expect(result.totalScore).toBeGreaterThan(0.5);
    });
  });

  describe('evaluatePathRisk', () => {
    it('should evaluate path with unmasked nodes as critical risk due to external node', () => {
      const pathNode1: PathNode = {
        node: {
          id: 'db-1',
          name: '数据库',
          type: 'database',
          containsPHI: true,
          isExternal: false
        },
        sequence: 0
      };

      const pathNode2: PathNode = {
        node: {
          id: 'file-1',
          name: '文件共享',
          type: 'file_share',
          containsPHI: true,
          isExternal: false
        },
        sequence: 1
      };

      const pathNode3: PathNode = {
        node: {
          id: 'export-1',
          name: '导出点',
          type: 'external',
          containsPHI: true,
          isExternal: true
        },
        sequence: 2
      };

      const path: PropagationPath = {
        id: 'path-1',
        nodes: [pathNode1, pathNode2, pathNode3],
        length: 3,
        riskScore: 0.7,
        riskLevel: 'high',
        hasUnmaskedPHI: true,
        unmaskedSteps: ['db-1', 'file-1', 'export-1']
      };

      const result = evaluatePathRisk(path);

      // External node without deidentification = critical
      expect(result.riskLevel).toBe('critical');
      expect(result.weakPoints.length).toBeGreaterThan(0);
      expect(result.recommendations.length).toBeGreaterThan(0);
    });

    it('should return high risk for well-protected internal path with PHI', () => {
      const pathNode1: PathNode = {
        node: {
          id: 'db-1',
          name: '受保护数据库',
          type: 'database',
          containsPHI: true,
          isExternal: false,
          deidentificationRules: ['masking'],
          accessControl: ['admin']
        },
        sequence: 0
      };

      const pathNode2: PathNode = {
        node: {
          id: 'api-1',
          name: '受保护API',
          type: 'api_endpoint',
          containsPHI: true,
          isExternal: false,
          deidentificationRules: ['tokenization'],
          accessControl: ['service_account']
        },
        sequence: 1
      };

      const path: PropagationPath = {
        id: 'path-safe',
        nodes: [pathNode1, pathNode2],
        length: 2,
        riskScore: 0.3,
        riskLevel: 'low',
        hasUnmaskedPHI: false,
        unmaskedSteps: []
      };

      const result = evaluatePathRisk(path);

      // Both nodes have PHI with protection -> high risk
      expect(result.riskLevel).toBe('high');
    });
  });

  describe('getRiskLevelFromScore', () => {
    it('should return critical for score >= 0.8', () => {
      expect(getRiskLevelFromScore(0.8)).toBe('critical');
      expect(getRiskLevelFromScore(0.9)).toBe('critical');
      expect(getRiskLevelFromScore(1.0)).toBe('critical');
    });

    it('should return high for score >= 0.6 and < 0.8', () => {
      expect(getRiskLevelFromScore(0.6)).toBe('high');
      expect(getRiskLevelFromScore(0.7)).toBe('high');
    });

    it('should return medium for score >= 0.4 and < 0.6', () => {
      expect(getRiskLevelFromScore(0.4)).toBe('medium');
      expect(getRiskLevelFromScore(0.5)).toBe('medium');
    });

    it('should return low for score < 0.4', () => {
      expect(getRiskLevelFromScore(0.0)).toBe('low');
      expect(getRiskLevelFromScore(0.3)).toBe('low');
      expect(getRiskLevelFromScore(0.39)).toBe('low');
    });
  });

  describe('filterByRiskLevel', () => {
    it('should filter paths by risk level', () => {
      const paths = [
        { pathId: 'p1', totalScore: 0.9, riskLevel: 'critical' as const, baseScore: 0.9, deidentificationPenalty: 0, lengthBonus: 0, weakPoints: [], recommendations: [] },
        { pathId: 'p2', totalScore: 0.7, riskLevel: 'high' as const, baseScore: 0.7, deidentificationPenalty: 0, lengthBonus: 0, weakPoints: [], recommendations: [] },
        { pathId: 'p3', totalScore: 0.5, riskLevel: 'medium' as const, baseScore: 0.5, deidentificationPenalty: 0, lengthBonus: 0, weakPoints: [], recommendations: [] }
      ];

      const criticalPaths = filterByRiskLevel(paths, 'critical');
      expect(criticalPaths.length).toBe(1);
      expect(criticalPaths[0].pathId).toBe('p1');
    });
  });

  describe('getTopRiskyPaths', () => {
    it('should return top k risky paths sorted by score', () => {
      const paths = [
        { pathId: 'p1', totalScore: 0.5, riskLevel: 'medium' as const, baseScore: 0.5, deidentificationPenalty: 0, lengthBonus: 0, weakPoints: [], recommendations: [] },
        { pathId: 'p2', totalScore: 0.9, riskLevel: 'critical' as const, baseScore: 0.9, deidentificationPenalty: 0, lengthBonus: 0, weakPoints: [], recommendations: [] },
        { pathId: 'p3', totalScore: 0.3, riskLevel: 'low' as const, baseScore: 0.3, deidentificationPenalty: 0, lengthBonus: 0, weakPoints: [], recommendations: [] },
        { pathId: 'p4', totalScore: 0.7, riskLevel: 'high' as const, baseScore: 0.7, deidentificationPenalty: 0, lengthBonus: 0, weakPoints: [], recommendations: [] }
      ];

      const top3 = getTopRiskyPaths(paths, 3);

      expect(top3.length).toBe(3);
      expect(top3[0].pathId).toBe('p2'); // 0.9
      expect(top3[1].pathId).toBe('p4'); // 0.7
      expect(top3[2].pathId).toBe('p1'); // 0.5
    });
  });

  describe('getTopRiskyNodes', () => {
    it('should return top k risky nodes sorted by score', () => {
      const nodes = [
        { nodeId: 'n1', nodeName: '节点1', baseScore: 0.5, deidentificationScore: 0.5, accessControlScore: 0.5, phiContentScore: 0.5, externalScore: 0.5, totalScore: 0.5, riskLevel: 'medium' as const, issues: [], recommendations: [] },
        { nodeId: 'n2', nodeName: '节点2', baseScore: 0.9, deidentificationScore: 0.9, accessControlScore: 0.9, phiContentScore: 0.9, externalScore: 0.9, totalScore: 0.9, riskLevel: 'critical' as const, issues: [], recommendations: [] },
        { nodeId: 'n3', nodeName: '节点3', baseScore: 0.3, deidentificationScore: 0.3, accessControlScore: 0.3, phiContentScore: 0.3, externalScore: 0.3, totalScore: 0.3, riskLevel: 'low' as const, issues: [], recommendations: [] }
      ];

      const top2 = getTopRiskyNodes(nodes, 2);

      expect(top2.length).toBe(2);
      expect(top2[0].nodeId).toBe('n2');
      expect(top2[1].nodeId).toBe('n1');
    });
  });
});