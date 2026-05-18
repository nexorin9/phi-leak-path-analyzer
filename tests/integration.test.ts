/**
 * Integration tests for complete analysis workflow
 * Tests the full pipeline: config load -> graph build -> path enumeration -> report generation
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { buildGraph, findAllPaths, sortPathsByRisk, filterPathsByRiskThreshold } from '../src/graph-engine.js';
import type { AnalyzerConfig } from '../src/data-model.js';
import yaml from 'yaml';
import { readFileSync } from 'fs';

const DEFAULT_CONFIG: AnalyzerConfig = {
  maxDepth: 10,
  riskThreshold: 0.5,
  sourceNodeTypes: ['database'],
  externalNodeTypes: ['external', 'export_point']
};

// Helper function to load config
function loadConfig(filePath: string): any {
  const fileContent = readFileSync(filePath, 'utf-8');
  return yaml.parse(fileContent);
}

describe('Integration: Complete Analysis Flow', () => {
  let graph: ReturnType<typeof buildGraph>;
  let paths: ReturnType<typeof findAllPaths>;
  let configData: any;

  beforeAll(() => {
    // Load hospital demo configuration (properly formatted)
    configData = loadConfig('config/hospital-demo.yaml');

    // Build graph
    graph = buildGraph(configData.nodes || [], configData.edges || []);

    // Find all paths
    paths = findAllPaths(graph, DEFAULT_CONFIG);
  });

  it('should load configuration successfully', () => {
    expect(configData).toBeDefined();
    expect(configData.nodes).toBeDefined();
    expect(configData.edges).toBeDefined();
    expect(configData.nodes.length).toBeGreaterThan(0);
    expect(configData.edges.length).toBeGreaterThan(0);
  });

  it('should build graph with correct node count', () => {
    expect(graph.nodes.size).toBe(configData.nodes.length);
  });

  it('should build graph with correct edge count', () => {
    expect(graph.edges.size).toBe(configData.edges.length);
  });

  it('should enumerate paths from database to external nodes', () => {
    expect(paths.length).toBeGreaterThan(0);

    // All paths should end at external nodes (type 'export_point')
    for (const path of paths) {
      const lastNode = path.nodes[path.nodes.length - 1].node;
      expect(['external', 'export_point']).toContain(lastNode.type);
    }
  });

  it('should calculate risk scores for all paths', () => {
    expect(paths.length).toBeGreaterThan(0);

    for (const path of paths) {
      expect(path.riskScore).toBeGreaterThanOrEqual(0);
      expect(path.riskScore).toBeLessThanOrEqual(1);
      expect(path.riskLevel).toMatch(/^(low|medium|high|critical)$/);
    }
  });

  it('should sort paths by risk score descending', () => {
    const sortedPaths = sortPathsByRisk(paths);

    for (let i = 1; i < sortedPaths.length; i++) {
      expect(sortedPaths[i - 1].riskScore).toBeGreaterThanOrEqual(sortedPaths[i].riskScore);
    }
  });

  it('should filter paths by risk threshold', () => {
    const threshold = 0.5;
    const filteredPaths = filterPathsByRiskThreshold(paths, threshold);

    for (const path of filteredPaths) {
      expect(path.riskScore).toBeGreaterThanOrEqual(threshold);
    }
  });

  it('should identify paths with unmasked PHI', () => {
    const pathsWithUnmaskedPHI = paths.filter(p => p.hasUnmaskedPHI);

    for (const path of pathsWithUnmaskedPHI) {
      expect(path.unmaskedSteps.length).toBeGreaterThan(0);
    }
  });

  it('should handle paths with different lengths', () => {
    const pathLengths = paths.map(p => p.length);

    // At least some variation in path lengths
    const uniqueLengths = new Set(pathLengths);
    expect(uniqueLengths.size).toBeGreaterThan(1);
  });
});

describe('Integration: CLI Report Generation', () => {
  it('should generate CLI report without errors', async () => {
    const configData = loadConfig('config/hospital-demo.yaml');
    const graph = buildGraph(configData.nodes || [], configData.edges || []);
    const paths = findAllPaths(graph, DEFAULT_CONFIG);
    const sortedPaths = sortPathsByRisk(paths);
    const highRiskPaths = filterPathsByRiskThreshold(sortedPaths, 0.5);

    const { generateCLIReport } = await import('../src/cli-reporter.js');
    const report = generateCLIReport(graph, highRiskPaths, DEFAULT_CONFIG);
    expect(report).toBeDefined();
    expect(typeof report).toBe('string');
    expect(report.length).toBeGreaterThan(0);
  });
});

describe('Integration: HTML Report Generation', () => {
  it('should generate HTML report without errors', async () => {
    const configData = loadConfig('config/hospital-demo.yaml');
    const graph = buildGraph(configData.nodes || [], configData.edges || []);
    const paths = findAllPaths(graph, DEFAULT_CONFIG);
    const sortedPaths = sortPathsByRisk(paths);
    const highRiskPaths = filterPathsByRiskThreshold(sortedPaths, 0.5);

    const { generateHTMLReport } = await import('../src/html-reporter.js');
    const htmlReport = generateHTMLReport(graph, highRiskPaths, DEFAULT_CONFIG);

    expect(htmlReport).toBeDefined();
    expect(typeof htmlReport).toBe('string');
    expect(htmlReport.length).toBeGreaterThan(0);
    expect(htmlReport).toContain('<!DOCTYPE html>');
    expect(htmlReport).toContain('<html');
  });
});

describe('Integration: Config Loader Validation', () => {
  it('should load and validate hospital-demo topology', () => {
    const configData = loadConfig('config/hospital-demo.yaml');

    // Verify nodes have required fields
    for (const node of configData.nodes) {
      expect(node.id).toBeDefined();
      expect(node.name).toBeDefined();
      expect(node.type).toBeDefined();
      expect(typeof node.containsPHI).toBe('boolean');
      expect(typeof node.isExternal).toBe('boolean');
    }

    // Verify edges have required fields
    for (const edge of configData.edges) {
      expect(edge.id).toBeDefined();
      expect(edge.sourceId).toBeDefined();
      expect(edge.targetId).toBeDefined();
      expect(edge.method).toBeDefined();
    }

    // Verify edge references are valid
    const nodeIds = new Set(configData.nodes.map(n => n.id));
    for (const edge of configData.edges) {
      expect(nodeIds.has(edge.sourceId)).toBe(true);
      expect(nodeIds.has(edge.targetId)).toBe(true);
    }
  });
});