/**
 * PHI Leak Path Analyzer - Configuration Loader
 * Loads and parses YAML/JSON configuration files for nodes and edges
 */

import { readFileSync, existsSync } from 'fs';
import { parse as parseYAML } from 'yaml';
import { extname } from 'path';
import type { DataNode, DataEdge, AnalyzerConfig, NodeType } from './data-model.js';

export interface NodesConfig {
  nodes: DataNode[];
}

export interface EdgesConfig {
  edges: DataEdge[];
}

export interface TopologyConfig {
  nodes: DataNode[];
  edges: DataEdge[];
  analyzer?: Partial<AnalyzerConfig>;
}

/**
 * Load nodes from a YAML or JSON file
 */
export function loadNodesConfig(filePath: string): DataNode[] {
  if (!existsSync(filePath)) {
    throw new Error(`Nodes configuration file not found: ${filePath}`);
  }

  const content = readFileSync(filePath, 'utf-8');
  const ext = extname(filePath).toLowerCase();

  let config: NodesConfig;
  if (ext === '.yaml' || ext === '.yml') {
    config = parseYAML(content);
  } else if (ext === '.json') {
    config = JSON.parse(content);
  } else {
    throw new Error(`Unsupported file format: ${ext}. Use .yaml, .yml, or .json`);
  }

  if (!config.nodes || !Array.isArray(config.nodes)) {
    throw new Error('Invalid nodes configuration: "nodes" array is required');
  }

  return config.nodes;
}

/**
 * Load edges from a YAML or JSON file
 */
export function loadEdgesConfig(filePath: string): DataEdge[] {
  if (!existsSync(filePath)) {
    throw new Error(`Edges configuration file not found: ${filePath}`);
  }

  const content = readFileSync(filePath, 'utf-8');
  const ext = extname(filePath).toLowerCase();

  let config: EdgesConfig;
  if (ext === '.yaml' || ext === '.yml') {
    config = parseYAML(content);
  } else if (ext === '.json') {
    config = JSON.parse(content);
  } else {
    throw new Error(`Unsupported file format: ${ext}. Use .yaml, .yml, or .json`);
  }

  if (!config.edges || !Array.isArray(config.edges)) {
    throw new Error('Invalid edges configuration: "edges" array is required');
  }

  return config.edges;
}

/**
 * Load complete topology from separate nodes and edges files
 */
export function loadTopology(
  nodesFilePath: string,
  edgesFilePath: string
): { nodes: DataNode[]; edges: DataEdge[] } {
  const nodes = loadNodesConfig(nodesFilePath);
  const edges = loadEdgesConfig(edgesFilePath);
  return { nodes, edges };
}

/**
 * Load complete topology from a combined YAML/JSON file
 */
export function loadTopologyFromFile(filePath: string): TopologyConfig {
  if (!existsSync(filePath)) {
    throw new Error(`Topology configuration file not found: ${filePath}`);
  }

  const content = readFileSync(filePath, 'utf-8');
  const ext = extname(filePath).toLowerCase();

  let config: TopologyConfig;
  if (ext === '.yaml' || ext === '.yml') {
    config = parseYAML(content);
  } else if (ext === '.json') {
    config = JSON.parse(content);
  } else {
    throw new Error(`Unsupported file format: ${ext}. Use .yaml, .yml, or .json`);
  }

  if (!config.nodes || !Array.isArray(config.nodes)) {
    throw new Error('Invalid topology configuration: "nodes" array is required');
  }

  if (!config.edges || !Array.isArray(config.edges)) {
    throw new Error('Invalid topology configuration: "edges" array is required');
  }

  return config;
}

/**
 * Get default analyzer configuration
 */
export function getDefaultAnalyzerConfig(): AnalyzerConfig {
  return {
    maxDepth: 10,
    riskThreshold: 0.5,
    sourceNodeTypes: ['database'],
    externalNodeTypes: ['external', 'export_point']
  };
}

/**
 * Merge user config with defaults
 */
export function mergeAnalyzerConfig(userConfig?: Partial<AnalyzerConfig>): AnalyzerConfig {
  const defaults = getDefaultAnalyzerConfig();
  if (!userConfig) {
    return defaults;
  }
  return {
    ...defaults,
    ...userConfig,
    sourceNodeTypes: userConfig.sourceNodeTypes || defaults.sourceNodeTypes,
    externalNodeTypes: userConfig.externalNodeTypes || defaults.externalNodeTypes
  };
}

/**
 * Validate node configuration
 */
export function validateNodes(nodes: DataNode[]): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  const nodeIds = new Set<string>();

  for (const node of nodes) {
    if (!node.id) {
      errors.push('Node is missing required field: id');
      continue;
    }

    if (nodeIds.has(node.id)) {
      errors.push(`Duplicate node ID: ${node.id}`);
    }
    nodeIds.add(node.id);

    if (!node.name) {
      errors.push(`Node ${node.id} is missing required field: name`);
    }

    if (!node.type) {
      errors.push(`Node ${node.id} is missing required field: type`);
    } else {
      const validTypes: NodeType[] = [
        'database',
        'file_share',
        'api_endpoint',
        'mail_server',
        'export_point',
        'application',
        'user',
        'external'
      ];
      if (!validTypes.includes(node.type)) {
        errors.push(`Node ${node.id} has invalid type: ${node.type}`);
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Validate edge configuration
 */
export function validateEdges(edges: DataEdge[], nodeIds: Set<string>): {
  valid: boolean;
  errors: string[];
} {
  const errors: string[] = [];
  const edgeIds = new Set<string>();

  for (const edge of edges) {
    if (!edge.id) {
      errors.push('Edge is missing required field: id');
      continue;
    }

    if (edgeIds.has(edge.id)) {
      errors.push(`Duplicate edge ID: ${edge.id}`);
    }
    edgeIds.add(edge.id);

    if (!edge.sourceId) {
      errors.push(`Edge ${edge.id} is missing required field: sourceId`);
    } else if (!nodeIds.has(edge.sourceId)) {
      errors.push(`Edge ${edge.id} references non-existent source node: ${edge.sourceId}`);
    }

    if (!edge.targetId) {
      errors.push(`Edge ${edge.id} is missing required field: targetId`);
    } else if (!nodeIds.has(edge.targetId)) {
      errors.push(`Edge ${edge.id} references non-existent target node: ${edge.targetId}`);
    }

    if (!edge.method) {
      errors.push(`Edge ${edge.id} is missing required field: method`);
    }
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Validate complete topology
 */
export function validateTopology(topology: { nodes: DataNode[]; edges: DataEdge[] }): {
  valid: boolean;
  errors: string[];
  warnings: string[];
} {
  const errors: string[] = [];
  const warnings: string[] = [];

  // Validate nodes
  const nodeValidation = validateNodes(topology.nodes);
  errors.push(...nodeValidation.errors);

  // Build node ID set
  const nodeIds = new Set(topology.nodes.map(n => n.id));

  // Validate edges
  const edgeValidation = validateEdges(topology.edges, nodeIds);
  errors.push(...edgeValidation.errors);

  // Check for orphan nodes (nodes with no connections)
  const connectedNodes = new Set<string>();
  for (const edge of topology.edges) {
    connectedNodes.add(edge.sourceId);
    connectedNodes.add(edge.targetId);
  }

  for (const node of topology.nodes) {
    if (!connectedNodes.has(node.id)) {
      warnings.push(`Node ${node.id} is isolated (no connections)`);
    }
  }

  // Check for PHI nodes without deidentification
  for (const node of topology.nodes) {
    if (node.containsPHI && (!node.deidentificationRules || node.deidentificationRules.length === 0)) {
      warnings.push(`Node ${node.id} contains PHI but has no deidentification rules`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings
  };
}