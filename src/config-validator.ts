/**
 * PHI Leak Path Analyzer - Configuration Validator
 * Validates nodes and edges configuration files for correctness and consistency
 */

import { DataNode, DataEdge } from './data-model.js';

export interface ValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

/**
 * Check if a directed graph has cycles using DFS
 */
function detectCycles(
  nodes: DataNode[],
  edges: DataEdge[]
): { hasCycle: boolean; cyclePath?: string[] } {
  // Build adjacency list
  const adjacency = new Map<string, string[]>();
  for (const node of nodes) {
    adjacency.set(node.id, []);
  }
  for (const edge of edges) {
    const adj = adjacency.get(edge.sourceId);
    if (adj) {
      adj.push(edge.targetId);
    }
  }

  // DFS for cycle detection with path tracking
  const visited = new Set<string>();
  const recursionStack = new Set<string>();
  const parent = new Map<string, string>();

  function dfs(nodeId: string): string | null {
    visited.add(nodeId);
    recursionStack.add(nodeId);

    const neighbors = adjacency.get(nodeId) || [];
    for (const neighbor of neighbors) {
      if (!visited.has(neighbor)) {
        parent.set(neighbor, nodeId);
        const cycleStart = dfs(neighbor);
        if (cycleStart !== null) {
          return cycleStart;
        }
      } else if (recursionStack.has(neighbor)) {
        // Found a cycle - reconstruct the path
        const path: string[] = [neighbor];
        let current = nodeId;
        while (current !== neighbor) {
          path.unshift(current);
          current = parent.get(current) || '';
          if (!current) break;
        }
        path.unshift(neighbor);
        return neighbor;
      }
    }

    recursionStack.delete(nodeId);
    return null;
  }

  for (const node of nodes) {
    if (!visited.has(node.id)) {
      const cycleStart = dfs(node.id);
      if (cycleStart !== null) {
        return { hasCycle: true, cyclePath: [cycleStart] };
      }
    }
  }

  return { hasCycle: false };
}

/**
 * Check for self-loops in edges
 */
function detectSelfLoops(edges: DataEdge[]): string[] {
  const selfLoops: string[] = [];
  for (const edge of edges) {
    if (edge.sourceId === edge.targetId) {
      selfLoops.push(edge.id);
    }
  }
  return selfLoops;
}

/**
 * Validate node IDs are unique
 */
export function validateNodeIdUniqueness(nodes: DataNode[]): string[] {
  const errors: string[] = [];
  const seenIds = new Set<string>();

  for (const node of nodes) {
    if (!node.id) {
      errors.push('Node is missing required field: id');
      continue;
    }

    if (seenIds.has(node.id)) {
      errors.push(`Duplicate node ID: ${node.id}`);
    }
    seenIds.add(node.id);
  }

  return errors;
}

/**
 * Validate node has required fields
 */
export function validateNodeFields(nodes: DataNode[]): string[] {
  const errors: string[] = [];

  const validTypes = [
    'database',
    'file_share',
    'api_endpoint',
    'mail_server',
    'export_point',
    'application',
    'user',
    'external'
  ];

  for (const node of nodes) {
    if (!node.name) {
      errors.push(`Node ${node.id || 'unknown'} is missing required field: name`);
    }

    if (!node.type) {
      errors.push(`Node ${node.id || 'unknown'} is missing required field: type`);
    } else if (!validTypes.includes(node.type)) {
      errors.push(`Node ${node.id} has invalid type: ${node.type}`);
    }

    if (node.type !== 'external' && typeof node.containsPHI !== 'boolean') {
      errors.push(`Node ${node.id} is missing required field: containsPHI`);
    }
  }

  return errors;
}

/**
 * Validate edge references point to existing nodes
 */
export function validateEdgeReferences(
  edges: DataEdge[],
  nodeIds: Set<string>
): string[] {
  const errors: string[] = [];

  for (const edge of edges) {
    if (!edge.id) {
      errors.push('Edge is missing required field: id');
      continue;
    }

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

  return errors;
}

/**
 * Validate edge IDs are unique
 */
export function validateEdgeIdUniqueness(edges: DataEdge[]): string[] {
  const errors: string[] = [];
  const seenIds = new Set<string>();

  for (const edge of edges) {
    if (!edge.id) {
      errors.push('Edge is missing required field: id');
      continue;
    }

    if (seenIds.has(edge.id)) {
      errors.push(`Duplicate edge ID: ${edge.id}`);
    }
    seenIds.add(edge.id);
  }

  return errors;
}

/**
 * Check for circular references in the graph
 */
export function validateNoCycles(
  nodes: DataNode[],
  edges: DataEdge[]
): { errors: string[]; warnings: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];

  // Check for self-loops first
  const selfLoops = detectSelfLoops(edges);
  for (const edgeId of selfLoops) {
    errors.push(`Edge ${edgeId} creates a self-loop (source equals target)`);
  }

  // Check for cycles using DFS
  const cycleResult = detectCycles(nodes, edges);
  if (cycleResult.hasCycle && cycleResult.cyclePath) {
    errors.push(`Circular reference detected: ${cycleResult.cyclePath.join(' -> ')}`);
  }

  return { errors, warnings };
}

/**
 * Check for orphan nodes (nodes with no connections)
 */
export function validateNoOrphanNodes(
  nodes: DataNode[],
  edges: DataEdge[]
): string[] {
  const warnings: string[] = [];

  const connectedNodes = new Set<string>();
  for (const edge of edges) {
    connectedNodes.add(edge.sourceId);
    connectedNodes.add(edge.targetId);
  }

  for (const node of nodes) {
    if (!connectedNodes.has(node.id)) {
      warnings.push(`Node ${node.id} is isolated (no connections)`);
    }
  }

  return warnings;
}

/**
 * Check for PHI nodes without deidentification
 */
export function validatePHIDeidentification(nodes: DataNode[]): string[] {
  const warnings: string[] = [];

  for (const node of nodes) {
    if (node.containsPHI && (!node.deidentificationRules || node.deidentificationRules.length === 0)) {
      warnings.push(`Node ${node.id} contains PHI but has no deidentification rules configured`);
    }
  }

  return warnings;
}

/**
 * Validate external nodes are properly configured
 */
export function validateExternalNodes(nodes: DataNode[]): string[] {
  const warnings: string[] = [];

  for (const node of nodes) {
    if (node.type === 'external' || node.isExternal) {
      if (!node.deidentificationRules || node.deidentificationRules.length === 0) {
        warnings.push(`External node ${node.id} should have deidentification rules for PHI protection`);
      }
    }
  }

  return warnings;
}

/**
 * Full configuration validation
 */
export function validateConfig(
  nodes: DataNode[],
  edges: DataEdge[]
): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  // Build node ID set
  const nodeIds = new Set(nodes.map(n => n.id));

  // Run all validations
  errors.push(...validateNodeIdUniqueness(nodes));
  errors.push(...validateNodeFields(nodes));
  errors.push(...validateEdgeIdUniqueness(edges));
  errors.push(...validateEdgeReferences(edges, nodeIds));

  const cycleResult = validateNoCycles(nodes, edges);
  errors.push(...cycleResult.errors);
  warnings.push(...cycleResult.warnings);

  warnings.push(...validateNoOrphanNodes(nodes, edges));
  warnings.push(...validatePHIDeidentification(nodes));
  warnings.push(...validateExternalNodes(nodes));

  return {
    valid: errors.length === 0,
    errors,
    warnings
  };
}

/**
 * Print validation results to console
 */
export function printValidationResults(result: ValidationResult): void {
  console.log('\n=== Configuration Validation Results ===\n');

  if (result.valid && result.warnings.length === 0) {
    console.log('✓ Configuration is valid with no errors or warnings.\n');
    return;
  }

  if (result.errors.length > 0) {
    console.log('✗ ERRORS found:');
    for (const error of result.errors) {
      console.log(`  - ${error}`);
    }
    console.log();
  }

  if (result.warnings.length > 0) {
    console.log('⚠ WARNINGS:');
    for (const warning of result.warnings) {
      console.log(`  - ${warning}`);
    }
    console.log();
  }

  if (result.valid) {
    console.log('Configuration is valid despite warnings.\n');
  } else {
    console.log('Configuration has errors and needs to be fixed.\n');
  }
}