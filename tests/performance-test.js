/**
 * Performance test script for large-scale topology analysis
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import yaml from 'yaml';
import { buildGraph, findAllPaths, sortPathsByRisk, filterPathsByRiskThreshold, getPathStatistics } from '../dist/graph-engine.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

function loadConfig(filePath) {
  const fileContent = readFileSync(filePath, 'utf-8');
  return yaml.parse(fileContent);
}

function runPerformanceTest(configPath, label) {
  console.log(`\n=== ${label} ===`);
  console.log(`Config: ${configPath}`);

  const startMem = process.memoryUsage();
  const startTime = performance.now();

  // Load configuration
  const configData = loadConfig(configPath);
  const nodeCount = configData.nodes?.length || 0;
  const edgeCount = configData.edges?.length || 0;
  console.log(`Nodes: ${nodeCount}, Edges: ${edgeCount}`);

  // Build graph
  const graphBuildStart = performance.now();
  const graph = buildGraph(configData.nodes || [], configData.edges || []);
  const graphBuildTime = performance.now() - graphBuildStart;
  console.log(`Graph build time: ${graphBuildTime.toFixed(2)}ms`);

  // Find all paths
  const pathFindStart = performance.now();
  const paths = findAllPaths(graph, {
    maxDepth: 10,
    riskThreshold: 0.5,
    sourceNodeTypes: ['database'],
    externalNodeTypes: ['export_point', 'mail_server']
  });
  const pathFindTime = performance.now() - pathFindStart;
  console.log(`Path finding time: ${pathFindTime.toFixed(2)}ms`);

  // Sort and filter
  const sortStart = performance.now();
  const sortedPaths = sortPathsByRisk(paths);
  const highRiskPaths = filterPathsByRiskThreshold(sortedPaths, 0.5);
  const sortTime = performance.now() - sortStart;
  console.log(`Sort/filter time: ${sortTime.toFixed(2)}ms`);

  // Statistics
  const stats = getPathStatistics(paths);
  console.log(`Total paths: ${stats.total}`);
  console.log(`Critical: ${stats.critical}, High: ${stats.high}, Medium: ${stats.medium}, Low: ${stats.low}`);
  console.log(`Paths with unmasked PHI: ${stats.withoutDeidentification}`);
  console.log(`High risk paths (>=0.5): ${highRiskPaths.length}`);

  const totalTime = performance.now() - startTime;
  const endMem = process.memoryUsage();

  console.log(`\nTotal execution time: ${totalTime.toFixed(2)}ms`);
  console.log(`Memory used: ${((endMem.heapUsed - startMem.heapUsed) / 1024 / 1024).toFixed(2)}MB`);

  return {
    label,
    nodeCount,
    edgeCount,
    pathCount: stats.total,
    highRiskCount: highRiskPaths.length,
    graphBuildTime,
    pathFindTime,
    sortTime,
    totalTime,
    memoryUsedMB: (endMem.heapUsed - startMem.heapUsed) / 1024 / 1024
  };
}

// Run tests
const baseDir = join(__dirname, '..');
const smallConfig = join(baseDir, 'config', 'hospital-demo.yaml');
const largeConfig = join(__dirname, 'large-topology.yaml');

console.log('PHI Leak Path Analyzer - Performance Test Suite');
console.log('==============================================');

const smallResult = runPerformanceTest(smallConfig, 'Small Topology (hospital-demo)');
const largeResult = runPerformanceTest(largeConfig, 'Large Topology (100+ nodes)');

// Compare
console.log('\n=== Performance Comparison ===');
console.log(`Small vs Large speed ratio: ${(largeResult.totalTime / smallResult.totalTime).toFixed(2)}x`);
console.log(`Small: ${smallResult.totalTime.toFixed(2)}ms for ${smallResult.pathCount} paths`);
console.log(`Large: ${largeResult.totalTime.toFixed(2)}ms for ${largeResult.pathCount} paths`);

// Save results
const results = {
  timestamp: new Date().toISOString(),
  smallTopology: smallResult,
  largeTopology: largeResult
};

import { writeFileSync } from 'node:fs';
writeFileSync(join(__dirname, 'performance.log'), JSON.stringify(results, null, 2), 'utf-8');
console.log('\nPerformance results saved to tests/performance.log');