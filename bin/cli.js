#!/usr/bin/env node
/**
 * PHI Leak Path Analyzer - CLI Entry Point
 */

import { parseArgs } from 'node:util';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import yaml from 'yaml';
const { parse: load } = yaml;

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Import from dist after build
import { buildGraph, findAllPaths, sortPathsByRisk, filterPathsByRiskThreshold, printGraphSummary } from '../dist/graph-engine.js';
import { generateCLIReport } from '../dist/cli-reporter.js';
import { generateHTMLReport, saveHTMLReport } from '../dist/html-reporter.js';

const DEFAULT_CONFIG = {
  maxDepth: 10,
  riskThreshold: 0.5,
  sourceNodeTypes: ['database'],
  externalNodeTypes: ['external', 'export_point']
};

async function main() {
  const args = parseArgs({
    options: {
      'config': { type: 'string', short: 'c' },
      'output': { type: 'string', short: 'o', default: 'cli' },
      'output-path': { type: 'string' },
      'risk-threshold': { type: 'string', short: 'r', default: '0.5' },
      'max-depth': { type: 'string', short: 'd', default: '10' },
      'help': { type: 'boolean', short: 'h' }
    }
  });

  if (args.values.help) {
    printHelp();
    process.exit(0);
  }

  const configPath = args.values['config'];
  if (!configPath) {
    console.error('Error: --config is required');
    printHelp();
    process.exit(1);
  }

  // Parse thresholds
  const riskThreshold = parseFloat(args.values['risk-threshold']) || 0.5;
  const maxDepth = parseInt(args.values['max-depth'], 10) || 10;

  // Load configuration
  let configData;
  try {
    const fileContent = readFileSync(configPath, 'utf-8');
    configData = load(fileContent);
  } catch (err) {
    console.error(`Error loading config file: ${err}`);
    process.exit(1);
  }

  // Build graph
  console.log('Building PHI propagation graph...');
  const graph = buildGraph(configData.nodes || [], configData.edges || []);

  // Print graph summary
  printGraphSummary(graph);

  // Find all paths
  console.log('\nEnumerating paths from PHI sources to external endpoints...');
  const analyzerConfig = {
    ...DEFAULT_CONFIG,
    riskThreshold,
    maxDepth
  };

  const paths = findAllPaths(graph, analyzerConfig);
  console.log(`Found ${paths.length} paths`);

  // Sort and filter
  const sortedPaths = sortPathsByRisk(paths);
  const highRiskPaths = filterPathsByRiskThreshold(sortedPaths, riskThreshold);

  console.log(`High risk paths (score >= ${riskThreshold}): ${highRiskPaths.length}`);

  // Generate report
  const outputFormat = args.values['output'] || 'cli';
  if (outputFormat === 'cli') {
    const report = generateCLIReport(graph, highRiskPaths, analyzerConfig);
    console.log('\n' + report);
  } else if (outputFormat === 'html') {
    const outputPath = args.values['output-path'] || 'phi-report.html';
    saveHTMLReport(graph, highRiskPaths, analyzerConfig, outputPath);
    console.log(`\nHTML report saved to: ${outputPath}`);
  } else {
    console.error(`Unsupported output format: ${outputFormat}`);
    process.exit(1);
  }
}

function printHelp() {
  console.log(`
PHI Leak Path Analyzer

Usage:
  phi-analyzer --config <path> [options]

Options:
  --config <path>         Path to configuration YAML file (required)
  --output <format>       Output format: cli (default), html
  --output-path <path>    Path for output file (for html format)
  --risk-threshold <n>    Risk threshold 0-1 (default: 0.5)
  --max-depth <n>        Maximum path depth (default: 10)
  --help                 Show this help message

Example:
  phi-analyzer --config config/hospital-demo.yaml --risk-threshold 0.7
`);
}

// Run the CLI
main().catch(err => {
  console.error('Fatal error:', err);
  process.exit(1);
});