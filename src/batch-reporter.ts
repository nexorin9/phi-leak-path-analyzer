/**
 * PHI Leak Path Analyzer - Batch Reporter
 * Generates aggregate reports across multiple configuration files
 */

import chalk from 'chalk';
import { readdirSync, statSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import yaml from 'yaml';
import type { AnalyzerConfig, RiskLevel } from './data-model.js';
import { buildGraph, findAllPaths, sortPathsByRisk, filterPathsByRiskThreshold } from './graph-engine.js';

export interface BatchAnalysisResult {
  configPath: string;
  success: boolean;
  nodeCount: number;
  edgeCount: number;
  pathCount: number;
  highRiskPaths: number;
  criticalRiskPaths: number;
  error?: string;
}

export interface BatchReport {
  timestamp: string;
  totalConfigs: number;
  successfulConfigs: number;
  failedConfigs: number;
  totalNodes: number;
  totalEdges: number;
  totalPaths: number;
  totalHighRiskPaths: number;
  totalCriticalRiskPaths: number;
  results: BatchAnalysisResult[];
  topRisks: TopRiskItem[];
}

export interface TopRiskItem {
  configPath: string;
  pathId: string;
  riskScore: number;
  riskLevel: RiskLevel;
  pathPreview: string;
}

/**
 * Find all YAML config files in a directory
 */
export function findConfigFiles(dirPath: string): string[] {
  const configs: string[] = [];

  try {
    const entries = readdirSync(dirPath);

    for (const entry of entries) {
      const fullPath = join(dirPath, entry);
      const stat = statSync(fullPath);

      if (stat.isFile()) {
        if (entry.endsWith('.yaml') || entry.endsWith('.yml')) {
          configs.push(fullPath);
        }
      } else if (stat.isDirectory()) {
        // Recursively search subdirectories
        const subConfigs = findConfigFiles(fullPath);
        configs.push(...subConfigs);
      }
    }
  } catch (err) {
    throw new Error(`Failed to read directory ${dirPath}: ${err}`);
  }

  return configs;
}

/**
 * Synchronous version of analyzeConfig
 */
export function analyzeConfigSync(
  configPath: string,
  analyzerConfig: AnalyzerConfig
): BatchAnalysisResult {
  try {
    // Use readFileSync directly (ESM compatible)
    const fileContent = readFileSync(configPath, 'utf-8');
    const configData = yaml.parse(fileContent);

    // Build graph
    const graph = buildGraph(configData.nodes || [], configData.edges || []);

    // Find paths
    const paths = findAllPaths(graph, analyzerConfig);
    const sortedPaths = sortPathsByRisk(paths);
    const highRiskPaths = filterPathsByRiskThreshold(sortedPaths, analyzerConfig.riskThreshold);

    return {
      configPath,
      success: true,
      nodeCount: graph.nodes.size,
      edgeCount: graph.edges.size,
      pathCount: paths.length,
      highRiskPaths: highRiskPaths.filter(p => p.riskLevel === 'high').length,
      criticalRiskPaths: highRiskPaths.filter(p => p.riskLevel === 'critical').length
    };
  } catch (err) {
    return {
      configPath,
      success: false,
      nodeCount: 0,
      edgeCount: 0,
      pathCount: 0,
      highRiskPaths: 0,
      criticalRiskPaths: 0,
      error: String(err)
    };
  }
}

/**
 * Run batch analysis on multiple config files
 */
export function runBatchAnalysis(
  dirPath: string,
  options: {
    riskThreshold?: number;
    maxDepth?: number;
    recursive?: boolean;
  } = {}
): BatchReport {
  const riskThreshold = options.riskThreshold ?? 0.5;
  const maxDepth = options.maxDepth ?? 10;

  const analyzerConfig: AnalyzerConfig = {
    maxDepth,
    riskThreshold,
    sourceNodeTypes: ['database'],
    externalNodeTypes: ['external', 'export_point']
  };

  // Find all config files
  const configFiles = findConfigFiles(dirPath);

  if (configFiles.length === 0) {
    return {
      timestamp: new Date().toISOString(),
      totalConfigs: 0,
      successfulConfigs: 0,
      failedConfigs: 0,
      totalNodes: 0,
      totalEdges: 0,
      totalPaths: 0,
      totalHighRiskPaths: 0,
      totalCriticalRiskPaths: 0,
      results: [],
      topRisks: []
    };
  }

  // Analyze each config
  const results: BatchAnalysisResult[] = [];
  let totalNodes = 0;
  let totalEdges = 0;
  let totalPaths = 0;
  let totalHighRiskPaths = 0;
  let totalCriticalRiskPaths = 0;

  for (const configPath of configFiles) {
    const result = analyzeConfigSync(configPath, analyzerConfig);
    results.push(result);

    if (result.success) {
      totalNodes += result.nodeCount;
      totalEdges += result.edgeCount;
      totalPaths += result.pathCount;
      totalHighRiskPaths += result.highRiskPaths;
      totalCriticalRiskPaths += result.criticalRiskPaths;
    }
  }

  // Collect top risks across all configs
  const topRisks = collectTopRisks(configFiles, analyzerConfig, 10);

  return {
    timestamp: new Date().toISOString(),
    totalConfigs: configFiles.length,
    successfulConfigs: results.filter(r => r.success).length,
    failedConfigs: results.filter(r => !r.success).length,
    totalNodes,
    totalEdges,
    totalPaths,
    totalHighRiskPaths,
    totalCriticalRiskPaths,
    results,
    topRisks
  };
}

/**
 * Collect top risks across multiple config files
 */
function collectTopRisks(
  configFiles: string[],
  analyzerConfig: AnalyzerConfig,
  topK: number
): TopRiskItem[] {
  const allRisks: TopRiskItem[] = [];

  for (const configPath of configFiles) {
    try {
      const fileContent = readFileSync(configPath, 'utf-8');
      const configData = yaml.parse(fileContent);

      const graph = buildGraph(configData.nodes || [], configData.edges || []);
      const paths = findAllPaths(graph, analyzerConfig);
      const sortedPaths = sortPathsByRisk(paths);
      const highRiskPaths = filterPathsByRiskThreshold(sortedPaths, analyzerConfig.riskThreshold);

      // Take top 3 from each config
      for (const path of highRiskPaths.slice(0, 3)) {
        const pathPreview = path.nodes.map(n => n.node.name).join(' → ');
        allRisks.push({
          configPath,
          pathId: path.id,
          riskScore: path.riskScore,
          riskLevel: path.riskLevel,
          pathPreview
        });
      }
    } catch {
      // Skip configs that fail
    }
  }

  // Sort by risk score and take top K
  allRisks.sort((a, b) => b.riskScore - a.riskScore);
  return allRisks.slice(0, topK);
}

/**
 * Generate CLI report for batch analysis
 */
export function generateBatchCLIReport(report: BatchReport): string {
  const lines: string[] = [];

  // Header
  lines.push('');
  lines.push(chalk.bold.cyan('╔══════════════════════════════════════════════════════════════════════════╗'));
  lines.push(chalk.bold.cyan('║              PHI 泄露路径批量分析报告 - Batch Analysis Report            ║'));
  lines.push(chalk.bold.cyan('╚══════════════════════════════════════════════════════════════════════════╝'));
  lines.push('');

  // Summary
  lines.push(chalk.bold.white('【批量分析摘要】'));
  lines.push(`  配置文件总数:     ${chalk.bold(report.totalConfigs.toString())}`);
  lines.push(`  成功分析:         ${chalk.green.bold(report.successfulConfigs.toString())}`);
  lines.push(`  失败分析:         ${report.failedConfigs > 0 ? chalk.red.bold(report.failedConfigs.toString()) : chalk.green('0')}`);
  lines.push('');

  // Totals
  lines.push(chalk.bold.white('【汇总统计】'));
  lines.push(`  总节点数:         ${chalk.bold(report.totalNodes.toString())}`);
  lines.push(`  总边数:           ${chalk.bold(report.totalEdges.toString())}`);
  lines.push(`  总路径数:         ${chalk.bold(report.totalPaths.toString())}`);
  lines.push(`  高风险路径总数:   ${report.totalHighRiskPaths > 0 ? chalk.red.bold(report.totalHighRiskPaths.toString()) : chalk.green('0')}`);
  lines.push(`  严重风险路径总数: ${report.totalCriticalRiskPaths > 0 ? chalk.red.bold(report.totalCriticalRiskPaths.toString()) : chalk.green('0')}`);
  lines.push('');

  // Per-config results
  lines.push(chalk.bold.white('【各配置文件分析结果】'));
  lines.push(chalk.gray('─'.repeat(90)));
  lines.push(chalk.bold.white('  配置文件                              节点  边    路径  高风险  严重  状态'));
  lines.push(chalk.gray('─').repeat(90));

  for (const result of report.results) {
    const fileName = result.configPath.split(/[/\\]/).pop() || result.configPath;
    const displayName = fileName.padEnd(38);
    const nodeCount = result.nodeCount.toString().padStart(5);
    const edgeCount = result.edgeCount.toString().padStart(5);
    const pathCount = result.pathCount.toString().padStart(6);
    const highRisk = result.highRiskPaths.toString().padStart(7);
    const critical = result.criticalRiskPaths.toString().padStart(7);
    const status = result.success
      ? chalk.green('✓ 成功')
      : chalk.red('✗ 失败');

    lines.push(`  ${displayName} ${nodeCount} ${edgeCount} ${pathCount} ${highRisk} ${critical} ${status}`);

    if (!result.success && result.error) {
      lines.push(`    ${chalk.red('错误:')} ${result.error.substring(0, 60)}`);
    }
  }

  lines.push(chalk.gray('─').repeat(90));
  lines.push('');

  // Top risks across all configs
  if (report.topRisks.length > 0) {
    lines.push(chalk.bold.red('【跨配置高风险路径 TOP ' + report.topRisks.length + '】'));
    lines.push('');

    for (let i = 0; i < report.topRisks.length; i++) {
      const risk = report.topRisks[i];
      const configName = risk.configPath.split(/[/\\]/).pop() || risk.configPath;

      const riskBadge = risk.riskLevel === 'critical' ? chalk.bgRedBright.bold(' CRITICAL ')
        : risk.riskLevel === 'high' ? chalk.bgYellow.bold(' HIGH ')
        : chalk.bgGreen(' LOW ');

      lines.push(`  ${chalk.bold(i + 1 + '.')} ${riskBadge} ${chalk.cyan(`[${configName}]`)} ${risk.pathPreview.substring(0, 50)}`);
      lines.push(`     ${chalk.gray('Score:')} ${risk.riskScore.toFixed(4)} ${chalk.gray('ID:')} ${risk.pathId}`);
      lines.push('');
    }
  }

  // Footer
  lines.push(chalk.gray('─'.repeat(90)));
  lines.push(chalk.gray(`  生成时间: ${report.timestamp}`));

  return lines.join('\n');
}

/**
 * Save batch report to JSON file
 */
export function saveBatchReport(report: BatchReport, outputPath: string): void {
  writeFileSync(outputPath, JSON.stringify(report, null, 2), 'utf-8');
}