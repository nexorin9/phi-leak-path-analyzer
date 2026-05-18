/**
 * PHI Leak Path Analyzer - Risk Evaluator
 * Comprehensive risk assessment for nodes and paths
 */

import type {
  DataNode,
  DataEdge,
  PHIGraph,
  PropagationPath,
  RiskLevel,
  AnalyzerConfig
} from './data-model.js';
import {
  calculatePathRiskScore as calcPathRisk,
  getRiskLevel as getLevel,
  sortPathsByRisk,
  filterPathsByRiskThreshold
} from './path-enumerator.js';

export { RiskLevel };

/**
 * Risk evaluation result for a single node
 */
export interface NodeRiskResult {
  nodeId: string;
  nodeName: string;
  baseScore: number;
  deidentificationScore: number;
  accessControlScore: number;
  phiContentScore: number;
  externalScore: number;
  totalScore: number;
  riskLevel: RiskLevel;
  issues: string[];
  recommendations: string[];
}

/**
 * Risk evaluation result for a path
 */
export interface PathRiskResult {
  pathId: string;
  baseScore: number;
  deidentificationPenalty: number;
  lengthBonus: number;
  totalScore: number;
  riskLevel: RiskLevel;
  weakPoints: WeakPoint[];
  recommendations: string[];
}

/**
 * A weak point in a path (node lacking protection)
 */
export interface WeakPoint {
  nodeId: string;
  nodeName: string;
  issue: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  recommendation: string;
}

/**
 * Overall risk assessment result
 */
export interface RiskAssessmentResult {
  timestamp: string;
  totalNodes: number;
  totalPaths: number;
  nodeResults: NodeRiskResult[];
  pathResults: PathRiskResult[];
  highRiskNodes: NodeRiskResult[];
  highRiskPaths: PathRiskResult[];
  criticalRiskPaths: PathRiskResult[];
  statistics: RiskStatistics;
}

/**
 * Risk statistics summary
 */
export interface RiskStatistics {
  totalNodes: number;
  totalPaths: number;
  highRiskNodes: number;
  criticalRiskNodes: number;
  highRiskPaths: number;
  criticalRiskPaths: number;
  pathsWithoutDeidentification: number;
  averageNodeRisk: number;
  averagePathRisk: number;
}

/**
 * Configuration for risk evaluation
 */
export interface RiskEvaluatorConfig {
  deidentificationWeight: number;
  accessControlWeight: number;
  phiContentWeight: number;
  externalWeight: number;
  lengthWeight: number;
  criticalThreshold: number;
  highThreshold: number;
  mediumThreshold: number;
}

export const DEFAULT_RISK_EVALUATOR_CONFIG: RiskEvaluatorConfig = {
  deidentificationWeight: 0.3,
  accessControlWeight: 0.2,
  phiContentWeight: 0.2,
  externalWeight: 0.2,
  lengthWeight: 0.1,
  criticalThreshold: 0.8,
  highThreshold: 0.6,
  mediumThreshold: 0.4
};

/**
 * Evaluate risk for a single node
 */
export function evaluateNodeRisk(
  node: DataNode,
  config: RiskEvaluatorConfig = DEFAULT_RISK_EVALUATOR_CONFIG
): NodeRiskResult {
  const issues: string[] = [];
  const recommendations: string[] = [];

  // Base score
  let baseScore = 0.5;

  // Deidentification score (0-1, higher = more risk because no deidentification)
  let deidentificationScore = 0;
  if (!node.deidentificationRules || node.deidentificationRules.length === 0) {
    deidentificationScore = 1.0;
    issues.push('节点未配置脱敏规则 (No deidentification rules configured)');
    recommendations.push('建议为该节点配置数据脱敏规则，例如：掩码、泛化、噪声注入');
  } else {
    deidentificationScore = 0.3; // Has some rules
  }

  // Access control score (0-1, higher = more risk because no access control)
  let accessControlScore = 0;
  if (!node.accessControl || node.accessControl.length === 0) {
    accessControlScore = 1.0;
    issues.push('节点未配置访问控制 (No access control configured)');
    recommendations.push('建议为该节点配置基于角色的访问控制 (RBAC)');
  } else {
    accessControlScore = 0.2;
  }

  // PHI content score (0-1, higher = more risk)
  let phiContentScore = 0;
  if (node.containsPHI) {
    phiContentScore = 0.8;
    issues.push('节点包含 PHI 数据 (Node contains PHI data)');
    recommendations.push('确保该节点的 PHI 数据有适当的保护措施');
  } else {
    phiContentScore = 0.1;
  }

  // External score (0-1, higher = more risk)
  let externalScore = 0;
  if (node.isExternal) {
    externalScore = 1.0;
    issues.push('节点位于外部网络 (Node is externally accessible)');
    recommendations.push('外部节点需要特别关注数据传输安全');
  } else {
    externalScore = 0.2;
  }

  // Calculate total score
  const totalScore = Math.min(
    baseScore +
    deidentificationScore * config.deidentificationWeight +
    accessControlScore * config.accessControlWeight +
    phiContentScore * config.phiContentWeight +
    externalScore * config.externalWeight,
    1.0
  );

  const riskLevel = getRiskLevelFromScore(totalScore);

  return {
    nodeId: node.id,
    nodeName: node.name,
    baseScore,
    deidentificationScore,
    accessControlScore,
    phiContentScore,
    externalScore,
    totalScore,
    riskLevel,
    issues,
    recommendations
  };
}

/**
 * Evaluate risk for a path
 */
export function evaluatePathRisk(
  path: PropagationPath,
  config: RiskEvaluatorConfig = DEFAULT_RISK_EVALUATOR_CONFIG
): PathRiskResult {
  const weakPoints: WeakPoint[] = [];

  // Calculate base score
  const baseScore = calcPathRisk(path.nodes);

  // Calculate deidentification penalty
  let deidentificationPenalty = 0;
  for (const pathNode of path.nodes) {
    if (!pathNode.node.deidentificationRules || pathNode.node.deidentificationRules.length === 0) {
      deidentificationPenalty += 0.15;
      weakPoints.push({
        nodeId: pathNode.node.id,
        nodeName: pathNode.node.name,
        issue: `节点未配置脱敏规则 (Node has no deidentification rules)`,
        severity: 'high',
        recommendation: `为节点 ${pathNode.node.name} 配置脱敏规则`
      });
    }
  }

  // Length bonus
  const lengthBonus = Math.min(path.length * 0.02, 0.2);

  const totalScore = Math.min(baseScore + deidentificationPenalty + lengthBonus, 1.0);
  const riskLevel = getRiskLevelFromScore(totalScore);

  // Generate recommendations
  const recommendations: string[] = [];
  if (path.hasUnmaskedPHI) {
    recommendations.push('路径中存在未脱敏的 PHI 数据节点，建议优先处理');
  }
  if (path.length > 5) {
    recommendations.push(`路径较长 (${path.length} 步)，建议审查中间节点的数据保护措施`);
  }

  return {
    pathId: path.id,
    baseScore,
    deidentificationPenalty,
    lengthBonus,
    totalScore,
    riskLevel,
    weakPoints,
    recommendations
  };
}

/**
 * Evaluate risk for entire graph
 */
export function evaluateGraphRisk(
  graph: PHIGraph,
  paths: PropagationPath[],
  nodeConfig: RiskEvaluatorConfig = DEFAULT_RISK_EVALUATOR_CONFIG,
  pathConfig: RiskEvaluatorConfig = DEFAULT_RISK_EVALUATOR_CONFIG,
  threshold: number = 0.5
): RiskAssessmentResult {
  const timestamp = new Date().toISOString();

  // Evaluate all nodes
  const nodeResults: NodeRiskResult[] = [];
  for (const node of graph.nodes.values()) {
    nodeResults.push(evaluateNodeRisk(node, nodeConfig));
  }

  // Evaluate all paths
  const pathResults: PathRiskResult[] = [];
  for (const path of paths) {
    pathResults.push(evaluatePathRisk(path, pathConfig));
  }

  // Filter high risk nodes
  const highRiskNodes = nodeResults.filter(n => n.riskLevel === 'high' || n.riskLevel === 'critical');

  // Filter high risk paths
  const highRiskPaths = pathResults.filter(p => p.riskLevel === 'high' || p.riskLevel === 'critical');

  // Filter critical risk paths
  const criticalRiskPaths = pathResults.filter(p => p.riskLevel === 'critical');

  // Calculate statistics
  const statistics: RiskStatistics = {
    totalNodes: graph.nodes.size,
    totalPaths: paths.length,
    highRiskNodes: nodeResults.filter(n => n.riskLevel === 'high').length,
    criticalRiskNodes: nodeResults.filter(n => n.riskLevel === 'critical').length,
    highRiskPaths: highRiskPaths.length,
    criticalRiskPaths: criticalRiskPaths.length,
    pathsWithoutDeidentification: paths.filter(p => p.hasUnmaskedPHI).length,
    averageNodeRisk: nodeResults.length > 0
      ? nodeResults.reduce((sum, n) => sum + n.totalScore, 0) / nodeResults.length
      : 0,
    averagePathRisk: pathResults.length > 0
      ? pathResults.reduce((sum, p) => sum + p.totalScore, 0) / pathResults.length
      : 0
  };

  return {
    timestamp,
    totalNodes: graph.nodes.size,
    totalPaths: paths.length,
    nodeResults,
    pathResults,
    highRiskNodes,
    highRiskPaths,
    criticalRiskPaths,
    statistics
  };
}

/**
 * Get risk level from numeric score
 */
export function getRiskLevelFromScore(score: number): RiskLevel {
  if (score >= 0.8) return 'critical';
  if (score >= 0.6) return 'high';
  if (score >= 0.4) return 'medium';
  return 'low';
}

/**
 * Filter paths by risk level
 */
export function filterByRiskLevel(
  paths: PathRiskResult[],
  level: RiskLevel
): PathRiskResult[] {
  return paths.filter(p => p.riskLevel === level);
}

/**
 * Filter nodes by risk level
 */
export function filterNodesByRiskLevel(
  nodes: NodeRiskResult[],
  level: RiskLevel
): NodeRiskResult[] {
  return nodes.filter(n => n.riskLevel === level);
}

/**
 * Get top risky paths
 */
export function getTopRiskyPaths(
  paths: PathRiskResult[],
  count: number = 10
): PathRiskResult[] {
  return [...paths]
    .sort((a, b) => b.totalScore - a.totalScore)
    .slice(0, count);
}

/**
 * Get top risky nodes
 */
export function getTopRiskyNodes(
  nodes: NodeRiskResult[],
  count: number = 10
): NodeRiskResult[] {
  return [...nodes]
    .sort((a, b) => b.totalScore - a.totalScore)
    .slice(0, count);
}

/**
 * Generate risk summary text
 */
export function generateRiskSummary(result: RiskAssessmentResult): string {
  const lines: string[] = [];

  lines.push('=== PHI 泄露路径风险评估报告 ===');
  lines.push(`评估时间: ${result.timestamp}`);
  lines.push('');
  lines.push('【统计摘要】');
  lines.push(`  节点总数: ${result.statistics.totalNodes}`);
  lines.push(`  路径总数: ${result.statistics.totalPaths}`);
  lines.push(`  高风险节点: ${result.statistics.highRiskNodes}`);
  lines.push(`  关键风险节点: ${result.statistics.criticalRiskNodes}`);
  lines.push(`  高风险路径: ${result.statistics.highRiskPaths}`);
  lines.push(`  关键风险路径: ${result.statistics.criticalRiskPaths}`);
  lines.push(`  未脱敏路径: ${result.statistics.pathsWithoutDeidentification}`);
  lines.push(`  平均节点风险: ${result.statistics.averageNodeRisk.toFixed(3)}`);
  lines.push(`  平均路径风险: ${result.statistics.averagePathRisk.toFixed(3)}`);
  lines.push('');

  if (result.criticalRiskPaths.length > 0) {
    lines.push('【关键风险路径】');
    for (const path of result.criticalRiskPaths.slice(0, 5)) {
      lines.push(`  ${path.pathId}: 风险评分 ${path.totalScore.toFixed(3)}`);
      for (const wp of path.weakPoints) {
        lines.push(`    - ${wp.nodeName}: ${wp.issue}`);
      }
    }
    lines.push('');
  }

  if (result.highRiskNodes.length > 0) {
    lines.push('【高风险节点】');
    for (const node of result.highRiskNodes.slice(0, 5)) {
      lines.push(`  ${node.nodeName}: 风险评分 ${node.totalScore.toFixed(3)}`);
      for (const issue of node.issues) {
        lines.push(`    - ${issue}`);
      }
    }
    lines.push('');
  }

  return lines.join('\n');
}