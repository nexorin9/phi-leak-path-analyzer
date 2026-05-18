/**
 * PHI Leak Path Analyzer - CLI Reporter
 * Generates colored CLI reports for high-risk PHI propagation paths
 */

import chalk from 'chalk';
import type { PHIGraph, PropagationPath, AnalyzerConfig, RiskLevel, NodeType } from './data-model.js';

/**
 * Generate a CLI report from analysis results
 */
export function generateCLIReport(
  graph: PHIGraph,
  paths: PropagationPath[],
  config: AnalyzerConfig
): string {
  const lines: string[] = [];

  // Header
  lines.push('');
  lines.push(chalk.bold.cyan('╔═══════════════════════════════════════════════════════════════════╗'));
  lines.push(chalk.bold.cyan('║          PHI 泄露路径拓扑分析报告 - PHI Leak Path Analyzer          ║'));
  lines.push(chalk.bold.cyan('╚═══════════════════════════════════════════════════════════════════╝'));
  lines.push('');

  // Summary section
  const stats = calculateStats(paths);
  lines.push(chalk.bold.white('【风险摘要】'));
  lines.push(`  总路径数:     ${chalk.bold(stats.total.toString())}`);
  lines.push(`  高风险路径:   ${chalk.red.bold(`${stats.highRisk}`)}`);
  lines.push(`  严重风险路径: ${chalk.red.bold(`${stats.criticalRisk}`)}`);
  lines.push(`  无脱敏节点:   ${chalk.yellow.bold(`${stats.unmaskedCount}`)}`);
  lines.push('');

  // Risk distribution
  lines.push(chalk.bold.white('【风险分布】'));
  const riskBar = generateRiskBar(stats);
  lines.push(riskBar);
  lines.push('');

  // High-risk paths detail
  if (paths.length > 0) {
    lines.push(chalk.bold.red('【高风险路径详情】'));
    lines.push('');

    for (let i = 0; i < Math.min(paths.length, 20); i++) {
      const path = paths[i];
      lines.push(formatPath(path, i + 1));
      lines.push('');
    }

    if (paths.length > 20) {
      lines.push(chalk.yellow(`  ... 还有 ${paths.length - 20} 条路径未显示 (使用 --top-k 限制)`));
      lines.push('');
    }
  } else {
    lines.push(chalk.green('  未发现高风险传播路径'));
    lines.push('');
  }

  // Recommendations
  lines.push(chalk.bold.white('【整改建议】'));
  const recommendations = generateRecommendations(paths);
  for (const rec of recommendations) {
    lines.push(`  ${chalk.cyan('▶')} ${rec}`);
  }
  lines.push('');

  // Footer
  lines.push(chalk.gray('─'.repeat(76)));
  lines.push(chalk.gray(`  分析配置: 最大深度=${config.maxDepth}, 风险阈值=${config.riskThreshold}`));
  lines.push(chalk.gray(`  生成时间: ${new Date().toISOString()}`));

  return lines.join('\n');
}

/**
 * Calculate statistics from paths
 */
function calculateStats(paths: PropagationPath[]): {
  total: number;
  highRisk: number;
  criticalRisk: number;
  unmaskedCount: number;
} {
  return {
    total: paths.length,
    highRisk: paths.filter(p => p.riskLevel === 'high').length,
    criticalRisk: paths.filter(p => p.riskLevel === 'critical').length,
    unmaskedCount: paths.filter(p => p.hasUnmaskedPHI).length
  };
}

/**
 * Generate ASCII risk distribution bar
 */
function generateRiskBar(stats: { total: number; highRisk: number; criticalRisk: number; unmaskedCount: number }): string {
  const barLength = 40;
  const filled = Math.min(stats.total, barLength);
  const criticalPct = stats.total > 0 ? stats.criticalRisk / stats.total : 0;
  const highPct = stats.total > 0 ? stats.highRisk / stats.total : 0;

  let bar = '  [';

  for (let i = 0; i < barLength; i++) {
    const position = i / barLength;
    if (position < criticalPct) {
      bar += chalk.bgRed(' ');
    } else if (position < criticalPct + highPct) {
      bar += chalk.bgYellow(' ');
    } else {
      bar += chalk.bgGreen(' ');
    }
  }

  bar += '] ';
  bar += `严重:${stats.criticalRisk} 高:${stats.highRisk} 低:${stats.total - stats.criticalRisk - stats.highRisk}`;

  return bar;
}

/**
 * Format a single path as a readable block
 */
function formatPath(path: PropagationPath, index: number): string {
  const lines: string[] = [];

  // Path header with risk badge
  const riskBgColor = path.riskLevel === 'critical' ? chalk.bgRedBright.bold :
                      path.riskLevel === 'high' ? chalk.bgYellow.bold :
                      path.riskLevel === 'medium' ? chalk.bgYellow :
                      chalk.bgGreen;

  const riskBadge = ` ${path.riskLevel.toUpperCase()} `.padEnd(10);
  const scoreDisplay = `分数: ${path.riskScore.toFixed(3)}`;

  lines.push(chalk.bold.white(`  ┌─ 路径 #${index} ${'─'.repeat(50)}`));
  lines.push(`  │ ${riskBgColor(riskBadge)} ${scoreDisplay} ${path.hasUnmaskedPHI ? chalk.red(' ⚠ 无脱敏') : ''}`);
  lines.push(`  │ ${chalk.gray('─'.repeat(60))}`);

  // Node chain
  lines.push(`  │ 节点链:`);
  for (const pathNode of path.nodes) {
    const nodeIcon = getNodeIcon(pathNode.node.type);
    const nodeName = pathNode.node.name.padEnd(20);
    const nodeType = `[${pathNode.node.type}]`.padEnd(12);
    const deindent = pathNode.node.deidentificationRules && pathNode.node.deidentificationRules.length > 0
      ? chalk.green('✓ 脱敏')
      : chalk.red('✗ 无脱敏');

    lines.push(`  │   ${nodeIcon} ${chalk.white(nodeName)} ${chalk.gray(nodeType)} ${deindent}`);
  }

  lines.push(`  │ ${chalk.gray('─'.repeat(60))}`);
  lines.push(`  │ 长度: ${path.length} 节点`);

  // Unmasked steps warning
  if (path.unmaskedSteps.length > 0) {
    lines.push(`  │ ${chalk.red('⚠ 无脱敏步骤:')} ${path.unmaskedSteps.join(' → ')}`);
  }

  lines.push('  └' + '─'.repeat(61));

  return lines.join('\n');
}

/**
 * Get icon for node type
 */
function getNodeIcon(nodeType: string): string {
  const icons: Record<string, string> = {
    'database': chalk.blue('◆'),
    'file_share': chalk.cyan('▣'),
    'api_endpoint': chalk.magenta('◇'),
    'mail_server': chalk.yellow('✉'),
    'export_point': chalk.red('⬛'),
    'application': chalk.green('○'),
    'user': chalk.white('◌'),
    'external': chalk.redBright('█')
  };
  return icons[nodeType] || chalk.gray('●');
}

/**
 * Generate remediation recommendations
 */
function generateRecommendations(paths: PropagationPath[]): string[] {
  const recommendations: string[] = [];

  if (paths.length === 0) {
    recommendations.push('继续保持定期扫描，监控 PHI 传播路径变化');
    return recommendations;
  }

  // Group by node type
  const unmaskedNodes = new Map<string, number>();
  for (const path of paths) {
    for (const step of path.unmaskedSteps) {
      unmaskedNodes.set(step, (unmaskedNodes.get(step) || 0) + 1);
    }
  }

  // Critical path recommendations
  const criticalPaths = paths.filter(p => p.riskLevel === 'critical');
  if (criticalPaths.length > 0) {
    recommendations.push(`立即处理 ${criticalPaths.length} 条严重风险路径 - 这些路径存在 PHI 直接暴露风险`);
  }

  // High risk without deidentification
  const highRiskUnmasked = paths.filter(p => p.riskLevel === 'high' && p.hasUnmaskedPHI);
  if (highRiskUnmasked.length > 0) {
    recommendations.push(`${highRiskUnmasked.length} 条高风险路径缺少脱敏配置 - 建议优先为数据库出口和 API 端点配置脱敏规则`);
  }

  // Long paths
  const longPaths = paths.filter(p => p.length > 5);
  if (longPaths.length > 0) {
    recommendations.push(`${longPaths.length} 条路径过长(>5节点) - 建议简化 PHI 传播链路，减少暴露面`);
  }

  // Node-specific recommendations
  if (unmaskedNodes.size > 0) {
    const topNodes = Array.from(unmaskedNodes.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3);

    const nodeNames = topNodes.map(([id]) => id).join('、');
    recommendations.push(`节点 [${nodeNames}] 出现在多条高风险路径中 - 建议优先加固这些节点的访问控制`);
  }

  // General recommendations
  recommendations.push('建议建立定期扫描机制，监控新增传播路径');
  recommendations.push('对所有外部导出点配置脱敏规则，确保 PHI 离开医院网络前已脱敏');

  return recommendations;
}

/**
 * Print a single path (compact format for terminal)
 */
export function printPathCompact(path: PropagationPath, index: number): void {
  const riskEmoji = path.riskLevel === 'critical' ? '🔴' :
                    path.riskLevel === 'high' ? '🟠' :
                    path.riskLevel === 'medium' ? '🟡' : '🟢';

  const nodeChain = path.nodes.map(p => p.node.name).join(' → ');
  const score = path.riskScore.toFixed(3);

  console.log(`${riskEmoji} [${index.toString().padStart(3)}] ${score} | ${nodeChain}`);
}

/**
 * Generate detailed path view with full node chain and ASCII visualization
 */
export function generatePathDetailView(path: PropagationPath): string {
  const lines: string[] = [];

  // Header
  const riskColor = path.riskLevel === 'critical' ? chalk.red.bold :
                    path.riskLevel === 'high' ? chalk.yellow.bold :
                    path.riskLevel === 'medium' ? chalk.yellow :
                    chalk.green;

  lines.push('');
  lines.push(chalk.bold.cyan('╔═══════════════════════════════════════════════════════════════════╗'));
  lines.push(chalk.bold.cyan('║                      路径详情 - Path Detail                      ║'));
  lines.push(chalk.bold.cyan('╚═══════════════════════════════════════════════════════════════════╝'));
  lines.push('');

  // Path summary
  lines.push(chalk.bold.white('【基本信息】'));
  lines.push(`  路径ID:     ${chalk.cyan(path.id)}`);
  lines.push(`  风险等级:   ${riskColor(path.riskLevel.toUpperCase())}`);
  lines.push(`  风险评分:   ${path.riskScore.toFixed(4)}`);
  lines.push(`  路径长度:   ${path.length} 个节点`);
  lines.push(`  脱敏状态:   ${path.hasUnmaskedPHI ? chalk.red('✗ 存在无脱敏节点') : chalk.green('✓ 所有节点已配置脱敏')}`);
  lines.push('');

  // ASCII path visualization
  lines.push(chalk.bold.white('【传播路径可视化】'));
  lines.push('');
  lines.push('  ' + chalk.gray('┌────────────────────────────────────────────────────────────────────┐'));
  lines.push('  │ ' + chalk.bold('PHI 传播路径:') + ' '.repeat(55));
  lines.push('  │ ' + chalk.gray('─'.repeat(64)));
  lines.push('  │');
  lines.push('  │ ' + chalk.blue('◆') + ' [起点] ' + chalk.bold(path.nodes[0]?.node.name || 'Unknown'));
  lines.push('  │ ' + chalk.gray('│').repeat(1));
  lines.push('  │ ' + chalk.gray('│').repeat(1));

  for (let i = 1; i < path.nodes.length - 1; i++) {
    const prevNode = path.nodes[i - 1];
    const currNode = path.nodes[i];
    const edge = currNode.incomingEdge;

    const edgeIcon = getEdgeIcon(edge?.method);
    const edgeLabel = edge ? `${edge.method}${edge.requiresAuth ? ' (认证)' : ''}` : 'unknown';
    const edgeColor = edge?.isMonitored ? chalk.green : chalk.yellow;

    lines.push('  │ ' + chalk.gray('│').repeat(1) + '  ' + edgeIcon + ' ' + edgeColor(edgeLabel));
    lines.push('  │ ' + chalk.gray('│').repeat(1));
    lines.push('  │ ' + chalk.gray('└──────────────────────────────────────') + chalk.gray('┼') + chalk.gray('───────────────────┐'));
    lines.push('  │ ' + chalk.gray('│').repeat(1) + '                          ' + chalk.gray('│').repeat(1) + '                          │');
    lines.push('  │ ' + chalk.gray('│').repeat(1) + '                          ' + chalk.gray('└───────────────────┼') + chalk.gray('───┘'));

    const nodeTypeIcon = getNodeIcon(currNode.node.type);
    const nodeColor = !currNode.node.deidentificationRules?.length ? chalk.red : chalk.white;
    lines.push('  │ ' + chalk.gray('│').repeat(1) + '                          ' + nodeTypeIcon + ' ' + nodeColor(chalk.bold(currNode.node.name)));
  }

  // End node
  if (path.nodes.length > 1) {
    const lastNode = path.nodes[path.nodes.length - 1];
    lines.push('  │ ' + chalk.gray('│').repeat(1));
    lines.push('  │ ' + chalk.gray('│').repeat(1));
    lines.push('  │ ' + chalk.red('⬛') + ' [终点] ' + chalk.red.bold(lastNode.node.name));
  }

  lines.push('  │');
  lines.push('  ' + chalk.gray('└────────────────────────────────────────────────────────────────────┘'));
  lines.push('');

  // Node chain details
  lines.push(chalk.bold.white('【节点链详情】'));
  lines.push('');
  lines.push(chalk.gray('─'.repeat(80)));
  lines.push(chalk.bold.white('  #   节点名称               类型           脱敏规则     访问控制     包含PHI  外部节点'));
  lines.push(chalk.gray('─').repeat(80));

  for (let i = 0; i < path.nodes.length; i++) {
    const pathNode = path.nodes[i];
    const node = pathNode.node;
    const seq = (i + 1).toString().padStart(2);
    const name = node.name.substring(0, 18).padEnd(18);
    const type = node.type.padEnd(12);
    const hasDeid = node.deidentificationRules && node.deidentificationRules.length > 0;
    const deidStr = hasDeid ? chalk.green('✓ 已配置') : chalk.red('✗ 未配置');
    const acStr = node.accessControl && node.accessControl.length > 0
      ? node.accessControl.slice(0, 2).join(', ') + (node.accessControl.length > 2 ? '...' : '')
      : chalk.yellow('无');
    const phiStr = node.containsPHI ? chalk.red('● 是') : chalk.green('○ 否');
    const extStr = node.isExternal ? chalk.red('● 是') : chalk.green('○ 否');

    lines.push(`  ${seq}  ${name}  ${type}  ${deidStr}  ${acStr.substring(0, 15).padEnd(15)}  ${phiStr}  ${extStr}`);
  }

  lines.push(chalk.gray('─').repeat(80));
  lines.push('');

  // Unmasked steps warning
  if (path.unmaskedSteps.length > 0) {
    lines.push(chalk.bold.red('【⚠ 无脱敏步骤警告】'));
    lines.push('');
    for (const stepId of path.unmaskedSteps) {
      const stepNode = path.nodes.find(p => p.node.id === stepId);
      if (stepNode) {
        lines.push(`  ${chalk.red('✗')} ${chalk.yellow(stepNode.node.name)} [${stepNode.node.type}] - 未配置脱敏规则`);
      }
    }
    lines.push('');
  }

  // Risk factors
  lines.push(chalk.bold.white('【风险因素分析】'));
  lines.push('');
  const riskFactors: string[] = [];

  if (path.riskLevel === 'critical' || path.riskLevel === 'high') {
    riskFactors.push(`  ${chalk.red('●')} 路径风险等级为 ${path.riskLevel}，需优先处理`);
  }
  if (path.hasUnmaskedPHI) {
    riskFactors.push(`  ${chalk.red('●')} 存在未脱敏的 PHI 数据流经节点: ${path.unmaskedSteps.join(' → ')}`);
  }
  if (path.length > 5) {
    riskFactors.push(`  ${chalk.yellow('●')} 路径较长(>5节点)，暴露面较大`);
  }
  if (path.nodes.some(n => n.node.isExternal)) {
    riskFactors.push(`  ${chalk.red('●')} 路径通向外部节点，存在数据外泄风险`);
  }
  if (path.nodes.some(n => !n.node.accessControl || n.node.accessControl.length === 0)) {
    riskFactors.push(`  ${chalk.yellow('●')} 部分节点缺少访问控制配置`);
  }

  if (riskFactors.length === 0) {
    lines.push('  无明显风险因素');
  } else {
    lines.push(...riskFactors);
  }

  lines.push('');
  lines.push(chalk.gray('─'.repeat(80)));
  lines.push(chalk.gray(`  分析时间: ${new Date().toISOString()}`));

  return lines.join('\n');
}

/**
 * Get icon for edge method
 */
function getEdgeIcon(method?: string): string {
  const icons: Record<string, string> = {
    'query': chalk.cyan('●'),
    'file_copy': chalk.blue('■'),
    'api_call': chalk.magenta('◆'),
    'email': chalk.yellow('✉'),
    'export': chalk.red('⬛'),
    'manual': chalk.white('◌'),
    'other': chalk.gray('○')
  };
  return icons[method || 'other'] || chalk.gray('○');
}

/**
 * Print statistics summary
 */
export function printStatisticsSummary(paths: PropagationPath[]): void {
  const stats = calculateStats(paths);

  console.log(chalk.bold('\n=== 路径统计 ==='));
  console.log(`总路径数: ${stats.total}`);
  console.log(chalk.red(`严重风险: ${stats.criticalRisk}`));
  console.log(chalk.yellow(`高风险: ${stats.highRisk}`));
  console.log(chalk.cyan(`无脱敏节点: ${stats.unmaskedCount}`));
}

// ============================================================
// Sorting and Filtering Functions
// ============================================================

export type SortField = 'risk' | 'score' | 'length' | 'path-count';
export type SortOrder = 'asc' | 'desc';

export interface FilterOptions {
  nodeTypes?: string[];
  edgeTypes?: string[];
  riskLevels?: RiskLevel[];
  minScore?: number;
  maxScore?: number;
  minLength?: number;
  maxLength?: number;
  hasUnmaskedPHI?: boolean;
  nodeId?: string; // Filter paths containing specific node
}

export interface SortOptions {
  field: SortField;
  order: SortOrder;
}

/**
 * Sort paths by specified field
 */
export function sortPaths(
  paths: PropagationPath[],
  options: SortOptions
): PropagationPath[] {
  const { field, order } = options;
  const multiplier = order === 'desc' ? -1 : 1;

  return [...paths].sort((a, b) => {
    let comparison = 0;

    switch (field) {
      case 'risk': {
        const riskOrder = { critical: 4, high: 3, medium: 2, low: 1 };
        comparison = riskOrder[a.riskLevel] - riskOrder[b.riskLevel];
        break;
      }
      case 'score':
        comparison = a.riskScore - b.riskScore;
        break;
      case 'length':
        comparison = a.length - b.length;
        break;
      case 'path-count':
        // For path-count, we need node occurrence count - use unmasked steps as proxy
        comparison = a.unmaskedSteps.length - b.unmaskedSteps.length;
        break;
      default:
        comparison = 0;
    }

    return comparison * multiplier;
  });
}

/**
 * Filter paths based on criteria
 */
export function filterPaths(
  paths: PropagationPath[],
  options: FilterOptions
): PropagationPath[] {
  return paths.filter(path => {
    // Filter by node types - path must contain at least one node of specified type
    if (options.nodeTypes && options.nodeTypes.length > 0) {
      const pathNodeTypes = path.nodes.map(n => n.node.type);
      if (!options.nodeTypes.some(t => pathNodeTypes.includes(t as NodeType))) {
        return false;
      }
    }

    // Filter by edge types - path must contain at least one edge of specified type
    if (options.edgeTypes && options.edgeTypes.length > 0) {
      const pathEdgeTypes = path.nodes
        .map(n => n.incomingEdge?.method)
        .filter((m): m is NonNullable<typeof m> => m !== undefined);
      if (!options.edgeTypes.some(t => pathEdgeTypes.includes(t as any))) {
        return false;
      }
    }

    // Filter by risk levels
    if (options.riskLevels && options.riskLevels.length > 0) {
      if (!options.riskLevels.includes(path.riskLevel)) {
        return false;
      }
    }

    // Filter by score range
    if (options.minScore !== undefined && path.riskScore < options.minScore) {
      return false;
    }
    if (options.maxScore !== undefined && path.riskScore > options.maxScore) {
      return false;
    }

    // Filter by path length
    if (options.minLength !== undefined && path.length < options.minLength) {
      return false;
    }
    if (options.maxLength !== undefined && path.length > options.maxLength) {
      return false;
    }

    // Filter by unmasked PHI status
    if (options.hasUnmaskedPHI !== undefined) {
      if (path.hasUnmaskedPHI !== options.hasUnmaskedPHI) {
        return false;
      }
    }

    // Filter by specific node ID
    if (options.nodeId) {
      if (!path.nodes.some(n => n.node.id === options.nodeId)) {
        return false;
      }
    }

    return true;
  });
}

/**
 * Get top-k high-risk paths
 */
export function getTopRiskPaths(
  paths: PropagationPath[],
  k: number,
  sortField: SortField = 'risk'
): PropagationPath[] {
  const sorted = sortPaths(paths, { field: sortField, order: 'desc' });
  return sorted.slice(0, k);
}

/**
 * Group paths by specified criteria
 */
export function groupPathsBy(
  paths: PropagationPath[],
  criteria: 'riskLevel' | 'nodeType' | 'edgeType' | 'lengthRange'
): Map<string, PropagationPath[]> {
  const groups = new Map<string, PropagationPath[]>();

  for (const path of paths) {
    let key: string;

    switch (criteria) {
      case 'riskLevel':
        key = path.riskLevel;
        break;
      case 'nodeType':
        // Group by the most critical node type in the path
        key = path.nodes.find(n => n.node.containsPHI)?.node.type || 'unknown';
        break;
      case 'edgeType':
        key = path.nodes
          .map(n => n.incomingEdge?.method || 'unknown')
          .filter(m => m !== 'unknown')[0] || 'unknown';
        break;
      case 'lengthRange': {
        if (path.length <= 3) key = 'short (1-3)';
        else if (path.length <= 5) key = 'medium (4-5)';
        else if (path.length <= 10) key = 'long (6-10)';
        else key = 'very long (>10)';
        break;
      }
      default:
        key = 'unknown';
    }

    if (!groups.has(key)) {
      groups.set(key, []);
    }
    groups.get(key)!.push(path);
  }

  return groups;
}

/**
 * Generate sorted and filtered report
 */
export function generateFilteredReport(
  graph: PHIGraph,
  paths: PropagationPath[],
  config: AnalyzerConfig,
  sortOptions: SortOptions,
  filterOptions: FilterOptions,
  topK?: number
): string {
  // First filter
  let filteredPaths = filterPaths(paths, filterOptions);

  // Then sort
  let resultPaths = sortPaths(filteredPaths, sortOptions);

  // Apply top-k limit if specified
  if (topK !== undefined && topK > 0) {
    resultPaths = resultPaths.slice(0, topK);
  }

  // Generate report
  return generateCLIReport(graph, resultPaths, config);
}

/**
 * Print sorting and filtering help
 */
export function printSortFilterHelp(): void {
  console.log(`
排序和筛选选项:

  排序 (--sort):
    --sort risk:desc      按风险等级排序（严重 > 高 > 中 > 低）
    --sort score:asc      按风险评分升序
    --sort length:desc    按路径长度降序（最长优先）
    --sort path-count     按无脱敏节点数排序

  筛选 (--filter):
    --filter risk-level=critical,high   仅显示严重和高风险路径
    --filter node-type=database,api     仅显示经过数据库或API的路径
    --filter edge-type=query,api_call   仅显示使用查询或API调用的路径
    --filter min-score=0.7               仅显示评分>=0.7的路径
    --filter min-length=3               仅显示长度>=3的路径
    --filter has-unmasked=true          仅显示有无脱敏节点的路径
    --filter node-id=node-123          仅显示经过指定节点的路径

  快捷选项:
    --top-k <n>           仅显示前N条高风险路径
    --group-by <field>    按字段分组显示（risk-level, node-type, edge-type, length-range）

示例:
    phi-analyzer -c config/hospital-demo.yaml --top-k 10
    phi-analyzer -c config/hospital-demo.yaml --sort risk:desc --top-k 5
    phi-analyzer -c config/hospital-demo.yaml --filter risk-level=critical
    phi-analyzer -c config/hospital-demo.yaml --filter node-type=database --sort score:desc
`);
}