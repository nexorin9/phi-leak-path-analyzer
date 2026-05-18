/**
 * PHI Leak Path Analyzer - Remediation Advisor
 * Generates remediation recommendations for high-risk PHI propagation paths
 */

import type { DataNode, DataEdge, PropagationPath, RiskLevel, NodeType } from './data-model.js';

export interface RemediationRecommendation {
  nodeId: string;
  nodeName: string;
  nodeType: NodeType;
  issue: string;
  severity: RiskLevel;
  priority: number; // 1 = highest priority
  recommendations: string[];
  estimatedEffort: 'low' | 'medium' | 'high';
  relatedPaths: string[];
}

export interface RemediationPlan {
  timestamp: string;
  totalNodesAssessed: number;
  totalPathsAssessed: number;
  criticalRecommendations: RemediationRecommendation[];
  highRecommendations: RemediationRecommendation[];
  mediumRecommendations: RemediationRecommendation[];
  allRecommendations: RemediationRecommendation[];
  summary: {
    immediateActions: number;
    shortTermActions: number;
    longTermActions: number;
  };
}

/**
 * Generate remediation recommendations for a single path
 */
export function generatePathRemediations(path: PropagationPath): RemediationRecommendation[] {
  const recommendations: RemediationRecommendation[] = [];

  for (const pathNode of path.nodes) {
    const node = pathNode.node;

    // Skip nodes that already have deidentification rules
    if (node.deidentificationRules && node.deidentificationRules.length > 0) {
      continue;
    }

    // Generate recommendations based on node type
    const nodeRecommendations = getNodeRemediationRecommendations(node, path.id);
    if (nodeRecommendations.length > 0) {
      recommendations.push(...nodeRecommendations);
    }
  }

  return recommendations;
}

/**
 * Get remediation recommendations for a specific node
 */
function getNodeRemediationRecommendations(node: DataNode, relatedPathId: string): RemediationRecommendation[] {
  const recommendations: RemediationRecommendation[] = [];

  switch (node.type) {
    case 'database':
      recommendations.push({
        nodeId: node.id,
        nodeName: node.name,
        nodeType: node.type,
        issue: '数据库节点缺少脱敏规则，PHI 数据直接外泄风险',
        severity: 'critical',
        priority: 1,
        recommendations: [
          '部署数据脱敏网关，在数据流出前执行掩码处理',
          '配置敏感字段（姓名、身份证号、手机号、诊断等）的自动脱敏规则',
          '对 PHI 字段实施列级加密或动态数据脱敏（DDM）',
          '启用数据库审计日志，记录所有 PHI 数据查询'
        ],
        estimatedEffort: 'medium',
        relatedPaths: [relatedPathId]
      });
      break;

    case 'file_share':
      recommendations.push({
        nodeId: node.id,
        nodeName: node.name,
        nodeType: node.type,
        issue: '文件共享节点缺少访问控制，文件可被任意复制',
        severity: 'high',
        priority: 2,
        recommendations: [
          '配置 NTFS 权限，限制特定用户/部门访问 PHI 文件目录',
          '启用文件操作审计，监控 PHI 文件的读取和复制行为',
          '对 PHI 文件实施加密存储（EFS 或 BitLocker）',
          '考虑迁移 PHI 文件到单独的受控存储区域'
        ],
        estimatedEffort: 'medium',
        relatedPaths: [relatedPathId]
      });
      break;

    case 'api_endpoint':
      recommendations.push({
        nodeId: node.id,
        nodeName: node.name,
        nodeType: node.type,
        issue: 'API 端点缺少脱敏处理，PHI 数据可通过接口直接获取',
        severity: 'critical',
        priority: 1,
        recommendations: [
          '在 API 网关层实施响应脱敏，移除或掩码返回的敏感字段',
          '配置 API 认证和授权机制（OAuth 2.0 / API Key）',
          '启用 API 调用审计，记录所有 PHI 访问请求',
          '实施 API 速率限制，防止批量数据抽取'
        ],
        estimatedEffort: 'medium',
        relatedPaths: [relatedPathId]
      });
      break;

    case 'mail_server':
      recommendations.push({
        nodeId: node.id,
        nodeName: node.name,
        nodeType: node.type,
        issue: '邮件服务器缺少内容过滤，PHI 数据可通过邮件外发',
        severity: 'high',
        priority: 2,
        recommendations: [
          '部署 DLP（数据防泄漏）系统，检测并阻止包含 PHI 的邮件外发',
          '配置邮件内容过滤规则，识别敏感字段模式（身份证号、手机号等）',
          '实施邮件审批流程，涉及 PHI 的外发邮件需经审批',
          '禁用邮件附件的自动下载和转发功能'
        ],
        estimatedEffort: 'low',
        relatedPaths: [relatedPathId]
      });
      break;

    case 'export_point':
      recommendations.push({
        nodeId: node.id,
        nodeName: node.name,
        nodeType: node.type,
        issue: '导出节点无脱敏机制，PHI 数据可直接导出到外部',
        severity: 'critical',
        priority: 1,
        recommendations: [
          '在导出前增加脱敏步骤，确保导出的 PHI 已脱敏',
          '配置导出审批流程，敏感数据导出需经安全部门审批',
          '对导出文件实施加密和数字水印，便于追溯',
          '考虑禁用 USB 接口，改为安全的文件传输方式'
        ],
        estimatedEffort: 'high',
        relatedPaths: [relatedPathId]
      });
      break;

    case 'application':
      if (!node.accessControl || node.accessControl.length === 0) {
        recommendations.push({
          nodeId: node.id,
          nodeName: node.name,
          nodeType: node.type,
          issue: '应用服务器缺少访问控制配置',
          severity: 'high',
          priority: 2,
          recommendations: [
            '实施基于角色的访问控制（RBAC），限制用户权限',
            '启用应用层审计日志，记录所有 PHI 操作',
            '对敏感操作实施多因素认证（MFA）',
            '定期审查用户权限，清理无效账号'
          ],
          estimatedEffort: 'medium',
          relatedPaths: [relatedPathId]
        });
      }
      break;

    case 'user':
      recommendations.push({
        nodeId: node.id,
        nodeName: node.name,
        nodeType: node.type,
        issue: '用户终端缺乏数据保护措施',
        severity: 'medium',
        priority: 3,
        recommendations: [
          '部署终端 DLP，阻止 PHI 数据复制到 U盘、移动磁盘',
          '实施屏幕水印，提醒用户保护屏幕内容',
          '配置端点安全策略，禁止截屏和录屏软件',
          '定期进行安全意识培训'
        ],
        estimatedEffort: 'low',
        relatedPaths: [relatedPathId]
      });
      break;

    case 'external':
      recommendations.push({
        nodeId: node.id,
        nodeName: node.name,
        nodeType: node.type,
        issue: '外部系统缺乏安全边界，PHI 数据外泄风险高',
        severity: 'critical',
        priority: 1,
        recommendations: [
          '在内外网边界部署防火墙，严格控制访问策略',
          '实施数据出口过滤，检测并阻止未脱敏的 PHI 外传',
          '对外部系统实施安全评估，确保符合安全标准',
          '使用 VPN 或专用线路替代直连'
        ],
        estimatedEffort: 'high',
        relatedPaths: [relatedPathId]
      });
      break;
  }

  // If node has PHI but no access control at all
  if (node.containsPHI && (!node.accessControl || node.accessControl.length === 0)) {
    recommendations.push({
      nodeId: node.id,
      nodeName: node.name,
      nodeType: node.type,
      issue: '节点包含 PHI 但未配置任何访问控制',
      severity: node.type === 'database' || node.type === 'api_endpoint' || node.type === 'export_point' ? 'critical' : 'high',
      priority: 1,
      recommendations: [
        '立即为该节点配置基于角色的访问控制（RBAC）',
        '限制可访问 PHI 数据的用户范围',
        '启用详细的访问审计日志'
      ],
      estimatedEffort: 'low',
      relatedPaths: [relatedPathId]
    });
  }

  return recommendations;
}

/**
 * Generate complete remediation plan for all paths
 */
export function generateRemediationPlan(paths: PropagationPath[]): RemediationPlan {
  const timestamp = new Date().toISOString();
  const allRecommendations: RemediationRecommendation[] = [];

  // Collect recommendations from all paths
  for (const path of paths) {
    const pathRecommendations = generatePathRemediations(path);
    allRecommendations.push(...pathRecommendations);
  }

  // Deduplicate by node ID (merge related paths)
  const nodeMap = new Map<string, RemediationRecommendation>();
  for (const rec of allRecommendations) {
    if (nodeMap.has(rec.nodeId)) {
      const existing = nodeMap.get(rec.nodeId)!;
      // Merge related paths
      for (const pathId of rec.relatedPaths) {
        if (!existing.relatedPaths.includes(pathId)) {
          existing.relatedPaths.push(pathId);
        }
      }
      // Upgrade severity if needed
      const severityOrder: Record<RiskLevel, number> = { low: 1, medium: 2, high: 3, critical: 4 };
      if (severityOrder[rec.severity] > severityOrder[existing.severity]) {
        existing.severity = rec.severity;
        existing.priority = Math.min(existing.priority, rec.priority);
      }
    } else {
      nodeMap.set(rec.nodeId, { ...rec });
    }
  }

  const uniqueRecommendations = Array.from(nodeMap.values());

  // Sort by priority (1 = highest)
  uniqueRecommendations.sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    if (a.severity !== b.severity) {
      const severityOrder: Record<RiskLevel, number> = { critical: 4, high: 3, medium: 2, low: 1 };
      return severityOrder[b.severity] - severityOrder[a.severity];
    }
    return a.nodeName.localeCompare(b.nodeName, 'zh-CN');
  });

  // Categorize by severity
  const criticalRecommendations = uniqueRecommendations.filter(r => r.severity === 'critical');
  const highRecommendations = uniqueRecommendations.filter(r => r.severity === 'high');
  const mediumRecommendations = uniqueRecommendations.filter(r => r.severity === 'medium');

  // Count actions by timeframe
  const immediateActions = criticalRecommendations.length;
  const shortTermActions = highRecommendations.length;
  const longTermActions = mediumRecommendations.length;

  return {
    timestamp,
    totalNodesAssessed: uniqueRecommendations.length,
    totalPathsAssessed: paths.length,
    criticalRecommendations,
    highRecommendations,
    mediumRecommendations,
    allRecommendations: uniqueRecommendations,
    summary: {
      immediateActions,
      shortTermActions,
      longTermActions
    }
  };
}

/**
 * Format remediation plan as CLI output
 */
export function formatRemediationPlanCLI(plan: RemediationPlan): string {
  const lines: string[] = [];

  lines.push('');
  lines.push('╔═══════════════════════════════════════════════════════════════════╗');
  lines.push('║              PHI 泄露风险整改建议 - Remediation Advisor           ║');
  lines.push('╚═══════════════════════════════════════════════════════════════════╝');
  lines.push('');

  // Summary
  lines.push('【整改概览】');
  lines.push(`  评估节点数: ${plan.totalNodesAssessed}`);
  lines.push(`  评估路径数: ${plan.totalPathsAssessed}`);
  lines.push('');
  lines.push('【整改优先级】');
  lines.push(`  🔴 立即处理 (Critical): ${plan.summary.immediateActions} 项`);
  lines.push(`  🟠 短期整改 (High):      ${plan.summary.shortTermActions} 项`);
  lines.push(`  🟡 长期优化 (Medium):   ${plan.summary.longTermActions} 项`);
  lines.push('');

  // Critical recommendations
  if (plan.criticalRecommendations.length > 0) {
    lines.push('【🔴 立即处理 - Critical 风险】');
    for (const rec of plan.criticalRecommendations) {
      lines.push('');
      lines.push(`  节点: ${rec.nodeName} [${rec.nodeType}]`);
      lines.push(`  问题: ${rec.issue}`);
      lines.push(`  建议措施:`);
      for (const suggestion of rec.recommendations) {
        lines.push(`    • ${suggestion}`);
      }
      lines.push(`  预估工作量: ${rec.estimatedEffort === 'low' ? '低' : rec.estimatedEffort === 'medium' ? '中' : '高'}`);
      lines.push(`  影响路径数: ${rec.relatedPaths.length}`);
    }
    lines.push('');
  }

  // High recommendations
  if (plan.highRecommendations.length > 0) {
    lines.push('【🟠 短期整改 - High 风险】');
    for (const rec of plan.highRecommendations.slice(0, 10)) {
      lines.push('');
      lines.push(`  节点: ${rec.nodeName} [${rec.nodeType}]`);
      lines.push(`  问题: ${rec.issue}`);
      lines.push(`  建议措施:`);
      for (const suggestion of rec.recommendations.slice(0, 2)) {
        lines.push(`    • ${suggestion}`);
      }
      if (rec.recommendations.length > 2) {
        lines.push(`    • ... 还有 ${rec.recommendations.length - 2} 项建议`);
      }
    }
    if (plan.highRecommendations.length > 10) {
      lines.push('');
      lines.push(`  ... 还有 ${plan.highRecommendations.length - 10} 项高风险建议未显示`);
    }
    lines.push('');
  }

  // Medium recommendations
  if (plan.mediumRecommendations.length > 0) {
    lines.push('【🟡 长期优化 - Medium 风险】');
    lines.push(`  共 ${plan.mediumRecommendations.length} 项，建议按优先级逐步实施`);
    lines.push('');
  }

  // Footer
  lines.push('─'.repeat(76));
  lines.push(`  生成时间: ${plan.timestamp}`);

  return lines.join('\n');
}

/**
 * Format remediation recommendations as HTML
 */
export function formatRemediationPlanHTML(plan: RemediationPlan): string {
  const criticalHtml = plan.criticalRecommendations.map(rec => `
    <div class="rec-card critical">
      <div class="rec-header">
        <span class="rec-badge critical">Critical</span>
        <span class="rec-node">${escapeHtml(rec.nodeName)}</span>
        <span class="rec-type">${rec.nodeType}</span>
      </div>
      <div class="rec-issue">${escapeHtml(rec.issue)}</div>
      <div class="rec-recommendations">
        <strong>整改建议:</strong>
        <ul>
          ${rec.recommendations.map(r => `<li>${escapeHtml(r)}</li>`).join('')}
        </ul>
      </div>
      <div class="rec-meta">
        <span>预估工作量: ${rec.estimatedEffort === 'low' ? '低' : rec.estimatedEffort === 'medium' ? '中' : '高'}</span>
        <span>影响路径: ${rec.relatedPaths.length} 条</span>
      </div>
    </div>
  `).join('');

  const highHtml = plan.highRecommendations.map(rec => `
    <div class="rec-card high">
      <div class="rec-header">
        <span class="rec-badge high">High</span>
        <span class="rec-node">${escapeHtml(rec.nodeName)}</span>
        <span class="rec-type">${rec.nodeType}</span>
      </div>
      <div class="rec-issue">${escapeHtml(rec.issue)}</div>
      <div class="rec-recommendations">
        <strong>整改建议:</strong>
        <ul>
          ${rec.recommendations.map(r => `<li>${escapeHtml(r)}</li>`).join('')}
        </ul>
      </div>
      <div class="rec-meta">
        <span>预估工作量: ${rec.estimatedEffort === 'low' ? '低' : rec.estimatedEffort === 'medium' ? '中' : '高'}</span>
        <span>影响路径: ${rec.relatedPaths.length} 条</span>
      </div>
    </div>
  `).join('');

  return `
    <div class="section" id="remediationSection">
      <div class="section-header">
        整改建议 (Remediation Plan)
        <div style="float:right;font-weight:normal;font-size:13px;">
          <span style="color:#e74c3c;">● Critical: ${plan.criticalRecommendations.length}</span>
          <span style="color:#f39c12;margin-left:16px;">● High: ${plan.highRecommendations.length}</span>
          <span style="color:#3498db;margin-left:16px;">● Medium: ${plan.mediumRecommendations.length}</span>
        </div>
      </div>
      <div class="section-content">
        ${plan.criticalRecommendations.length > 0 ? `
          <h3 style="color:#e74c3c;margin-bottom:16px;">🔴 立即处理 (Critical)</h3>
          <div class="rec-list">
            ${criticalHtml}
          </div>
        ` : ''}

        ${plan.highRecommendations.length > 0 ? `
          <h3 style="color:#f39c12;margin:24px 0 16px;">🟠 短期整改 (High)</h3>
          <div class="rec-list">
            ${highHtml}
          </div>
        ` : ''}

        ${plan.mediumRecommendations.length > 0 ? `
          <h3 style="color:#3498db;margin:24px 0 16px;">🟡 长期优化 (Medium)</h3>
          <p style="color:#666;">共 ${plan.mediumRecommendations.length} 项，建议按优先级逐步实施</p>
        ` : ''}

        ${plan.allRecommendations.length === 0 ? `
          <div style="text-align:center;padding:40px;color:#27ae60;">
            <div style="font-size:48px;">✓</div>
            <div style="font-size:18px;margin-top:12px;">未发现高风险节点</div>
            <div style="color:#666;margin-top:8px;">继续保持定期扫描，监控 PHI 传播路径变化</div>
          </div>
        ` : ''}
      </div>
    </div>
    <style>
      .rec-list { display: flex; flex-direction: column; gap: 16px; }
      .rec-card { border: 1px solid #eee; border-radius: 8px; padding: 16px; }
      .rec-card.critical { border-left: 4px solid #e74c3c; background: #fdedec; }
      .rec-card.high { border-left: 4px solid #f39c12; background: #fef9e7; }
      .rec-card.medium { border-left: 4px solid #3498db; background: #ebf5fb; }
      .rec-header { display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }
      .rec-badge { padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; text-transform: uppercase; }
      .rec-badge.critical { background: #e74c3c; color: white; }
      .rec-badge.high { background: #f39c12; color: white; }
      .rec-badge.medium { background: #3498db; color: white; }
      .rec-node { font-weight: 600; color: #333; }
      .rec-type { color: #666; font-size: 13px; }
      .rec-issue { color: #c0392b; margin-bottom: 12px; }
      .rec-recommendations { margin-bottom: 12px; }
      .rec-recommendations ul { margin: 8px 0 0 20px; }
      .rec-recommendations li { color: #333; margin-bottom: 4px; }
      .rec-meta { display: flex; gap: 16px; font-size: 13px; color: #666; }
    </style>
  `;
}

/**
 * Escape HTML special characters
 */
function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/**
 * Export remediation recommendations to JSON
 */
export function exportRemediationToJSON(plan: RemediationPlan): string {
  return JSON.stringify({
    timestamp: plan.timestamp,
    summary: plan.summary,
    recommendations: plan.allRecommendations.map(r => ({
      nodeId: r.nodeId,
      nodeName: r.nodeName,
      nodeType: r.nodeType,
      issue: r.issue,
      severity: r.severity,
      priority: r.priority,
      recommendations: r.recommendations,
      estimatedEffort: r.estimatedEffort,
      relatedPaths: r.relatedPaths
    }))
  }, null, 2);
}