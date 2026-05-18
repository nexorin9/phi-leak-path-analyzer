/**
 * PHI Leak Path Analyzer - HTML Reporter
 * Generates HTML visualization reports for PHI propagation paths
 */

import { writeFileSync } from 'fs';
import type { PHIGraph, PropagationPath, AnalyzerConfig, DataNode, PathNode } from './data-model.js';
import { getPathStatistics } from './path-enumerator.js';

export interface HTMLReportOptions {
  title?: string;
  outputPath?: string;
  includeGraph?: boolean;
  theme?: 'light' | 'dark';
  interactive?: boolean;
}

/**
 * Generate interactive HTML report with click, highlight, and CSV export
 */
export function generateInteractiveHTMLReport(
  graph: PHIGraph,
  paths: PropagationPath[],
  config: AnalyzerConfig,
  options: HTMLReportOptions = {}
): string {
  const title = options.title || 'PHI 泄露路径拓扑分析报告';
  const stats = getPathStatistics(paths);

  // Build paths data for JS
  const pathsData: any[] = paths.slice(0, 100).map(p => ({
    id: p.id,
    riskLevel: p.riskLevel,
    riskScore: p.riskScore,
    length: p.length,
    hasUnmaskedPHI: p.hasUnmaskedPHI,
    unmaskedSteps: p.unmaskedSteps,
    nodes: p.nodes.map(n => ({
      id: n.node.id,
      name: n.node.name,
      type: n.node.type,
      containsPHI: n.node.containsPHI,
      isExternal: n.node.isExternal,
      deidentificationRules: n.node.deidentificationRules || [],
      accessControl: n.node.accessControl || [],
      description: n.node.description || ''
    }))
  }));

  // Escape strings for embedding in JS
  const escapeForJs = (s: string): string => s.replace(/\\/g, '\\\\').replace(/`/g, '\\`').replace(/\$/g, '\\$');
  const pathsJson = JSON.stringify(pathsData).replace(/\\/g, '\\\\').replace(/'/g, "\\'");

  // Generate path items HTML
  const pathItemsHtml = pathsData.slice(0, 50).map((p, i) => {
    const riskClass = p.riskLevel;
    const nodeChips = p.nodes.map((pn: any, idx: number) => {
      const icon = getNodeIcon(pn.type);
      const unmaskedClass = (!pn.deidentificationRules || pn.deidentificationRules.length === 0) ? 'unmasked' : '';
      return `<span class="node-chip ${pn.type} ${unmaskedClass}" style="cursor:pointer;" onclick="showNodeDetail('${pn.id}')">` +
        `<span class="icon">${icon}</span>` +
        `<span>${escapeHtml(pn.name)}</span>` +
        `</span>`;
    }).join(' <span class="arrow">→</span> ');

    const unmaskedWarning = p.unmaskedSteps && p.unmaskedSteps.length > 0
      ? `<span style="margin-left:12px;font-size:13px;color:#ffd699;">⚠ 含未脱敏节点</span>` : '';

    return `<li class="path-item ${riskClass}" data-path-id="${p.id}" onclick="togglePathHighlight(this)">
    <div class="path-header">
      <div>
        <span class="risk-badge">${p.riskLevel.toUpperCase()}</span>
        <span style="margin-left:12px;font-size:13px;">路径长度: ${p.length} 节点</span>
        ${unmaskedWarning}
      </div>
      <span class="score">风险评分: ${p.riskScore.toFixed(3)}</span>
    </div>
    <div class="path-body">
      <div class="node-chain">${nodeChips}</div>
    </div>
  </li>`;
  }).join('\n');

  const morePathsNote = pathsData.length > 50
    ? `<p style="text-align:center;color:#999;padding:20px;">还有 ${pathsData.length - 50} 条路径未显示</p>` : '';

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <script src="https://d3js.org/d3.v7.min.js"></script>
  <title>${escapeHtml(title)}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Microsoft YaHei', sans-serif; background: #f5f7fa; color: #333; line-height: 1.6; }
    .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
    header { background: linear-gradient(135deg, #1a5276, #2874a6); color: white; padding: 30px; border-radius: 12px; margin-bottom: 24px; }
    header h1 { font-size: 28px; margin-bottom: 8px; }
    header p { opacity: 0.9; font-size: 14px; }
    .toolbar { display: flex; gap: 12px; margin-bottom: 20px; flex-wrap: wrap; align-items: center; }
    .toolbar-btn { padding: 8px 16px; border: none; border-radius: 6px; cursor: pointer; font-size: 14px; transition: all 0.2s; }
    .toolbar-btn.primary { background: #2874a6; color: white; }
    .toolbar-btn.primary:hover { background: #1a5276; }
    .toolbar-btn.secondary { background: #ecf0f1; color: #333; }
    .toolbar-btn.secondary:hover { background: #bdc3c7; }
    .search-box { padding: 8px 12px; border: 1px solid #ddd; border-radius: 6px; font-size: 14px; width: 250px; }
    .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .stat-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }
    .stat-card h3 { font-size: 12px; color: #666; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 8px; }
    .stat-card .value { font-size: 32px; font-weight: 700; color: #1a5276; }
    .stat-card .value.danger { color: #e74c3c; }
    .stat-card .value.warning { color: #f39c12; }
    .stat-card .value.safe { color: #27ae60; }
    .section { background: white; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); margin-bottom: 24px; overflow: hidden; }
    .section-header { padding: 16px 20px; border-bottom: 1px solid #eee; font-size: 16px; font-weight: 600; background: #fafbfc; }
    .section-content { padding: 20px; }
    .path-list { list-style: none; }
    .path-item { border: 2px solid #eee; border-radius: 8px; margin-bottom: 16px; overflow: hidden; transition: all 0.2s; cursor: pointer; }
    .path-item:hover { border-color: #3498db; box-shadow: 0 4px 12px rgba(52, 152, 219, 0.15); }
    .path-item.critical { border-color: #e74c3c; }
    .path-item.critical .path-header { background: linear-gradient(135deg, #e74c3c, #c0392b); }
    .path-item.highlighted { box-shadow: 0 0 0 3px #3498db, 0 4px 12px rgba(52, 152, 219, 0.3); }
    .path-item.high { border-color: #f39c12; }
    .path-item.high .path-header { background: linear-gradient(135deg, #f39c12, #d68910); }
    .path-item.medium .path-header { background: linear-gradient(135deg, #3498db, #2980b9); }
    .path-item.low .path-header { background: linear-gradient(135deg, #27ae60, #229954); }
    .path-header { padding: 12px 16px; color: white; display: flex; justify-content: space-between; align-items: center; }
    .path-header .risk-badge { padding: 4px 12px; border-radius: 20px; font-size: 12px; font-weight: 600; text-transform: uppercase; background: rgba(255,255,255,0.2); }
    .path-header .score { font-size: 14px; opacity: 0.9; }
    .path-body { padding: 16px; }
    .node-chain { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 12px 0; }
    .node-chip { display: flex; align-items: center; gap: 6px; padding: 8px 12px; background: #f8f9fa; border-radius: 6px; font-size: 13px; border: 1px solid #e9ecef; cursor: pointer; transition: all 0.2s; }
    .node-chip:hover { background: #e9ecef; }
    .node-chip .icon { font-size: 16px; }
    .node-chip.database { border-color: #3498db; background: #ebf5fb; }
    .node-chip.file_share { border-color: #9b59b6; background: #f5eef8; }
    .node-chip.api_endpoint { border-color: #e67e22; background: #fef5e7; }
    .node-chip.mail_server { border-color: #1abc9c; background: #e8f8f5; }
    .node-chip.export_point { border-color: #e74c3c; background: #fdedec; }
    .node-chip.application { border-color: #2ecc71; background: #eafaf1; }
    .node-chip.user { border-color: #95a5a6; background: #f2f4f4; }
    .node-chip.external { border-color: #34495e; background: #ebedef; }
    .node-chip.unmasked { background: #fdedec; border-color: #e74c3c; }
    .node-chip.selected { background: #3498db; color: white; border-color: #3498db; }
    .arrow { color: #adb5bd; font-size: 18px; }
    .node-details { margin-top: 12px; padding: 12px; background: #f8f9fa; border-radius: 6px; font-size: 13px; display: none; }
    .node-details.visible { display: block; }
    .node-details dt { font-weight: 600; color: #666; float: left; width: 100px; }
    .node-details dd { margin-left: 100px; color: #333; }
    .risk-legend { display: flex; gap: 24px; padding: 16px; background: #f8f9fa; border-radius: 8px; margin-bottom: 20px; }
    .legend-item { display: flex; align-items: center; gap: 8px; font-size: 14px; }
    .legend-color { width: 16px; height: 16px; border-radius: 4px; }
    .legend-color.critical { background: #e74c3c; }
    .legend-color.high { background: #f39c12; }
    .legend-color.medium { background: #3498db; }
    .legend-color.low { background: #27ae60; }
    .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); z-index: 1000; }
    .modal.visible { display: flex; align-items: center; justify-content: center; }
    .modal-content { background: white; border-radius: 12px; max-width: 600px; width: 90%; max-height: 80vh; overflow: auto; }
    .modal-header { padding: 20px; border-bottom: 1px solid #eee; display: flex; justify-content: space-between; align-items: center; }
    .modal-header h3 { font-size: 18px; }
    .modal-close { background: none; border: none; font-size: 24px; cursor: pointer; color: #999; }
    .modal-close:hover { color: #333; }
    .modal-body { padding: 20px; }
    .detail-grid { display: grid; grid-template-columns: 120px 1fr; gap: 12px; }
    .detail-label { font-weight: 600; color: #666; }
    .detail-value { color: #333; }
    .footer { text-align: center; padding: 20px; color: #999; font-size: 12px; }
    @media print { body { background: white; } .section { box-shadow: none; border: 1px solid #ddd; } .toolbar { display: none; } .modal { display: none !important; } }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>${escapeHtml(title)}</h1>
      <p>生成时间: ${new Date().toLocaleString('zh-CN')}</p>
    </header>

    <div class="toolbar">
      <button class="toolbar-btn primary" onclick="exportCSV()">导出 CSV</button>
      <button class="toolbar-btn secondary" onclick="highlightCritical()">高亮严重风险</button>
      <button class="toolbar-btn secondary" onclick="clearHighlights()">清除高亮</button>
      <input type="text" class="search-box" placeholder="搜索路径或节点..." oninput="filterPaths(this.value)">
      <span id="pathCount" style="margin-left:auto;color:#666;">共 ${pathsData.length} 条路径</span>
    </div>

    <div class="summary-grid">
      <div class="stat-card">
        <h3>总路径数</h3>
        <div class="value">${stats.total}</div>
      </div>
      <div class="stat-card">
        <h3>严重风险</h3>
        <div class="value danger">${stats.critical}</div>
      </div>
      <div class="stat-card">
        <h3>高风险</h3>
        <div class="value warning">${stats.high}</div>
      </div>
      <div class="stat-card">
        <h3>无脱敏路径</h3>
        <div class="value ${stats.withoutDeidentification > 0 ? 'danger' : 'safe'}">${stats.withoutDeidentification}</div>
      </div>
    </div>

    <div class="section">
      <div class="section-header">风险等级图例</div>
      <div class="section-content">
        <div class="risk-legend">
          <div class="legend-item"><div class="legend-color critical"></div> 严重风险 (≥0.8)</div>
          <div class="legend-item"><div class="legend-color high"></div> 高风险 (≥0.6)</div>
          <div class="legend-item"><div class="legend-color medium"></div> 中风险 (≥0.4)</div>
          <div class="legend-item"><div class="legend-color low"></div> 低风险 (&lt;0.4)</div>
        </div>
      </div>
    </div>

    <div class="section" id="graphSection">
      <div class="section-header">
        PHI 传播拓扑图
        <div style="float:right;font-weight:normal;font-size:13px;">
          <button class="toolbar-btn secondary" onclick="resetZoom()" style="padding:4px 10px;margin-right:8px;">重置视图</button>
          <button class="toolbar-btn secondary" onclick="togglePhysics()" style="padding:4px 10px;">禁用物理</button>
          <span id="graphStats" style="margin-left:16px;color:#666;"></span>
        </div>
      </div>
      <div class="section-content" style="padding:0;">
        <div id="graphContainer" style="width:100%;height:500px;background:#fafbfc;border-radius:0 0 8px 8px;overflow:hidden;cursor:grab;">
          <svg id="graphSvg" style="width:100%;height:100%;"></svg>
        </div>
        <div style="padding:12px 20px;background:#f8f9fa;border-top:1px solid #eee;display:flex;gap:16px;align-items:center;">
          <div style="font-size:13px;color:#666;">
            <strong>操作说明：</strong>
            滚轮缩放 | 拖拽平移 | 点击节点查看详情 | 双击路径高亮传播链
          </div>
          <div style="margin-left:auto;display:flex;gap:8px;">
            <button class="toolbar-btn secondary" onclick="animateSelectedPath()" style="padding:4px 10px;">▶ 动画演示</button>
            <button class="toolbar-btn secondary" onclick="stopAnimation()" style="padding:4px 10px;">■ 停止</button>
          </div>
        </div>
      </div>
    </div>

    <div class="section">
      <div class="section-header">高风险路径详情 (共 ${pathsData.length} 条)</div>
      <div class="section-content">
        <ul class="path-list" id="pathList">
          ${pathItemsHtml}
        </ul>
        ${morePathsNote}
      </div>
    </div>

    <div class="footer">
      PHI Leak Path Analyzer | 分析配置: 最大深度=${config.maxDepth}, 风险阈值=${config.riskThreshold}
    </div>
  </div>

  <!-- Node Detail Modal -->
  <div class="modal" id="nodeModal">
    <div class="modal-content">
      <div class="modal-header">
        <h3>节点详情</h3>
        <button class="modal-close" onclick="closeModal()">&times;</button>
      </div>
      <div class="modal-body" id="modalBody">
      </div>
    </div>
  </div>

  <script>
    const pathsData = ${pathsJson};
    let highlightedPaths = new Set();

    function getNodeIcon(nodeType) {
      const icons = { database: '◆', file_share: '▣', api_endpoint: '◇', mail_server: '✉', export_point: '⬛', application: '○', user: '◌', external: '█' };
      return icons[nodeType] || '●';
    }

    function showNodeDetail(nodeId) {
      const allNodes = {};
      pathsData.forEach(function(p) { p.nodes.forEach(function(n) { allNodes[n.id] = n; }); });
      const node = allNodes[nodeId];
      if (!node) return;
      const deidRules = node.deidentificationRules && node.deidentificationRules.length > 0 ? node.deidentificationRules.join(', ') : '<span style="color:#e74c3c;">未配置</span>';
      const ac = node.accessControl && node.accessControl.length > 0 ? node.accessControl.join(', ') : '<span style="color:#f39c12;">无</span>';
      document.getElementById('modalBody').innerHTML =
        '<div class="detail-grid">' +
        '<div class="detail-label">节点ID</div><div class="detail-value">' + node.id + '</div>' +
        '<div class="detail-label">节点名称</div><div class="detail-value">' + node.name + '</div>' +
        '<div class="detail-label">节点类型</div><div class="detail-value">' + node.type + '</div>' +
        '<div class="detail-label">包含PHI</div><div class="detail-value">' + (node.containsPHI ? '是' : '否') + '</div>' +
        '<div class="detail-label">外部节点</div><div class="detail-value">' + (node.isExternal ? '是' : '否') + '</div>' +
        '<div class="detail-label">脱敏规则</div><div class="detail-value">' + deidRules + '</div>' +
        '<div class="detail-label">访问控制</div><div class="detail-value">' + ac + '</div>' +
        '<div class="detail-label">描述</div><div class="detail-value">' + (node.description || '-') + '</div>' +
        '</div>';
      document.getElementById('nodeModal').classList.add('visible');
    }

    function closeModal() { document.getElementById('nodeModal').classList.remove('visible'); }
    document.getElementById('nodeModal').addEventListener('click', function(e) { if (e.target === this) closeModal(); });

    function togglePathHighlight(el) {
      const pathId = el.dataset.pathId || el.getAttribute('data-path-id');
      if (!pathId) {
        // Generate path ID from content if not set
        const pathIndex = Array.from(document.querySelectorAll('.path-item')).indexOf(el);
        pathId = 'path-' + pathIndex;
      }
      el.classList.toggle('highlighted');
      if (el.classList.contains('highlighted')) highlightedPaths.add(pathId);
      else highlightedPaths.delete(pathId);
    }

    function highlightCritical() {
      document.querySelectorAll('.path-item.critical').forEach(function(el) {
        el.classList.add('highlighted');
        highlightedPaths.add(el.getAttribute('data-path-id') || 'critical');
      });
    }

    function clearHighlights() {
      document.querySelectorAll('.path-item.highlighted').forEach(function(el) { el.classList.remove('highlighted'); });
      highlightedPaths.clear();
    }

    function filterPaths(query) {
      const lower = query.toLowerCase();
      const items = document.querySelectorAll('.path-item');
      let visibleCount = 0;
      items.forEach(function(el) {
        const text = el.textContent.toLowerCase();
        if (text.includes(lower)) {
          el.style.display = '';
          visibleCount++;
        } else {
          el.style.display = 'none';
        }
      });
      document.getElementById('pathCount').textContent = '匹配 ' + visibleCount + ' 条路径';
    }

    function exportCSV() {
      const headers = ['路径ID', '风险等级', '风险评分', '路径长度', '节点链', '无脱敏节点', '包含PHI'];
      const rows = pathsData.map(function(p) {
        return [
          p.id,
          p.riskLevel,
          p.riskScore.toFixed(4),
          p.length,
          p.nodes.map(function(n) { return n.name; }).join(' -> '),
          (p.unmaskedSteps || []).join('; '),
          p.nodes.filter(function(n) { return n.containsPHI; }).map(function(n) { return n.name; }).join('; ')
        ];
      });
      const csvContent = [headers, ...rows].map(function(r) {
        return r.map(function(c) { return '"' + String(c).replace(/"/g, '""') + '"'; }).join(',');
      }).join('\n');
      const blob = new Blob(['\uFEFF' + csvContent], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'phi-risk-paths.csv';
      a.click();
      URL.revokeObjectURL(url);
    }

    // Graph visualization state
    let simulation = null;
    let svg = null;
    let g = null;
    let nodes = [];
    let links = [];
    let physicsEnabled = true;
    let animationActive = false;
    let animationInterval = null;
    let selectedPathForAnimation = null;

    function initGraph() {
      const container = document.getElementById('graphContainer');
      if (!container) return;

      const width = container.clientWidth;
      const height = container.clientHeight || 500;

      // Collect unique nodes and links from paths
      const nodeMap = new Map();
      const linkSet = new Set();

      pathsData.forEach(function(p) {
        p.nodes.forEach(function(n, i) {
          if (!nodeMap.has(n.id)) {
            nodeMap.set(n.id, {
              id: n.id,
              name: n.name,
              type: n.type,
              containsPHI: n.containsPHI,
              isExternal: n.isExternal,
              deidentificationRules: n.deidentificationRules,
              pathIds: []
            });
          }
          nodeMap.get(n.id).pathIds.push(p.id);

          if (i < p.nodes.length - 1) {
            const linkKey = n.id + '->' + p.nodes[i + 1].id;
            if (!linkSet.has(linkKey)) {
              linkSet.add(linkKey);
              links.push({ source: n.id, target: p.nodes[i + 1].id });
            }
          }
        });
      });

      nodes = Array.from(nodeMap.values());
      if (nodes.length === 0) return;

      // Build link objects with D3
      const linkMap = new Map();
      links = links.map(function(l) {
        var link = { source: l.source, target: l.target };
        linkMap.set(l.source + '->' + l.target, link);
        return link;
      });

      // Get risk level colors
      function getNodeColor(node) {
        if (!node.deidentificationRules || node.deidentificationRules.length === 0) return '#e74c3c';
        var hasPHI = node.containsPHI;
        if (!hasPHI) return '#27ae60';
        return '#3498db';
      }

      function getLinkColor(link) {
        return '#bdc3c7';
      }

      function getRiskColor(pathId) {
        var path = pathsData.find(function(p) { return p.id === pathId; });
        if (!path) return '#bdc3c7';
        var colors = { critical: '#e74c3c', high: '#f39c12', medium: '#3498db', low: '#27ae60' };
        return colors[path.riskLevel] || '#bdc3c7';
      }

      // Create SVG
      svg = d3.select('#graphSvg')
        .attr('width', width)
        .attr('height', height);

      // Add zoom behavior
      var zoom = d3.zoom()
        .scaleExtent([0.1, 4])
        .on('zoom', function(event) {
          g.attr('transform', event.transform);
        });

      svg.call(zoom);

      // Create main group
      g = svg.append('g');

      // Create links
      var link = g.append('g')
        .attr('class', 'links')
        .selectAll('line')
        .data(links)
        .enter()
        .append('line')
        .attr('stroke', getLinkColor)
        .attr('stroke-width', 1.5)
        .attr('stroke-opacity', 0.6);

      // Create node groups
      var node = g.append('g')
        .attr('class', 'nodes')
        .selectAll('g')
        .data(nodes)
        .enter()
        .append('g')
        .attr('cursor', 'pointer')
        .call(d3.drag()
          .on('start', dragstarted)
          .on('drag', dragged)
          .on('end', dragended));

      // Add circles to nodes
      node.append('circle')
        .attr('r', function(d) { return d.pathIds && d.pathIds.length > 3 ? 12 : 8; })
        .attr('fill', getNodeColor)
        .attr('stroke', '#fff')
        .attr('stroke-width', 2);

      // Add labels to nodes
      node.append('text')
        .attr('dx', 14)
        .attr('dy', 4)
        .attr('font-size', '12px')
        .attr('fill', '#333')
        .text(function(d) { return d.name; });

      // Add icons to nodes
      node.append('text')
        .attr('text-anchor', 'middle')
        .attr('dy', 4)
        .attr('font-size', '10px')
        .attr('fill', '#fff')
        .text(function(d) {
          var icons = { database: '◆', file_share: '▣', api_endpoint: '◇', mail_server: '✉', export_point: '⬛', application: '○', user: '◌', external: '█' };
          return icons[d.type] || '●';
        });

      // Click handler for nodes
      node.on('click', function(event, d) {
        event.stopPropagation();
        showNodeDetail(d.id);
        highlightPathsThroughNode(d.id);
      });

      // Double-click to reset
      node.on('dblclick', function(event, d) {
        clearHighlights();
        d3.select(this).select('circle').attr('stroke', '#fff').attr('stroke-width', 2);
      });

      // Update stats
      document.getElementById('graphStats').textContent = nodes.length + ' 节点, ' + links.length + ' 边';

      // Create force simulation
      simulation = d3.forceSimulation(nodes)
        .force('link', d3.forceLink(links).id(function(d) { return d.id; }).distance(100))
        .force('charge', d3.forceManyBody().strength(-300))
        .force('center', d3.forceCenter(width / 2, height / 2))
        .force('collision', d3.forceCollide().radius(30))
        .on('tick', function() {
          link
            .attr('x1', function(d) { return d.source.x; })
            .attr('y1', function(d) { return d.source.y; })
            .attr('x2', function(d) { return d.target.x; })
            .attr('y2', function(d) { return d.target.y; });

          node.attr('transform', function(d) { return 'translate(' + d.x + ',' + d.y + ')'; });
        });

      function dragstarted(event, d) {
        if (!event.active) simulation.alphaTarget(0.3).restart();
        d.fx = d.x;
        d.fy = d.y;
      }

      function dragged(event, d) {
        d.fx = event.x;
        d.fy = event.y;
      }

      function dragended(event, d) {
        if (!event.active) simulation.alphaTarget(0);
        if (!physicsEnabled) {
          d.fx = null;
          d.fy = null;
        }
      }
    }

    function resetZoom() {
      if (!svg || !g) return;
      svg.transition().duration(300).call(
        d3.zoom().transform,
        d3.zoomIdentity
      );
    }

    function togglePhysics() {
      physicsEnabled = !physicsEnabled;
      if (simulation) {
        simulation.nodes().forEach(function(d) {
          d.fx = physicsEnabled ? null : d.x;
          d.fy = physicsEnabled ? null : d.y;
        });
        simulation.alphaTarget(physicsEnabled ? 0.3 : 0).restart();
      }
      var btn = document.querySelector('#graphSection .toolbar-btn.secondary:last-of-type');
      if (btn) btn.textContent = physicsEnabled ? '禁用物理' : '启用物理';
    }

    function highlightPathsThroughNode(nodeId) {
      var pathIds = [];
      nodes.forEach(function(n) {
        if (n.id === nodeId) pathIds = n.pathIds || [];
      });

      // Dim all, highlight matching paths
      d3.selectAll('.path-item').each(function() {
        var el = this;
        var pathId = el.getAttribute('data-path-id');
        if (pathIds.includes(pathId)) {
          el.classList.add('highlighted');
        } else {
          el.classList.remove('highlighted');
        }
      });
    }

    function animateSelectedPath() {
      if (animationActive) stopAnimation();
      if (!pathsData || pathsData.length === 0) return;

      // Pick first critical/high path or first available
      selectedPathForAnimation = pathsData.find(function(p) { return p.riskLevel === 'critical' || p.riskLevel === 'high'; }) || pathsData[0];
      if (!selectedPathForAnimation) return;

      animationActive = true;
      var pathNodes = selectedPathForAnimation.nodes;
      var nodeIds = pathNodes.map(function(n) { return n.id; });
      var step = 0;
      var maxSteps = nodeIds.length;

      // Highlight path in list
      document.querySelectorAll('.path-item').forEach(function(el) {
        el.classList.remove('highlighted');
        if (el.getAttribute('data-path-id') === selectedPathForAnimation.id) {
          el.classList.add('highlighted');
        }
      });

      // Create animated particles on graph
      var particle = g.append('circle')
        .attr('r', 6)
        .attr('fill', '#e74c3c')
        .attr('opacity', 0.8);

      function getNodePos(nodeId) {
        var node = nodes.find(function(n) { return n.id === nodeId; });
        return node ? { x: node.x, y: node.y } : { x: 0, y: 0 };
      }

      function animateStep() {
        if (!animationActive || step >= maxSteps) {
          stopAnimation();
          return;
        }

        var pos = getNodePos(nodeIds[step]);
        particle.attr('cx', pos.x).attr('cy', pos.y);

        // Highlight current node in list
        document.querySelectorAll('.path-item').forEach(function(el) {
          var pathId = el.getAttribute('data-path-id');
          if (pathId === selectedPathForAnimation.id) {
            var pathEl = el;
            if (step < pathEl.pathItems?.length) {
              // highlight in path list
            }
          }
        });

        step++;
      }

      animationInterval = setInterval(animateStep, 600);
    }

    function stopAnimation() {
      animationActive = false;
      if (animationInterval) {
        clearInterval(animationInterval);
        animationInterval = null;
      }
      if (particle) {
        particle.remove();
        particle = null;
      }
    }

    // Initialize graph when page loads
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', function() { setTimeout(initGraph, 100); });
    } else {
      setTimeout(initGraph, 100);
    }
  </script>
</body>
</html>`;
}

/**
 * Generate HTML report from analysis results
 */
export function generateHTMLReport(
  graph: PHIGraph,
  paths: PropagationPath[],
  config: AnalyzerConfig,
  options: HTMLReportOptions = {}
): string {
  // Use interactive mode if enabled
  if (options.interactive !== false) {
    return generateInteractiveHTMLReport(graph, paths, config, options);
  }

  const title = options.title || 'PHI 泄露路径拓扑分析报告';
  const stats = getPathStatistics(paths);

  const pathItemsHtml = paths.slice(0, 50).map(function(path) {
    const riskColors: Record<string, string> = {
      critical: 'critical',
      high: 'high',
      medium: 'medium',
      low: 'low'
    };

    const nodeChips = path.nodes.map(function(pn, i) {
      const icon = getNodeIcon(pn.node.type);
      const unmaskedClass = (!pn.node.deidentificationRules || pn.node.deidentificationRules.length === 0) ? 'unmasked' : '';
      return '<div class="node-chip ' + pn.node.type + ' ' + unmaskedClass + '">' +
        '<span class="icon">' + icon + '</span>' +
        '<span>' + escapeHtml(pn.node.name) + '</span>' +
        '</div>' + (i < path.nodes.length - 1 ? '<span class="arrow">→</span>' : '');
    }).join('');

    const unmaskedDetails = path.unmaskedSteps.length > 0
      ? '<div class="node-details" style="border-left:3px solid #e74c3c;padding-left:12px;">' +
        '<strong style="color:#e74c3c;">⚠ 无脱敏节点:</strong> ' + path.unmaskedSteps.join(' → ') +
        '</div>'
      : '';

    return '<li class="path-item ' + riskColors[path.riskLevel] + '">' +
      '<div class="path-header">' +
      '<div>' +
      '<span class="risk-badge">' + path.riskLevel.toUpperCase() + '</span>' +
      '<span style="margin-left:12px;font-size:13px;">路径长度: ' + path.length + ' 节点</span>' +
      (path.hasUnmaskedPHI ? '<span style="margin-left:12px;font-size:13px;color:#ffd699;">⚠ 含未脱敏节点</span>' : '') +
      '</div>' +
      '<span class="score">风险评分: ' + path.riskScore.toFixed(3) + '</span>' +
      '</div>' +
      '<div class="path-body">' +
      '<div class="node-chain">' + nodeChips + '</div>' +
      unmaskedDetails +
      '</div>' +
      '</li>';
  }).join('\n');

  const moreNote = paths.length > 50
    ? '<p style="text-align:center;color:#999;padding:20px;">还有 ' + (paths.length - 50) + ' 条路径未显示</p>'
    : '';

  return '<!DOCTYPE html>\n' +
'<html lang="zh-CN">\n' +
'<head>\n' +
'  <meta charset="UTF-8">\n' +
'  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n' +
'  <title>' + escapeHtml(title) + '</title>\n' +
'  <style>\n' +
'    * { box-sizing: border-box; margin: 0; padding: 0; }\n' +
'    body { font-family: -apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, \'Microsoft YaHei\', sans-serif; background: #f5f7fa; color: #333; line-height: 1.6; }\n' +
'    .container { max-width: 1400px; margin: 0 auto; padding: 20px; }\n' +
'    header { background: linear-gradient(135deg, #1a5276, #2874a6); color: white; padding: 30px; border-radius: 12px; margin-bottom: 24px; }\n' +
'    header h1 { font-size: 28px; margin-bottom: 8px; }\n' +
'    header p { opacity: 0.9; font-size: 14px; }\n' +
'    .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }\n' +
'    .stat-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }\n' +
'    .stat-card h3 { font-size: 12px; color: #666; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 8px; }\n' +
'    .stat-card .value { font-size: 32px; font-weight: 700; color: #1a5276; }\n' +
'    .stat-card .value.danger { color: #e74c3c; }\n' +
'    .stat-card .value.warning { color: #f39c12; }\n' +
'    .stat-card .value.safe { color: #27ae60; }\n' +
'    .section { background: white; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); margin-bottom: 24px; overflow: hidden; }\n' +
'    .section-header { padding: 16px 20px; border-bottom: 1px solid #eee; font-size: 16px; font-weight: 600; background: #fafbfc; }\n' +
'    .section-content { padding: 20px; }\n' +
'    .path-list { list-style: none; }\n' +
'    .path-item { border: 2px solid #eee; border-radius: 8px; margin-bottom: 16px; overflow: hidden; transition: all 0.2s; }\n' +
'    .path-item:hover { border-color: #3498db; box-shadow: 0 4px 12px rgba(52, 152, 219, 0.15); }\n' +
'    .path-item.critical { border-color: #e74c3c; }\n' +
'    .path-item.critical .path-header { background: linear-gradient(135deg, #e74c3c, #c0392b); }\n' +
'    .path-item.high { border-color: #f39c12; }\n' +
'    .path-item.high .path-header { background: linear-gradient(135deg, #f39c12, #d68910); }\n' +
'    .path-item.medium .path-header { background: linear-gradient(135deg, #3498db, #2980b9); }\n' +
'    .path-item.low .path-header { background: linear-gradient(135deg, #27ae60, #229954); }\n' +
'    .path-header { padding: 12px 16px; color: white; display: flex; justify-content: space-between; align-items: center; }\n' +
'    .path-header .risk-badge { padding: 4px 12px; border-radius: 20px; font-size: 12px; font-weight: 600; text-transform: uppercase; background: rgba(255,255,255,0.2); }\n' +
'    .path-header .score { font-size: 14px; opacity: 0.9; }\n' +
'    .path-body { padding: 16px; }\n' +
'    .node-chain { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 12px 0; }\n' +
'    .node-chip { display: flex; align-items: center; gap: 6px; padding: 8px 12px; background: #f8f9fa; border-radius: 6px; font-size: 13px; border: 1px solid #e9ecef; }\n' +
'    .node-chip .icon { font-size: 16px; }\n' +
'    .node-chip.database { border-color: #3498db; background: #ebf5fb; }\n' +
'    .node-chip.file_share { border-color: #9b59b6; background: #f5eef8; }\n' +
'    .node-chip.api_endpoint { border-color: #e67e22; background: #fef5e7; }\n' +
'    .node-chip.mail_server { border-color: #1abc9c; background: #e8f8f5; }\n' +
'    .node-chip.export_point { border-color: #e74c3c; background: #fdedec; }\n' +
'    .node-chip.application { border-color: #2ecc71; background: #eafaf1; }\n' +
'    .node-chip.user { border-color: #95a5a6; background: #f2f4f4; }\n' +
'    .node-chip.external { border-color: #34495e; background: #ebedef; }\n' +
'    .node-chip.unmasked { background: #fdedec; border-color: #e74c3c; }\n' +
'    .arrow { color: #adb5bd; font-size: 18px; }\n' +
'    .node-details { margin-top: 12px; padding: 12px; background: #f8f9fa; border-radius: 6px; font-size: 13px; }\n' +
'    .node-details dt { font-weight: 600; color: #666; float: left; width: 100px; }\n' +
'    .node-details dd { margin-left: 100px; color: #333; }\n' +
'    .risk-legend { display: flex; gap: 24px; padding: 16px; background: #f8f9fa; border-radius: 8px; margin-bottom: 20px; }\n' +
'    .legend-item { display: flex; align-items: center; gap: 8px; font-size: 14px; }\n' +
'    .legend-color { width: 16px; height: 16px; border-radius: 4px; }\n' +
'    .legend-color.critical { background: #e74c3c; }\n' +
'    .legend-color.high { background: #f39c12; }\n' +
'    .legend-color.medium { background: #3498db; }\n' +
'    .legend-color.low { background: #27ae60; }\n' +
'    .footer { text-align: center; padding: 20px; color: #999; font-size: 12px; }\n' +
'    @media print { body { background: white; } .section { box-shadow: none; border: 1px solid #ddd; } }\n' +
'  </style>\n' +
'</head>\n' +
'<body>\n' +
'  <div class="container">\n' +
'    <header>\n' +
'      <h1>' + escapeHtml(title) + '</h1>\n' +
'      <p>生成时间: ' + new Date().toLocaleString('zh-CN') + '</p>\n' +
'    </header>\n' +
'\n' +
'    <div class="summary-grid">\n' +
'      <div class="stat-card">\n' +
'        <h3>总路径数</h3>\n' +
'        <div class="value">' + stats.total + '</div>\n' +
'      </div>\n' +
'      <div class="stat-card">\n' +
'        <h3>严重风险</h3>\n' +
'        <div class="value danger">' + stats.critical + '</div>\n' +
'      </div>\n' +
'      <div class="stat-card">\n' +
'        <h3>高风险</h3>\n' +
'        <div class="value warning">' + stats.high + '</div>\n' +
'      </div>\n' +
'      <div class="stat-card">\n' +
'        <h3>无脱敏路径</h3>\n' +
'        <div class="value ' + (stats.withoutDeidentification > 0 ? 'danger' : 'safe') + '">' + stats.withoutDeidentification + '</div>\n' +
'      </div>\n' +
'    </div>\n' +
'\n' +
'    <div class="section">\n' +
'      <div class="section-header">风险等级图例</div>\n' +
'      <div class="section-content">\n' +
'        <div class="risk-legend">\n' +
'          <div class="legend-item"><div class="legend-color critical"></div> 严重风险 (≥0.8)</div>\n' +
'          <div class="legend-item"><div class="legend-color high"></div> 高风险 (≥0.6)</div>\n' +
'          <div class="legend-item"><div class="legend-color medium"></div> 中风险 (≥0.4)</div>\n' +
'          <div class="legend-item"><div class="legend-color low"></div> 低风险 (&lt;0.4)</div>\n' +
'        </div>\n' +
'      </div>\n' +
'    </div>\n' +
'\n' +
'    <div class="section">\n' +
'      <div class="section-header">高风险路径详情 (共 ' + paths.length + ' 条)</div>\n' +
'      <div class="section-content">\n' +
'        <ul class="path-list">\n' +
'          ' + pathItemsHtml + '\n' +
'        </ul>\n' +
'        ' + moreNote + '\n' +
'      </div>\n' +
'    </div>\n' +
'\n' +
'    <div class="footer">\n' +
'      PHI Leak Path Analyzer | 分析配置: 最大深度=' + config.maxDepth + ', 风险阈值=' + config.riskThreshold + '\n' +
'    </div>\n' +
'  </div>\n' +
'</body>\n' +
'</html>';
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
 * Get icon for node type
 */
function getNodeIcon(nodeType: string): string {
  const icons: Record<string, string> = {
    database: '◆',
    file_share: '▣',
    api_endpoint: '◇',
    mail_server: '✉',
    export_point: '⬛',
    application: '○',
    user: '◌',
    external: '█'
  };
  return icons[nodeType] || '●';
}

/**
 * Save HTML report to file
 */
export function saveHTMLReport(
  graph: PHIGraph,
  paths: PropagationPath[],
  config: AnalyzerConfig,
  outputPath: string,
  options: HTMLReportOptions = {}
): void {
  const html = generateHTMLReport(graph, paths, config, options);
  writeFileSync(outputPath, html, 'utf-8');
}