/**
 * PHI Leak Path Analyzer - Trend Analyzer
 * Compares historical analysis results and generates trend reports
 */

import { readdirSync, readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { join, basename } from 'node:path';
import type { RiskLevel } from './data-model.js';

export interface HistoricalResult {
  timestamp: string;
  configPath: string;
  nodeCount: number;
  edgeCount: number;
  pathCount: number;
  highRiskPaths: number;
  criticalRiskPaths: number;
  pathsWithoutDeidentification: number;
  topRisks: RiskSnapshot[];
}

export interface RiskSnapshot {
  pathId: string;
  riskScore: number;
  riskLevel: RiskLevel;
  pathNodeIds: string[];
}

export interface TrendData {
  date: string;
  timestamp: string;
  highRiskCount: number;
  criticalCount: number;
  totalPaths: number;
  avgRiskScore: number;
}

export interface TrendReport {
  generatedAt: string;
  historyDir: string;
  dataPoints: TrendData[];
  trends: {
    highRiskTrend: 'increasing' | 'decreasing' | 'stable';
    criticalTrend: 'increasing' | 'decreasing' | 'stable';
    overallTrend: 'worsening' | 'improving' | 'stable';
  };
  summary: {
    firstAnalysis: string;
    lastAnalysis: string;
    totalAnalyses: number;
    highRiskChange: number;
    criticalChange: number;
  };
}

/**
 * Result history directory name
 */
export const RESULT_HISTORY_DIR = 'result-history';

/**
 * Load all historical results from a directory
 */
export function loadHistoricalResults(historyDir: string): HistoricalResult[] {
  const results: HistoricalResult[] = [];

  if (!existsSync(historyDir)) {
    return results;
  }

  try {
    const files = readdirSync(historyDir).filter(f => f.endsWith('.json'));

    for (const file of files) {
      const filePath = join(historyDir, file);
      try {
        const content = readFileSync(filePath, 'utf-8');
        const result = JSON.parse(content) as HistoricalResult;
        results.push(result);
      } catch {
        // Skip invalid files
      }
    }
  } catch {
    // Directory doesn't exist or can't be read
  }

  // Sort by timestamp
  results.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());

  return results;
}

/**
 * Convert historical results to trend data points
 */
export function toTrendData(results: HistoricalResult[]): TrendData[] {
  return results.map(r => {
    const avgRiskScore = r.topRisks.length > 0
      ? r.topRisks.reduce((sum, p) => sum + p.riskScore, 0) / r.topRisks.length
      : 0;

    return {
      date: r.timestamp.split('T')[0],
      timestamp: r.timestamp,
      highRiskCount: r.highRiskPaths,
      criticalCount: r.criticalRiskPaths,
      totalPaths: r.pathCount,
      avgRiskScore
    };
  });
}

/**
 * Calculate trend direction from data points
 */
function calculateTrend(values: number[]): 'increasing' | 'decreasing' | 'stable' {
  if (values.length < 2) return 'stable';

  // Simple linear regression slope
  const n = values.length;
  const xSum = (n * (n - 1)) / 2;
  const ySum = values.reduce((a, b) => a + b, 0);
  const xySum = values.reduce((sum, y, x) => sum + x * y, 0);
  const xxSum = (n * (n - 1) * (2 * n - 1)) / 6;

  const slope = (n * xySum - xSum * ySum) / (n * xxSum - xSum * xSum);

  if (Math.abs(slope) < 0.05) return 'stable';
  return slope > 0 ? 'increasing' : 'decreasing';
}

/**
 * Generate trend report from historical results
 */
export function generateTrendReport(
  historyDir: string,
  results: HistoricalResult[]
): TrendReport {
  const trendData = toTrendData(results);

  const highRiskValues = trendData.map(d => d.highRiskCount);
  const criticalValues = trendData.map(d => d.criticalCount);

  const highRiskTrend = calculateTrend(highRiskValues);
  const criticalTrend = calculateTrend(criticalValues);

  // Overall trend is the worse of the two
  let overallTrend: 'worsening' | 'improving' | 'stable' = 'stable';
  if (highRiskTrend === 'increasing' || criticalTrend === 'increasing') {
    overallTrend = 'worsening';
  } else if (highRiskTrend === 'decreasing' && criticalTrend === 'decreasing') {
    overallTrend = 'improving';
  }

  const first = trendData[0];
  const last = trendData[trendData.length - 1];

  return {
    generatedAt: new Date().toISOString(),
    historyDir,
    dataPoints: trendData,
    trends: {
      highRiskTrend,
      criticalTrend,
      overallTrend
    },
    summary: {
      firstAnalysis: first?.timestamp || '',
      lastAnalysis: last?.timestamp || '',
      totalAnalyses: trendData.length,
      highRiskChange: last ? last.highRiskCount - (first?.highRiskCount || 0) : 0,
      criticalChange: last ? last.criticalCount - (first?.criticalCount || 0) : 0
    }
  };
}

/**
 * Generate SVG line chart for trend visualization
 */
export function generateTrendSVG(trendData: TrendData[], width = 600, height = 300): string {
  if (trendData.length === 0) {
    return '<svg xmlns="http://www.w3.org/2000/svg" width="600" height="200"><text x="300" y="100" text-anchor="middle">No trend data available</text></svg>';
  }

  const padding = { top: 20, right: 20, bottom: 40, left: 50 };
  const chartWidth = width - padding.left - padding.right;
  const chartHeight = height - padding.top - padding.bottom;

  // Find data ranges
  const maxHighRisk = Math.max(...trendData.map(d => d.highRiskCount), 1);
  const maxCritical = Math.max(...trendData.map(d => d.criticalCount), 1);
  const maxValue = Math.max(maxHighRisk, maxCritical);

  // Scale functions
  const xScale = (i: number) => padding.left + (i / (trendData.length - 1 || 1)) * chartWidth;
  const yScale = (v: number) => padding.top + chartHeight - (v / maxValue) * chartHeight;

  // Generate path data
  const highRiskPath = trendData.map((d, i) => `${i === 0 ? 'M' : 'L'} ${xScale(i)} ${yScale(d.highRiskCount)}`).join(' ');
  const criticalPath = trendData.map((d, i) => `${i === 0 ? 'M' : 'L'} ${xScale(i)} ${yScale(d.criticalCount)}`).join(' ');

  // Generate X-axis labels (show first, middle, last dates)
  const labels: { x: number; text: string }[] = [];
  if (trendData.length === 1) {
    labels.push({ x: xScale(0), text: trendData[0].date });
  } else {
    labels.push({ x: xScale(0), text: trendData[0].date });
    labels.push({ x: xScale(Math.floor(trendData.length / 2)), text: trendData[Math.floor(trendData.length / 2)].date });
    labels.push({ x: xScale(trendData.length - 1), text: trendData[trendData.length - 1].date });
  }

  // Y-axis grid lines
  const gridLines: string[] = [];
  const yTicks = 5;
  for (let i = 0; i <= yTicks; i++) {
    const y = padding.top + (i / yTicks) * chartHeight;
    const value = Math.round(maxValue * (1 - i / yTicks));
    gridLines.push(`<line x1="${padding.left}" y1="${y}" x2="${width - padding.right}" y2="${y}" stroke="#e0e0e0" stroke-dasharray="4"/>`);
    gridLines.push(`<text x="${padding.left - 10}" y="${y + 4}" text-anchor="end" font-size="11" fill="#666">${value}</text>`);
  }

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
  <!-- Background -->
  <rect width="${width}" height="${height}" fill="#fafafa"/>

  <!-- Title -->
  <text x="${width / 2}" y="16" text-anchor="middle" font-weight="bold" font-size="14">PHI 泄露风险趋势 / Risk Trend Over Time</text>

  <!-- Grid lines -->
  ${gridLines.join('\n  ')}

  <!-- High Risk Line (red) -->
  <path d="${highRiskPath}" fill="none" stroke="#e53935" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
  ${trendData.map((d, i) => `<circle cx="${xScale(i)}" cy="${yScale(d.highRiskCount)}" r="4" fill="#e53935"/>`).join('\n  ')}

  <!-- Critical Risk Line (dark red) -->
  <path d="${criticalPath}" fill="none" stroke="#b71c1c" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="6,3"/>
  ${trendData.map((d, i) => `<rect x="${xScale(i) - 4}" y="${yScale(d.criticalCount) - 4}" width="8" height="8" fill="#b71c1c" transform="rotate(45 ${xScale(i)} ${yScale(d.criticalCount)})"/>`).join('\n  ')}

  <!-- X-axis labels -->
  ${labels.map(l => `<text x="${l.x}" y="${height - 10}" text-anchor="middle" font-size="11" fill="#666">${l.text}</text>`).join('\n  ')}

  <!-- X-axis label -->
  <text x="${width / 2}" y="${height - 2}" text-anchor="middle" font-size="11" fill="#888">日期 / Date</text>

  <!-- Y-axis label -->
  <text x="12" y="${height / 2}" text-anchor="middle" font-size="11" fill="#888" transform="rotate(-90 12 ${height / 2})">路径数量 / Path Count</text>

  <!-- Legend -->
  <line x1="${width - 150}" y1="${padding.top + 10}" x2="${width - 130}" y2="${padding.top + 10}" stroke="#e53935" stroke-width="2.5"/>
  <text x="${width - 125}" y="${padding.top + 14}" font-size="11" fill="#333">高风险路径</text>
  <rect x="${width - 152}" y="${padding.top + 3}" width="6" height="6" fill="#b71c1c" transform="rotate(45 ${width - 149} ${padding.top + 6})"/>
  <text x="${width - 125}" y="${padding.top + 28}" font-size="11" fill="#333">严重风险路径</text>
</svg>`;
}

/**
 * Save analysis result to history
 */
export function saveResultToHistory(
  historyDir: string,
  configPath: string,
  result: {
    nodeCount: number;
    edgeCount: number;
    pathCount: number;
    highRiskPaths: number;
    criticalRiskPaths: number;
    pathsWithoutDeidentification: number;
    topRisks: RiskSnapshot[];
  }
): string {
  if (!existsSync(historyDir)) {
    mkdirSync(historyDir, { recursive: true });
  }

  const timestamp = new Date().toISOString();
  const safeName = basename(configPath).replace(/\.(yaml|yml|json)$/, '');
  const fileName = `${safeName}-${timestamp.replace(/[:.]/g, '-')}.json`;
  const filePath = join(historyDir, fileName);

  const historicalResult: HistoricalResult = {
    timestamp,
    configPath,
    ...result
  };

  writeFileSync(filePath, JSON.stringify(historicalResult, null, 2), 'utf-8');
  return filePath;
}

/**
 * Generate text report for trends
 */
export function generateTrendTextReport(report: TrendReport): string {
  const lines: string[] = [];

  lines.push('');
  lines.push('╔══════════════════════════════════════════════════════════════════════════╗');
  lines.push('║                  PHI 泄露风险趋势分析报告                                  ║');
  lines.push('║                  PHI Leak Risk Trend Analysis Report                      ║');
  lines.push('╚══════════════════════════════════════════════════════════════════════════╝');
  lines.push('');

  lines.push(`历史记录目录: ${report.historyDir}`);
  lines.push(`分析次数: ${report.summary.totalAnalyses}`);
  lines.push(`首次分析: ${report.summary.firstAnalysis}`);
  lines.push(`最近分析: ${report.summary.lastAnalysis}`);
  lines.push('');

  lines.push('【趋势变化 / Trend Changes】');
  const hrChange = report.summary.highRiskChange;
  const crChange = report.summary.criticalChange;
  lines.push(`  高风险路径: ${hrChange >= 0 ? '+' : ''}${hrChange} (${report.trends.highRiskTrend})`);
  lines.push(`  严重风险路径: ${crChange >= 0 ? '+' : ''}${crChange} (${report.trends.criticalTrend})`);
  lines.push(`  总体趋势: ${report.trends.overallTrend === 'worsening' ? '⚠ 恶化' : report.trends.overallTrend === 'improving' ? '✓ 改善' : '→ 稳定'}`);
  lines.push('');

  if (report.dataPoints.length > 0) {
    lines.push('【历史数据点 / Historical Data Points】');
    const dataLines: string[] = [];
    dataLines.push('  日期          高风险  严重  总路径  平均风险分');
    dataLines.push('  ' + '─'.repeat(60));
    for (const dp of report.dataPoints) {
      const dateStr = dp.date.substring(5); // MM-DD
      dataLines.push(`  ${dateStr}      ${dp.highRiskCount.toString().padStart(4)}   ${dp.criticalCount.toString().padStart(4)}   ${dp.totalPaths.toString().padStart(6)}    ${dp.avgRiskScore.toFixed(4)}`);
    }
    lines.push(...dataLines);
  }

  lines.push('');
  lines.push(`报告生成时间: ${report.generatedAt}`);

  return lines.join('\n');
}

/**
 * Save trend report to file
 */
export function saveTrendReport(report: TrendReport, outputPath: string): void {
  writeFileSync(outputPath, JSON.stringify(report, null, 2), 'utf-8');
}

/**
 * Save trend SVG to file
 */
export function saveTrendSVG(svg: string, outputPath: string): void {
  writeFileSync(outputPath, svg, 'utf-8');
}