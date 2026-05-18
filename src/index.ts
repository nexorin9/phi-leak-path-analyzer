/**
 * PHI Leak Path Analyzer - Main Entry CLI Program
 * Integrates all modules and provides command-line interface
 */

import chalk from 'chalk';
import { parseArgs } from 'node:util';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import yaml from 'yaml';
import { buildGraph, findAllPaths, sortPathsByRisk, filterPathsByRiskThreshold, printGraphSummary } from './graph-engine.js';
import { generateCLIReport, generatePathDetailView, sortPaths, filterPaths, groupPathsBy, type SortOptions, type FilterOptions } from './cli-reporter.js';
import { generateHTMLReport, saveHTMLReport } from './html-reporter.js';
import { validateConfig, printValidationResults } from './config-validator.js';
import { runBatchAnalysis, generateBatchCLIReport, saveBatchReport, type BatchReport } from './batch-reporter.js';
import { loadHistoricalResults, generateTrendReport, generateTrendSVG, generateTrendTextReport, saveTrendReport, saveTrendSVG, saveResultToHistory, RESULT_HISTORY_DIR } from './trend-analyzer.js';
import { generateTemplateConfig, saveTemplateToFile, listTemplateScales, getScaleDescription, type HospitalScale } from './template-generator.js';
import { generateRemediationPlan, formatRemediationPlanCLI, formatRemediationPlanHTML, exportRemediationToJSON, type RemediationPlan } from './remediation-advisor.js';
import type { AnalyzerConfig, PropagationPath, RiskLevel } from './data-model.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export const DEFAULT_ANALYZER_CONFIG: AnalyzerConfig = {
  maxDepth: 10,
  riskThreshold: 0.5,
  sourceNodeTypes: ['database'],
  externalNodeTypes: ['external', 'export_point']
};

export interface CLIOptions {
  config: string;
  output: 'cli' | 'html';
  outputPath?: string;
  riskThreshold: number;
  maxDepth: number;
  command?: 'analyze' | 'show-path' | 'list' | 'help' | 'validate' | 'batch' | 'trend' | 'save-result' | 'template' | 'remediation';
  pathId?: string;
  sort?: string;
  filter?: string[];
  topK?: number;
  groupBy?: string;
  // Batch mode options
  batchDir?: string;
  batchRecursive?: boolean;
  batchOutput?: string;
  // Trend analysis options
  historyDir?: string;
  trendOutput?: string;
  trendSvg?: string;
  // Save result option
  saveHistory?: boolean;
  // Template generation options
  scale?: HospitalScale;
  outputTemplatePath?: string;
  // Remediation options
  remediationFormat?: 'cli' | 'html' | 'json';
  outputRemediation?: string;
}

/**
 * Parse command line arguments
 */
export function parseArguments(args: string[]): CLIOptions {
  const parsed = parseArgs({
    args,
    allowPositionals: true,
    options: {
      'config': { type: 'string', short: 'c' },
      'output': { type: 'string', short: 'o', default: 'cli' },
      'output-path': { type: 'string' },
      'risk-threshold': { type: 'string', short: 'r', default: '0.5' },
      'max-depth': { type: 'string', short: 'd', default: '10' },
      'path-id': { type: 'string' },
      'sort': { type: 'string' },
      'filter': { type: 'string', multiple: true },
      'top-k': { type: 'string' },
      'group-by': { type: 'string' },
      'batch-dir': { type: 'string' },
      'batch-recursive': { type: 'boolean', default: false },
      'batch-output': { type: 'string' },
      'history-dir': { type: 'string' },
      'trend-output': { type: 'string' },
      'trend-svg': { type: 'string' },
      'save-history': { type: 'boolean', default: false },
      'scale': { type: 'string' },
      'output-template-path': { type: 'string' },
      'remediation-format': { type: 'string' },
      'output-remediation': { type: 'string' },
      'help': { type: 'boolean', short: 'h' }
    }
  });

  // Determine command from positional arguments
  const positional = (parsed.positionals || []) as string[];
  let command: CLIOptions['command'] = 'analyze';

  if (positional.length > 0) {
    if (positional[0] === 'show-path' || positional[0] === 'show') {
      command = 'show-path';
    } else if (positional[0] === 'list') {
      command = 'list';
    } else if (positional[0] === 'help') {
      command = 'help';
    } else if (positional[0] === 'validate') {
      command = 'validate';
    } else if (positional[0] === 'batch') {
      command = 'batch';
    } else if (positional[0] === 'trend') {
      command = 'trend';
    } else if (positional[0] === 'save-result') {
      command = 'save-result';
    } else if (positional[0] === 'template') {
      command = 'template';
    } else if (positional[0] === 'remediation') {
      command = 'remediation';
    }
  }

  return {
    config: parsed.values['config'] as string,
    output: (parsed.values['output'] as 'cli' | 'html') || 'cli',
    outputPath: parsed.values['output-path'] as string | undefined,
    riskThreshold: parseFloat(parsed.values['risk-threshold'] as string) || 0.5,
    maxDepth: parseInt(parsed.values['max-depth'] as string, 10) || 10,
    command,
    pathId: parsed.values['path-id'] as string | undefined,
    sort: parsed.values['sort'] as string | undefined,
    filter: (parsed.values['filter'] as string[] | undefined) || [],
    topK: parsed.values['top-k'] ? parseInt(parsed.values['top-k'] as string, 10) : undefined,
    groupBy: parsed.values['group-by'] as string | undefined,
    batchDir: parsed.values['batch-dir'] as string | undefined,
    batchRecursive: parsed.values['batch-recursive'] as boolean | undefined,
    batchOutput: parsed.values['batch-output'] as string | undefined,
    historyDir: parsed.values['history-dir'] as string | undefined,
    trendOutput: parsed.values['trend-output'] as string | undefined,
    trendSvg: parsed.values['trend-svg'] as string | undefined,
    saveHistory: parsed.values['save-history'] as boolean | undefined,
    scale: parsed.values['scale'] as HospitalScale | undefined,
    outputTemplatePath: parsed.values['output-template-path'] as string | undefined,
    remediationFormat: parsed.values['remediation-format'] as 'cli' | 'html' | 'json' | undefined,
    outputRemediation: parsed.values['output-remediation'] as string | undefined
  };
}

/**
 * Load configuration from YAML file
 */
export function loadConfig(filePath: string): any {
  try {
    const fileContent = readFileSync(filePath, 'utf-8');
    return yaml.parse(fileContent);
  } catch (err) {
    throw new Error(`Error loading config file: ${err}`);
  }
}

/**
 * Run the analysis
 */
export function runAnalysis(configPath: string, options: Partial<CLIOptions> = {}): void {
  const riskThreshold = options.riskThreshold ?? DEFAULT_ANALYZER_CONFIG.riskThreshold;
  const maxDepth = options.maxDepth ?? DEFAULT_ANALYZER_CONFIG.maxDepth;

  // Load configuration
  console.log('Loading configuration from:', configPath);
  const configData = loadConfig(configPath);

  // Build graph
  console.log('Building PHI propagation graph...');
  const graph = buildGraph(configData.nodes || [], configData.edges || []);

  // Print graph summary
  printGraphSummary(graph);

  // Find all paths
  console.log('\nEnumerating paths from PHI sources to external endpoints...');
  const analyzerConfig: AnalyzerConfig = {
    ...DEFAULT_ANALYZER_CONFIG,
    riskThreshold,
    maxDepth
  };

  const paths = findAllPaths(graph, analyzerConfig);
  console.log(`Found ${paths.length} paths`);

  // Sort and filter
  const sortedPaths = sortPathsByRisk(paths);
  const highRiskPaths = filterPathsByRiskThreshold(sortedPaths, riskThreshold);

  console.log(`High risk paths (score >= ${riskThreshold}): ${highRiskPaths.length}`);

  return;
}

/**
 * Generate report based on output format
 */
export function generateReport(
  graph: any,
  paths: any[],
  analyzerConfig: AnalyzerConfig,
  outputFormat: 'cli' | 'html',
  outputPath?: string
): void {
  if (outputFormat === 'cli') {
    const report = generateCLIReport(graph, paths, analyzerConfig);
    console.log('\n' + report);
  } else if (outputFormat === 'html') {
    const outputFilePath = outputPath || 'phi-report.html';
    saveHTMLReport(graph, paths, analyzerConfig, outputFilePath);
    console.log(`\nHTML report saved to: ${outputFilePath}`);
  }
}

/**
 * Print help message
 */
export function printHelp(): void {
  console.log(`
PHI Leak Path Analyzer - PHI 泄露路径拓扑分析工具

用法:
  phi-analyzer --config <path> [命令] [选项]

命令:
  analyze              执行路径分析（默认）
  show-path            显示路径详情（需配合 --path-id）
  list                 列出所有路径（简短格式）
  validate             验证配置文件格式和语义
  batch                批量分析模式（分析目录中所有配置文件）
  trend                显示风险趋势分析报告（需先有历史数据）
  save-result          保存当前分析结果到历史记录
  template             生成配置模板（按医院规模生成示例拓扑）
  remediation          生成风险缓解整改建议

选项:
  --config <path>         配置文件路径（用于单文件分析）
  --output <format>       输出格式: cli (默认), html
  --output-path <path>    输出文件路径（用于 html 格式）
  --risk-threshold <n>    风险阈值 0-1 (默认: 0.5)
  --max-depth <n>         最大路径深度 (默认: 10)
  --path-id <id>          路径 ID（用于 show-path 命令）

批量分析选项:
  --batch-dir <path>      批量分析模式：指定配置目录
  --batch-recursive       递归扫描子目录
  --batch-output <path>   保存 JSON 格式批量报告

趋势分析选项:
  --history-dir <path>    历史记录目录（默认: result-history/）
  --trend-output <path>  保存趋势报告到文件
  --trend-svg <path>      保存趋势 SVG 图到文件

保存结果选项:
  --save-history         自动保存分析结果到历史记录

模板生成选项:
  --scale <size>         医院规模: small, medium, large (默认: medium)
  --output-template-path <path>  模板输出路径 (默认: template-<scale>.yaml)

整改建议选项:
  --remediation-format <format>  输出格式: cli (默认), html, json
  --output-remediation <path>   保存整改建议到文件

排序选项:
  --sort <field:order>    排序字段和顺序
                          字段: risk, score, length, path-count
                          顺序: asc, desc
                          示例: --sort risk:desc

筛选选项:
  --filter <key=value>    筛选条件（可多次使用）
                          risk-level=critical,high  风险等级
                          node-type=database,api     节点类型
                          edge-type=query,api_call  边类型
                          min-score=0.7             最小评分
                          max-score=1.0            最大评分
                          min-length=3             最小长度
                          max-length=10            最大长度
                          has-unmasked=true         包含无脱敏节点
                          node-id=xxx              经过指定节点

快捷选项:
  --top-k <n>             仅显示前N条高风险路径
  --group-by <field>      按字段分组显示
                          字段: risk-level, node-type, edge-type, length-range

  --help                  显示帮助信息

示例:
  phi-analyzer --config config/hospital-demo.yaml
  phi-analyzer -c config/hospital-demo.yaml show-path --path-id path-1
  phi-analyzer -c config/hospital-demo.yaml -o html --output-path report.html
  phi-analyzer -c config/hospital-demo.yaml --top-k 10
  phi-analyzer -c config/hospital-demo.yaml --sort risk:desc --top-k 5
  phi-analyzer -c config/hospital-demo.yaml --filter risk-level=critical
  phi-analyzer -c config/hospital-demo.yaml --filter node-type=database --sort score:desc
  phi-analyzer batch --batch-dir ./configs --batch-recursive
  phi-analyzer batch --batch-dir ./configs --batch-output batch-report.json
  phi-analyzer -c config/hospital-demo.yaml save-result
  phi-analyzer -c config/hospital-demo.yaml save-result --history-dir ./my-history
  phi-analyzer trend --history-dir ./my-history
  phi-analyzer trend --history-dir ./my-history --trend-svg trend.svg
  phi-analyzer template --scale small
  phi-analyzer template --scale large --output-template-path my-template.yaml
  phi-analyzer -c config/hospital-demo.yaml remediation
  phi-analyzer -c config/hospital-demo.yaml remediation --remediation-format json --output-remediation recommendations.json
`);
}

/**
 * Main CLI entry point
 */
export function main(args: string[] = process.argv.slice(2)): void {
  try {
    const options = parseArguments(args);

    if (options.command === 'help' || options.command === undefined) {
      printHelp();
      process.exit(0);
    }

    // Handle batch mode - doesn't require --config
    if (options.command === 'batch') {
      const batchDir = options.batchDir || options.config;
      if (!batchDir) {
        console.error('错误: --batch-dir 是批量分析模式的必需参数');
        console.log('使用: phi-analyzer batch --batch-dir <path>');
        process.exit(1);
      }

      console.log(chalk.cyan('批量分析模式'));
      console.log(`分析目录: ${batchDir}`);

      const report = runBatchAnalysis(batchDir, {
        riskThreshold: options.riskThreshold,
        maxDepth: options.maxDepth,
        recursive: options.batchRecursive
      });

      const cliReport = generateBatchCLIReport(report);
      console.log('\n' + cliReport);

      if (options.batchOutput) {
        saveBatchReport(report, options.batchOutput);
        console.log(chalk.green(`\n批量报告已保存到: ${options.batchOutput}`));
      }
      process.exit(0);
    }

    if (options.command === 'trend') {
      const historyDir = options.historyDir || RESULT_HISTORY_DIR;
      const results = loadHistoricalResults(historyDir);

      if (results.length === 0) {
        console.log(chalk.yellow(`未找到历史分析结果，请先运行 "save-result" 保存分析结果到 ${historyDir} 目录`));
        process.exit(0);
      }

      const trendReport = generateTrendReport(historyDir, results);
      const trendText = generateTrendTextReport(trendReport);
      console.log(trendText);

      if (options.trendSvg) {
        const svg = generateTrendSVG(trendReport.dataPoints);
        saveTrendSVG(svg, options.trendSvg);
        console.log(chalk.green(`\n趋势图已保存到: ${options.trendSvg}`));
      }

      if (options.trendOutput) {
        saveTrendReport(trendReport, options.trendOutput);
        console.log(chalk.green(`趋势报告已保存到: ${options.trendOutput}`));
      }
      process.exit(0);
    }

    if (options.command === 'save-result') {
      if (!options.config) {
        console.error('错误: --config 是 save-result 命令的必需参数');
        process.exit(1);
      }

      const riskThreshold = options.riskThreshold;
      const maxDepth = options.maxDepth;

      console.log('Loading configuration from:', options.config);
      const configData = loadConfig(options.config);

      console.log('Building PHI propagation graph...');
      const graph = buildGraph(configData.nodes || [], configData.edges || []);

      const analyzerConfig: AnalyzerConfig = {
        ...DEFAULT_ANALYZER_CONFIG,
        riskThreshold,
        maxDepth
      };

      const paths = findAllPaths(graph, analyzerConfig);
      const sortedPaths = sortPathsByRisk(paths);
      const highRiskPaths = filterPathsByRiskThreshold(sortedPaths, riskThreshold);

      const historyDir = options.historyDir || RESULT_HISTORY_DIR;

      // Extract top risks for history
      const topRisks = highRiskPaths.slice(0, 10).map(p => ({
        pathId: p.id,
        riskScore: p.riskScore,
        riskLevel: p.riskLevel,
        pathNodeIds: p.nodes.map(n => n.node.id)
      }));

      const savedPath = saveResultToHistory(historyDir, options.config, {
        nodeCount: graph.nodes.size,
        edgeCount: graph.edges.size,
        pathCount: paths.length,
        highRiskPaths: highRiskPaths.filter(p => p.riskLevel === 'high').length,
        criticalRiskPaths: highRiskPaths.filter(p => p.riskLevel === 'critical').length,
        pathsWithoutDeidentification: paths.filter(p => p.hasUnmaskedPHI).length,
        topRisks
      });

      console.log(chalk.green(`\n分析结果已保存到: ${savedPath}`));
      process.exit(0);
    }

    if (options.command === 'template') {
      // Template generation mode - doesn't require --config
      const scale = options.scale || 'medium';
      const outputPath = options.outputTemplatePath || `template-${scale}.yaml`;

      console.log(chalk.cyan('配置模板生成器'));
      console.log(`生成规模: ${scale} (${getScaleDescription(scale as HospitalScale)})`);

      try {
        saveTemplateToFile(scale as HospitalScale, outputPath);
        console.log(chalk.green(`\n模板配置已保存到: ${outputPath}`));

        // Print template summary
        const config = generateTemplateConfig(scale as HospitalScale);
        console.log(`节点数: ${config.nodes.length}`);
        console.log(`边数: ${config.edges.length}`);
      } catch (err) {
        console.error('生成模板失败:', err);
        process.exit(1);
      }
      process.exit(0);
    }

    if (options.command === 'remediation') {
      if (!options.config) {
        console.error('错误: --config 是 remediation 命令的必需参数');
        console.log('使用: phi-analyzer --config <path> remediation');
        process.exit(1);
      }

      const riskThreshold = options.riskThreshold;
      const maxDepth = options.maxDepth;

      console.log(chalk.cyan('风险缓解建议生成器'));
      console.log('Loading configuration from:', options.config);
      const configData = loadConfig(options.config);

      console.log('Building PHI propagation graph...');
      const graph = buildGraph(configData.nodes || [], configData.edges || []);

      const analyzerConfig: AnalyzerConfig = {
        ...DEFAULT_ANALYZER_CONFIG,
        riskThreshold,
        maxDepth
      };

      const paths = findAllPaths(graph, analyzerConfig);
      const sortedPaths = sortPathsByRisk(paths);

      console.log('生成整改建议...');
      const remediationPlan = generateRemediationPlan(sortedPaths);

      const format = options.remediationFormat || 'cli';

      if (format === 'cli') {
        const cliOutput = formatRemediationPlanCLI(remediationPlan);
        console.log('\n' + cliOutput);
      } else if (format === 'json') {
        const outputPath = options.outputRemediation || 'remediation.json';
        const json = exportRemediationToJSON(remediationPlan);
        const { writeFileSync } = require('fs');
        writeFileSync(outputPath, json, 'utf-8');
        console.log(chalk.green(`\n整改建议已保存到: ${outputPath}`));
      } else if (format === 'html') {
        // HTML format will be integrated into the main HTML report
        console.log(chalk.yellow('HTML format will be available in the next release'));
        const cliOutput = formatRemediationPlanCLI(remediationPlan);
        console.log('\n' + cliOutput);
      }

      process.exit(0);
    }

    if (options.command === 'validate') {
      // Just validate configuration and exit
      console.log('Validating configuration...');
      const configData = loadConfig(options.config);
      const validationResult = validateConfig(configData.nodes || [], configData.edges || []);
      printValidationResults(validationResult);
      if (!validationResult.valid) {
        process.exit(1);
      }
      process.exit(0);
    }

    if (!options.config) {
      console.error('错误: --config 是必需的参数');
      printHelp();
      process.exit(1);
    }

    const riskThreshold = options.riskThreshold;
    const maxDepth = options.maxDepth;

    // Load configuration
    console.log('Loading configuration from:', options.config);
    const configData = loadConfig(options.config);

    // Build graph
    console.log('Building PHI propagation graph...');
    const graph = buildGraph(configData.nodes || [], configData.edges || []);

    // Print graph summary
    printGraphSummary(graph);

    // Find all paths
    console.log('\nEnumerating paths from PHI sources to external endpoints...');
    const analyzerConfig: AnalyzerConfig = {
      ...DEFAULT_ANALYZER_CONFIG,
      riskThreshold,
      maxDepth
    };

    const paths = findAllPaths(graph, analyzerConfig);
    console.log(`Found ${paths.length} paths`);

    // Sort and filter
    let processedPaths = sortPathsByRisk(paths);
    const highRiskPaths = filterPathsByRiskThreshold(processedPaths, riskThreshold);

    // Apply user-specified sorting
    if (options.sort) {
      const [field, order] = options.sort.split(':');
      processedPaths = sortPaths(processedPaths, {
        field: field as SortOptions['field'],
        order: (order as SortOptions['order']) || 'desc'
      });
      console.log(`Sorted by ${field} (${order || 'desc'})`);
    }

    // Apply user-specified filtering
    if (options.filter && options.filter.length > 0) {
      const filterOpts: FilterOptions = {};
      for (const f of options.filter) {
        const [key, value] = f.split('=');
        if (!value) continue;

        switch (key) {
          case 'risk-level':
            filterOpts.riskLevels = value.split(',') as RiskLevel[];
            break;
          case 'node-type':
            filterOpts.nodeTypes = value.split(',');
            break;
          case 'edge-type':
            filterOpts.edgeTypes = value.split(',');
            break;
          case 'min-score':
            filterOpts.minScore = parseFloat(value);
            break;
          case 'max-score':
            filterOpts.maxScore = parseFloat(value);
            break;
          case 'min-length':
            filterOpts.minLength = parseInt(value, 10);
            break;
          case 'max-length':
            filterOpts.maxLength = parseInt(value, 10);
            break;
          case 'has-unmasked':
            filterOpts.hasUnmaskedPHI = value === 'true';
            break;
          case 'node-id':
            filterOpts.nodeId = value;
            break;
        }
      }
      processedPaths = filterPaths(processedPaths, filterOpts);
      console.log(`Filtered by: ${options.filter.join(', ')}`);
    }

    // Apply top-k limit
    if (options.topK !== undefined && options.topK > 0) {
      processedPaths = processedPaths.slice(0, options.topK);
      console.log(`Top ${options.topK} paths`);
    }

    // Group by if specified
    if (options.groupBy) {
      const grouped = groupPathsBy(processedPaths, options.groupBy as any);
      console.log('\n' + chalk.bold.cyan('【分组结果】'));
      for (const [key, groupPaths] of grouped.entries()) {
        console.log(`\n${chalk.bold.white(key)}: ${groupPaths.length} 条路径`);
      }
    }

    console.log(`High risk paths (score >= ${riskThreshold}): ${highRiskPaths.length}`);

    // Handle commands
    if (options.command === 'show-path') {
      if (!options.pathId) {
        console.error('错误: --path-id 是显示路径详情的必需参数');
        console.log('使用: phi-analyzer --config <path> show-path --path-id <path-id>');
        process.exit(1);
      }

      // Find the specified path
      const targetPath = processedPaths.find(p => p.id === options.pathId);
      if (!targetPath) {
        console.error(`错误: 未找到路径 ID: ${options.pathId}`);
        console.log(`可用路径 ID: ${processedPaths.slice(0, 10).map(p => p.id).join(', ')}${processedPaths.length > 10 ? '...' : ''}`);
        process.exit(1);
      }

      // Generate and print path detail view
      const detailView = generatePathDetailView(targetPath);
      console.log(detailView);
    } else {
      // Default: analyze and generate report
      generateReport(graph, processedPaths, analyzerConfig, options.output, options.outputPath);
    }

  } catch (err) {
    console.error('Fatal error:', err);
    process.exit(1);
  }
}

// Run if executed directly
main();