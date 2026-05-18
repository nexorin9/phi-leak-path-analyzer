/**
 * PHI Leak Path Analyzer - API Server
 * HTTP API for querying path analysis results
 */

import express, { Request, Response, NextFunction } from 'express';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import yaml from 'yaml';
import {
  buildGraph,
  findAllPaths,
  sortPathsByRisk,
  filterPathsByRiskThreshold,
  getNode,
  getNodesByType,
  getPHIContainingNodes,
  getExternalNodes,
  getPathStatistics,
  getAnalyzerConfigFromFile
} from './graph-engine.js';
import type {
  DataNode,
  DataEdge,
  PropagationPath,
  RiskLevel,
  AnalyzerConfig,
  NodeType
} from './data-model.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Simple in-memory state for loaded analysis
interface AnalysisState {
  configPath: string;
  graph: import('./data-model.js').PHIGraph;
  paths: PropagationPath[];
  analyzerConfig: AnalyzerConfig;
  lastUpdated: Date;
}

let analysisState: AnalysisState | null = null;

/**
 * Load analysis from config file
 */
function loadAnalysis(configPath: string, options: Partial<AnalyzerConfig> = {}): AnalysisState {
  console.log(`[API] Loading configuration from: ${configPath}`);
  const configData = yaml.parse(readFileSync(configPath, 'utf-8'));

  const analyzerConfig: AnalyzerConfig = {
    maxDepth: options.maxDepth ?? configData.analyzer?.maxDepth ?? 10,
    riskThreshold: options.riskThreshold ?? configData.analyzer?.riskThreshold ?? 0.5,
    sourceNodeTypes: options.sourceNodeTypes ?? configData.analyzer?.sourceNodeTypes ?? ['database'],
    externalNodeTypes: options.externalNodeTypes ?? configData.analyzer?.externalNodeTypes ?? ['external', 'export_point']
  };

  const graph = buildGraph(configData.nodes || [], configData.edges || []);
  const paths = findAllPaths(graph, analyzerConfig);

  return {
    configPath,
    graph,
    paths: sortPathsByRisk(paths),
    analyzerConfig,
    lastUpdated: new Date()
  };
}

/**
 * Create and configure Express app
 */
export function createApp(): express.Application {
  const app = express();
  app.use(express.json());

  // CORS middleware
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    next();
  });

  // Health check
  app.get('/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      timestamp: new Date().toISOString(),
      loaded: analysisState !== null
    });
  });

  // Load analysis endpoint
  app.post('/load', (req: Request, res: Response) => {
    try {
      const { configPath, maxDepth, riskThreshold } = req.body as {
        configPath: string;
        maxDepth?: number;
        riskThreshold?: number;
      };

      if (!configPath) {
        res.status(400).json({ error: 'configPath is required' });
        return;
      }

      analysisState = loadAnalysis(configPath, { maxDepth, riskThreshold });

      res.json({
        success: true,
        message: 'Analysis loaded successfully',
        stats: {
          nodeCount: analysisState.graph.nodes.size,
          edgeCount: analysisState.graph.edges.size,
          pathCount: analysisState.paths.length,
          lastUpdated: analysisState.lastUpdated
        }
      });
    } catch (err) {
      console.error('[API] Load error:', err);
      res.status(500).json({ error: `Failed to load analysis: ${err}` });
    }
  });

  // Get summary statistics
  app.get('/summary', (_req: Request, res: Response) => {
    if (!analysisState) {
      res.status(400).json({ error: 'No analysis loaded. POST /load first.' });
      return;
    }

    const stats = getPathStatistics(analysisState.paths);
    const nodesByType: Record<NodeType, number> = {} as Record<NodeType, number>;
    for (const node of analysisState.graph.nodes.values()) {
      nodesByType[node.type] = (nodesByType[node.type] || 0) + 1;
    }

    res.json({
      nodeCount: analysisState.graph.nodes.size,
      edgeCount: analysisState.graph.edges.size,
      pathCount: stats.total,
      riskDistribution: {
        critical: stats.critical,
        high: stats.high,
        medium: stats.medium,
        low: stats.low
      },
      pathsWithoutDeidentification: stats.withoutDeidentification,
      nodesByType,
      lastUpdated: analysisState.lastUpdated
    });
  });

  // Get all paths
  app.get('/paths', (req: Request, res: Response) => {
    if (!analysisState) {
      res.status(400).json({ error: 'No analysis loaded. POST /load first.' });
      return;
    }

    let paths = analysisState.paths;

    // Apply filtering
    const { riskLevel, minScore, maxScore, minLength, maxLength, hasUnmasked, nodeType, limit } = req.query;

    if (riskLevel) {
      const levels = (riskLevel as string).split(',') as RiskLevel[];
      paths = paths.filter(p => levels.includes(p.riskLevel));
    }

    if (minScore) {
      paths = paths.filter(p => p.riskScore >= parseFloat(minScore as string));
    }

    if (maxScore) {
      paths = paths.filter(p => p.riskScore <= parseFloat(maxScore as string));
    }

    if (minLength) {
      paths = paths.filter(p => p.length >= parseInt(minLength as string, 10));
    }

    if (maxLength) {
      paths = paths.filter(p => p.length <= parseInt(maxLength as string, 10));
    }

    if (hasUnmasked === 'true') {
      paths = paths.filter(p => p.hasUnmaskedPHI);
    }

    if (nodeType) {
      const targetType = nodeType as NodeType;
      paths = paths.filter(p => p.nodes.some(n => n.node.type === targetType));
    }

    // Apply limit
    const pathLimit = limit ? parseInt(limit as string, 10) : paths.length;
    paths = paths.slice(0, pathLimit);

    res.json({
      total: analysisState.paths.length,
      returned: paths.length,
      paths: paths.map(p => ({
        id: p.id,
        length: p.length,
        riskScore: p.riskScore,
        riskLevel: p.riskLevel,
        hasUnmaskedPHI: p.hasUnmaskedPHI,
        nodeIds: p.nodes.map(n => n.node.id),
        unmaskedSteps: p.unmaskedSteps
      }))
    });
  });

  // Get path by ID
  app.get('/paths/:id', (req: Request, res: Response) => {
    if (!analysisState) {
      res.status(400).json({ error: 'No analysis loaded. POST /load first.' });
      return;
    }

    const path = analysisState.paths.find(p => p.id === req.params.id);
    if (!path) {
      res.status(404).json({
        error: 'Path not found',
        availableIds: analysisState.paths.slice(0, 10).map(p => p.id)
      });
      return;
    }

    res.json({
      id: path.id,
      length: path.length,
      riskScore: path.riskScore,
      riskLevel: path.riskLevel,
      hasUnmaskedPHI: path.hasUnmaskedPHI,
      unmaskedSteps: path.unmaskedSteps,
      nodes: path.nodes.map(n => ({
        sequence: n.sequence,
        node: {
          id: n.node.id,
          name: n.node.name,
          type: n.node.type,
          containsPHI: n.node.containsPHI,
          isExternal: n.node.isExternal,
          deidentificationRules: n.node.deidentificationRules,
          accessControl: n.node.accessControl,
          metadata: n.node.metadata
        },
        incomingEdge: n.incomingEdge ? {
          id: n.incomingEdge.id,
          method: n.incomingEdge.method,
          isMonitored: n.incomingEdge.isMonitored,
          requiresAuth: n.incomingEdge.requiresAuth
        } : null
      }))
    });
  });

  // Get all nodes
  app.get('/nodes', (req: Request, res: Response) => {
    if (!analysisState) {
      res.status(400).json({ error: 'No analysis loaded. POST /load first.' });
      return;
    }

    const { type, containsPHI, isExternal } = req.query;
    let nodes = Array.from(analysisState.graph.nodes.values());

    if (type) {
      nodes = nodes.filter(n => n.type === type);
    }

    if (containsPHI !== undefined) {
      nodes = nodes.filter(n => n.containsPHI === (containsPHI === 'true'));
    }

    if (isExternal !== undefined) {
      nodes = nodes.filter(n => n.isExternal === (isExternal === 'true'));
    }

    res.json({
      total: analysisState.graph.nodes.size,
      returned: nodes.length,
      nodes: nodes.map(n => ({
        id: n.id,
        name: n.name,
        type: n.type,
        description: n.description,
        containsPHI: n.containsPHI,
        isExternal: n.isExternal,
        deidentificationRules: n.deidentificationRules,
        accessControl: n.accessControl,
        metadata: n.metadata
      }))
    });
  });

  // Get node by ID
  app.get('/nodes/:id', (req: Request, res: Response) => {
    if (!analysisState) {
      res.status(400).json({ error: 'No analysis loaded. POST /load first.' });
      return;
    }

    const nodeId = req.params.id as string;
    const node = analysisState.graph.nodes.get(nodeId);
    if (!node) {
      res.status(404).json({ error: 'Node not found' });
      return;
    }

    // Get related paths
    const relatedPaths = analysisState.paths.filter(p =>
      p.nodes.some(n => n.node.id === nodeId)
    );

    res.json({
      id: node.id,
      name: node.name,
      type: node.type,
      description: node.description,
      containsPHI: node.containsPHI,
      isExternal: node.isExternal,
      deidentificationRules: node.deidentificationRules,
      accessControl: node.accessControl,
      metadata: node.metadata,
      relatedPaths: relatedPaths.map(p => ({
        id: p.id,
        riskScore: p.riskScore,
        riskLevel: p.riskLevel
      }))
    });
  });

  // Get risk assessment
  app.get('/risk', (_req: Request, res: Response) => {
    if (!analysisState) {
      res.status(400).json({ error: 'No analysis loaded. POST /load first.' });
      return;
    }

    const stats = getPathStatistics(analysisState.paths);
    const threshold = analysisState.analyzerConfig.riskThreshold;
    const highRiskPaths = analysisState.paths.filter(p => p.riskScore >= threshold);

    // Risk level distribution
    const riskDistribution = {
      critical: analysisState.paths.filter(p => p.riskLevel === 'critical').length,
      high: analysisState.paths.filter(p => p.riskLevel === 'high').length,
      medium: analysisState.paths.filter(p => p.riskLevel === 'medium').length,
      low: analysisState.paths.filter(p => p.riskLevel === 'low').length
    };

    // Top risky nodes (appear in most high-risk paths)
    const nodePathCount = new Map<string, { id: string; name: string; count: number }>();
    for (const path of highRiskPaths) {
      for (const pn of path.nodes) {
        const existing = nodePathCount.get(pn.node.id);
        if (existing) {
          existing.count++;
        } else {
          nodePathCount.set(pn.node.id, {
            id: pn.node.id,
            name: pn.node.name,
            count: 1
          });
        }
      }
    }

    const topRiskyNodes = Array.from(nodePathCount.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    res.json({
      threshold,
      totalPaths: stats.total,
      highRiskPaths: highRiskPaths.length,
      riskDistribution,
      pathsWithoutDeidentification: stats.withoutDeidentification,
      topRiskyNodes
    });
  });

  // Error handling middleware
  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[API] Unhandled error:', err);
    res.status(500).json({ error: 'Internal server error' });
  });

  return app;
}

/**
 * Start the API server
 */
export function startServer(
  port: number = 3000,
  configPath?: string
): { app: express.Application; server: ReturnType<express.Application['listen']> } {
  const app = createApp();

  // Pre-load analysis if config path provided
  if (configPath) {
    console.log(`[API] Pre-loading analysis from: ${configPath}`);
    analysisState = loadAnalysis(configPath);
  }

  const server = app.listen(port, () => {
    console.log(`[API] PHI Leak Path Analyzer API server running on http://localhost:${port}`);
    console.log(`[API] Endpoints:`);
    console.log(`  POST   /load           - Load analysis from config file`);
    console.log(`  GET    /health         - Health check`);
    console.log(`  GET    /summary        - Get analysis summary statistics`);
    console.log(`  GET    /paths          - Get all paths (supports ?riskLevel, ?minScore, ?maxScore, ?limit)`);
    console.log(`  GET    /paths/:id      - Get path details`);
    console.log(`  GET    /nodes          - Get all nodes (supports ?type, ?containsPHI, ?isExternal)`);
    console.log(`  GET    /nodes/:id      - Get node details`);
    console.log(`  GET    /risk           - Get risk assessment summary`);
  });

  return { app, server };
}

// Run if executed directly
const PORT = parseInt(process.env.PORT || '3000', 10);
const CONFIG_PATH = process.env.CONFIG_PATH;

startServer(PORT, CONFIG_PATH);