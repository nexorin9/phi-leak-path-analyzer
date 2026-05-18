/**
 * PHI Leak Path Analyzer - Data Model
 * Defines types for data nodes, edges, paths, and risk assessment
 */

// Node types in the PHI propagation graph
export type NodeType =
  | 'database'      // Internal database containing PHI
  | 'file_share'    // File server or shared directory
  | 'api_endpoint' // API service that can receive/send PHI
  | 'mail_server'   // Email server
  | 'export_point'  // External export point (report, USB, etc.)
  | 'application'   // Application server
  | 'user'          // End user terminal
  | 'external';     // External system outside hospital network

// Risk level for nodes and paths
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

// Data node representing a system component that stores or processes PHI
export interface DataNode {
  id: string;
  name: string;
  type: NodeType;
  description?: string;
  // De-identification rules: if empty, PHI is not masked
  deidentificationRules?: string[];
  // Access control: roles that can access this node
  accessControl?: string[];
  // Does this node contain PHI?
  containsPHI: boolean;
  // Is this node externally accessible?
  isExternal: boolean;
  // Custom metadata
  metadata?: Record<string, unknown>;
}

// Edge representing PHI propagation between nodes
export interface DataEdge {
  id: string;
  sourceId: string;
  targetId: string;
  // Propagation method
  method: 'query' | 'file_copy' | 'api_call' | 'email' | 'export' | 'manual' | 'other';
  // Is this a monitored channel?
  isMonitored: boolean;
  // Does this edge require authentication?
  requiresAuth: boolean;
  // Description of the edge
  description?: string;
  // Custom metadata
  metadata?: Record<string, unknown>;
}

// Path node in a propagation path (with sequence info)
export interface PathNode {
  node: DataNode;
  // How did we reach this node? (edge used to get here)
  incomingEdge?: DataEdge;
  // Sequence number in the path
  sequence: number;
}

// A complete path from source (database) to external export point
export interface PropagationPath {
  id: string;
  nodes: PathNode[];
  // Total number of nodes in path
  length: number;
  // Risk score (0-1, higher = more risky)
  riskScore: number;
  // Risk level
  riskLevel: RiskLevel;
  // Is this path lacking deidentification at any step?
  hasUnmaskedPHI: boolean;
  // Path that lack deidentification at masked steps
  unmaskedSteps: string[];
}

// Graph containing nodes and edges
export interface PHIGraph {
  nodes: Map<string, DataNode>;
  edges: Map<string, DataEdge>;
  // Adjacency list for efficient traversal
  adjacencyList: Map<string, string[]>; // nodeId -> [targetNodeIds]
  reverseAdjacencyList: Map<string, string[]>; // nodeId -> [sourceNodeIds]
}

// Configuration for the analyzer
export interface AnalyzerConfig {
  // Maximum path depth to explore
  maxDepth: number;
  // Risk threshold for reporting (paths above this are reported)
  riskThreshold: number;
  // Source node types (starting points for path enumeration)
  sourceNodeTypes: NodeType[];
  // External node types (endpoints to reach)
  externalNodeTypes: NodeType[];
}

// Analysis result
export interface AnalysisResult {
  config: AnalyzerConfig;
  graph: PHIGraph;
  paths: PropagationPath[];
  // Statistics
  statistics: {
    totalNodes: number;
    totalEdges: number;
    totalPaths: number;
    highRiskPaths: number;
    criticalRiskPaths: number;
    pathsWithoutDeidentification: number;
  };
}

// CLI report format
export interface CLIReport {
  title: string;
  timestamp: string;
  config: AnalyzerConfig;
  summary: {
    totalPaths: number;
    highRiskPaths: number;
    criticalRiskPaths: number;
    nodesByType: Record<NodeType, number>;
  };
  paths: PropagationPath[];
  recommendations: string[];
}

// HTML report data
export interface HTMLReportData {
  title: string;
  timestamp: string;
  summary: AnalysisResult['statistics'];
  paths: PropagationPath[];
  graph: PHIGraph;
}