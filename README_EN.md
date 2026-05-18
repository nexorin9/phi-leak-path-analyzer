# PHI Leak Path Topology Analyzer

PHI Leak Path Analyzer — Models, analyzes, and alerts on PHI (Protected Health Information) propagation paths from databases to external destinations.

## Project Background

In hospital information systems, PHI data (patient names, diagnoses, insurance information, etc.) propagates through multiple channels: database queries, file sharing, API calls, email, etc. This tool models PHI data propagation paths as a directed graph, enumerates all paths from internal databases to external export points, and helps the IT department and security office discover high-risk nodes and desensitization blind spots.

## Core Features

- **Path Topology Modeling**: Models hospital information system data nodes and propagation edges as a directed graph
- **Full Path Enumeration**: BFS/DFS algorithms to enumerate all propagation paths from internal databases to external destinations
- **Risk Assessment Engine**: Evaluates risk level of each path based on desensitization rules and access control configuration
- **CLI Color Report**: Command-line output of high-risk path lists with sorting and filtering support
- **HTML Visualization Report**: Generates printable path graph reports with interactive viewing
- **Batch Analysis Mode**: Supports analyzing multiple configuration files and generating summary reports
- **Risk Trend Tracking**: Compares multiple analysis results and outputs risk change trends

## Tech Stack

- **Node.js / TypeScript**: Graph engine, CLI report generator, API server
- **Python**: Data simulation layer, configuration template generator
- **D3.js / Vis.js**: Graph visualization in HTML reports

## Core Modules

| Module | Description |
|--------|-------------|
| `src/data-model.ts` | Type definitions for data nodes, edges, and paths |
| `src/graph-engine.ts` | Directed graph data structure and basic operations |
| `src/path-enumerator.ts` | BFS/DFS path enumeration algorithms |
| `src/risk-evaluator.ts` | Desensitization rule-based risk assessment engine |
| `src/cli-reporter.ts` | CLI color report generator |
| `src/html-reporter.ts` | HTML visualization report generator |
| `src/config-loader.ts` | YAML/JSON configuration loader |
| `src/api-server.ts` | Optional HTTP API server |

## Directory Structure

```
phi-leak-path-analyzer/
├── src/                    # TypeScript source code
├── config/                 # Node and edge YAML configurations
├── templates/              # HTML report templates
├── python/                 # Python data simulation layer
├── data/                   # Demo data and output results
├── tests/                  # Test files
└── README.md
```

## Quick Start

### Install Dependencies

```bash
npm install
pip install -r requirements.txt
```

### Compile TypeScript

```bash
npm run build
```

### Generate Sample Data

```bash
cd python
python simulate_topology.py --output ../data/demo-topology.yaml
```

### Run Analysis

```bash
# CLI report
node dist/index.js --config config/hospital-demo.yaml --output cli

# HTML report
node dist/index.js --config config/hospital-demo.yaml --output html --output-path report.html
```

## Usage Examples

### CLI Analysis

```bash
# Basic analysis
node dist/index.js --config config/hospital-demo.yaml

# Specify risk threshold
node dist/index.js --config config/hospital-demo.yaml --risk-threshold 0.7

# Specify max path depth
node dist/index.js --config config/hospital-demo.yaml --max-depth 5

# Batch analysis
node dist/index.js --batch --dir ./configs

# Risk trend analysis
node dist/index.js --trend --history-dir ./results
```

### HTML Report

HTML reports support:
- Interactive graph visualization (zoom, pan, node dragging)
- Click nodes to view details
- High-risk path markers
- CSV export
- Print-friendly styles

## Risk Assessment Logic

The system evaluates path risk based on the following factors:

1. **Desensitization Rule Configuration**: Whether nodes on the path lack desensitization rule configuration
2. **Access Control**: Whether nodes on the path lack access control
3. **Path Length**: More nodes in the path means higher risk
4. **Node Type**: Core nodes like databases and file shares have higher risk

## Application Scenarios

- **Compliance Check**: Meets requirements for PHI data protection under "Information Security Technology — Cybersecurity Level Protection"
- **Grade Review Preparation**: Generates PHI propagation path lists to support review material preparation
- **Routine Security Audit**: Regular scanning to discover new high-risk propagation paths
- **Incident Traceability Analysis**: Analyzes possible PHI data leakage paths

## Development Guidelines

This project is developed using Node.js + TypeScript and follows these conventions:

- All source code is placed in the `src/` directory
- Configuration files use YAML format and are placed in the `config/` directory
- HTML templates are placed in the `templates/` directory
- Python scripts are placed in the `python/` directory

## License

MIT

---

## Support the Author

If you find this project helpful, feel free to buy me a coffee! ☕

![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| Chain | Address |
|-------|---------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
