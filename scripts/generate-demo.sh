#!/bin/bash
# Generate demo data using Python simulator
# Then run analysis on the generated data

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

echo "=========================================="
echo "PHI Leak Path Analyzer - Demo Data Generator"
echo "=========================================="
echo ""

cd "$PROJECT_DIR"

# Check Python availability
if ! command -v python3 &> /dev/null && ! command -v python &> /dev/null; then
    echo "[!] Python not found. Skipping demo data generation."
    echo "[*] Using existing config files in config/"
    exit 0
fi

# Use python3 or python
PYTHON_CMD="python3"
if ! command -v python3 &> /dev/null; then
    PYTHON_CMD="python"
fi

# Generate demo data
echo "[*] Generating demo topology data..."
$PYTHON_CMD python/simulate_topology.py --nodes 25 --edges 40 --output data

echo ""
echo "[*] Running analysis on generated data..."
node dist/index.js --config data/full-topology.yaml --output cli

echo ""
echo "=========================================="
echo "Demo complete!"
echo "=========================================="