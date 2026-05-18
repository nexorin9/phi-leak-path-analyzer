#!/bin/bash
# Quick start script for PHI Leak Path Analyzer
# Usage: ./scripts/quick-start.sh [config-file]

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
CONFIG_FILE="${1:-config/hospital-demo.yaml}"

echo "=========================================="
echo "PHI Leak Path Analyzer - Quick Start"
echo "=========================================="
echo ""

cd "$PROJECT_DIR"

# Check if dist exists, build if needed
if [ ! -f "dist/index.js" ]; then
    echo "[*] Build artifacts not found, compiling..."
    npm run build
    echo ""
fi

# Run analysis
echo "[*] Running PHI path analysis..."
echo "[*] Config: $CONFIG_FILE"
echo ""

node dist/index.js --config "$CONFIG_FILE" --output cli

echo ""
echo "=========================================="
echo "Analysis complete!"
echo "=========================================="