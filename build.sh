#!/bin/bash
# PHI Leak Path Analyzer - Build Script
# Compiles TypeScript and prepares Python dependencies

set -e

echo "=========================================="
echo "PHI Leak Path Analyzer - Build Script"
echo "=========================================="
echo ""

# Get the script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "[1/4] Cleaning previous build artifacts..."
rm -rf dist/
rm -rf node_modules/.cache/
echo "      Done."

echo ""
echo "[2/4] Installing Node.js dependencies..."
npm install
echo "      Done."

echo ""
echo "[3/4] Compiling TypeScript..."
npm run build
echo "      Done."

echo ""
echo "[4/4] Verifying build output..."
if [ -f "dist/index.js" ]; then
    echo "      Build successful!"
    echo "      Output: dist/index.js"
else
    echo "      ERROR: Build failed - dist/index.js not found"
    exit 1
fi

echo ""
echo "=========================================="
echo "Build completed successfully!"
echo "=========================================="
echo ""
echo "Next steps:"
echo "  1. (Optional) Install Python dependencies: pip install -r requirements.txt"
echo "  2. Run analysis: node dist/index.js --config config/hospital-demo.yaml"
echo "  3. For more options: node dist/index.js --help"
echo ""