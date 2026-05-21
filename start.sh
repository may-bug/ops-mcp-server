#!/bin/bash
# MCP Server Collector - Linux Startup Script
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONFIG="${1:-$SCRIPT_DIR/config.yaml}"
LOG_LEVEL="${LOG_LEVEL:-info}"
LOG_FORMAT="${LOG_FORMAT:-json}"

if [ ! -f "$CONFIG" ]; then
    echo "Error: Config file not found: $CONFIG"
    echo "Usage: $0 [config.yaml]"
    exit 1
fi

echo "Starting MCP Server Collector..."
echo "  Config:    $CONFIG"
echo "  Log Level: $LOG_LEVEL"
echo "  Log Format: $LOG_FORMAT"

exec "$SCRIPT_DIR/mcp-server" \
    --config "$CONFIG" \
    --log-level "$LOG_LEVEL" \
    --log-format "$LOG_FORMAT"
