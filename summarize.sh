#!/bin/bash

set -e

# Check arguments
if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <input_path>"
    echo ""
    echo "Examples:"
    echo "  $0 outputs/run-1                    # Process directory"
    echo "  $0 outputs/run-1/test.jsonl         # Process single file"
    echo "  $0 outputs/                         # Process all subdirectories"
    exit 1
fi

INPUT_PATH="$1"
PROBE_BIN="./dns-probe"
SUMMARY_BASE="summary"

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
RED='\033[0;31m'
NC='\033[0m'

# Check if probe binary exists
if [ ! -f "$PROBE_BIN" ]; then
    echo -e "${RED}ERROR: Probe binary not found at $PROBE_BIN${NC}"
    echo "Please build it first: go build -o dns-probe ./cmd/probe"
    exit 1
fi

# Check if input exists
if [ ! -e "$INPUT_PATH" ]; then
    echo -e "${RED}ERROR: Input path does not exist: $INPUT_PATH${NC}"
    exit 1
fi

echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN}JSONL Summary Generator${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""

# Function to process a single JSONL file
process_file() {
    local input_file="$1"

    local rel_path="${input_file#./}"

    local output_file="$SUMMARY_BASE/${rel_path%.jsonl}-summary.json"

    local output_dir=$(dirname "$output_file")
    mkdir -p "$output_dir"

    echo -e "${BLUE}Processing:${NC} $input_file"
    echo -e "  ${BLUE}→${NC} $output_file"

    if $PROBE_BIN inspect --input="$input_file" > "$output_file" 2>/dev/null; then
        echo -e "  ${GREEN}✓ Complete${NC}"
    else
        echo -e "  ${RED}✗ Failed${NC}"
        rm -f "$output_file"  # Remove empty/failed output
    fi
}

# Process input
if [ -f "$INPUT_PATH" ]; then
    if [[ "$INPUT_PATH" == *.jsonl ]]; then
        echo "Mode: Single file"
        echo ""
        process_file "$INPUT_PATH"
    else
        echo -e "${RED}ERROR: File must be a .jsonl file${NC}"
        exit 1
    fi

elif [ -d "$INPUT_PATH" ]; then
    echo "Mode: Directory"
    echo "Scanning: $INPUT_PATH"
    echo ""

    jsonl_files=$(find "$INPUT_PATH" -type f -name "*.jsonl" | sort)

    if [ -z "$jsonl_files" ]; then
        echo -e "${RED}No .jsonl files found in $INPUT_PATH${NC}"
        exit 1
    fi

    file_count=$(echo "$jsonl_files" | wc -l)
    echo "Found $file_count JSONL file(s)"
    echo ""

    current=0
    while IFS= read -r jsonl_file; do
        current=$((current + 1))
        echo "[$current/$file_count]"
        process_file "$jsonl_file"
        echo ""
    done <<< "$jsonl_files"

else
    echo -e "${RED}ERROR: Input path is neither a file nor directory${NC}"
    exit 1
fi

echo ""
echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN}Summary Complete${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""
echo "Summary files saved to: $SUMMARY_BASE/"
echo ""

# Show directory structure
if command -v tree &> /dev/null; then
    tree -L 2 "$SUMMARY_BASE" 2>/dev/null || ls -R "$SUMMARY_BASE"
else
    echo "Directory structure:"
    find "$SUMMARY_BASE" -type f -name "*.json" | head -20
    total=$(find "$SUMMARY_BASE" -type f -name "*.json" | wc -l)
    if [ $total -gt 20 ]; then
        echo "... and $((total - 20)) more files"
    fi
fi

echo ""
echo -e "${GREEN}Done!${NC}"
