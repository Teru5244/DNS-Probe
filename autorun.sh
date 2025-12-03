#!/bin/bash

set -e

# Parse arguments
if [ "$#" -lt 2 ]; then
    echo "Usage: $0 <runs> <interval_mins> [trials] [domains_file] [network_interface]"
    echo ""
    echo "Arguments:"
    echo "  runs           - Number of times to run the test"
    echo "  interval_mins  - Interval between test initiations (in minutes)"
    echo "  trials         - Optional: Number of trials per test (default: 10)"
    echo "  domains_file   - Optional: Path to domains file (default: domains.txt)"
    echo "  network_interface - Optional: Network interface for tc-netem (default: eth0)"
    echo ""
    echo "Example:"
    echo "  sudo $0 5 30 10 domains.txt eth0"
    exit 1
fi

RUNS=$1
INTERVAL_MINS=$2
shift 2

# Remaining args are passed to run-tests.sh
TEST_ARGS="$@"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Validate inputs
if ! [[ "$RUNS" =~ ^[0-9]+$ ]] || [ "$RUNS" -lt 1 ]; then
    echo -e "${RED}ERROR: runs must be a positive integer${NC}"
    exit 1
fi

if ! [[ "$INTERVAL_MINS" =~ ^[0-9]+$ ]] || [ "$INTERVAL_MINS" -lt 1 ]; then
    echo -e "${RED}ERROR: interval_mins must be a positive integer${NC}"
    exit 1
fi

# Check root if needed
if [ "$NEEDS_ROOT" == "true" ] && [ "$EUID" -ne 0 ]; then
    echo -e "${RED}ERROR: Root access required when using --netem${NC}"
    echo "Run with: sudo $0 $RUNS $INTERVAL_MINS $TEST_ARGS"
    exit 1
fi

# Check if test script exists
TEST_SCRIPT="./run-tests.sh"
if [ ! -f "$TEST_SCRIPT" ]; then
    echo -e "${RED}ERROR: Test script not found: $TEST_SCRIPT${NC}"
    exit 1
fi

# Output base directory
OUTPUT_BASE="outputs"
mkdir -p "$OUTPUT_BASE"

INTERVAL_SECS=$((INTERVAL_MINS * 60))

echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN}Repeated Test Execution${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""
echo -e "${BLUE}Configuration:${NC}"
echo "  Total runs: $RUNS"
echo "  Interval: $INTERVAL_MINS minutes ($INTERVAL_SECS seconds)"
echo "  Output base: $OUTPUT_BASE/"
echo "  Test args: $TEST_ARGS"
echo ""
echo -e "${GREEN}Total estimated time: $(( (RUNS - 1) * INTERVAL_MINS )) minutes (plus test execution time)${NC}"
echo ""
read -p "Press Enter to start (Ctrl+C to cancel)..."
echo ""

# Generate timestamp for this run (YYYYMMDD-HHMM)
RUN_TIMESTAMP=$(date +"%Y%m%d-%H%M")
OUTPUT_DIR="$OUTPUT_BASE/run-$RUN_TIMESTAMP"

# Run tests
for ((run=1; run<=RUNS; run++)); do
    # Calculate next run time before starting
    NEXT_RUN_TIME=$(($(date +%s) + INTERVAL_SECS))

    echo ""
    echo -e "${CYAN}========================================${NC}"
    echo -e "${CYAN}Run $run/$RUNS${NC}"
    echo -e "${CYAN}Started: $(date)${NC}"
    echo -e "${CYAN}========================================${NC}"
    echo ""

    # Run the test script
    START_TIME=$(date +%s)

    # Pass output dir as first arg, then other args
    # Need to reconstruct args properly
    $TEST_SCRIPT "$OUTPUT_DIR" $TEST_ARGS

    END_TIME=$(date +%s)
    DURATION=$((END_TIME - START_TIME))

    echo ""
    echo -e "${GREEN}Run $run/$RUNS completed in ${DURATION}s${NC}"
    echo -e "${GREEN}Results saved to: $OUTPUT_DIR${NC}"

    # If not the last run, wait until next scheduled time
    if [ $run -lt $RUNS ]; then
        CURRENT_TIME=$(date +%s)
        SLEEP_TIME=$((NEXT_RUN_TIME - CURRENT_TIME))

        if [ $SLEEP_TIME -gt 0 ]; then
            SLEEP_MINS=$((SLEEP_TIME / 60))
            SLEEP_SECS=$((SLEEP_TIME % 60))

            echo ""
            echo -e "${YELLOW}Waiting $SLEEP_MINS minutes $SLEEP_SECS seconds until next run...${NC}"
            echo -e "${YELLOW}Next run at: $(date -d @$NEXT_RUN_TIME)${NC}"

            sleep $SLEEP_TIME
        else
            echo ""
            echo -e "${YELLOW}Warning: Previous run took longer than interval. Starting next run immediately.${NC}"
        fi
    fi
done

echo ""
echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN}All Runs Complete${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""
echo "Completed $RUNS runs"
echo "Results saved in: $OUTPUT_BASE/"
echo ""
echo -e "${BLUE}Summary:${NC}"
ls -lh "$OUTPUT_BASE"
echo ""
echo -e "${GREEN}Done!${NC}"
