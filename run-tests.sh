#!/bin/bash

set -e  # Exit on error

USE_NETEM=true

# Configuration (can be overridden with command-line args)
OUTPUT_DIR="${1:-test-results}"
TRIALS="${2:-5}"
DOMAINS_FILE="${3:-domains.txt}"
NETWORK_INTERFACE="${4:-eth0}"

TIMESTAMP=$(date +"%Y%m%d-%H%M%S")
TEST_ROOT_DIR="$OUTPUT_DIR/$TIMESTAMP"
PROBE_BIN="./dns-probe"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Test matrix
CACHE_MODES=("warm" "cold" "mixed")

# Network profiles
if [ "$USE_NETEM" == "true" ]; then
    # With tc-netem: test all 3 network conditions
    declare -a NETWORK_PROFILES=(
        "good|0ms|0ms|0%|Ideal network - no impairments"
        "medium|50ms|10ms|0.5%|Typical network - moderate latency and jitter"
        "poor|150ms|30ms|2%|Poor network - high latency, jitter, and packet loss"
    )
else
    # Without tc-netem: only baseline (good) network
    declare -a NETWORK_PROFILES=(
        "good|0ms|0ms|0%|Baseline network - no simulation"
    )
fi

################################################################################
# Functions
################################################################################

apply_network_conditions() {
    local delay=$1
    local jitter=$2
    local loss=$3

    if [ "$USE_NETEM" == "false" ]; then
        return  # Skip network manipulation if disabled
    fi

    echo -e "${YELLOW}Applying network conditions: delay=${delay}, jitter=${jitter}, loss=${loss}${NC}"
    tc qdisc del dev "$NETWORK_INTERFACE" root 2>/dev/null || true

    if [ "$delay" != "0ms" ] || [ "$jitter" != "0ms" ] || [ "$loss" != "0%" ]; then
        tc qdisc add dev "$NETWORK_INTERFACE" root netem delay "$delay" "$jitter" loss "$loss"
        echo -e "${GREEN}Network conditions applied${NC}"
    else
        echo -e "${GREEN}No network impairments (good profile)${NC}"
    fi
}

remove_network_conditions() {
    if [ "$USE_NETEM" == "false" ]; then
        return  # Skip cleanup if not using netem
    fi

    echo -e "${YELLOW}Removing network conditions...${NC}"
    tc qdisc del dev "$NETWORK_INTERFACE" root 2>/dev/null || true
    echo -e "${GREEN}Network conditions removed${NC}"
}

cleanup() {
    echo ""
    echo -e "${YELLOW}Cleaning up...${NC}"
    remove_network_conditions
    echo -e "${GREEN}Cleanup complete${NC}"
}
trap cleanup EXIT

check_requirements() {
    if [ "$USE_NETEM" == "true" ] && [ "$EUID" -ne 0 ]; then
        echo -e "${RED}ERROR: This script must be run as root (for tc-netem network simulation)${NC}"
        echo "Usage: sudo $0 [--no-netem] [output_dir] [trials] [domains_file] [network_interface]"
        exit 1
    fi

    if [ ! -f "$PROBE_BIN" ]; then
        echo -e "${RED}ERROR: Probe binary not found at $PROBE_BIN${NC}"
        echo "Please build it first: go build -o dns-probe ./cmd/probe"
        exit 1
    fi

    if [ ! -f "$DOMAINS_FILE" ]; then
        echo -e "${RED}ERROR: Domains file not found: $DOMAINS_FILE${NC}"
        exit 1
    fi
}

run_test() {
    local protocol=$1
    local resolver=$2
    local net_name=$3
    local cache_mode=$4
    local test_num=$5
    local total_tests=$6

    OUTPUT_FILE="$TEST_ROOT_DIR/${protocol}-${resolver}-${net_name}-${cache_mode}.jsonl"

    echo -e "${BLUE}[$test_num/$total_tests]${NC} Testing: ${GREEN}$protocol${NC} | ${YELLOW}$resolver${NC} | ${CYAN}$net_name${NC} | ${BLUE}$cache_mode${NC}"
    echo "  Output: $OUTPUT_FILE"

    # Run the probe and capture output
    if $PROBE_BIN run \
        --modes="$protocol" \
        --resolvers="$resolver" \
        --domains="$DOMAINS_FILE" \
        --trials="$TRIALS" \
        --cache-mode="$cache_mode" \
        --output="$OUTPUT_FILE"; then

        # Check if output file was actually created and has content
        if [ -f "$OUTPUT_FILE" ] && [ -s "$OUTPUT_FILE" ]; then
            echo -e "  ${GREEN}✓ Complete${NC} ($(wc -l < "$OUTPUT_FILE") measurements)"
        else
            echo -e "  ${RED}✗ Failed${NC} (no output generated)"
        fi
    else
        echo -e "  ${RED}✗ Failed${NC} (probe error: $?)"
    fi
    echo ""
}

################################################################################
# Main Execution
################################################################################

check_requirements

mkdir -p "$TEST_ROOT_DIR"

# Calculate total tests
if [ "$USE_NETEM" == "true" ]; then
    TOTAL_TESTS=63
else
    TOTAL_TESTS=21
fi

echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN}DNS Privacy Protocol Testing${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""
echo -e "${BLUE}Configuration:${NC}"
echo "  Output Directory: $TEST_ROOT_DIR"
echo "  Trials per test: $TRIALS"
echo "  Domains file: $DOMAINS_FILE"
if [ "$USE_NETEM" == "true" ]; then
    echo "  Network interface: $NETWORK_INTERFACE"
    echo "  Network simulation: ENABLED (tc-netem)"
else
    echo "  Network simulation: DISABLED (baseline only)"
fi
echo ""
echo -e "${BLUE}Test Plan:${NC}"
if [ "$USE_NETEM" == "true" ]; then
    echo "  DoH × 3 resolvers × 3 networks × 3 cache = 27 tests"
    echo "  DoT × 3 resolvers × 3 networks × 3 cache = 27 tests"
    echo "  ODoH × 1 resolver × 3 networks × 3 cache = 9 tests"
else
    echo "  DoH × 3 resolvers × 1 network × 3 cache = 9 tests"
    echo "  DoT × 3 resolvers × 1 network × 3 cache = 9 tests"
    echo "  ODoH × 1 resolver × 1 network × 3 cache = 3 tests"
fi
echo ""
echo -e "${GREEN}Total unique tests: $TOTAL_TESTS${NC}"
echo ""
echo -e "${YELLOW}Note: DoH-Cloudflare data will be used for both:${NC}"
echo "  - Study 1: DoH vs DoT comparison"
echo "  - Study 2: ODoH baseline"
echo ""

test_num=0

################################################################################
# Run all tests organized by network profile
################################################################################

for network_profile in "${NETWORK_PROFILES[@]}"; do
    IFS='|' read -r net_name net_delay net_jitter net_loss net_desc <<< "$network_profile"

    echo ""
    echo -e "${CYAN}=======================================${NC}"
    echo -e "${CYAN}Network Profile: $net_name${NC}"
    echo -e "${CYAN}$net_desc${NC}"
    echo -e "${CYAN}=======================================${NC}"
    echo ""

    apply_network_conditions "$net_delay" "$net_jitter" "$net_loss"
    sleep 2

    # DoH tests for all resolvers
    for resolver in "cloudflare" "google" "quad9"; do
        for cache_mode in "${CACHE_MODES[@]}"; do
            test_num=$((test_num + 1))
            run_test "doh" "$resolver" "$net_name" "$cache_mode" "$test_num" "$TOTAL_TESTS"
        done
    done

    # DoT tests for all resolvers
    for resolver in "cloudflare" "google" "quad9"; do
        for cache_mode in "${CACHE_MODES[@]}"; do
            test_num=$((test_num + 1))
            run_test "dot" "$resolver" "$net_name" "$cache_mode" "$test_num" "$TOTAL_TESTS"
        done
    done

    # ODoH tests for Cloudflare only
    for cache_mode in "${CACHE_MODES[@]}"; do
        test_num=$((test_num + 1))
        run_test "odoh" "cloudflare" "$net_name" "$cache_mode" "$test_num" "$TOTAL_TESTS"
    done

    remove_network_conditions
    sleep 1
done

################################################################################
# Generate manifest
################################################################################

MANIFEST_FILE="$TEST_ROOT_DIR/test-manifest.txt"
cat > "$MANIFEST_FILE" <<EOF
DNS Privacy Protocol Testing - Unified Test Run
================================================

Test Date: $TIMESTAMP
Total Tests: $TOTAL_TESTS

Configuration:
- Trials per test: $TRIALS
- Domains file: $DOMAINS_FILE
- Network interface: $NETWORK_INTERFACE

Test Matrix:
- DoH: Cloudflare, Google, Quad9 (27 tests)
- DoT: Cloudflare, Google, Quad9 (27 tests)
- ODoH: Cloudflare only (9 tests)

Cache Modes: ${CACHE_MODES[*]}

Network Profiles:
EOF

for network_profile in "${NETWORK_PROFILES[@]}"; do
    IFS='|' read -r net_name net_delay net_jitter net_loss net_desc <<< "$network_profile"
    echo "  - $net_name: delay=$net_delay, jitter=$net_jitter, loss=$net_loss ($net_desc)" >> "$MANIFEST_FILE"
done

echo "" >> "$MANIFEST_FILE"
echo "Files generated:" >> "$MANIFEST_FILE"
ls -1 "$TEST_ROOT_DIR"/*.jsonl >> "$MANIFEST_FILE"

echo "" >> "$MANIFEST_FILE"
cat >> "$MANIFEST_FILE" <<EOF

Data Usage:
-----------
Study 1 (DoH vs DoT): Use all doh-* and dot-* files
Study 2 (ODoH Tradeoff): Use doh-cloudflare-* and odoh-cloudflare-* files
EOF

################################################################################
# Summary
################################################################################

echo ""
echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN}Testing Complete${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""
echo "Tests completed: $test_num"
echo "Results: $TEST_ROOT_DIR"
echo "Manifest: $MANIFEST_FILE"
echo ""
echo -e "${BLUE}Study 1 (DoH vs DoT):${NC}"
echo "  Files: doh-*.jsonl, dot-*.jsonl (54 files)"
echo ""
echo -e "${BLUE}Study 2 (ODoH Tradeoff):${NC}"
echo "  Files: doh-cloudflare-*.jsonl, odoh-cloudflare-*.jsonl (18 files)"
echo "  Note: Uses same DoH-Cloudflare data as Study 1"
echo ""
echo -e "${GREEN}All testing complete!${NC}"
