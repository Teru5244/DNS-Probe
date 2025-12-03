# DNS Probe

`dns-probe` is a measurement harness designed to quantify the performance of encrypted DNS protocols. It supports head-to-head measurements of DNS-over-TLS (DoT), DNS-over-HTTPS (DoH), and Oblivious DoH (ODoH) under controlled network conditions and cache states.

This tool isolates transport-layer latency from upstream resolution time and includes support for network impairment simulation (jitter/loss via Linux tc-netem), cache state manipulation, and experimental Encrypted Client Hello (ECH) detection.

## Project Structure

```
./
├── cmd/
│   └── probe/
│        └── main.go
├── pkg/
│   ├── config/
│        └── config.go
│   └── probe/
│        └── probe.go
├── run-tests.sh
├── autorun.sh
├── summarize.sh
├── resolvers.yaml
└── domains.txt
└── go.mod
└── go.sum
```

## Features

- **Multi-Protocol Support:** Benchmarks DoT (RFC 7858), DoH (RFC 8484), and ODoH (RFC 9230).
- **ECH Detection:** Probes for Encrypted Client Hello advertisement via SVCB/HTTPS records and attempts TLS 1.3 connections.
- **Cache State Simulation:**
  - **Warm:** Repeated queries to measure transport latency.
  - **Cold:** Randomized subdomains ([random].example.com) to force full upstream resolution.
  - **Mixed:** Stochastic mix of warm and cold queries.
- **Network Impairment:** Uses Linux `tc-netem` to simulate packet loss, latency, and jitter.
- **Data Measurements:** Measures P50/P95 latency, success rates, throughput, and byte sizes (request/response/total). Also shows the raw DSN response code.
- **Reproducibility:** Deterministic seeding and customizable automatic execution.


## Network Simulation Details

This tool uses the Linux Traffic Control (tc) subsystem with the netem scheduler.  
Rules are applied to the egress root qdisc of the specified network interface.

**Warning:** The scripts flush existing tc rules during execution.  
Do **not** run on a production server that shares the affected network interface.

## Requirements

- **OS:** Linux (required for network simulation)
- **Go:** Version 1.24+
- **Root Privileges:** Only required when using network simulation (run-tests.sh with netem enabled).



## Installation

### 1. Clone the repository:
```bash
git clone https://github.com/teru5244/dns-probe.git
cd dns-probe
```   

### 2. Build the binary:
```bash
go build -o dns-probe ./cmd/probe
```

## Configuration

The probe relies on two configuration files in the project root.

### 1. resolvers.yaml

Defines protocol endpoints for target resolvers.

```yaml
cloudflare:
  display_name: "Cloudflare Public DNS (1.1.1.1)"
  enabled: true
  doh_url: https://cloudflare-dns.com/dns-query
  dot_host: 1.1.1.1
  dot_port: 853
  dot_sni: cloudflare-dns.com
  odoh_target_url: https://odoh.cloudflare-dns.com
  odoh_relay_url: https://odoh-relay.edgecompute.app
```

### 2. domains.txt

A newline-separated list of domains to query:

```
example.com
wikipedia.org
google.com
...
```

## Usage

The tool provides two operational modes:

- run — performs measurements
- inspect — processes and summarizes JSONL logs

### 1. Run

Execute a probe run with custom parameters:

```bash
./dns-probe run [flags]
```

**Available Flags:**

```
--modes         # protocols to test (doh,dot,odoh,ech,ech-dns,ech-conn)
--resolvers     # comma-separated resolver keys (cloudflare,google)
--domains       # path to domain list (default: domains.txt)
--trials        # number of trials per domain (default: 1)
--output        # output file path (default: run.jsonl)
--cache-mode    # one of: (warm, cold, mixed, auto)
--ech-enabled   # optionally include ECH detection
```

**Example**

```bash
./dns-probe run \
  --modes=doh,dot \
  --resolvers=cloudflare,quad9 \
  --cache-mode=cold \
  --trials=5 \
  --output=manual_test.jsonl
```

### 2. Inspect

Generate aggregated statistics from a JSONL log:

```bash
./dns-probe inspect --input=test-results.jsonl
```

Outputs include:

- mean latency  
- P50 / P95 latency  
- success rate  
- throughput  
- average request/response byte sizes  

## Automation Scripts

### 1. run-tests.sh — Full Test Suite

Executes all protocols, resolvers, and cache states, optionally with network impairment.

```bash
sudo ./run-tests.sh [output_dir] [trials] [domains_file] [network_interface]
```

**Default values:**

```
output_dir = test-results
trials = 5
domains_file = domains.txt
network_interface = eth0
```

**Network profiles applied:**

- **Good:** 0ms delay, 0ms jitter, 0% loss  
- **Medium:** 50ms delay, 10ms jitter, 0.5% loss  
- **Poor:** 150ms delay, 30ms jitter, 2% loss  

For simplicity, network simulation has to be manually turned off. To turn off network simulation, go to `run-text.sh` and set:

```bash
USE_NETEM=false
```

**Example**

```bash
sudo ./run-tests.sh ./results 5 domains.txt eth0
```

### 2. autorun.sh — Longitudinal Testing

Runs the entire suite repeatedly on a schedule.

```bash
sudo ./autorun.sh <runs> <interval_mins> [trials] [domains] [interface]
```

**Example:**

24 runs, 60-minute intervals:

```bash
sudo ./autorun.sh 24 60 10 domains.txt eth0
```

**Output directory:**

```
./output
├── run-YYYYMMDD-HHMM/
│   └── YYYYMMDD-HHMMSS/
│   └── ...
├── ...
```

### 3. summarize.sh — Batch Log Processing

Prints out the basic summary of a single run.

```bash
./summarize.sh <input_directory_or_file>
```

Example:

```bash
./summarize.sh ./results/20251126-120000/
```

## Output Data Format

### Raw JSONL Log Example

```json
{
  "timestamp": "2025-11-26T05:56:00.356Z",
  "resolver": "Cloudflare Public DNS (1.1.1.1)",
  "mode": "odoh",
  "domain": "example.com",
  "latency_ms": 19.544,
  "success": true,
  "cache_state": "warm",
  "request_bytes": 118,
  "response_bytes": 166,
  "total_bytes": 284,
  "dns_rcode": "NOERROR"
}
```

### Summary JSON Example

```json
{
  "Cloudflare Public DNS (1.1.1.1)": {
    "doh": {
      "p50_latency_ms": 6.4,
      "p95_latency_ms": 12.8,
      "success_rate": 1.0,
      "avg_total_bytes": 99.9,
      "overhead_ratio": 0.4
    }
  }
}
```
