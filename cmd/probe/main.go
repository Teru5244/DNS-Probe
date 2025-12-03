package main

import (
	"bufio"
	"dns-privacy-probe/pkg/config"
	"dns-privacy-probe/pkg/probe"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/montanaflynn/stats"
)

type LogEntry struct {
	Timestamp     time.Time `json:"timestamp"`
	Resolver      string    `json:"resolver"`
	Mode          string    `json:"mode"`
	Domain        string    `json:"domain"`
	Latency       float64   `json:"latency_ms"`
	Success       bool      `json:"success"`
	Error         string    `json:"error,omitempty"`
	Trial         int       `json:"trial"`

	// ECH-related fields
	ECH           bool      `json:"ech,omitempty"`
	ECHConfig     string    `json:"ech_config,omitempty"`
	ECHAdvertised bool      `json:"ech_advertised,omitempty"`
	TLSVersion    string    `json:"tls_version,omitempty"`
	CipherSuite   string    `json:"cipher_suite,omitempty"`

	// Cache-related fields
	CacheState    string    `json:"cache_state,omitempty"`
	ColdLabel     string    `json:"cold_label,omitempty"`

	// Packet size fields
	RequestSize   int       `json:"request_bytes,omitempty"`
	ResponseSize  int       `json:"response_bytes,omitempty"`
	TotalBytes    int       `json:"total_bytes,omitempty"`

	// DNS response details
	DNSRcode      string    `json:"dns_rcode,omitempty"`
	AnswerCount   int       `json:"answer_count,omitempty"`
	AuthorityCount int      `json:"authority_count,omitempty"`
	AdditionalCount int     `json:"additional_count,omitempty"`
	Truncated     bool      `json:"truncated,omitempty"`
}

type Summary struct {
	// Latency percentiles and statistics
	P25              float64 `json:"p25_latency_ms"`
	P50              float64 `json:"p50_latency_ms"`
	P75              float64 `json:"p75_latency_ms"`
	P90              float64 `json:"p90_latency_ms"`
	P95              float64 `json:"p95_latency_ms"`
	P99              float64 `json:"p99_latency_ms"`
	P999             float64 `json:"p999_latency_ms"`

	// Statistical measures
	Mean             float64 `json:"mean_latency_ms"`
	Median           float64 `json:"median_latency_ms"`
	StdDev           float64 `json:"stddev_latency_ms"`
	Min              float64 `json:"min_latency_ms"`
	Max              float64 `json:"max_latency_ms"`

	// Success metrics
	SuccessRate      float64 `json:"success_rate"`
	FailureRate      float64 `json:"failure_rate"`
	Total            int     `json:"total_probes"`
	SuccessCount     int     `json:"success_count"`
	FailureCount     int     `json:"failure_count"`

	// Throughput
	TotalDuration    float64 `json:"total_duration_seconds,omitempty"`
	QueriesPerSecond float64 `json:"queries_per_second,omitempty"`

	// Packet size statistics
	AvgRequestBytes  float64 `json:"avg_request_bytes"`
	AvgResponseBytes float64 `json:"avg_response_bytes"`
	AvgTotalBytes    float64 `json:"avg_total_bytes"`
	MinRequestBytes  int     `json:"min_request_bytes"`
	MaxRequestBytes  int     `json:"max_request_bytes"`
	MinResponseBytes int     `json:"min_response_bytes"`
	MaxResponseBytes int     `json:"max_response_bytes"`

	// Efficiency metrics
	OverheadRatio    float64 `json:"overhead_ratio"`
	BytesPerQuery    float64 `json:"bytes_per_query"`

	// DNS response statistics
	DNSStats         DNSResponseStats `json:"dns_response_stats,omitempty"`
}

// DNSResponseStats contains DNS-specific response analysis
type DNSResponseStats struct {
	RcodeDistribution map[string]int `json:"rcode_distribution"`
	AvgAnswerCount    float64        `json:"avg_answer_count"`
	AvgAuthorityCount float64        `json:"avg_authority_count"`
	AvgAdditionalCount float64       `json:"avg_additional_count"`
	TruncationRate    float64        `json:"truncation_rate"`
	TruncationCount   int            `json:"truncation_count"`
	ResponsesAnalyzed int            `json:"responses_analyzed"`
}

// CacheQuery represents the result of cache mode query name generation
type CacheQuery struct {
	QueryName  string
	CacheState string
	ColdLabel  string
}

// generateRandomLabel creates a random alphanumeric label of specified length
func generateRandomLabel(length int) string {
	if length < 1 {
		length = 1
	}
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	result := make([]byte, length)
	for i := range result {
		result[i] = charset[rand.Intn(len(charset))]
	}
	return string(result)
}

// generates a query name based on cache mode
func makeQueryName(domain, cacheMode string, coldFrac float64, randLen int) CacheQuery {
	mode := cacheMode
	if mode == "auto" {
		mode = "warm"
	}

	switch mode {
	case "warm":
		return CacheQuery{
			QueryName:  domain,
			CacheState: "warm",
			ColdLabel:  "",
		}
	case "cold":
		label := generateRandomLabel(randLen)
		return CacheQuery{
			QueryName:  label + "." + domain,
			CacheState: "cold",
			ColdLabel:  label,
		}
	case "mixed":
		// Ensure coldFrac is between 0 and 1
		if coldFrac < 0 {
			coldFrac = 0
		}
		if coldFrac > 1 {
			coldFrac = 1
		}

		doCold := rand.Float64() < coldFrac
		if doCold {
			label := generateRandomLabel(randLen)
			return CacheQuery{
				QueryName:  label + "." + domain,
				CacheState: "cold",
				ColdLabel:  label,
			}
		}
		return CacheQuery{
			QueryName:  domain,
			CacheState: "warm",
			ColdLabel:  "",
		}
	default:
		// Fallback to warm
		return CacheQuery{
			QueryName:  domain,
			CacheState: "warm",
			ColdLabel:  "",
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: probe [run|inspect]")
		return
	}

	switch os.Args[1] {
	case "run":
		runProbes()
	case "inspect":
		inspectLogs()
	default:
		fmt.Println("Usage: probe [run|inspect]")
	}
}

func runProbes() {
	runCmd := flag.NewFlagSet("run", flag.ExitOnError)
	modesStr := runCmd.String("modes", "doh,dot,odoh", "Comma-separated list of modes to test (doh, dot, odoh, ech, ech-dns, ech-conn)")
	resolversStr := runCmd.String("resolvers", "cloudflare,google,quad9", "Comma-separated list of resolvers to test")
	domainsFile := runCmd.String("domains", "domains.txt", "Path to the domains file")
	trials := runCmd.Int("trials", 1, "Number of trials to run for each domain")
	outputFile := runCmd.String("output", "run.jsonl", "Path to the output JSONL file")
	echCheck := runCmd.Bool("ech-check", false, "Perform an ECH advertisement check (deprecated, use --modes=ech)")
	echEnabled := runCmd.Bool("ech-enabled", false, "Include ECH testing with all DNS modes")
	cacheMode := runCmd.String("cache-mode", "auto", "Cache behavior: warm (repeated names), cold (randomized names), mixed (both), auto (defaults to warm)")
	mixedColdFrac := runCmd.Float64("mixed-cold-frac", 0.5, "For mixed mode, fraction of cold queries (0.0-1.0)")
	randLabelLen := runCmd.Int("rand-label-len", 8, "Length of random label used for cold queries")
	seed := runCmd.Int64("seed", 0, "Random seed for reproducibility (0 for time-based seed)")

	runCmd.Parse(os.Args[2:])

	if *seed != 0 {
		rand.Seed(*seed)
		log.Printf("Using random seed: %d", *seed)
	} else {
		seedValue := time.Now().UnixNano()
		rand.Seed(seedValue)
		log.Printf("Using time-based random seed: %d", seedValue)
	}

	allResolvers, err := config.LoadConfig("resolvers.yaml")
	if err != nil {
		log.Fatalf("error loading resolvers: %v", err)
	}

	domains, err := config.LoadDomains(*domainsFile)
	if err != nil {
		log.Fatalf("error loading domains: %v", err)
	}

	out, err := os.Create(*outputFile)
	if err != nil {
		log.Fatalf("error creating output file: %v", err)
	}
	defer out.Close()
	encoder := json.NewEncoder(out)


	modes := strings.Split(*modesStr, ",")
	selectedResolvers := strings.Split(*resolversStr, ",")

	type WorkItem struct {
		resolver config.Resolver
		resolverName string
		mode string
		domain string
		trial int
	}
	var workList []WorkItem

	var wg sync.WaitGroup

	if *echCheck {
		fmt.Println("Performing ECH check...")
		for _, resolverName := range selectedResolvers {
			resolver, ok := allResolvers[resolverName]
			if !ok || !resolver.Enabled {
				log.Printf("Skipping resolver %s (not found or disabled)", resolverName)
				continue
			}
			for _, domain := range domains {
				wg.Add(1)
				go func(r config.Resolver, d string) {
					defer wg.Done()

					result := probe.CheckECH(r.DohURL, d)

					entry := LogEntry{
						Timestamp: time.Now(),
						Resolver:  r.DisplayName,
						Mode:      "ech-check",
						Domain:    d,
						Latency:   float64(result.Latency.Microseconds()) / 1000.0,
						Success:   result.Success,
						ECH:       result.ECH,
					}
					if result.Error != nil {
						entry.Error = result.Error.Error()
					}

					if err := encoder.Encode(entry); err != nil {
						log.Printf("Error writing to output file: %v", err)
					}
				}(resolver, domain)
			}
		}
	} else {
		// Build work list
		for _, resolverName := range selectedResolvers {
			resolver, ok := allResolvers[resolverName]
			if !ok || !resolver.Enabled {
				log.Printf("Skipping resolver %s (not found or disabled)", resolverName)
				continue
			}

			for _, mode := range modes {
				for i := 0; i < *trials; i++ {
					for _, domain := range domains {
						workList = append(workList, WorkItem{
							resolver: resolver,
							resolverName: resolverName,
							mode: mode,
							domain: domain,
							trial: i + 1,
						})
					}
				}
			}
		}

		rand.Shuffle(len(workList), func(i, j int) {
			workList[i], workList[j] = workList[j], workList[i]
		})

		fmt.Printf("Processing %d probes sequentially...\n", len(workList))

		// Process work items sequentially
		for _, item := range workList {
			r := item.resolver
			m := item.mode
			d := item.domain
			t := item.trial

			// Generate cache-aware query name
			cq := makeQueryName(d, *cacheMode, *mixedColdFrac, *randLabelLen)

			switch m {
			case "doh", "dot", "odoh":
				var result *probe.ProbeResult
				switch m {
				case "doh":
					result = probe.ProbeDoh(r.DohURL, cq.QueryName)
				case "dot":
					result = probe.ProbeDot(r.DotHost, r.DotPort, r.DotSNI, cq.QueryName)
				case "odoh":
					if r.OdoHTargetURL == "" || r.OdoHRelayURL == "" {
						log.Printf("Skipping ODoH for %s (not configured)", r.DisplayName)
						continue
					}
					result = probe.ProbeOdoH(r.OdoHTargetURL, r.OdoHRelayURL, cq.QueryName)
				}

				entry := LogEntry{
					Timestamp:    time.Now(),
					Resolver:     r.DisplayName,
					Mode:         m,
					Domain:       cq.QueryName,
					Latency:      float64(result.Latency.Microseconds()) / 1000.0,
					Success:      result.Success,
					Trial:        t,
					CacheState:   cq.CacheState,
					RequestSize:  result.RequestSize,
					ResponseSize: result.ResponseSize,
					TotalBytes:   result.RequestSize + result.ResponseSize,
				}
				if cq.ColdLabel != "" {
					entry.ColdLabel = cq.ColdLabel
				}
				if result.Error != nil {
					entry.Error = result.Error.Error()
				}

				// Add DNS response details if we got a valid response
				if result.Response != nil {
					entry.DNSRcode = dns.RcodeToString[result.Response.Rcode]
					entry.AnswerCount = len(result.Response.Answer)
					entry.AuthorityCount = len(result.Response.Ns)
					entry.AdditionalCount = len(result.Response.Extra)
					entry.Truncated = result.Response.Truncated
				}

				// If ECH enabled flag is set, also perform ECH check
				if *echEnabled {
					echResult := probe.CheckECH(r.DohURL, cq.QueryName)
					entry.ECHAdvertised = echResult.ECH
					entry.ECHConfig = echResult.ECHConfig
				}

				if err := encoder.Encode(entry); err != nil {
					log.Printf("Error writing to output file: %v", err)
				}

			case "ech":
				// Comprehensive ECH testing - both DNS and connection
				echDNS, echConn := probe.CheckECHSupport(r.DohURL, cq.QueryName)
				entry := LogEntry{
					Timestamp:     time.Now(),
					Resolver:      r.DisplayName,
					Mode:          "ech",
					Domain:        cq.QueryName,
					Latency:       float64(echDNS.Latency.Microseconds()) / 1000.0,
					Success:       echDNS.Success,
					Trial:         t,
					ECHAdvertised: echDNS.ECH,
					ECHConfig:     echDNS.ECHConfig,
					TLSVersion:    echConn.TLSVersion,
					CipherSuite:   echConn.CipherSuite,
					CacheState:    cq.CacheState,
					RequestSize:   echDNS.RequestSize,
					ResponseSize:  echDNS.ResponseSize,
					TotalBytes:    echDNS.RequestSize + echDNS.ResponseSize,
				}
				if cq.ColdLabel != "" {
					entry.ColdLabel = cq.ColdLabel
				}
				if echDNS.Error != nil {
					entry.Error = echDNS.Error.Error()
				}

				if err := encoder.Encode(entry); err != nil {
					log.Printf("Error writing to output file: %v", err)
				}

			case "ech-dns":
				// ECH DNS advertisement check only
				echResult := probe.CheckECH(r.DohURL, cq.QueryName)
				entry := LogEntry{
					Timestamp:     time.Now(),
					Resolver:      r.DisplayName,
					Mode:          "ech-dns",
					Domain:        cq.QueryName,
					Latency:       float64(echResult.Latency.Microseconds()) / 1000.0,
					Success:       echResult.Success,
					Trial:         t,
					ECHAdvertised: echResult.ECH,
					ECHConfig:     echResult.ECHConfig,
					CacheState:    cq.CacheState,
					RequestSize:   echResult.RequestSize,
					ResponseSize:  echResult.ResponseSize,
					TotalBytes:    echResult.RequestSize + echResult.ResponseSize,
				}
				if cq.ColdLabel != "" {
					entry.ColdLabel = cq.ColdLabel
				}
				if echResult.Error != nil {
					entry.Error = echResult.Error.Error()
				}

				if err := encoder.Encode(entry); err != nil {
					log.Printf("Error writing to output file: %v", err)
				}

			case "ech-conn":
				// ECH TLS connection test only
				connResult := probe.TestECHConnection(cq.QueryName)
				entry := LogEntry{
					Timestamp:   time.Now(),
					Resolver:    r.DisplayName,
					Mode:        "ech-conn",
					Domain:      cq.QueryName,
					Latency:     float64(connResult.Latency.Microseconds()) / 1000.0,
					Success:     connResult.Success,
					Trial:       t,
					TLSVersion:  connResult.TLSVersion,
					CipherSuite: connResult.CipherSuite,
					CacheState:  cq.CacheState,
				}
				if cq.ColdLabel != "" {
					entry.ColdLabel = cq.ColdLabel
				}
				if connResult.Error != nil {
					entry.Error = connResult.Error.Error()
				}

				if err := encoder.Encode(entry); err != nil {
					log.Printf("Error writing to output file: %v", err)
				}

			default:
				log.Printf("Unknown mode: %s", m)
				continue
			}
		}
	}

	wg.Wait()
	fmt.Println("Probing complete.")
}

func inspectLogs() {
	inspectCmd := flag.NewFlagSet("inspect", flag.ExitOnError)
	inputFile := inspectCmd.String("input", "", "Path to the input JSONL file")
	inspectCmd.Parse(os.Args[2:])

	if *inputFile == "" {
		log.Fatal("Input file is required")
	}

	file, err := os.Open(*inputFile)
	if err != nil {
		log.Fatalf("Error opening input file: %v", err)
	}
	defer file.Close()

	results := make(map[string]map[string][]float64)
	successCounts := make(map[string]map[string]int)
	totalCounts := make(map[string]map[string]int)
	requestSizes := make(map[string]map[string][]int)
	responseSizes := make(map[string]map[string][]int)
	totalBytes := make(map[string]map[string][]int)

	// DNS response tracking
	dnsRcodes := make(map[string]map[string]map[string]int)
	dnsAnswerCounts := make(map[string]map[string][]int)
	dnsAuthorityCounts := make(map[string]map[string][]int)
	dnsAdditionalCounts := make(map[string]map[string][]int)
	dnsTruncatedCounts := make(map[string]map[string]int)
	dnsResponseCounts := make(map[string]map[string]int)

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var entry LogEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			log.Printf("Error unmarshaling log entry: %v", err)
			continue
		}

		if _, ok := results[entry.Resolver]; !ok {
			results[entry.Resolver] = make(map[string][]float64)
			successCounts[entry.Resolver] = make(map[string]int)
			totalCounts[entry.Resolver] = make(map[string]int)
			requestSizes[entry.Resolver] = make(map[string][]int)
			responseSizes[entry.Resolver] = make(map[string][]int)
			totalBytes[entry.Resolver] = make(map[string][]int)

			// Initialize DNS tracking maps
			dnsRcodes[entry.Resolver] = make(map[string]map[string]int)
			dnsAnswerCounts[entry.Resolver] = make(map[string][]int)
			dnsAuthorityCounts[entry.Resolver] = make(map[string][]int)
			dnsAdditionalCounts[entry.Resolver] = make(map[string][]int)
			dnsTruncatedCounts[entry.Resolver] = make(map[string]int)
			dnsResponseCounts[entry.Resolver] = make(map[string]int)
		}

		results[entry.Resolver][entry.Mode] = append(results[entry.Resolver][entry.Mode], entry.Latency)
		totalCounts[entry.Resolver][entry.Mode]++
		if entry.Success {
			successCounts[entry.Resolver][entry.Mode]++
		}

		// Collect packet size data
		if entry.RequestSize > 0 {
			requestSizes[entry.Resolver][entry.Mode] = append(requestSizes[entry.Resolver][entry.Mode], entry.RequestSize)
		}
		if entry.ResponseSize > 0 {
			responseSizes[entry.Resolver][entry.Mode] = append(responseSizes[entry.Resolver][entry.Mode], entry.ResponseSize)
		}
		if entry.TotalBytes > 0 {
			totalBytes[entry.Resolver][entry.Mode] = append(totalBytes[entry.Resolver][entry.Mode], entry.TotalBytes)
		}

		// Collect DNS response data
		if entry.DNSRcode != "" {
			if dnsRcodes[entry.Resolver][entry.Mode] == nil {
				dnsRcodes[entry.Resolver][entry.Mode] = make(map[string]int)
			}
			dnsRcodes[entry.Resolver][entry.Mode][entry.DNSRcode]++
			dnsResponseCounts[entry.Resolver][entry.Mode]++

			dnsAnswerCounts[entry.Resolver][entry.Mode] = append(dnsAnswerCounts[entry.Resolver][entry.Mode], entry.AnswerCount)
			dnsAuthorityCounts[entry.Resolver][entry.Mode] = append(dnsAuthorityCounts[entry.Resolver][entry.Mode], entry.AuthorityCount)
			dnsAdditionalCounts[entry.Resolver][entry.Mode] = append(dnsAdditionalCounts[entry.Resolver][entry.Mode], entry.AdditionalCount)

			// Track truncation
			if entry.Truncated {
				dnsTruncatedCounts[entry.Resolver][entry.Mode]++
			}
		}
	}

	summary := make(map[string]map[string]Summary)
	for resolver, modes := range results {
		summary[resolver] = make(map[string]Summary)
		for mode, latencies := range modes {
			// Calculate all percentiles
			p25, _ := stats.Percentile(latencies, 25)
			p50, _ := stats.Percentile(latencies, 50)
			p75, _ := stats.Percentile(latencies, 75)
			p90, _ := stats.Percentile(latencies, 90)
			p95, _ := stats.Percentile(latencies, 95)
			p99, _ := stats.Percentile(latencies, 99)
			p999, _ := stats.Percentile(latencies, 99.9)

			// Calculate statistical measures
			mean, _ := stats.Mean(latencies)
			median, _ := stats.Median(latencies)
			stddev, _ := stats.StandardDeviation(latencies)
			min, _ := stats.Min(latencies)
			max, _ := stats.Max(latencies)

			// Calculate success/failure rates
			total := totalCounts[resolver][mode]
			successCount := successCounts[resolver][mode]
			failureCount := total - successCount
			successRate := float64(successCount) / float64(total)
			failureRate := float64(failureCount) / float64(total)

			// Calculate packet size statistics
			var avgReq, avgResp, avgTotal float64
			var minReq, maxReq, minResp, maxResp int

			reqSizes := requestSizes[resolver][mode]
			if len(reqSizes) > 0 {
				sum := 0
				minReq = reqSizes[0]
				maxReq = reqSizes[0]
				for _, size := range reqSizes {
					sum += size
					if size < minReq {
						minReq = size
					}
					if size > maxReq {
						maxReq = size
					}
				}
				avgReq = float64(sum) / float64(len(reqSizes))
			}

			respSizes := responseSizes[resolver][mode]
			if len(respSizes) > 0 {
				sum := 0
				minResp = respSizes[0]
				maxResp = respSizes[0]
				for _, size := range respSizes {
					sum += size
					if size < minResp {
						minResp = size
					}
					if size > maxResp {
						maxResp = size
					}
				}
				avgResp = float64(sum) / float64(len(respSizes))
			}

			totalBytesSlice := totalBytes[resolver][mode]
			if len(totalBytesSlice) > 0 {
				sum := 0
				for _, size := range totalBytesSlice {
					sum += size
				}
				avgTotal = float64(sum) / float64(len(totalBytesSlice))
			}

			// Calculate efficiency metrics
			var overheadRatio, bytesPerQuery float64
			if avgResp > 0 {
				overheadRatio = avgReq / avgResp
			}
			bytesPerQuery = avgTotal

			// Calculate total duration and QPS
			var totalDuration float64
			var qps float64
			if len(latencies) > 0 {
				totalDuration = max / 1000.0
				if totalDuration > 0 {
					qps = float64(total) / totalDuration
				}
			}

			// Calculate DNS response statistics
			var dnsStats DNSResponseStats
			if responsesAnalyzed := dnsResponseCounts[resolver][mode]; responsesAnalyzed > 0 {
				dnsStats.ResponsesAnalyzed = responsesAnalyzed
				dnsStats.RcodeDistribution = dnsRcodes[resolver][mode]

				answerCounts := dnsAnswerCounts[resolver][mode]
				if len(answerCounts) > 0 {
					sum := 0
					for _, count := range answerCounts {
						sum += count
					}
					dnsStats.AvgAnswerCount = float64(sum) / float64(len(answerCounts))
				}

				authorityCounts := dnsAuthorityCounts[resolver][mode]
				if len(authorityCounts) > 0 {
					sum := 0
					for _, count := range authorityCounts {
						sum += count
					}
					dnsStats.AvgAuthorityCount = float64(sum) / float64(len(authorityCounts))
				}

				additionalCounts := dnsAdditionalCounts[resolver][mode]
				if len(additionalCounts) > 0 {
					sum := 0
					for _, count := range additionalCounts {
						sum += count
					}
					dnsStats.AvgAdditionalCount = float64(sum) / float64(len(additionalCounts))
				}

				truncatedCount := dnsTruncatedCounts[resolver][mode]
				dnsStats.TruncationCount = truncatedCount
				dnsStats.TruncationRate = float64(truncatedCount) / float64(responsesAnalyzed)
			}

			summary[resolver][mode] = Summary{
				P25:  p25,
				P50:  p50,
				P75:  p75,
				P90:  p90,
				P95:  p95,
				P99:  p99,
				P999: p999,

				Mean:   mean,
				Median: median,
				StdDev: stddev,
				Min:    min,
				Max:    max,

				SuccessRate:  successRate,
				FailureRate:  failureRate,
				Total:        total,
				SuccessCount: successCount,
				FailureCount: failureCount,

				TotalDuration:    totalDuration,
				QueriesPerSecond: qps,

				AvgRequestBytes:  avgReq,
				AvgResponseBytes: avgResp,
				AvgTotalBytes:    avgTotal,
				MinRequestBytes:  minReq,
				MaxRequestBytes:  maxReq,
				MinResponseBytes: minResp,
				MaxResponseBytes: maxResp,

				OverheadRatio: overheadRatio,
				BytesPerQuery: bytesPerQuery,

				DNSStats: dnsStats,
			}
		}
	}

	summaryJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		log.Fatalf("Error marshaling summary: %v", err)
	}

	fmt.Println(string(summaryJSON))
}
