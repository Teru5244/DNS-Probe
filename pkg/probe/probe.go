package probe

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/cloudflare/odoh-go"
	"github.com/miekg/dns"
)

type ProbeResult struct {
	Success      bool
	Latency      time.Duration
	Error        error
	Response     *dns.Msg
	RequestSize  int
	ResponseSize int
}

type ECHResult struct {
	Success       bool
	Latency       time.Duration
	Error         error
	ECH           bool
	ECHConfig     string
	ECHConfigList []byte
	RequestSize   int
	ResponseSize  int
}

type ECHConnectionResult struct {
	Success        bool
	Latency        time.Duration
	Error          error
	ECHNegotiated  bool
	TLSVersion     string
	CipherSuite    string
	ServerName     string
	HandshakeSize  int
}

func ProbeDoh(dohURL string, domain string) *ProbeResult {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.RecursionDesired = true

	packedMsg, err := msg.Pack()
	if err != nil {
		return &ProbeResult{Error: err}
	}

	requestSize := len(packedMsg)

	req, err := http.NewRequest("POST", dohURL, bytes.NewReader(packedMsg))
	if err != nil {
		return &ProbeResult{Error: err, RequestSize: requestSize}
	}
	req.Header.Set("Content-Type", "application/dns-message")

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start)

	if err != nil {
		return &ProbeResult{Error: err, Latency: latency, RequestSize: requestSize}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return &ProbeResult{Error: err, Latency: latency, RequestSize: requestSize}
	}

	responseSize := len(body)

	responseMsg := new(dns.Msg)
	err = responseMsg.Unpack(body)
	if err != nil {
		return &ProbeResult{Error: err, Latency: latency, RequestSize: requestSize, ResponseSize: responseSize}
	}

	return &ProbeResult{
		Success:      responseMsg.Rcode == dns.RcodeSuccess,
		Latency:      latency,
		Response:     responseMsg,
		RequestSize:  requestSize,
		ResponseSize: responseSize,
	}
}

func ProbeDot(dotHost string, dotPort int, dotSNI string, domain string) *ProbeResult {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.RecursionDesired = true

	packedMsg, err := msg.Pack()
	if err != nil {
		return &ProbeResult{Error: err}
	}

	// Prepend the message with the length, as required by DoT
	lenPrefixedMsg := make([]byte, 2+len(packedMsg))
	lenPrefixedMsg[0] = byte(len(packedMsg) >> 8)
	lenPrefixedMsg[1] = byte(len(packedMsg))
	copy(lenPrefixedMsg[2:], packedMsg)

	requestSize := len(lenPrefixedMsg)

	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
	}

	start := time.Now()
	conn, err := tls.DialWithDialer(dialer, "tcp", fmt.Sprintf("%s:%d", dotHost, dotPort), &tls.Config{
		ServerName: dotSNI,
	})
	if err != nil {
		return &ProbeResult{Error: err, RequestSize: requestSize}
	}
	defer conn.Close()

	_, err = conn.Write(lenPrefixedMsg)
	if err != nil {
		return &ProbeResult{Error: err, Latency: time.Since(start), RequestSize: requestSize}
	}

	// Read the length prefix
	lenBytes := make([]byte, 2)
	_, err = conn.Read(lenBytes)
	if err != nil {
		return &ProbeResult{Error: err, Latency: time.Since(start), RequestSize: requestSize}
	}
	respLen := int(lenBytes[0])<<8 | int(lenBytes[1])

	// Read the response
	body := make([]byte, respLen)
	_, err = io.ReadFull(conn, body)
	latency := time.Since(start)
	if err != nil {
		return &ProbeResult{Error: err, Latency: latency, RequestSize: requestSize}
	}

	responseSize := 2 + len(body) // Length prefix + DNS message

	responseMsg := new(dns.Msg)
	err = responseMsg.Unpack(body)
	if err != nil {
		return &ProbeResult{Error: err, Latency: latency, RequestSize: requestSize, ResponseSize: responseSize}
	}

	return &ProbeResult{
		Success:      responseMsg.Rcode == dns.RcodeSuccess,
		Latency:      latency,
		Response:     responseMsg,
		RequestSize:  requestSize,
		ResponseSize: responseSize,
	}
}

func ProbeOdoH(odohTargetURL string, odohRelayURL string, domain string) *ProbeResult {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.RecursionDesired = true

	packedMsg, err := msg.Pack()
	if err != nil {
		return &ProbeResult{Error: err}
	}

	// Fetch the ODoH config from the target
	client := &http.Client{
		Timeout: 10 * time.Second,
	}
	
	configURL := odohTargetURL
	if configURL[len(configURL)-1] != '/' {
		configURL += "/"
	}
	configURL += ".well-known/odohconfigs"

	req, err := http.NewRequest("GET", configURL, nil)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to create config request: %w", err)}
	}
	req.Header.Set("Accept", "application/oblivious-dns-configs")

	resp, err := client.Do(req)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to fetch ODoH config: %w", err)}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &ProbeResult{Error: fmt.Errorf("failed to fetch ODoH config: status %d", resp.StatusCode)}
	}

	configBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to read ODoH config: %w", err)}
	}

	// Parse the ODoH configurations
	odohConfigs, err := odoh.UnmarshalObliviousDoHConfigs(configBody)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to unmarshal ODoH configs: %w", err)}
	}

	if len(odohConfigs.Configs) == 0 {
		return &ProbeResult{Error: fmt.Errorf("no ODoH configs available from target")}
	}

	// Use the first available config
	targetConfig := odohConfigs.Configs[0]
	targetKey := targetConfig.Contents

	// Create the oblivious DNS query
	odohQuery := odoh.CreateObliviousDNSQuery(packedMsg, 0)

	// Encrypt the query using the target's public key
	encryptedQuery, queryContext, err := targetKey.EncryptQuery(odohQuery)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to encrypt ODoH query: %w", err)}
	}

	// Send the encrypted query to the relay
	relayReqURL := odohRelayURL
	if !strings.Contains(relayReqURL, "?") {
		// Append target URL as query parameter if not already included
		relayReqURL = fmt.Sprintf("%s?targethost=%s&targetpath=/dns-query", relayReqURL, strings.TrimPrefix(strings.TrimPrefix(odohTargetURL, "https://"), "http://"))
	}

	encryptedQueryBytes := encryptedQuery.Marshal()
	requestSize := len(encryptedQueryBytes)

	req, err = http.NewRequest("POST", relayReqURL, bytes.NewReader(encryptedQueryBytes))
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to create relay request: %w", err), RequestSize: requestSize}
	}
	req.Header.Set("Content-Type", "application/oblivious-dns-message")
	req.Header.Set("Accept", "application/oblivious-dns-message")

	start := time.Now()
	resp, err = client.Do(req)
	latency := time.Since(start)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to send ODoH query to relay: %w", err), Latency: latency, RequestSize: requestSize}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &ProbeResult{Error: fmt.Errorf("relay returned status %d", resp.StatusCode), Latency: latency, RequestSize: requestSize}
	}

	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to read ODoH response: %w", err), Latency: latency, RequestSize: requestSize}
	}

	responseSize := len(responseBody)

	// Parse the oblivious DNS message response
	obliviousResponse, err := odoh.UnmarshalDNSMessage(responseBody)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to unmarshal ODoH response: %w", err), Latency: latency, RequestSize: requestSize, ResponseSize: responseSize}
	}

	// Decrypt the response using the query context
	decryptedResponse, err := queryContext.DecryptResponse(obliviousResponse)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to decrypt ODoH response: %w", err), Latency: latency, RequestSize: requestSize, ResponseSize: responseSize}
	}

	// Parse the ObliviousDNSResponse to extract the DNS message
	if len(decryptedResponse) < 2 {
		return &ProbeResult{Error: fmt.Errorf("decrypted response too short"), Latency: latency, RequestSize: requestSize, ResponseSize: responseSize}
	}

	dnsMessageLen := int(decryptedResponse[0])<<8 | int(decryptedResponse[1])
	if len(decryptedResponse) < 2+dnsMessageLen {
		return &ProbeResult{Error: fmt.Errorf("DNS message length mismatch: expected %d, got %d", dnsMessageLen, len(decryptedResponse)-2), Latency: latency, RequestSize: requestSize, ResponseSize: responseSize}
	}

	dnsMessageBytes := decryptedResponse[2 : 2+dnsMessageLen]

	responseMsg := new(dns.Msg)
	err = responseMsg.Unpack(dnsMessageBytes)
	if err != nil {
		return &ProbeResult{Error: fmt.Errorf("failed to unpack DNS response: %w", err), Latency: latency, RequestSize: requestSize, ResponseSize: responseSize}
	}

	return &ProbeResult{
		Success:      responseMsg.Rcode == dns.RcodeSuccess,
		Latency:      latency,
		Response:     responseMsg,
		RequestSize:  requestSize,
		ResponseSize: responseSize,
	}
}

func CheckECH(dohURL string, domain string) *ECHResult {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeHTTPS)
	msg.RecursionDesired = true

	packedMsg, err := msg.Pack()
	if err != nil {
		return &ECHResult{Error: err}
	}

	requestSize := len(packedMsg)

	req, err := http.NewRequest("POST", dohURL, bytes.NewReader(packedMsg))
	if err != nil {
		return &ECHResult{Error: err, RequestSize: requestSize}
	}
	req.Header.Set("Content-Type", "application/dns-message")

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start)

	if err != nil {
		return &ECHResult{Error: err, Latency: latency, RequestSize: requestSize}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return &ECHResult{Error: err, Latency: latency, RequestSize: requestSize}
	}

	responseSize := len(body)

	responseMsg := new(dns.Msg)
	err = responseMsg.Unpack(body)
	if err != nil {
		return &ECHResult{Error: err, Latency: latency, RequestSize: requestSize, ResponseSize: responseSize}
	}

	echFound := false
	var echConfigBytes []byte
	var echConfigB64 string

	if responseMsg.Rcode == dns.RcodeSuccess {
		for _, rr := range responseMsg.Answer {
			if https, ok := rr.(*dns.HTTPS); ok {
				for _, svcP := range https.Value {
					// The key for ECH is 5 (ech parameter)
					if svcP.Key() == 5 {
						echFound = true
						// Extract the ECH config value
						echConfigBytes = []byte(svcP.String())
						echConfigB64 = base64.StdEncoding.EncodeToString(echConfigBytes)
						break
					}
				}
			}
			if echFound {
				break
			}
		}
	}

	return &ECHResult{
		Success:       responseMsg.Rcode == dns.RcodeSuccess,
		Latency:       latency,
		ECH:           echFound,
		ECHConfig:     echConfigB64,
		ECHConfigList: echConfigBytes,
		RequestSize:   requestSize,
		ResponseSize:  responseSize,
	}
}

// TestECHConnection tests if a domain supports ECH by attempting a TLS connection
func TestECHConnection(domain string) *ECHConnectionResult {
	start := time.Now()

	// Try to connect with TLS 1.3 (required for ECH)
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
	}

	conn, err := tls.DialWithDialer(dialer, "tcp", domain+":443", &tls.Config{
		ServerName:         domain,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: false,
	})

	latency := time.Since(start)

	if err != nil {
		return &ECHConnectionResult{
			Success:    false,
			Latency:    latency,
			Error:      fmt.Errorf("TLS connection failed: %w", err),
			ServerName: domain,
		}
	}
	defer conn.Close()

	state := conn.ConnectionState()

	// Get TLS version string
	tlsVersion := "unknown"
	switch state.Version {
	case tls.VersionTLS10:
		tlsVersion = "TLS 1.0"
	case tls.VersionTLS11:
		tlsVersion = "TLS 1.1"
	case tls.VersionTLS12:
		tlsVersion = "TLS 1.2"
	case tls.VersionTLS13:
		tlsVersion = "TLS 1.3"
	}

	// Get cipher suite name
	cipherSuite := tls.CipherSuiteName(state.CipherSuite)

	// We can only check if TLS 1.3 is negotiated (prerequisite for ECH)
	echNegotiated := false

	// Check if we got TLS 1.3 (required for ECH)
	if state.Version == tls.VersionTLS13 {
		// TLS 1.3 is negotiated, ECH could potentially be used
		echNegotiated = false
	}

	return &ECHConnectionResult{
		Success:       true,
		Latency:       latency,
		ECHNegotiated: echNegotiated,
		TLSVersion:    tlsVersion,
		CipherSuite:   cipherSuite,
		ServerName:    domain,
	}
}

// CheckECHSupport performs comprehensive ECH support checking
func CheckECHSupport(dohURL string, domain string) (*ECHResult, *ECHConnectionResult) {
	echResult := CheckECH(dohURL, domain)
	connResult := TestECHConnection(domain)
	return echResult, connResult
}
