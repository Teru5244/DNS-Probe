package config

import (
	"bufio"
	"os"

	"gopkg.in/yaml.v3"
)

type Resolver struct {
	DisplayName string `yaml:"display_name"`
	Enabled     bool   `yaml:"enabled"`
	DohURL      string `yaml:"doh_url"`
	DotHost     string `yaml:"dot_host"`
	DotPort     int    `yaml:"dot_port"`
	DotSNI      string `yaml:"dot_sni"`
	OdoHRelayURL string `yaml:"odoh_relay_url"`
	OdoHTargetURL string `yaml:"odoh_target_url"`
	IPv6        string `yaml:"ipv6"`
	Notes       string `yaml:"notes"`
}

type Config map[string]Resolver

func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var config Config
	err = yaml.Unmarshal(data, &config)
	if err != nil {
		return nil, err
	}

	return config, nil
}

func LoadDomains(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var domains []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		domains = append(domains, scanner.Text())
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return domains, nil
}