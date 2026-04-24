package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"web-cli/internal/filter"
	"web-cli/internal/model"
	"web-cli/internal/output"
	"web-cli/scanner/mdns"
	"web-cli/scanner/probe"
)

type config struct {
	CIDR    string
	Ports   string
	Timeout time.Duration
	Iface   string
	Output  string
	Debug   bool
}

func main() {
	cfg, err := parseFlags()
	if err != nil {
		exitWithError(err)
	}

	ipNet, err := filter.ParseCIDR(cfg.CIDR)
	if err != nil {
		exitWithError(err)
	}

	portRange, err := filter.ParsePortRange(cfg.Ports)
	if err != nil {
		exitWithError(err)
	}

	if cfg.Output != "json" {
		exitWithError(fmt.Errorf("unsupported output format %q", cfg.Output))
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	scanner := mdns.NewScanner(cfg.Iface, cfg.Debug)
	rawResult, err := scanner.Scan(ctx)
	if err != nil {
		exitWithError(err)
	}

	prober := probe.NewProber(cfg.Timeout / 2)
	assets := make([]model.ServiceAsset, 0, len(rawResult.Services))
	for _, svc := range rawResult.Services {
		if !filter.MatchAsset(svc, ipNet, portRange) {
			continue
		}

		asset := svc
		asset.Banner = prober.Probe(ctx, asset)
		assets = append(assets, asset)
	}

	resp := output.NewScanResult(cfg.CIDR, cfg.Ports, cfg.Timeout, assets, rawResult.Answers)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(resp); err != nil {
		exitWithError(err)
	}
}

func parseFlags() (config, error) {
	var cfg config

	flag.StringVar(&cfg.CIDR, "cidr", "", "target CIDR, e.g. 192.168.1.0/24")
	flag.StringVar(&cfg.Ports, "ports", "", "port range, e.g. 1-10000")
	flag.DurationVar(&cfg.Timeout, "timeout", 5*time.Second, "scan timeout")
	flag.StringVar(&cfg.Iface, "iface", "", "network interface name")
	flag.StringVar(&cfg.Output, "output", "json", "output format")
	flag.BoolVar(&cfg.Debug, "debug", false, "enable debug logs")
	flag.Parse()

	cfg.CIDR = strings.TrimSpace(cfg.CIDR)
	cfg.Ports = strings.TrimSpace(cfg.Ports)
	cfg.Output = strings.ToLower(strings.TrimSpace(cfg.Output))

	switch {
	case cfg.CIDR == "":
		return config{}, errors.New("missing required flag --cidr")
	case cfg.Ports == "":
		return config{}, errors.New("missing required flag --ports")
	case cfg.Timeout <= 0:
		return config{}, errors.New("timeout must be greater than 0")
	}

	return cfg, nil
}

func exitWithError(err error) {
	_, _ = fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}

func mustParseIP(ip string) net.IP {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		panic("invalid IP in source")
	}
	return parsed
}
