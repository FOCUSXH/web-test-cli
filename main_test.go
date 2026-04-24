package main

import (
	"flag"
	"os"
	"testing"
)

func TestParseFlags(t *testing.T) {
	t.Parallel()

	resetFlagsForTest([]string{"cmd", "--cidr", "192.168.1.0/24", "--ports", "1-1024"})
	t.Cleanup(func() { resetFlagsForTest([]string{"cmd"}) })

	cfg, err := parseFlags()
	if err != nil {
		t.Fatalf("parseFlags returned error: %v", err)
	}
	if cfg.CIDR != "192.168.1.0/24" || cfg.Ports != "1-1024" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestParseFlagsRequiresCIDR(t *testing.T) {
	t.Parallel()

	resetFlagsForTest([]string{"cmd", "--ports", "1-1024"})
	t.Cleanup(func() { resetFlagsForTest([]string{"cmd"}) })

	if _, err := parseFlags(); err == nil {
		t.Fatal("expected missing cidr error")
	}
}

func resetFlagsForTest(args []string) {
	flag.CommandLine = flag.NewFlagSet(args[0], flag.ContinueOnError)
	flag.CommandLine.SetOutput(os.Stdout)
	os.Args = args
}
