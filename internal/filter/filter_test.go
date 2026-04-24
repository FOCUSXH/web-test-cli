package filter

import (
	"testing"

	"web-cli/internal/model"
)

func TestParsePortRange(t *testing.T) {
	t.Parallel()

	pr, err := ParsePortRange("80-443")
	if err != nil {
		t.Fatalf("ParsePortRange returned error: %v", err)
	}
	if pr.Start != 80 || pr.End != 443 {
		t.Fatalf("unexpected port range: %+v", pr)
	}
}

func TestMatchAsset(t *testing.T) {
	t.Parallel()

	network, err := ParseCIDR("192.168.1.0/24")
	if err != nil {
		t.Fatalf("ParseCIDR returned error: %v", err)
	}
	ports := PortRange{Start: 1, End: 1000}

	if !MatchAsset(model.ServiceAsset{IP: "192.168.1.10", Port: 445}, network, ports) {
		t.Fatal("expected asset to match filters")
	}
	if MatchAsset(model.ServiceAsset{IP: "10.0.0.1", Port: 445}, network, ports) {
		t.Fatal("expected asset outside cidr not to match")
	}
	if MatchAsset(model.ServiceAsset{IP: "192.168.1.10", Port: 5000}, network, ports) {
		t.Fatal("expected asset outside port range not to match")
	}
}
