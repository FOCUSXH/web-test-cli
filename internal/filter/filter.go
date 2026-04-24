package filter

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"web-cli/internal/model"
)

type PortRange struct {
	Start int
	End   int
}

func ParseCIDR(raw string) (*net.IPNet, error) {
	_, network, err := net.ParseCIDR(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid cidr %q: %w", raw, err)
	}
	return network, nil
}

func ParsePortRange(raw string) (PortRange, error) {
	parts := strings.Split(strings.TrimSpace(raw), "-")
	if len(parts) != 2 {
		return PortRange{}, fmt.Errorf("invalid port range %q", raw)
	}

	start, err := strconv.Atoi(parts[0])
	if err != nil {
		return PortRange{}, fmt.Errorf("invalid port range start %q", parts[0])
	}
	end, err := strconv.Atoi(parts[1])
	if err != nil {
		return PortRange{}, fmt.Errorf("invalid port range end %q", parts[1])
	}
	if start < 1 || end > 65535 || start > end {
		return PortRange{}, fmt.Errorf("invalid port range %q", raw)
	}

	return PortRange{Start: start, End: end}, nil
}

func MatchAsset(asset model.ServiceAsset, network *net.IPNet, ports PortRange) bool {
	if asset.Port < ports.Start || asset.Port > ports.End {
		return false
	}

	if ip := net.ParseIP(asset.IP); ip != nil && network.Contains(ip) {
		return true
	}
	if ip := net.ParseIP(asset.IPv6); ip != nil && network.Contains(ip) {
		return true
	}

	return false
}
