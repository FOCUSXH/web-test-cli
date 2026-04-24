package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"web-cli/internal/model"
)

var titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

type Prober struct {
	timeout time.Duration
	client  *http.Client
}

func NewProber(timeout time.Duration) *Prober {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: timeout,
	}

	return &Prober{
		timeout: timeout,
		client: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 2 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
	}
}

func (p *Prober) Probe(ctx context.Context, asset model.ServiceAsset) model.BannerInfo {
	banner := asset.Banner
	if banner.Metadata == nil {
		banner.Metadata = map[string]interface{}{}
	}
	banner.Metadata["service_type"] = asset.ServiceType

	protocol := inferProtocol(asset)
	host := firstNonEmpty(asset.IP, asset.IPv6, asset.Hostname)
	if host == "" {
		return banner
	}

	switch protocol {
	case "http", "https":
		if httpBanner := p.probeHTTP(ctx, protocol, host, asset.Port); httpBanner != nil {
			banner.HTTP = httpBanner
			banner.TCP = &model.TCPBanner{Reachable: true, Protocol: protocol}
			banner.Summary = summarizeBanner(banner, asset)
			return banner
		}
	case "tls":
		if tlsBanner := p.probeTLS(ctx, host, asset.Port, asset.Hostname); tlsBanner != nil {
			banner.TLS = tlsBanner
			banner.TCP = &model.TCPBanner{Reachable: true, Protocol: protocol}
			banner.Summary = summarizeBanner(banner, asset)
			return banner
		}
	}

	if tcpBanner := p.probeTCP(ctx, host, asset.Port, protocol); tcpBanner != nil {
		banner.TCP = tcpBanner
	}
	banner.Summary = summarizeBanner(banner, asset)
	return banner
}

func (p *Prober) probeHTTP(ctx context.Context, scheme, host string, port int) *model.HTTPBanner {
	url := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	title := ""
	if match := titlePattern.FindSubmatch(body); len(match) == 2 {
		title = strings.TrimSpace(stripTags(string(match[1])))
	}

	return &model.HTTPBanner{
		URL:          url,
		StatusCode:   resp.StatusCode,
		Server:       resp.Header.Get("Server"),
		Title:        title,
		Location:     resp.Header.Get("Location"),
		Authenticate: resp.Header.Get("WWW-Authenticate"),
	}
}

func (p *Prober) probeTLS(ctx context.Context, host string, port int, serverName string) *model.TLSBanner {
	address := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: p.timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         strings.TrimSuffix(serverName, ".local"),
	})
	if err != nil {
		return nil
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(p.timeout)); err != nil {
		return nil
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	cert := state.PeerCertificates[0]
	return &model.TLSBanner{
		ServerName: state.ServerName,
		CommonName: cert.Subject.CommonName,
		Org:        cert.Subject.Organization,
		DNSNames:   cert.DNSNames,
		Issuer:     cert.Issuer.String(),
	}
}

func (p *Prober) probeTCP(ctx context.Context, host string, port int, protocol string) *model.TCPBanner {
	address := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: p.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return &model.TCPBanner{Reachable: false, Protocol: protocol, Note: err.Error()}
	}
	_ = conn.Close()
	return &model.TCPBanner{Reachable: true, Protocol: protocol}
}

func inferProtocol(asset model.ServiceAsset) string {
	service := strings.ToLower(asset.ServiceName)
	serviceType := strings.ToLower(asset.ServiceType)
	switch {
	case strings.Contains(service, "http"), strings.Contains(serviceType, "_http."):
		return "http"
	case strings.Contains(service, "https"), strings.Contains(serviceType, "_https."):
		return "https"
	case strings.Contains(service, "smb"), strings.Contains(serviceType, "_smb."):
		return "smb"
	case strings.Contains(service, "afpovertcp"):
		return "afp"
	case strings.Contains(service, "qdiscover"):
		if strings.EqualFold(asset.TXT["accessType"], "https") {
			return "https"
		}
		return "http"
	case strings.Contains(service, "workstation"):
		return "tcp"
	default:
		if asset.Port == 443 || asset.Port == 8443 {
			return "https"
		}
		if asset.Port == 9 || asset.Port == 445 || asset.Port == 548 {
			return "tcp"
		}
		return "tls"
	}
}

func summarizeBanner(banner model.BannerInfo, asset model.ServiceAsset) string {
	parts := []string{asset.ServiceType}
	if banner.HTTP != nil {
		if banner.HTTP.Server != "" {
			parts = append(parts, "server="+banner.HTTP.Server)
		}
		if banner.HTTP.Title != "" {
			parts = append(parts, "title="+banner.HTTP.Title)
		}
		if banner.HTTP.StatusCode != 0 {
			parts = append(parts, fmt.Sprintf("status=%d", banner.HTTP.StatusCode))
		}
	}
	if banner.TLS != nil {
		if banner.TLS.CommonName != "" {
			parts = append(parts, "cn="+banner.TLS.CommonName)
		}
		if len(banner.TLS.DNSNames) > 0 {
			parts = append(parts, "dns="+strings.Join(banner.TLS.DNSNames, ","))
		}
	}
	if len(banner.RawTXT) > 0 {
		parts = append(parts, "txt="+strings.Join(banner.RawTXT, ","))
	}
	return strings.Join(parts, " ")
}

func stripTags(raw string) string {
	replacer := strings.NewReplacer("\n", " ", "\r", " ", "\t", " ")
	return replacer.Replace(strings.TrimSpace(raw))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
