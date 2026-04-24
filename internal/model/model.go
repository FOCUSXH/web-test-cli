package model

type ScanResult struct {
	ScanInput ScanInput      `json:"scan_input"`
	Services  []ServiceAsset `json:"services"`
	Answers   MDNSAnswerSet  `json:"answers"`
	Stats     ScanStats      `json:"stats"`
}

type ScanInput struct {
	CIDR    string `json:"cidr"`
	Ports   string `json:"ports"`
	Timeout string `json:"timeout"`
}

type ScanStats struct {
	ServiceCount int `json:"service_count"`
}

type MDNSAnswerSet struct {
	PTR []string `json:"ptr"`
}

type ServiceAsset struct {
	IP           string            `json:"ip,omitempty"`
	IPv6         string            `json:"ipv6,omitempty"`
	Port         int               `json:"port"`
	Hostname     string            `json:"hostname,omitempty"`
	ServiceName  string            `json:"service_name,omitempty"`
	ServiceType  string            `json:"service_type,omitempty"`
	InstanceName string            `json:"instance_name,omitempty"`
	TTL          uint32            `json:"ttl,omitempty"`
	TXT          map[string]string `json:"txt,omitempty"`
	Banner       BannerInfo        `json:"banner"`
	Source       string            `json:"source"`
}

type BannerInfo struct {
	Summary      string                 `json:"summary,omitempty"`
	RawTXT       []string               `json:"raw_txt,omitempty"`
	HTTP         *HTTPBanner            `json:"http,omitempty"`
	TLS          *TLSBanner             `json:"tls,omitempty"`
	TCP          *TCPBanner             `json:"tcp,omitempty"`
	Fingerprints map[string]string      `json:"fingerprints,omitempty"`
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
}

type HTTPBanner struct {
	URL          string `json:"url,omitempty"`
	StatusCode   int    `json:"status_code,omitempty"`
	Server       string `json:"server,omitempty"`
	Title        string `json:"title,omitempty"`
	Location     string `json:"location,omitempty"`
	Authenticate string `json:"www_authenticate,omitempty"`
}

type TLSBanner struct {
	ServerName string   `json:"server_name,omitempty"`
	CommonName string   `json:"common_name,omitempty"`
	Org        []string `json:"org,omitempty"`
	DNSNames   []string `json:"dns_names,omitempty"`
	Issuer     string   `json:"issuer,omitempty"`
}

type TCPBanner struct {
	Reachable bool   `json:"reachable"`
	Protocol  string `json:"protocol,omitempty"`
	Note      string `json:"note,omitempty"`
}
