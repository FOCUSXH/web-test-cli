package mdns

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"web-cli/internal/model"
)

const (
	recordTypeA    = 1
	recordTypePTR  = 12
	recordTypeTXT  = 16
	recordTypeAAAA = 28
	recordTypeSRV  = 33
	recordTypeANY  = 255
	classINET      = 1
)

type ScanResult struct {
	Services []model.ServiceAsset
	Answers  model.MDNSAnswerSet
}

type Scanner struct {
	ifaceName string
	debug     bool
}

func NewScanner(ifaceName string, debug bool) *Scanner {
	return &Scanner{ifaceName: strings.TrimSpace(ifaceName), debug: debug}
}

func (s *Scanner) Scan(ctx context.Context) (ScanResult, error) {
	ifaces, err := s.resolveIfaces()
	if err != nil {
		return ScanResult{}, err
	}

	agg := newAggregator()
	for _, iface := range ifaces {
		s.logf("scan interface=%s", iface.Name)
		if err := s.scanOnInterface(ctx, iface, agg); err != nil {
			s.logf("scan interface=%s error=%v", iface.Name, err)
			continue
		}
	}

	return agg.Result(), nil
}

func (s *Scanner) resolveIfaces() ([]*net.Interface, error) {
	if s.ifaceName != "" {
		iface, err := net.InterfaceByName(s.ifaceName)
		if err != nil {
			return nil, fmt.Errorf("resolve interface %q: %w", s.ifaceName, err)
		}
		return []*net.Interface{iface}, nil
	}

	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	selected := make([]*net.Interface, 0, len(all))
	for i := range all {
		iface := all[i]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		selected = append(selected, &iface)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no multicast-capable interfaces found")
	}
	return selected, nil
}

func (s *Scanner) scanOnInterface(ctx context.Context, iface *net.Interface, agg *aggregator) error {
	listener, err := listenMDNS(ctx, iface)
	if err != nil {
		return err
	}
	defer listener.Close()

	if err := listener.SetReadBuffer(1 << 20); err != nil {
		return err
	}

	packets := make(chan []byte, 64)
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			if deadline, ok := ctx.Deadline(); ok {
				_ = listener.SetReadDeadline(deadline)
			} else {
				_ = listener.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			}

			n, _, readErr := listener.ReadFromUDP(buf)
			if readErr != nil {
				if ctx.Err() != nil {
					return
				}
				if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				errCh <- readErr
				return
			}
			payload := make([]byte, n)
			copy(payload, buf[:n])
			select {
			case packets <- payload:
			case <-ctx.Done():
				return
			}
		}
	}()

	queries := []string{"_services._dns-sd._udp.local"}
	seenServices := map[string]struct{}{}
	packetCount := 0
	parseErrors := 0
	sendQuery := func(name string, qtype uint16) error {
		msg, err := buildQuery(name, qtype)
		if err != nil {
			return err
		}
		s.logf("send iface=%s qname=%s qtype=%d", iface.Name, name, qtype)
		_, err = listener.WriteToUDP(msg, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
		return err
	}

	if err := sendQuery(queries[0], recordTypePTR); err != nil {
		return err
	}

	firstPhase := time.NewTimer(1200 * time.Millisecond)
	defer firstPhase.Stop()
	secondPhaseSent := false

	for {
		select {
		case <-ctx.Done():
			s.logf("done iface=%s packets=%d parse_errors=%d discovered_ptr=%d", iface.Name, packetCount, parseErrors, len(seenServices))
			wg.Wait()
			return nil
		case err := <-errCh:
			wg.Wait()
			return err
		case packet := <-packets:
			packetCount++
			msg, parseErr := parseMessage(packet)
			if parseErr != nil {
				parseErrors++
				s.logf("parse_error iface=%s err=%v", iface.Name, parseErr)
				continue
			}
			serviceTypes := agg.Add(msg)
			if len(serviceTypes) > 0 {
				s.logf("recv iface=%s service_types=%s", iface.Name, strings.Join(serviceTypes, ","))
			}
			for _, svcType := range serviceTypes {
				if _, ok := seenServices[svcType]; ok {
					continue
				}
				seenServices[svcType] = struct{}{}
				if err := sendQuery(svcType, recordTypePTR); err != nil {
					continue
				}
				if err := sendQuery(svcType, recordTypeANY); err != nil {
					continue
				}
			}
		case <-firstPhase.C:
			if secondPhaseSent {
				continue
			}
			secondPhaseSent = true
			for svcType := range seenServices {
				_ = sendQuery(svcType, recordTypePTR)
				_ = sendQuery(svcType, recordTypeANY)
			}
		}
	}
}

type aggregator struct {
	mu        sync.Mutex
	services  map[string]*serviceRecord
	hostIPs   map[string]string
	hostIPv6s map[string]string
	ptrs      map[string]struct{}
}

type serviceRecord struct {
	instanceName string
	serviceType  string
	serviceName  string
	hostname     string
	port         int
	ttl          uint32
	ip           string
	ipv6         string
	txt          map[string]string
	rawTXT       []string
}

func newAggregator() *aggregator {
	return &aggregator{
		services:  make(map[string]*serviceRecord),
		hostIPs:   make(map[string]string),
		hostIPv6s: make(map[string]string),
		ptrs:      make(map[string]struct{}),
	}
}

func (a *aggregator) Add(msg dnsMessage) []string {
	a.mu.Lock()
	defer a.mu.Unlock()

	records := append(append(msg.Answers, msg.Authorities...), msg.Additionals...)
	serviceTypes := make([]string, 0)

	for _, rr := range records {
		switch rr.Type {
		case recordTypePTR:
			ptr := strings.TrimSuffix(rr.Data.(string), ".")
			name := strings.TrimSuffix(rr.Name, ".")
			if name == "_services._dns-sd._udp.local" {
				a.ptrs[ptr] = struct{}{}
				serviceTypes = append(serviceTypes, ptr)
				continue
			}
			entry := a.getOrCreate(ptr)
			entry.instanceName = ptr
			entry.serviceType = name
			entry.serviceName = serviceName(name)
			entry.ttl = rr.TTL
			a.ptrs[name] = struct{}{}
		case recordTypeSRV:
			srv := rr.Data.(srvRecord)
			entry := a.getOrCreate(strings.TrimSuffix(rr.Name, "."))
			entry.hostname = strings.TrimSuffix(srv.Target, ".")
			entry.port = int(srv.Port)
			entry.ttl = rr.TTL
			if ip := a.hostIPs[entry.hostname]; ip != "" {
				entry.ip = ip
			}
			if ip := a.hostIPv6s[entry.hostname]; ip != "" {
				entry.ipv6 = ip
			}
		case recordTypeTXT:
			raws := rr.Data.([]string)
			entry := a.getOrCreate(strings.TrimSuffix(rr.Name, "."))
			if entry.txt == nil {
				entry.txt = make(map[string]string)
			}
			entry.rawTXT = append(entry.rawTXT, raws...)
			for _, raw := range raws {
				key, value, ok := strings.Cut(raw, "=")
				if ok {
					entry.txt[key] = value
				} else {
					entry.txt[raw] = ""
				}
			}
		case recordTypeA:
			ip := rr.Data.(net.IP).String()
			host := strings.TrimSuffix(rr.Name, ".")
			a.hostIPs[host] = ip
			for _, entry := range a.services {
				if entry.hostname == host {
					entry.ip = ip
				}
			}
		case recordTypeAAAA:
			ip := rr.Data.(net.IP).String()
			host := strings.TrimSuffix(rr.Name, ".")
			a.hostIPv6s[host] = ip
			for _, entry := range a.services {
				if entry.hostname == host {
					entry.ipv6 = ip
				}
			}
		}
	}

	return slices.Compact(serviceTypes)
}

func (a *aggregator) Result() ScanResult {
	a.mu.Lock()
	defer a.mu.Unlock()

	ptrs := make([]string, 0, len(a.ptrs))
	for ptr := range a.ptrs {
		ptrs = append(ptrs, ptr)
	}
	slices.Sort(ptrs)

	services := make([]model.ServiceAsset, 0, len(a.services))
	for _, entry := range a.services {
		if entry.serviceType == "" || entry.port == 0 {
			continue
		}
		services = append(services, model.ServiceAsset{
			IP:           entry.ip,
			IPv6:         entry.ipv6,
			Port:         entry.port,
			Hostname:     entry.hostname,
			ServiceName:  entry.serviceName,
			ServiceType:  entry.serviceType,
			InstanceName: entry.instanceName,
			TTL:          entry.ttl,
			TXT:          entry.txt,
			Source:       "mdns",
			Banner: model.BannerInfo{
				Summary:      defaultSummary(entry),
				RawTXT:       slices.Clone(entry.rawTXT),
				Fingerprints: fingerprintTXT(entry.txt),
			},
		})
	}

	slices.SortFunc(services, func(a, b model.ServiceAsset) int {
		if a.IP != b.IP {
			return strings.Compare(a.IP, b.IP)
		}
		if a.Port != b.Port {
			if a.Port < b.Port {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ServiceType, b.ServiceType)
	})

	return ScanResult{
		Services: services,
		Answers: model.MDNSAnswerSet{
			PTR: ptrs,
		},
	}
}

func (a *aggregator) getOrCreate(name string) *serviceRecord {
	entry, ok := a.services[name]
	if !ok {
		entry = &serviceRecord{
			instanceName: name,
			txt:          make(map[string]string),
		}
		a.services[name] = entry
	}
	return entry
}

func defaultSummary(entry *serviceRecord) string {
	parts := []string{entry.serviceType}
	if entry.hostname != "" {
		parts = append(parts, "host="+entry.hostname)
	}
	if len(entry.rawTXT) > 0 {
		parts = append(parts, "txt="+strings.Join(entry.rawTXT, ","))
	}
	return strings.Join(parts, " ")
}

func fingerprintTXT(txt map[string]string) map[string]string {
	if len(txt) == 0 {
		return nil
	}
	out := make(map[string]string)
	for _, key := range []string{"path", "accessType", "accessPort", "model", "displayModel", "fwVer", "fwBuildNum", "note"} {
		if value, ok := txt[key]; ok {
			out[key] = value
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func serviceName(serviceType string) string {
	trimmed := strings.TrimSuffix(serviceType, ".local")
	parts := strings.Split(trimmed, ".")
	if len(parts) > 0 {
		return strings.TrimPrefix(parts[0], "_")
	}
	return strings.Trim(serviceType, "_.")
}

func (s *Scanner) logf(format string, args ...any) {
	if !s.debug {
		return
	}
	_, _ = fmt.Fprintf(os.Stderr, "[mdns] "+format+"\n", args...)
}

func configureMulticastSocket(conn *net.UDPConn, iface *net.Interface) error {
	ifaceIPv4, err := interfaceIPv4(iface)
	if err != nil {
		return err
	}

	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		if sockErr = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ifaceIPv4); sockErr != nil {
			return
		}
		if sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 255); sockErr != nil {
			return
		}
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
	}); err != nil {
		return err
	}

	return sockErr
}

func listenMDNS(ctx context.Context, iface *net.Interface) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); sockErr != nil {
					return
				}
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}

	packetConn, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:5353")
	if err != nil {
		return nil, err
	}

	conn, ok := packetConn.(*net.UDPConn)
	if !ok {
		_ = packetConn.Close()
		return nil, fmt.Errorf("unexpected packet conn type %T", packetConn)
	}

	if err := configureMulticastSocket(conn, iface); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := joinMulticastGroup(conn, iface); err != nil {
		_ = conn.Close()
		return nil, err
	}

	return conn, nil
}

func joinMulticastGroup(conn *net.UDPConn, iface *net.Interface) error {
	ifaceIPv4, err := interfaceIPv4(iface)
	if err != nil {
		return err
	}

	group := [4]byte{224, 0, 0, 251}
	mreq := &syscall.IPMreq{
		Multiaddr: group,
		Interface: ifaceIPv4,
	}

	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptIPMreq(int(fd), syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
	}); err != nil {
		return err
	}

	return sockErr
}

func interfaceIPv4(iface *net.Interface) ([4]byte, error) {
	var out [4]byte

	addrs, err := iface.Addrs()
	if err != nil {
		return out, fmt.Errorf("resolve IPv4 for interface %q: %w", iface.Name, err)
	}

	for _, addr := range addrs {
		switch value := addr.(type) {
		case *net.IPNet:
			if ip4 := value.IP.To4(); ip4 != nil {
				copy(out[:], ip4)
				return out, nil
			}
		case *net.IPAddr:
			if ip4 := value.IP.To4(); ip4 != nil {
				copy(out[:], ip4)
				return out, nil
			}
		}
	}

	return out, fmt.Errorf("interface %q has no IPv4 address", iface.Name)
}

type dnsMessage struct {
	Answers     []dnsRecord
	Authorities []dnsRecord
	Additionals []dnsRecord
}

type dnsRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  any
}

type srvRecord struct {
	Port   uint16
	Target string
}

func buildQuery(name string, qtype uint16) ([]byte, error) {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	var err error
	buf, err = appendName(buf, name)
	if err != nil {
		return nil, err
	}
	q := make([]byte, 4)
	binary.BigEndian.PutUint16(q[0:2], qtype)
	// mDNS responders commonly answer on 5353 multicast. Requesting
	// unicast replies here can send responses to the sender's ephemeral
	// port instead of the listener bound to 5353.
	binary.BigEndian.PutUint16(q[2:4], classINET)
	buf = append(buf, q...)
	return buf, nil
}

func appendName(dst []byte, name string) ([]byte, error) {
	labels := strings.Split(strings.Trim(name, "."), ".")
	for _, label := range labels {
		if len(label) > 63 {
			return nil, fmt.Errorf("dns label too long: %q", label)
		}
		dst = append(dst, byte(len(label)))
		dst = append(dst, label...)
	}
	dst = append(dst, 0)
	return dst, nil
}

func parseMessage(packet []byte) (dnsMessage, error) {
	if len(packet) < 12 {
		return dnsMessage{}, fmt.Errorf("short dns packet")
	}

	qd := int(binary.BigEndian.Uint16(packet[4:6]))
	an := int(binary.BigEndian.Uint16(packet[6:8]))
	ns := int(binary.BigEndian.Uint16(packet[8:10]))
	ar := int(binary.BigEndian.Uint16(packet[10:12]))
	offset := 12

	for i := 0; i < qd; i++ {
		_, next, err := readName(packet, offset)
		if err != nil {
			return dnsMessage{}, err
		}
		if next+4 > len(packet) {
			return dnsMessage{}, fmt.Errorf("bad question section")
		}
		offset = next + 4
	}

	readRecords := func(count int) ([]dnsRecord, error) {
		out := make([]dnsRecord, 0, count)
		for range count {
			name, next, err := readName(packet, offset)
			if err != nil {
				return nil, err
			}
			if next+10 > len(packet) {
				return nil, fmt.Errorf("bad record header")
			}
			typ := binary.BigEndian.Uint16(packet[next : next+2])
			class := binary.BigEndian.Uint16(packet[next+2 : next+4])
			ttl := binary.BigEndian.Uint32(packet[next+4 : next+8])
			rdLen := int(binary.BigEndian.Uint16(packet[next+8 : next+10]))
			rdataStart := next + 10
			rdataEnd := rdataStart + rdLen
			if rdataEnd > len(packet) {
				return nil, fmt.Errorf("bad rdata length")
			}

			record := dnsRecord{Name: strings.TrimSuffix(name, "."), Type: typ, Class: class, TTL: ttl}
			switch typ {
			case recordTypePTR:
				ptr, _, err := readName(packet, rdataStart)
				if err != nil {
					return nil, err
				}
				record.Data = strings.TrimSuffix(ptr, ".")
			case recordTypeSRV:
				if rdLen < 6 {
					return nil, fmt.Errorf("short srv record")
				}
				target, _, err := readName(packet, rdataStart+6)
				if err != nil {
					return nil, err
				}
				record.Data = srvRecord{
					Port:   binary.BigEndian.Uint16(packet[rdataStart+4 : rdataStart+6]),
					Target: strings.TrimSuffix(target, "."),
				}
			case recordTypeTXT:
				values := make([]string, 0)
				cursor := rdataStart
				for cursor < rdataEnd {
					length := int(packet[cursor])
					cursor++
					if cursor+length > rdataEnd {
						return nil, fmt.Errorf("bad txt record")
					}
					values = append(values, string(packet[cursor:cursor+length]))
					cursor += length
				}
				record.Data = values
			case recordTypeA, recordTypeAAAA:
				record.Data = net.IP(packet[rdataStart:rdataEnd])
			default:
				record.Data = packet[rdataStart:rdataEnd]
			}

			out = append(out, record)
			offset = rdataEnd
		}
		return out, nil
	}

	answers, err := readRecords(an)
	if err != nil {
		return dnsMessage{}, err
	}
	authorities, err := readRecords(ns)
	if err != nil {
		return dnsMessage{}, err
	}
	additionals, err := readRecords(ar)
	if err != nil {
		return dnsMessage{}, err
	}

	return dnsMessage{
		Answers:     answers,
		Authorities: authorities,
		Additionals: additionals,
	}, nil
}

func readName(packet []byte, offset int) (string, int, error) {
	var labels []string
	cursor := offset
	next := offset
	jumped := false
	seen := 0

	for {
		if cursor >= len(packet) {
			return "", 0, fmt.Errorf("dns name exceeds packet")
		}
		seen++
		if seen > len(packet) {
			return "", 0, fmt.Errorf("dns compression loop")
		}
		length := int(packet[cursor])
		switch length & 0xC0 {
		case 0xC0:
			if cursor+1 >= len(packet) {
				return "", 0, fmt.Errorf("bad compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(packet[cursor:cursor+2]) & 0x3FFF)
			if !jumped {
				next = cursor + 2
			}
			cursor = ptr
			jumped = true
		default:
			cursor++
			if length == 0 {
				if !jumped {
					next = cursor
				}
				return strings.Join(labels, ".") + ".", next, nil
			}
			if cursor+length > len(packet) {
				return "", 0, fmt.Errorf("dns label exceeds packet")
			}
			labels = append(labels, string(packet[cursor:cursor+length]))
			cursor += length
			if !jumped {
				next = cursor
			}
		}
	}
}
