package mdns

import (
	"testing"
)

func TestParseMessageAndAggregate(t *testing.T) {
	t.Parallel()

	packet, err := buildTestPacket()
	if err != nil {
		t.Fatalf("buildTestPacket returned error: %v", err)
	}

	msg, err := parseMessage(packet)
	if err != nil {
		t.Fatalf("parseMessage returned error: %v", err)
	}

	agg := newAggregator()
	serviceTypes := agg.Add(msg)
	if len(serviceTypes) != 1 || serviceTypes[0] != "_http._tcp.local" {
		t.Fatalf("unexpected service types: %#v", serviceTypes)
	}

	result := agg.Result()
	if len(result.Services) != 1 {
		t.Fatalf("expected one service, got %d", len(result.Services))
	}

	svc := result.Services[0]
	if svc.IP != "192.168.1.10" {
		t.Fatalf("unexpected ip: %s", svc.IP)
	}
	if svc.Port != 8080 {
		t.Fatalf("unexpected port: %d", svc.Port)
	}
	if svc.Hostname != "host.local" {
		t.Fatalf("unexpected hostname: %s", svc.Hostname)
	}
	if svc.TXT["path"] != "/" {
		t.Fatalf("unexpected txt map: %#v", svc.TXT)
	}
}

func buildTestPacket() ([]byte, error) {
	var packet []byte
	packet = make([]byte, 12)
	packet[2] = 0x84
	packet[3] = 0x00
	packet[7] = 0x06 // 6 answers

	appendRR := func(name string, typ uint16, ttl uint32, rdata []byte) error {
		var err error
		packet, err = appendName(packet, name)
		if err != nil {
			return err
		}
		header := make([]byte, 10)
		header[0] = byte(typ >> 8)
		header[1] = byte(typ)
		header[2] = 0x00
		header[3] = 0x01
		header[4] = byte(ttl >> 24)
		header[5] = byte(ttl >> 16)
		header[6] = byte(ttl >> 8)
		header[7] = byte(ttl)
		header[8] = byte(len(rdata) >> 8)
		header[9] = byte(len(rdata))
		packet = append(packet, header...)
		packet = append(packet, rdata...)
		return nil
	}

	ptr1, _ := packName("_http._tcp.local")
	if err := appendRR("_services._dns-sd._udp.local", recordTypePTR, 10, ptr1); err != nil {
		return nil, err
	}
	ptr2, _ := packName("My Service._http._tcp.local")
	if err := appendRR("_http._tcp.local", recordTypePTR, 10, ptr2); err != nil {
		return nil, err
	}
	srvTarget, _ := packName("host.local")
	srvRdata := []byte{0, 0, 0, 0, 0x1f, 0x90}
	srvRdata = append(srvRdata, srvTarget...)
	if err := appendRR("My Service._http._tcp.local", recordTypeSRV, 10, srvRdata); err != nil {
		return nil, err
	}
	txtRdata := append([]byte{6}, []byte("path=/")...)
	if err := appendRR("My Service._http._tcp.local", recordTypeTXT, 10, txtRdata); err != nil {
		return nil, err
	}
	if err := appendRR("host.local", recordTypeA, 10, []byte{192, 168, 1, 10}); err != nil {
		return nil, err
	}
	if err := appendRR("host.local", recordTypeAAAA, 10, []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}); err != nil {
		return nil, err
	}

	return packet, nil
}

func packName(name string) ([]byte, error) {
	var dst []byte
	return appendName(dst, name)
}
