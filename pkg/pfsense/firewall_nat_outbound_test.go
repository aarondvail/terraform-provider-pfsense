package pfsense

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Shaped like json_encode of nat/outbound on pfSense: empty elements become "".
const natOutboundJSON = `{"mode":"hybrid","rules":[
{"source":{"network":"127.0.0.0/8"},"sourceport":"","descr":"Auto created rule for ISAKMP - localhost to WAN",
 "target":"wanip","interface":"wan","poolopts":"","source_hash_key":"","staticnatport":"","destination":{"any":""},
 "dstport":"500","target_subnet":""},
{"source":{"network":"The_Bad"},"sourceport":"","descr":"Auto created rule - LAN to PIA-Sweden","target":"opt4ip",
 "interface":"opt4","ipprotocol":"inet","destination":{"any":""},"target_subnet":""},
{"source":{"network":"127.0.0.0/8"},"descr":"Auto created rule - localhost to PIA-East Coast","target":"openvpnip",
 "interface":"openvpn","disabled":"","destination":{"any":""},"natport":""},
{"source":{"network":"172.16.0.0/16"},"protocol":"udp","descr":"","interface":"wan","nonat":true,
 "destination":{"network":"10.0.0.0/8","not":""},"dstport":"4500"}
]}`

func TestParseNATOutbound(t *testing.T) {
	t.Parallel()

	var resp natOutboundResponse
	if err := json.Unmarshal([]byte(natOutboundJSON), &resp); err != nil {
		t.Fatal(err)
	}

	out := parseNATOutbound(resp)
	if out.Mode != "hybrid" || len(out.Rules) != 4 {
		t.Fatalf("got %+v", out)
	}

	want := []NATOutboundRule{
		{Interface: "wan", Source: "127.0.0.0/8", Destination: "any", DestinationPort: "500", Target: "wanip",
			StaticNATPort: true, Description: "Auto created rule for ISAKMP - localhost to WAN"},
		{Interface: "opt4", IPProtocol: "inet", Source: "The_Bad", Destination: "any", Target: "opt4ip",
			Description: "Auto created rule - LAN to PIA-Sweden"},
		{Interface: "openvpn", Source: "127.0.0.0/8", Destination: "any", Target: "openvpnip", Disabled: true,
			Description: "Auto created rule - localhost to PIA-East Coast"},
		{Interface: "wan", Protocol: "udp", Source: "172.16.0.0/16", Destination: "10.0.0.0/8", DestinationNot: true,
			DestinationPort: "4500", NoNAT: true},
	}

	if !reflect.DeepEqual(out.Rules, want) {
		t.Fatalf("rules\n got: %+v\nwant: %+v", out.Rules, want)
	}
}

// A rule written by configMap must read back unchanged.
func TestNATOutboundRoundTrip(t *testing.T) {
	t.Parallel()

	var resp natOutboundResponse
	if err := json.Unmarshal([]byte(natOutboundJSON), &resp); err != nil {
		t.Fatal(err)
	}

	original := parseNATOutbound(resp)

	command, err := natOutboundWriteCommand(original)
	if err != nil {
		t.Fatal(err)
	}

	start := strings.Index(command, "base64_decode('") + len("base64_decode('")
	end := strings.Index(command[start:], "'")
	payload, err := base64.StdEncoding.DecodeString(command[start : start+end])
	if err != nil {
		t.Fatal(err)
	}

	var written natOutboundResponse
	if err := json.Unmarshal(payload, &written); err != nil {
		t.Fatal(err)
	}

	if again := parseNATOutbound(written); !reflect.DeepEqual(again, original) {
		t.Fatalf("round trip\n got: %+v\nwant: %+v", again, original)
	}

	if strings.Contains(command, "The_Bad") {
		t.Error("values must only travel base64-encoded")
	}
}

func TestNATOutboundValidate(t *testing.T) {
	t.Parallel()

	for _, bad := range []NATOutbound{
		{Mode: "manual"},
		{Mode: "hybrid", Rules: []NATOutboundRule{{Source: "any"}}},
		{Mode: "hybrid", Rules: []NATOutboundRule{{Interface: "wan"}}},
		{Mode: "hybrid", Rules: []NATOutboundRule{{Interface: "wan", Source: "any", IPProtocol: "ipv4"}}},
	} {
		if bad.validate() == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}

	if err := (NATOutbound{Mode: "advanced", Rules: []NATOutboundRule{{Interface: "wan", Source: "any"}}}).validate(); err != nil {
		t.Error(err)
	}
}
