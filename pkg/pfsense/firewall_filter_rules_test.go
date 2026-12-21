package pfsense

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const firewallFilterRulesJSON = `[
{"id":"","tracker":"1500667416","type":"reject","interface":"wan","ipprotocol":"inet","tag":"","tagged":"NO_WAN_EGRESS",
 "direction":"out","quick":"yes","floating":"yes","statetype":"keep state","source":{"any":""},"destination":{"any":""},
 "descr":"Reject marked","gateway":"WAN_DHCP"},
{"tracker":"1510836399","type":"block","interface":"lan","ipprotocol":"inet46","protocol":"tcp/udp",
 "source":{"address":"The_Ugly"},"destination":{"network":"(self)","port":"53","not":""},"disabled":"","descr":"Block DNS"},
{"tracker":"7","interface":"lan","source":{"network":"lan","port":"1000-2000"},"destination":{"any":""},"log":true}
]`

func TestParseFirewallFilterRules(t *testing.T) {
	t.Parallel()

	var resps []firewallFilterRuleResponse
	if err := json.Unmarshal([]byte(firewallFilterRulesJSON), &resps); err != nil {
		t.Fatal(err)
	}

	rs := parseFirewallFilterRules("lan", resps)

	f := rs.Rules[0]
	if f.Type != "reject" || !f.Quick || f.Direction != "out" || f.Tagged != "NO_WAN_EGRESS" || f.Tag != "" ||
		f.Gateway != "WAN_DHCP" || f.Source != "any" || f.Tracker != "1500667416" {
		t.Errorf("floating: %+v", f)
	}

	b := rs.Rules[1]
	if b.Source != "The_Ugly" || b.Destination != "(self)" || b.DestinationPort != "53" || !b.DestinationNot ||
		!b.Disabled || b.IPProtocol != "inet46" || b.Log {
		t.Errorf("block: %+v", b)
	}

	p := rs.Rules[2]
	if p.Type != "pass" || p.Source != "lan" || p.SourcePort != "1000-2000" || !p.Log || p.IPProtocol != "" {
		t.Errorf("defaults: %+v", p)
	}
}

func TestFirewallFilterRulesValidate(t *testing.T) {
	t.Parallel()

	ok := FirewallFilterRule{Type: "pass", Source: "any", Destination: "any"}

	for name, rs := range map[string]FirewallFilterRules{
		"no group":       {Rules: []FirewallFilterRule{ok}},
		"bad type":       {Group: "lan", Rules: []FirewallFilterRule{{Type: "allow", Source: "any", Destination: "any"}}},
		"match on lan":   {Group: "lan", Rules: []FirewallFilterRule{{Type: "match", Source: "any", Destination: "any"}}},
		"bad family":     {Group: "lan", Rules: []FirewallFilterRule{{Type: "pass", IPProtocol: "ipv4", Source: "any", Destination: "any"}}},
		"floating no if": {Group: "floating", Rules: []FirewallFilterRule{ok}},
	} {
		if rs.validate() == nil {
			t.Errorf("%s: expected error", name)
		}
	}

	if err := (FirewallFilterRules{Group: "floating", Rules: []FirewallFilterRule{{Type: "match", Interface: "wan,opt3",
		Source: "any", Destination: "any"}}}).validate(); err != nil {
		t.Error(err)
	}
}

func TestFirewallFilterRulesWriteCommand(t *testing.T) {
	t.Parallel()

	rs := FirewallFilterRules{Group: "wan", Rules: []FirewallFilterRule{{Type: "pass", Interface: "ignored",
		Source: "any", Destination: "K8s_Master", DestinationPort: "443", Description: "x'); system('id"}}}

	command, err := firewallFilterRulesWriteCommand(rs)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(command, "K8s_Master") || strings.Contains(command, "system('id") {
		t.Fatal("values must only travel base64-encoded")
	}

	start := strings.Index(command, "base64_decode('") + len("base64_decode('")
	payload, err := base64.StdEncoding.DecodeString(command[start : start+strings.Index(command[start:], "'")])
	if err != nil {
		t.Fatal(err)
	}

	var decoded struct {
		Group string           `json:"group"`
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}

	if decoded.Group != "wan" || decoded.Rules[0]["interface"] != "wan" || decoded.Rules[0]["destination_port"] != "443" {
		t.Fatalf("payload: %s", payload)
	}
}
