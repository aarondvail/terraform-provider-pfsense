package pfsense

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// Shaped like print_r(json_encode(config_get_path('nat/rule'))) on pfSense: empty elements become "".
const natPortForwardsJSON = `[
{"source":{"any":""},"destination":{"network":"opt4ip","port":"1024-65535"},"ipprotocol":"inet","protocol":"tcp/udp",
 "target":"172.16.250.2","local-port":"1024","interface":"opt4","descr":"PIA Access",
 "associated-rule-id":"nat_5acecc59287c17.24070208","_id":0},
{"source":{"any":""},"destination":{"network":"wanip","port":"32400"},"ipprotocol":"inet","protocol":"tcp/udp",
 "target":"K8s_Master","local-port":"32400","interface":"wan","descr":"Plex","associated-rule-id":"nat_59d8",
 "natreflection":"purenat","_id":1},
{"disabled":"","source":{"any":""},"destination":{"network":"wanip","port":"19132"},"ipprotocol":"inet",
 "protocol":"tcp","target":"K8s_Master","local-port":19132,"interface":"wan","descr":"","associated-rule-id":"pass","_id":2},
{"source":{"address":"203.0.113.0/24","not":""},"destination":{"address":"2001:db8::10"},"ipprotocol":"inet6",
 "protocol":"icmp","target":"2001:db8::20","interface":"wan","_id":3}
]`

func parseTestNATPortForwards(t *testing.T) NATPortForwards {
	t.Helper()

	var resps []natPortForwardResponse
	if err := json.Unmarshal([]byte(natPortForwardsJSON), &resps); err != nil {
		t.Fatal(err)
	}

	rules, err := parseNATPortForwards(resps)
	if err != nil {
		t.Fatal(err)
	}

	return rules
}

func TestParseNATPortForwards(t *testing.T) {
	t.Parallel()

	rules := parseTestNATPortForwards(t)
	if len(rules) != 4 {
		t.Fatalf("got %d rules", len(rules))
	}

	pia := rules[0]
	if pia.Source.Address != "any" || pia.Destination.Address != "opt4ip" || pia.Destination.Port != "1024-65535" ||
		pia.TargetPort != "1024" || pia.NATReflection != NATReflectionDefault ||
		pia.FilterRuleAssociation != NATFilterRuleAssociated || pia.controlID != 0 {
		t.Errorf("pia: %+v", pia)
	}

	if rules[1].NATReflection != NATReflectionPureNAT || rules[1].Target != "K8s_Master" {
		t.Errorf("plex: %+v", rules[1])
	}

	mc := rules[2]
	if !mc.Disabled || mc.TargetPort != "19132" || mc.FilterRuleAssociation != NATFilterRulePass || mc.Description != "" {
		t.Errorf("minecraft: %+v", mc)
	}

	v6 := rules[3]
	if v6.IPProtocol != "inet6" || v6.Source.Address != "203.0.113.0/24" || !v6.Source.Not ||
		v6.Destination.Address != "2001:db8::10" || v6.Destination.Port != "" || v6.FilterRuleAssociation != NATFilterRuleNone {
		t.Errorf("v6: %+v", v6)
	}
}

func TestNATPortForwardKey(t *testing.T) {
	t.Parallel()

	rules := parseTestNATPortForwards(t)

	key, err := ParseNATPortForwardKey("wan,inet,tcp/udp,wanip,32400")
	if err != nil {
		t.Fatal(err)
	}

	rule, err := rules.GetByKey(key)
	if err != nil || rule.Description != "Plex" {
		t.Fatalf("got %+v, %v", rule, err)
	}

	if rules[0].Key().String() != "opt4,inet,tcp/udp,opt4ip,1024-65535" {
		t.Errorf("key string %q", rules[0].Key().String())
	}

	if _, err := rules.GetByKey(NATPortForwardKey{"wan", "inet", "tcp", "wanip", "1"}); err == nil {
		t.Error("expected not found")
	}

	if _, err := ParseNATPortForwardKey("wan,inet,tcp"); err == nil {
		t.Error("expected parse error")
	}

	key, err = ParseNATPortForwardKey("wan,inet6,icmp,2001:db8::10,")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := rules.GetByKey(key); err != nil {
		t.Errorf("icmp key: %v", err)
	}
}

func TestNATPortForwardFormValues(t *testing.T) {
	t.Parallel()

	req := NATPortForward{
		Interface:             "wan",
		IPProtocol:            "inet",
		Protocol:              "tcp",
		Source:                NATAddress{Address: "any"},
		Destination:           NATAddress{Address: "wanip", Port: "8000-8010"},
		Target:                "K8s_Master",
		TargetPort:            "8000",
		Description:           "test",
		NATReflection:         NATReflectionDefault,
		FilterRuleAssociation: NATFilterRuleAssociated,
	}
	kinds := map[string]natAddressKind{"any": natAddressSpecial, "wanip": natAddressSpecial, "K8s_Master": natAddressSingle}

	expect := func(values url.Values, want map[string]string) {
		t.Helper()

		for k, v := range want {
			if got := values.Get(k); got != v {
				t.Errorf("%s = %q, want %q", k, got, v)
			}
		}
	}

	values := natPortForwardFormValues(req, kinds, nil)
	expect(values, map[string]string{
		"srctype": "any", "src": "any", "dsttype": "wanip", "dst": "wanip",
		"srcbeginport": "any", "srcendport": "any", "dstbeginport": "8000", "dstendport": "8010",
		"localtype": "single", "localip": "K8s_Master", "localbeginport": "8000",
		"filter-rule-association": "add-associated", "proto": "tcp", "ipprotocol": "inet",
	})

	if values.Has("associated-rule-id") || values.Has("disabled") || values.Has("srcnot") {
		t.Errorf("unexpected fields: %v", values)
	}

	existing := parseTestNATPortForwards(t)[1]
	values = natPortForwardFormValues(req, kinds, &existing)
	expect(values, map[string]string{"associated-rule-id": "nat_59d8"})

	if values.Has("filter-rule-association") {
		t.Error("edit must not post filter-rule-association")
	}

	passing := parseTestNATPortForwards(t)[2]
	values = natPortForwardFormValues(req, kinds, &passing)
	expect(values, map[string]string{"associated-rule-id": "new"})

	alias := req
	alias.Destination = NATAddress{Address: "PBX_HOST", Port: "PBX_RTP"}
	alias.Source = NATAddress{Address: "10.0.0.0/8", Not: true, Port: "1000-2000"}
	alias.Disabled = true
	kinds["PBX_HOST"] = natAddressSingle
	kinds["10.0.0.0/8"] = natAddressNetwork
	values = natPortForwardFormValues(alias, kinds, nil)
	expect(values, map[string]string{
		"dsttype": "single", "dst": "PBX_HOST", "dstmask": "32", "dstbeginport": "PBX_RTP", "dstendport": "PBX_RTP",
		"srctype": "network", "src": "10.0.0.0", "srcmask": "8", "srcnot": "yes",
		"srcbeginport": "1000", "srcendport": "2000", "disabled": "yes",
	})

	v6 := NATPortForward{
		Interface: "wan", IPProtocol: "inet6", Protocol: "icmp",
		Source:      NATAddress{Address: "any"},
		Destination: NATAddress{Address: "2001:db8::10"},
		Target:      "2001:db8::20", NATReflection: NATReflectionDisable, FilterRuleAssociation: NATFilterRuleNone,
	}
	kinds["2001:db8::10"] = natAddressSingle
	kinds["2001:db8::20"] = natAddressSingle
	values = natPortForwardFormValues(v6, kinds, nil)
	expect(values, map[string]string{"dstmask": "128", "dsttype": "single", "localip": "2001:db8::20", "filter-rule-association": ""})

	if values.Has("dstbeginport") || values.Has("localbeginport") {
		t.Error("icmp must not post ports")
	}
}

func TestNATAliasesCommand(t *testing.T) {
	t.Parallel()

	command, err := natAliasesCommand([]string{"K8s_Master", "x'); system('id"})
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"K8s_Master", "system"} {
		if containsString(command, bad) {
			t.Errorf("command leaks %q: %s", bad, command)
		}
	}
}

func containsString(s, sub string) bool {
	return strings.Contains(s, sub)
}
