package pfsense

import (
	"encoding/json"
	"net/url"
	"testing"
)

func TestParseDNSForwarderHostOverrides(t *testing.T) {
	t.Parallel()

	// Keys after a delete need not be sequential, aliases may be an empty string, and one override has no host.
	raw := `[
		{"_id":0,"host":"vail-docker","domain":"vail-industries.internal","ip":"172.16.240.3","descr":"docker host",
		 "aliases":{"item":[{"host":"jenkins","domain":"vail-industries.internal","description":"ci"},
		                    {"host":"nexus3","domain":"vail-industries.internal","description":""}]}},
		{"_id":3,"host":"","domain":"example.internal","ip":"fd00::1","descr":"","aliases":""}
	]`

	var resp []dnsForwarderHostOverrideResponse
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	hostOverrides, err := parseDNSForwarderHostOverrides(resp)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if len(hostOverrides) != 2 {
		t.Fatalf("expected 2 host overrides, got %d", len(hostOverrides))
	}

	docker, err := hostOverrides.GetByFQDN("Vail-Docker.vail-industries.internal")
	if err != nil {
		t.Fatalf("get by fqdn (case-insensitive): %v", err)
	}

	if docker.StringifyIPAddress() != "172.16.240.3" || len(docker.Aliases) != 2 || docker.Aliases[0].FQDN() != "jenkins.vail-industries.internal" {
		t.Fatalf("unexpected host override: %+v", docker)
	}

	id, err := hostOverrides.GetControlIDByFQDN("example.internal")
	if err != nil || *id != 3 {
		t.Fatalf("expected control id 3 for domain-only override, got %v (%v)", id, err)
	}

	if _, err := hostOverrides.GetByFQDN("missing.example.internal"); err == nil {
		t.Fatal("expected not found error")
	}
}

func TestDNSForwarderHostOverrideFormValues(t *testing.T) {
	t.Parallel()

	var ho DNSForwarderHostOverride
	_ = ho.SetHost("vail-docker")
	_ = ho.SetDomain("vail-industries.internal")
	if err := ho.SetIPAddress("172.16.240.3"); err != nil {
		t.Fatal(err)
	}
	ho.Aliases = []HostOverrideAlias{{Host: "jenkins", Domain: "vail-industries.internal"}}

	values := dnsForwarderHostOverrideFormValues(ho)
	want := url.Values{
		"host":              {"vail-docker"},
		"domain":            {"vail-industries.internal"},
		"ip":                {"172.16.240.3"},
		"descr":             {""},
		"save":              {"Save"},
		"aliashost0":        {"jenkins"},
		"aliasdomain0":      {"vail-industries.internal"},
		"aliasdescription0": {""},
	}

	if values.Encode() != want.Encode() {
		t.Fatalf("form values\n got: %s\nwant: %s", values.Encode(), want.Encode())
	}
}
