package pfsense

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestGatewayGroup(t *testing.T) {
	t.Parallel()

	var item map[string]json.RawMessage
	_ = json.Unmarshal([]byte(`{"name":"PIA_Bad","item":["PIASWEDEN_VPNV4|1|address","PIAROMANIA_VPNV4|2|"],"trigger":"down","descr":"x"}`), &item)

	g := parseGatewayGroup(item)
	want := []GatewayGroupMember{{"PIASWEDEN_VPNV4", 1, "address"}, {"PIAROMANIA_VPNV4", 2, "address"}}

	if !reflect.DeepEqual(g.Members, want) || g.Trigger != "down" {
		t.Fatalf("%+v", g)
	}

	if err := g.validate(); err != nil {
		t.Fatal(err)
	}

	if got := g.request().Set["item"]; !reflect.DeepEqual(got, []string{"PIASWEDEN_VPNV4|1|address", "PIAROMANIA_VPNV4|2|address"}) {
		t.Errorf("items %v", got)
	}

	if g.checkMembers([]string{"WAN_DHCP", "PIASWEDEN_VPNV4"}) == nil {
		t.Error("unknown member must be refused")
	}

	if g.checkMembers([]string{"PIASWEDEN_VPNV4", "PIAROMANIA_VPNV4", "PIA_Bad"}) == nil {
		t.Error("group named like a gateway must be refused")
	}

	for _, bad := range []GatewayGroup{
		{Name: "x", Trigger: "down"},
		{Name: "x", Trigger: "down", Members: []GatewayGroupMember{{"A", 6, ""}}},
		{Name: "x", Trigger: "down", Members: []GatewayGroupMember{{"A", 1, ""}, {"A", 2, ""}}},
		{Name: "x", Trigger: "sometimes", Members: []GatewayGroupMember{{"A", 1, ""}}},
	} {
		if bad.validate() == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}
}

func TestGatewayRenameCommandEncodesNames(t *testing.T) {
	t.Parallel()

	cmd := gatewayRenamePHP("PIASWEDEN_VPNV4", "x'); system('id")
	if strings.Contains(cmd, "PIASWEDEN") || strings.Contains(cmd, "system('id") {
		t.Fatal("names must only travel base64-encoded")
	}
}
