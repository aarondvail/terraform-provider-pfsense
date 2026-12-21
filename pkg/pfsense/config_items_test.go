package pfsense

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func rawItem(t *testing.T, s string) map[string]json.RawMessage {
	t.Helper()

	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}

	return m
}

func TestParseInterface(t *testing.T) {
	t.Parallel()

	wan := parseInterface("wan", rawItem(t, `{"if":"igb0","descr":"WAN","enable":"","ipaddr":"dhcp","ipaddrv6":"dhcp6","spoofmac":"","blockpriv":"","blockbogons":""}`))
	if wan.IPv4Type != "dhcp" || wan.IPv4Address != "" || wan.IPv6Type != "dhcp6" || !wan.BlockPrivate || !wan.BlockBogons || !wan.Enabled {
		t.Errorf("wan: %+v", wan)
	}

	lan := parseInterface("lan", rawItem(t, `{"if":"igb1","descr":"LAN","enable":"","ipaddr":"172.16.1.1","subnet":"16"}`))
	if lan.IPv4Type != "static" || lan.IPv4Address != "172.16.1.1" || lan.IPv4Prefix != "16" || lan.IPv6Type != "none" {
		t.Errorf("lan: %+v", lan)
	}

	if err := lan.validate(); err != nil {
		t.Error(err)
	}

	bad := lan
	bad.IPv4Prefix = ""

	if bad.validate() == nil {
		t.Error("static without prefix must fail")
	}

	req := lan.request()
	if req.Set["ipaddr"] != "172.16.1.1" || req.Set["ipaddrv6"] != nil || !req.Flags["enable"] || req.Flags["blockpriv"] {
		t.Errorf("request: %+v", req)
	}
}

func TestParseDHCPv4Server(t *testing.T) {
	t.Parallel()

	d := parseDHCPv4Server("lan", rawItem(t, `{"enable":"","range":{"from":"172.16.100.1","to":"172.16.199.254"},
		"dnsserver":["172.16.240.3"],"winsserver":"172.16.240.3","defaultleasetime":"86400","domainsearchlist":"x.internal",
		"staticmap":[{"mac":"aa"}]}`))

	want := DHCPv4Server{Interface: "lan", Enabled: true, RangeFrom: "172.16.100.1", RangeTo: "172.16.199.254",
		DNSServers: []string{"172.16.240.3"}, WINSServers: []string{"172.16.240.3"}, DefaultLeaseTime: "86400",
		DomainSearchList: "x.internal"}
	if !reflect.DeepEqual(d, want) {
		t.Errorf("got %+v", d)
	}

	if _, ok := d.request().Set["staticmap"]; ok {
		t.Error("static mappings must never be in the request")
	}
}

func TestSchedule(t *testing.T) {
	t.Parallel()

	s := parseSchedule(rawItem(t, `{"name":"Work","descr":"x","timerange":[{"position":"1,2,3,4,5","hour":"8:00-17:00","rangedescr":"office"},
		{"month":"12,12","day":"24,25","hour":"0:00-23:59","rangedescr":""}]}`))
	if len(s.Ranges) != 2 || s.Ranges[0].DaysOfWeek != "1,2,3,4,5" || s.Ranges[0].StartTime != "8:00" || s.Ranges[1].Days != "24,25" {
		t.Fatalf("%+v", s)
	}

	if err := s.validate(); err != nil {
		t.Error(err)
	}

	for _, bad := range []ScheduleRange{
		{DaysOfWeek: "8", StartTime: "8:00", StopTime: "9:00"},
		{DaysOfWeek: "1", Months: "1", Days: "1", StartTime: "8:00", StopTime: "9:00"},
		{Months: "1,2", Days: "1", StartTime: "8:00", StopTime: "9:00"},
		{DaysOfWeek: "1", StartTime: "8", StopTime: "9:00"},
	} {
		if (Schedule{Name: "x", Ranges: []ScheduleRange{bad}}).validate() == nil {
			t.Errorf("expected error for %+v", bad)
		}
	}
}

func TestConfigItemCommandEncodesValues(t *testing.T) {
	t.Parallel()

	g := Gateway{Name: "GW", Interface: "wan", Gateway: "10.0.0.1", IPProtocol: "inet", Description: "x'); system('id"}

	cmd, err := configItemCommand(configItemWriteBody, g.request())
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(cmd, "10.0.0.1") || strings.Contains(cmd, "system('id") {
		t.Fatal("values must only travel base64-encoded")
	}

	if !strings.HasPrefix(cmd, "(function () {") || !strings.HasSuffix(cmd, "})();") {
		t.Fatal("command must run in its own scope")
	}
}
