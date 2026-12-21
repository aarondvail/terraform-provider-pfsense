package pfsense

import (
	"errors"
	"testing"
)

func TestPrefixDelegationLength(t *testing.T) {
	t.Parallel()

	for cfg, want := range map[string]string{"0": "64", "4": "60", "8": "56", "16": "48", "none": "none", "": ""} {
		if got := pdLenFromConfig(cfg); got != want {
			t.Errorf("pdLenFromConfig(%q) = %q, want %q", cfg, got, want)
		}

		if back, err := pdLenToConfig(want); err != nil || back != cfg {
			t.Errorf("pdLenToConfig(%q) = %q, %v, want %q", want, back, err, cfg)
		}
	}

	if _, err := pdLenToConfig("47"); !errors.Is(err, ErrClientValidation) {
		t.Error("47 must be refused")
	}
}

func TestTrack6PrefixID(t *testing.T) {
	t.Parallel()

	for cfg, want := range map[string]string{"0": "0", "10": "a", "255": "ff"} {
		if got := prefixIDFromConfig(cfg); got != want {
			t.Errorf("from %q = %q, want %q", cfg, got, want)
		}

		if back, _ := prefixIDToConfig(want); back != cfg {
			t.Errorf("to %q = %q, want %q", want, back, cfg)
		}
	}

	if _, err := prefixIDToConfig("zz"); err == nil {
		t.Error("zz must be refused")
	}
}

func TestInterfaceIPv6Validation(t *testing.T) {
	t.Parallel()

	base := Interface{Name: "lan", Device: "igb1", IPv4Type: "static", IPv4Address: "172.16.1.1", IPv4Prefix: "16"}

	ok := base
	ok.IPv6Type, ok.Track6Interface, ok.Track6PrefixID = "track6", "wan", "0"

	if err := ok.validate(); err != nil {
		t.Error(err)
	}

	for name, bad := range map[string]Interface{
		"track6 without interface": func() Interface { i := base; i.IPv6Type = "track6"; return i }(),
		"pd on static":             func() Interface { i := base; i.DHCP6PDLength = "56"; return i }(),
		"track6 id on dhcp6":       func() Interface { i := base; i.IPv6Type, i.Track6PrefixID = "dhcp6", "1"; return i }(),
	} {
		if bad.validate() == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

func TestCanonicalAddress(t *testing.T) {
	t.Parallel()

	if err := ValidateIPAddress("2001:db8::1", "Any"); err != nil {
		t.Error(err)
	}

	for _, bad := range []string{"2001:DB8::1", "2001:db8:0::1", "2001:0db8::1"} {
		if err := ValidateIPAddress(bad, "Any"); err == nil {
			t.Errorf("%s must be refused (not canonical)", bad)
		}
	}
}

func TestDHCPv6ServerRequest(t *testing.T) {
	t.Parallel()

	d := DHCPv6Server{Interface: "lan", RangeFrom: "::1000", RangeTo: "::2000", RAMode: "managed", RASendDNS: false}

	req := d.request()
	if req.Path != "dhcpdv6" || req.Key != "lan" || req.Set["radvd-dns"] != "disabled" || req.Flags["enable"] {
		t.Errorf("%+v", req)
	}

	if (DHCPv6Server{RAMode: "slaac"}).validate() == nil {
		t.Error("unknown ra mode must be refused")
	}
}
