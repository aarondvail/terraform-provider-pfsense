package pfsense

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------- DHCPv6 server + Router Advertisements

// DHCPv6Server holds the DHCPv6 server and Router Advertisement settings of one interface (both live in
// dhcpdv6/<if>). Static mappings are a separate resource.
type DHCPv6Server struct {
	Interface         string
	Enabled           bool
	RangeFrom         string
	RangeTo           string
	PrefixRangeFrom   string
	PrefixRangeTo     string
	PrefixRangeLength string
	DNSServers        []string
	Domain            string
	DomainSearchList  string
	DefaultLeaseTime  string
	MaxLeaseTime      string
	NTPServers        []string

	RAMode             string
	RAPriority         string
	RAValidLifetime    string
	RAPreferredLife    string
	RAMinInterval      string
	RAMaxInterval      string
	RARouterLifetime   string
	RADNSServers       []string
	RADomainSearchList string
	RASendDNS          bool
	RAUseDHCPv6DNS     bool
}

func (DHCPv6Server) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivDHCPv6Server},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivDHCPv6Server},
	}
}

var (
	RAModes      = []string{"disabled", "router", "unmanaged", "managed", "assist", "stateless_dhcp"} //nolint:gochecknoglobals
	RAPriorities = []string{"low", "medium", "high"}                                                  //nolint:gochecknoglobals
)

func parseDHCPv6Server(iface string, item map[string]json.RawMessage) DHCPv6Server {
	rng, prng := rawObject(item, "range"), rawObject(item, "prefixrange")

	return DHCPv6Server{
		Interface: iface, Enabled: rawFlag(item, "enable"),
		RangeFrom: rawString(rng, "from"), RangeTo: rawString(rng, "to"),
		PrefixRangeFrom: rawString(prng, "from"), PrefixRangeTo: rawString(prng, "to"), PrefixRangeLength: rawString(prng, "prefixlength"),
		DNSServers: rawStrings(item, "dnsserver"), Domain: rawString(item, "domain"), DomainSearchList: rawString(item, "domainsearchlist"),
		DefaultLeaseTime: rawString(item, "defaultleasetime"), MaxLeaseTime: rawString(item, "maxleasetime"),
		NTPServers: rawStrings(item, "ntpserver"),
		RAMode:     rawString(item, "ramode"), RAPriority: rawString(item, "rapriority"),
		RAValidLifetime: rawString(item, "ravalidlifetime"), RAPreferredLife: rawString(item, "rapreferredlifetime"),
		RAMinInterval: rawString(item, "raminrtradvinterval"), RAMaxInterval: rawString(item, "ramaxrtradvinterval"),
		RARouterLifetime: rawString(item, "raadvdefaultlifetime"), RADNSServers: rawStrings(item, "radnsserver"),
		RADomainSearchList: rawString(item, "radomainsearchlist"),
		RASendDNS:          rawString(item, "radvd-dns") != "disabled", RAUseDHCPv6DNS: rawFlag(item, "rasamednsasdhcp6"),
	}
}

func inList(v string, list []string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}

	return false
}

func (d DHCPv6Server) validate() error {
	if d.RAMode != "" && !inList(d.RAMode, RAModes) {
		return fmt.Errorf("%w, ra_mode %q: one of %v", ErrClientValidation, d.RAMode, RAModes)
	}

	if d.RAPriority != "" && !inList(d.RAPriority, RAPriorities) {
		return fmt.Errorf("%w, ra_priority %q: one of %v", ErrClientValidation, d.RAPriority, RAPriorities)
	}

	if (d.RangeFrom == "") != (d.RangeTo == "") {
		return fmt.Errorf("%w, set both range_from and range_to, or neither", ErrClientValidation)
	}

	for _, n := range []struct{ name, v string }{
		{"default_lease_time", d.DefaultLeaseTime}, {"max_lease_time", d.MaxLeaseTime}, {"ra_valid_lifetime", d.RAValidLifetime},
		{"ra_preferred_lifetime", d.RAPreferredLife}, {"ra_min_interval", d.RAMinInterval}, {"ra_max_interval", d.RAMaxInterval},
		{"ra_router_lifetime", d.RARouterLifetime}, {"prefix_range_length", d.PrefixRangeLength},
	} {
		if n.v != "" {
			if _, err := strconv.Atoi(n.v); err != nil {
				return fmt.Errorf("%w, %s must be a whole number, got %q", ErrClientValidation, n.name, n.v)
			}
		}
	}

	return nil
}

func (d DHCPv6Server) request() configItemRequest {
	req := configKindDHCPd6.request(d.Interface)

	var rng, prng any
	if d.RangeFrom != "" || d.RangeTo != "" {
		rng = map[string]string{"from": d.RangeFrom, "to": d.RangeTo}
	}

	if d.PrefixRangeFrom != "" || d.PrefixRangeTo != "" || d.PrefixRangeLength != "" {
		prng = map[string]string{"from": d.PrefixRangeFrom, "to": d.PrefixRangeTo, "prefixlength": d.PrefixRangeLength}
	}

	sendDNS := "disabled"
	if d.RASendDNS {
		sendDNS = "enabled"
	}

	req.Set = map[string]any{
		"range": rng, "prefixrange": prng, "dnsserver": listOrNil(d.DNSServers), "domain": setOrNil(d.Domain),
		"domainsearchlist": setOrNil(d.DomainSearchList), "defaultleasetime": setOrNil(d.DefaultLeaseTime),
		"maxleasetime": setOrNil(d.MaxLeaseTime), "ntpserver": listOrNil(d.NTPServers),
		"ramode": setOrNil(d.RAMode), "rapriority": setOrNil(d.RAPriority), "ravalidlifetime": setOrNil(d.RAValidLifetime),
		"rapreferredlifetime": setOrNil(d.RAPreferredLife), "raminrtradvinterval": setOrNil(d.RAMinInterval),
		"ramaxrtradvinterval": setOrNil(d.RAMaxInterval), "raadvdefaultlifetime": setOrNil(d.RARouterLifetime),
		"radnsserver": listOrNil(d.RADNSServers), "radomainsearchlist": setOrNil(d.RADomainSearchList), "radvd-dns": sendDNS,
	}
	req.Flags = map[string]bool{"enable": d.Enabled, "rasamednsasdhcp6": d.RAUseDHCPv6DNS}

	return req
}

// sameRADNS keeps radvd-dns as it is when the setting means the same thing (absent = enabled), so a no-op save
// doesn't add the element.
func (pf *Client) dhcp6Request(ctx context.Context, d DHCPv6Server) configItemRequest {
	req := d.request()

	if d.RASendDNS {
		if item, err := pf.getConfigItem(ctx, configKindDHCPd6, d.Interface); err == nil {
			if _, ok := item["radvd-dns"]; !ok {
				req.Set["radvd-dns"] = nil
			}
		}
	}

	return req
}

func (pf *Client) GetDHCPv6Server(ctx context.Context, iface string) (*DHCPv6Server, error) {
	defer pf.read(&pf.mutexes.ConfigItems)()

	item, err := pf.getConfigItem(ctx, configKindDHCPd6, iface)
	if err != nil {
		return nil, fmt.Errorf("%w dhcpv6 server, %w", ErrGetOperationFailed, err)
	}

	d := parseDHCPv6Server(iface, item)

	return &d, nil
}

func (pf *Client) SetDHCPv6Server(ctx context.Context, d DHCPv6Server) (*DHCPv6Server, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}

	defer pf.write(&pf.mutexes.ConfigItems)()

	if _, err := pf.setConfigItem(ctx, pf.dhcp6Request(ctx, d)); err != nil {
		return nil, fmt.Errorf("%w dhcpv6 server, %w", ErrCreateOperationFailed, err)
	}

	item, err := pf.getConfigItem(ctx, configKindDHCPd6, d.Interface)
	if err != nil {
		return nil, fmt.Errorf("%w dhcpv6 server, %w", ErrGetOperationFailed, err)
	}

	got := parseDHCPv6Server(d.Interface, item)

	return &got, nil
}

// ApplyDHCPv6Changes presses Apply on the DHCPv6 server page; it also reloads Router Advertisements.
func (pf *Client) ApplyDHCPv6Changes(ctx context.Context, iface string) error {
	pf.mutexes.DHCPv4Apply.Lock()
	defer pf.mutexes.DHCPv4Apply.Unlock()

	relativeURL := url.URL{Path: "services_dhcpv6.php", RawQuery: url.Values{"if": {iface}}.Encode()}
	values := url.Values{"apply": {"Apply Changes"}}

	resp, err := pf.call(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return fmt.Errorf("%w (apply) '%s' dhcpv6 changes, %w", ErrExecOperationFailed, iface, err)
	}

	defer resp.Body.Close() //nolint:errcheck

	return nil
}

// ---------------------------------------------------------------- DHCPv6 static mappings

type DHCPv6StaticMapping struct {
	Interface   string
	DUID        string
	IPAddress   string
	Hostname    string
	Description string
}

func (DHCPv6StaticMapping) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivDHCPv6StaticMapping},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivDHCPv6StaticMapping},
		Delete: []string{PrivDiagnosticsCommand, PrivDHCPv6StaticMapping},
	}
}

var duidRe = regexp.MustCompile(`^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){3,129}$`) //nolint:gochecknoglobals

func parseDHCPv6StaticMapping(iface string, item map[string]json.RawMessage) DHCPv6StaticMapping {
	return DHCPv6StaticMapping{Interface: iface, DUID: rawString(item, "duid"), IPAddress: rawString(item, "ipaddrv6"),
		Hostname: rawString(item, "hostname"), Description: rawString(item, "descr")}
}

func (m DHCPv6StaticMapping) validate() error {
	if !duidRe.MatchString(m.DUID) {
		return fmt.Errorf("%w, DUID %q: hex bytes separated by ':' (e.g. 00:01:00:01:...)", ErrClientValidation, m.DUID)
	}

	if m.IPAddress != "" && strings.Contains(m.IPAddress, ".") {
		return fmt.Errorf("%w, ip_address %q is not IPv6", ErrClientValidation, m.IPAddress)
	}

	return nil
}

func (m DHCPv6StaticMapping) request() configItemRequest {
	req := configKindDHCP6Map(m.Interface).request(m.DUID)
	req.Set = map[string]any{"ipaddrv6": setOrNil(m.IPAddress), "hostname": setOrNil(m.Hostname), "descr": setOrNil(m.Description)}

	return req
}

func (pf *Client) GetDHCPv6StaticMapping(ctx context.Context, iface, duid string) (*DHCPv6StaticMapping, error) {
	defer pf.read(&pf.mutexes.ConfigItems)()

	item, err := pf.getConfigItem(ctx, configKindDHCP6Map(iface), duid)
	if err != nil {
		return nil, fmt.Errorf("%w dhcpv6 static mapping, %w", ErrGetOperationFailed, err)
	}

	m := parseDHCPv6StaticMapping(iface, item)

	return &m, nil
}

func (pf *Client) SetDHCPv6StaticMapping(ctx context.Context, m DHCPv6StaticMapping) (*DHCPv6StaticMapping, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}

	defer pf.write(&pf.mutexes.ConfigItems)()

	if _, err := pf.setConfigItem(ctx, m.request()); err != nil {
		return nil, fmt.Errorf("%w dhcpv6 static mapping, %w", ErrCreateOperationFailed, err)
	}

	item, err := pf.getConfigItem(ctx, configKindDHCP6Map(m.Interface), m.DUID)
	if err != nil {
		return nil, fmt.Errorf("%w dhcpv6 static mapping, %w", ErrGetOperationFailed, err)
	}

	got := parseDHCPv6StaticMapping(m.Interface, item)

	return &got, nil
}

func (pf *Client) DeleteDHCPv6StaticMapping(ctx context.Context, iface, duid string) error {
	defer pf.write(&pf.mutexes.ConfigItems)()

	if err := pf.deleteConfigItem(ctx, configKindDHCP6Map(iface), duid); err != nil {
		return fmt.Errorf("%w dhcpv6 static mapping, %w", ErrDeleteOperationFailed, err)
	}

	return nil
}

// ---------------------------------------------------------------- System > Advanced > Networking IPv6 options

type SystemIPv6 struct {
	AllowIPv6          bool
	PreferIPv4         bool
	NoLocalIPv6DNSName bool
}

func (SystemIPv6) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivSystemAdvancedNetworking},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivSystemAdvancedNetworking},
	}
}

const systemIPv6Read = "(function () { print_r(json_encode(['ipv6allow' => config_path_enabled('system', 'ipv6allow'), " +
	"'prefer_ipv4' => config_path_enabled('system', 'prefer_ipv4'), 'ipv6dontcreatelocaldns' => config_path_enabled('system', 'ipv6dontcreatelocaldns')])); })();"

// systemIPv6Write mirrors System > Advanced > Networking: same bogons check, then write, set the preferred
// protocol and reload the filter. Nothing happens when the values are already set.
const systemIPv6Write = "(function () { $in = json_decode(base64_decode('%s'), true); $changed = false; " +
	"foreach (['ipv6allow', 'prefer_ipv4', 'ipv6dontcreatelocaldns'] as $f) { if ($in[$f] !== config_path_enabled('system', $f)) { $changed = true; " +
	"if ($in[$f]) { config_set_path('system/' . $f, true); } else { config_del_path('system/' . $f); } } } " +
	"if (!$changed) { print_r(json_encode(['ok' => true, 'changed' => false])); return; } " +
	"if ($in['ipv6allow'] && is_bogonsv6_used(true) && (config_get_path('system/maximumtableentries') === null || " +
	"config_get_path('system/maximumtableentries') < g_get('minimumtableentries_bogonsv6'))) { " +
	"print_r(json_encode(['ok' => false, 'error' => 'blocking bogons with IPv6 needs Firewall Maximum Table Entries of at least ' . g_get('minimumtableentries_bogonsv6')])); return; } " +
	"if (!write_config('Terraform: IPv6 networking settings saved')) { print_r(json_encode(['ok' => false, 'error' => 'write_config failed'])); return; } " +
	"prefer_ipv4_or_ipv6(); if ($in['apply']) { filter_configure(); } print_r(json_encode(['ok' => true, 'changed' => true])); })();"

func (pf *Client) GetSystemIPv6(ctx context.Context) (*SystemIPv6, error) {
	defer pf.read(&pf.mutexes.ConfigItems)()

	var resp struct {
		IPv6Allow bool `json:"ipv6allow"`
		Prefer    bool `json:"prefer_ipv4"`
		NoDNS     bool `json:"ipv6dontcreatelocaldns"`
	}

	if err := pf.executePHPCommand(ctx, systemIPv6Read, &resp); err != nil {
		return nil, fmt.Errorf("%w system ipv6 settings, %w", ErrGetOperationFailed, err)
	}

	return &SystemIPv6{AllowIPv6: resp.IPv6Allow, PreferIPv4: resp.Prefer, NoLocalIPv6DNSName: resp.NoDNS}, nil
}

func systemIPv6Command(s SystemIPv6, apply bool) (string, error) {
	data, err := json.Marshal(map[string]bool{"ipv6allow": s.AllowIPv6, "prefer_ipv4": s.PreferIPv4,
		"ipv6dontcreatelocaldns": s.NoLocalIPv6DNSName, "apply": apply})
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(systemIPv6Write, base64.StdEncoding.EncodeToString(data)), nil
}

func (pf *Client) SetSystemIPv6(ctx context.Context, s SystemIPv6, apply bool) (*SystemIPv6, error) {
	command, err := systemIPv6Command(s, apply)
	if err != nil {
		return nil, err
	}

	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}

	func() {
		defer pf.write(&pf.mutexes.ConfigItems)()
		err = pf.executePHPCommand(ctx, command, &resp)
	}()

	if err != nil {
		return nil, fmt.Errorf("%w system ipv6 settings, %w", ErrUpdateOperationFailed, err)
	}

	if !resp.OK {
		return nil, fmt.Errorf("%w system ipv6 settings, %w: %s", ErrUpdateOperationFailed, ErrServerValidation, resp.Error)
	}

	return pf.GetSystemIPv6(ctx)
}

// ---------------------------------------------------------------- interface IPv6 options

// ia-pd-len is stored as 64 minus the prefix length (0 = /64, 8 = /56, 16 = /48), or "none".
func pdLenFromConfig(v string) string {
	if v == "" || v == "none" {
		return v
	}

	n, err := strconv.Atoi(v)
	if err != nil {
		return v
	}

	return strconv.Itoa(64 - n)
}

func pdLenToConfig(v string) (string, error) {
	if v == "" || v == "none" {
		return v, nil
	}

	n, err := strconv.Atoi(v)
	if err != nil || n < 48 || n > 64 {
		return "", fmt.Errorf("%w, dhcp6_prefix_delegation_length %q: 'none' or 48-64", ErrClientValidation, v)
	}

	return strconv.Itoa(64 - n), nil
}

// track6-prefix-id is stored in decimal; the GUI shows and takes it in hex.
func prefixIDFromConfig(v string) string {
	if v == "" {
		return ""
	}

	n, err := strconv.Atoi(v)
	if err != nil {
		return v
	}

	return strconv.FormatInt(int64(n), 16)
}

func prefixIDToConfig(v string) (string, error) {
	if v == "" {
		return "", nil
	}

	n, err := strconv.ParseInt(v, 16, 32)
	if err != nil || n < 0 {
		return "", fmt.Errorf("%w, track6_prefix_id %q must be hex (0, 1, a, ff ...)", ErrClientValidation, v)
	}

	return strconv.FormatInt(n, 10), nil
}
