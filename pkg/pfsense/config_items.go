package pfsense

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------- schedules

type ScheduleRange struct {
	DaysOfWeek  string // "1,2,3,4,5" (1 = Monday); or empty when Months/Days are used
	Months      string // "12,12"
	Days        string // "24,25"
	StartTime   string // "8:00"
	StopTime    string // "17:00"
	Description string
}

type Schedule struct {
	Name        string
	Description string
	Ranges      []ScheduleRange
}

func (Schedule) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivFirewallSchedules},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivFirewallSchedules},
		Delete: []string{PrivDiagnosticsCommand, PrivFirewallSchedules},
	}
}

var (
	scheduleTimeRe = regexp.MustCompile(`^([01]?[0-9]|2[0-3]):[0-5][0-9]$|^23:59$|^24:00$`)
	scheduleDowRe  = regexp.MustCompile(`^[1-7](,[1-7])*$`)
	scheduleNumsRe = regexp.MustCompile(`^[0-9]{1,2}(,[0-9]{1,2})*$`)
	aliasNameRe    = regexp.MustCompile(`^[a-zA-Z0-9_]{1,31}$`)
)

func (s Schedule) validate() error {
	if !aliasNameRe.MatchString(s.Name) {
		return fmt.Errorf("%w, schedule name %q: letters, digits and _ only, up to 31", ErrClientValidation, s.Name)
	}

	if len(s.Ranges) == 0 {
		return fmt.Errorf("%w, schedule needs at least one time range", ErrClientValidation)
	}

	for i, r := range s.Ranges {
		if !scheduleTimeRe.MatchString(r.StartTime) || !scheduleTimeRe.MatchString(r.StopTime) {
			return fmt.Errorf("%w, schedule range %d times must be H:MM", ErrClientValidation, i)
		}

		switch {
		case r.DaysOfWeek != "" && (r.Months != "" || r.Days != ""):
			return fmt.Errorf("%w, schedule range %d: use days_of_week or months+days, not both", ErrClientValidation, i)
		case r.DaysOfWeek != "":
			if !scheduleDowRe.MatchString(r.DaysOfWeek) {
				return fmt.Errorf("%w, schedule range %d days_of_week like 1,2,3 (1 = Monday)", ErrClientValidation, i)
			}
		default:
			if !scheduleNumsRe.MatchString(r.Months) || !scheduleNumsRe.MatchString(r.Days) ||
				len(strings.Split(r.Months, ",")) != len(strings.Split(r.Days, ",")) {
				return fmt.Errorf("%w, schedule range %d: months and days must be matching lists", ErrClientValidation, i)
			}
		}
	}

	return nil
}

func parseSchedule(item map[string]json.RawMessage) Schedule {
	s := Schedule{Name: rawString(item, "name"), Description: rawString(item, "descr")}

	var ranges []map[string]json.RawMessage
	if err := json.Unmarshal(item["timerange"], &ranges); err != nil {
		var one map[string]json.RawMessage
		if json.Unmarshal(item["timerange"], &one) == nil && len(one) > 0 {
			ranges = []map[string]json.RawMessage{one}
		}
	}

	for _, r := range ranges {
		start, stop, _ := strings.Cut(rawString(r, "hour"), "-")
		s.Ranges = append(s.Ranges, ScheduleRange{
			DaysOfWeek: rawString(r, "position"), Months: rawString(r, "month"), Days: rawString(r, "day"),
			StartTime: start, StopTime: stop, Description: rawString(r, "rangedescr"),
		})
	}

	return s
}

func (s Schedule) request(apply bool) configItemRequest {
	req := configKindSchedule.request(s.Name)

	ranges := make([]map[string]string, 0, len(s.Ranges))
	for _, r := range s.Ranges {
		m := map[string]string{"hour": r.StartTime + "-" + r.StopTime, "rangedescr": r.Description}
		if r.DaysOfWeek != "" {
			m["position"] = r.DaysOfWeek
		} else {
			m["month"] = r.Months
			m["day"] = r.Days
		}

		ranges = append(ranges, m)
	}

	req.Set = map[string]any{"descr": s.Description, "timerange": ranges}
	req.Apply = apply

	return req
}

func (pf *Client) GetSchedule(ctx context.Context, name string) (*Schedule, error) {
	defer pf.read(&pf.mutexes.ConfigItems)()

	item, err := pf.getConfigItem(ctx, configKindSchedule, name)
	if err != nil {
		return nil, fmt.Errorf("%w schedule, %w", ErrGetOperationFailed, err)
	}

	s := parseSchedule(item)

	return &s, nil
}

func (pf *Client) SetSchedule(ctx context.Context, s Schedule) (*Schedule, error) {
	if err := s.validate(); err != nil {
		return nil, fmt.Errorf("%w schedule, %w", ErrUpdateOperationFailed, err)
	}

	unlock := pf.write(&pf.mutexes.ConfigItems)

	_, err := pf.setConfigItem(ctx, s.request(false))

	unlock()

	if err != nil {
		return nil, fmt.Errorf("%w schedule, %w", ErrUpdateOperationFailed, err)
	}

	return pf.GetSchedule(ctx, s.Name)
}

func (pf *Client) DeleteSchedule(ctx context.Context, name string) error {
	defer pf.write(&pf.mutexes.ConfigItems)()

	if err := pf.deleteConfigItem(ctx, configKindSchedule, name); err != nil {
		return fmt.Errorf("%w schedule, %w", ErrDeleteOperationFailed, err)
	}

	return nil
}

// ---------------------------------------------------------------- gateways

type Gateway struct {
	Name           string
	Interface      string
	Gateway        string // IP address, or "dynamic"
	IPProtocol     string // inet or inet6
	Monitor        string
	MonitorDisable bool
	ActionDisable  bool
	Description    string
	Weight         string
	Disabled       bool
}

func (Gateway) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivSystemGateways},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivSystemGateways},
		Delete: []string{PrivDiagnosticsCommand, PrivSystemGateways},
	}
}

func parseGateway(item map[string]json.RawMessage) Gateway {
	return Gateway{
		Name: rawString(item, "name"), Interface: rawString(item, "interface"), Gateway: rawString(item, "gateway"),
		IPProtocol: rawString(item, "ipprotocol"), Monitor: rawString(item, "monitor"),
		MonitorDisable: rawFlag(item, "monitor_disable"), ActionDisable: rawFlag(item, "action_disable"),
		Description: rawString(item, "descr"), Weight: rawString(item, "weight"), Disabled: rawFlag(item, "disabled"),
	}
}

func (g Gateway) validate() error {
	if !aliasNameRe.MatchString(g.Name) {
		return fmt.Errorf("%w, gateway name %q", ErrClientValidation, g.Name)
	}

	if g.Interface == "" || g.Gateway == "" {
		return fmt.Errorf("%w, gateway needs an interface and a gateway address (or 'dynamic')", ErrClientValidation)
	}

	if g.IPProtocol != "inet" && g.IPProtocol != "inet6" {
		return fmt.Errorf("%w, gateway ip_protocol must be inet or inet6", ErrClientValidation)
	}

	return nil
}

func (g Gateway) request() configItemRequest {
	req := configKindGateway.request(g.Name)
	req.Set = map[string]any{
		"interface": g.Interface, "gateway": g.Gateway, "ipprotocol": g.IPProtocol, "monitor": setOrNil(g.Monitor),
		"descr": g.Description, "weight": setOrNil(g.Weight),
	}
	req.Flags = map[string]bool{"monitor_disable": g.MonitorDisable, "action_disable": g.ActionDisable, "disabled": g.Disabled}

	return req
}

func (pf *Client) GetGateway(ctx context.Context, name string) (*Gateway, error) {
	defer pf.read(&pf.mutexes.ConfigItems)()

	item, err := pf.getConfigItem(ctx, configKindGateway, name)
	if err != nil {
		return nil, fmt.Errorf("%w gateway, %w", ErrGetOperationFailed, err)
	}

	g := parseGateway(item)

	return &g, nil
}

func (pf *Client) SetGateway(ctx context.Context, g Gateway) (*Gateway, error) {
	if err := g.validate(); err != nil {
		return nil, fmt.Errorf("%w gateway, %w", ErrUpdateOperationFailed, err)
	}

	unlock := pf.write(&pf.mutexes.ConfigItems)

	_, err := pf.setConfigItem(ctx, g.request())

	unlock()

	if err != nil {
		return nil, fmt.Errorf("%w gateway, %w", ErrUpdateOperationFailed, err)
	}

	return pf.GetGateway(ctx, g.Name)
}

func (pf *Client) DeleteGateway(ctx context.Context, name string) error {
	defer pf.write(&pf.mutexes.ConfigItems)()

	if err := pf.deleteConfigItem(ctx, configKindGateway, name); err != nil {
		return fmt.Errorf("%w gateway, %w", ErrDeleteOperationFailed, err)
	}

	return nil
}

// ApplyGatewayChanges presses Apply on System > Routing > Gateways.
func (pf *Client) ApplyGatewayChanges(ctx context.Context) error {
	return pf.postApply(ctx, "system_gateways.php")
}

// ---------------------------------------------------------------- VLAN, bridge, LAGG

type VLAN struct {
	Parent      string
	Tag         string
	PCP         string
	Description string
}

func (v VLAN) Device() string { return v.Parent + "." + v.Tag }

type Bridge struct {
	Device      string // bridge0, bridge1 ...
	Members     []string
	Description string
}

type LAGG struct {
	Device      string // lagg0 ...
	Members     []string
	Protocol    string
	Description string
	LACPTimeout string
	Hash        string
}

func (VLAN) Privileges() Privileges   { return ifacePrivileges(PrivInterfacesVLAN) }
func (Bridge) Privileges() Privileges { return ifacePrivileges(PrivInterfacesBridge) }
func (LAGG) Privileges() Privileges   { return ifacePrivileges(PrivInterfacesLAGG) }

func ifacePrivileges(page string) Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, page},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, page},
		Delete: []string{PrivDiagnosticsCommand, page},
	}
}

var (
	vlanTagRe   = regexp.MustCompile(`^([1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])$`)
	bridgeDevRe = regexp.MustCompile(`^bridge[0-9]+$`)
	laggDevRe   = regexp.MustCompile(`^lagg[0-9]+$`)
)

var LAGGProtocols = []string{"none", "lacp", "failover", "loadbalance", "roundrobin"} //nolint:gochecknoglobals

func parseVLAN(item map[string]json.RawMessage) VLAN {
	return VLAN{Parent: rawString(item, "if"), Tag: rawString(item, "tag"), PCP: rawString(item, "pcp"), Description: rawString(item, "descr")}
}

func splitMembers(s string) []string {
	var out []string

	for _, m := range strings.Split(s, ",") {
		if m = strings.TrimSpace(m); m != "" {
			out = append(out, m)
		}
	}

	return out
}

func parseBridge(item map[string]json.RawMessage) Bridge {
	return Bridge{Device: rawString(item, "bridgeif"), Members: splitMembers(rawString(item, "members")), Description: rawString(item, "descr")}
}

func parseLAGG(item map[string]json.RawMessage) LAGG {
	return LAGG{
		Device: rawString(item, "laggif"), Members: splitMembers(rawString(item, "members")), Protocol: rawString(item, "proto"),
		Description: rawString(item, "descr"), LACPTimeout: rawString(item, "lacptimeout"), Hash: rawString(item, "lagghash"),
	}
}

func (pf *Client) getIfaceItem(ctx context.Context, kind configItemKind, key string) (map[string]json.RawMessage, error) {
	defer pf.read(&pf.mutexes.ConfigItems)()

	item, err := pf.getConfigItem(ctx, kind, key)
	if err != nil {
		return nil, fmt.Errorf("%w %s, %w", ErrGetOperationFailed, kind.Kind, err)
	}

	return item, nil
}

func (pf *Client) setIfaceItem(ctx context.Context, req configItemRequest) error {
	defer pf.write(&pf.mutexes.ConfigItems)()

	if _, err := pf.setConfigItem(ctx, req); err != nil {
		return fmt.Errorf("%w %s, %w", ErrUpdateOperationFailed, req.Kind, err)
	}

	return nil
}

func (pf *Client) DeleteIfaceItem(ctx context.Context, kind string, key string) error {
	defer pf.write(&pf.mutexes.ConfigItems)()

	k := map[string]configItemKind{"vlan": configKindVLAN, "bridge": configKindBridge, "lagg": configKindLAGG, "interface": configKindIface}[kind]
	if err := pf.deleteConfigItem(ctx, k, key); err != nil {
		return fmt.Errorf("%w %s, %w", ErrDeleteOperationFailed, kind, err)
	}

	return nil
}

func (pf *Client) GetVLAN(ctx context.Context, device string) (*VLAN, error) {
	item, err := pf.getIfaceItem(ctx, configKindVLAN, device)
	if err != nil {
		return nil, err
	}

	v := parseVLAN(item)

	return &v, nil
}

func (pf *Client) SetVLAN(ctx context.Context, v VLAN, apply bool) (*VLAN, error) {
	if v.Parent == "" || !vlanTagRe.MatchString(v.Tag) {
		return nil, fmt.Errorf("%w vlan, %w, needs a parent device and a tag 1-4094", ErrUpdateOperationFailed, ErrClientValidation)
	}

	req := configKindVLAN.request(v.Device())
	req.Set = map[string]any{"if": v.Parent, "tag": v.Tag, "pcp": setOrNil(v.PCP), "descr": v.Description, "vlanif": v.Device()}
	req.Apply = apply

	if err := pf.setIfaceItem(ctx, req); err != nil {
		return nil, err
	}

	return pf.GetVLAN(ctx, v.Device())
}

func (pf *Client) GetBridge(ctx context.Context, device string) (*Bridge, error) {
	item, err := pf.getIfaceItem(ctx, configKindBridge, device)
	if err != nil {
		return nil, err
	}

	b := parseBridge(item)

	return &b, nil
}

func (pf *Client) SetBridge(ctx context.Context, b Bridge, apply bool) (*Bridge, error) {
	if !bridgeDevRe.MatchString(b.Device) || len(b.Members) == 0 {
		return nil, fmt.Errorf("%w bridge, %w, needs a device like bridge0 and at least one member", ErrUpdateOperationFailed, ErrClientValidation)
	}

	req := configKindBridge.request(b.Device)
	req.Set = map[string]any{"members": strings.Join(b.Members, ","), "descr": b.Description}
	req.Apply = apply

	if err := pf.setIfaceItem(ctx, req); err != nil {
		return nil, err
	}

	return pf.GetBridge(ctx, b.Device)
}

func (pf *Client) GetLAGG(ctx context.Context, device string) (*LAGG, error) {
	item, err := pf.getIfaceItem(ctx, configKindLAGG, device)
	if err != nil {
		return nil, err
	}

	l := parseLAGG(item)

	return &l, nil
}

func (pf *Client) SetLAGG(ctx context.Context, l LAGG, apply bool) (*LAGG, error) {
	if !laggDevRe.MatchString(l.Device) || len(l.Members) == 0 {
		return nil, fmt.Errorf("%w lagg, %w, needs a device like lagg0 and at least one member", ErrUpdateOperationFailed, ErrClientValidation)
	}

	req := configKindLAGG.request(l.Device)
	req.Set = map[string]any{
		"members": strings.Join(l.Members, ","), "proto": l.Protocol, "descr": l.Description,
		"lacptimeout": setOrNil(l.LACPTimeout), "lagghash": setOrNil(l.Hash),
	}
	req.Apply = apply

	if err := pf.setIfaceItem(ctx, req); err != nil {
		return nil, err
	}

	return pf.GetLAGG(ctx, l.Device)
}

// ---------------------------------------------------------------- interfaces

// Interface is an assigned interface (wan, lan, optN). Empty strings mean "not set".
type Interface struct {
	Name         string
	Device       string // igb0, igb1.10, bridge1, ovpnc1 ...
	Description  string
	Enabled      bool
	IPv4Type     string // none, static, dhcp, pppoe ...
	IPv4Address  string
	IPv4Prefix   string
	IPv4Gateway  string
	IPv6Type     string // none, static, dhcp6, slaac, track6 ...
	IPv6Address  string
	IPv6Prefix   string
	IPv6Gateway  string
	MTU          string
	MSS          string
	SpoofMAC     string
	BlockPrivate bool
	BlockBogons  bool

	// IPv6 options for ipv6_type dhcp6 (WAN asking the ISP) and track6 (LAN using a delegated prefix).
	DHCP6PDLength   string // "none" or 48-64
	DHCP6PrefixOnly bool
	DHCP6SendHint   bool
	DHCP6UseIPv4    bool
	DHCP6WithoutRA  bool
	Track6Interface string
	Track6PrefixID  string // hex, as the GUI shows it
}

func (Interface) Privileges() Privileges { return ifacePrivileges(PrivInterfaces) }

var ifaceNameRe = regexp.MustCompile(`^(wan|lan|opt[1-9][0-9]*)$`)

// pfSense stores the IP type in the address field: ipaddr is "dhcp", "pppoe" ... or an address.
var ipv4Types = []string{"dhcp", "pppoe", "pptp", "l2tp", "ppp"}    //nolint:gochecknoglobals
var ipv6Types = []string{"dhcp6", "slaac", "6rd", "6to4", "track6"} //nolint:gochecknoglobals

func ifaceType(addr string, types []string, static string) (string, string) {
	if addr == "" {
		return "none", ""
	}

	for _, t := range types {
		if addr == t {
			return t, ""
		}
	}

	return static, addr
}

func parseInterface(name string, item map[string]json.RawMessage) Interface {
	i := Interface{
		Name: name, Device: rawString(item, "if"), Description: rawString(item, "descr"), Enabled: rawFlag(item, "enable"),
		IPv4Gateway: rawString(item, "gateway"), IPv6Gateway: rawString(item, "gatewayv6"),
		MTU: rawString(item, "mtu"), MSS: rawString(item, "mss"), SpoofMAC: rawString(item, "spoofmac"),
		BlockPrivate: rawFlag(item, "blockpriv"), BlockBogons: rawFlag(item, "blockbogons"),
	}

	i.IPv4Type, i.IPv4Address = ifaceType(rawString(item, "ipaddr"), ipv4Types, "static")
	if i.IPv4Address != "" {
		i.IPv4Prefix = rawString(item, "subnet")
	}

	i.IPv6Type, i.IPv6Address = ifaceType(rawString(item, "ipaddrv6"), ipv6Types, "static")
	if i.IPv6Address != "" {
		i.IPv6Prefix = rawString(item, "subnetv6")
	}

	switch i.IPv6Type {
	case "dhcp6":
		i.DHCP6PDLength = pdLenFromConfig(rawString(item, "dhcp6-ia-pd-len"))
		i.DHCP6PrefixOnly, i.DHCP6SendHint = rawFlag(item, "dhcp6prefixonly"), rawFlag(item, "dhcp6-ia-pd-send-hint")
		i.DHCP6UseIPv4, i.DHCP6WithoutRA = rawFlag(item, "dhcp6usev4iface"), rawFlag(item, "dhcp6withoutra")
	case "track6":
		i.Track6Interface = rawString(item, "track6-interface")
		i.Track6PrefixID = prefixIDFromConfig(rawString(item, "track6-prefix-id"))
		if i.Track6PrefixID == "" {
			i.Track6PrefixID = "0"
		}
	}

	return i
}

func (i Interface) validate() error {
	if !ifaceNameRe.MatchString(i.Name) {
		return fmt.Errorf("%w, interface name %q: wan, lan or optN", ErrClientValidation, i.Name)
	}

	if i.Device == "" {
		return fmt.Errorf("%w, interface %s needs a device", ErrClientValidation, i.Name)
	}

	if (i.IPv4Type == "static") != (i.IPv4Address != "") || (i.IPv4Address != "") != (i.IPv4Prefix != "") {
		return fmt.Errorf("%w, interface %s: static IPv4 needs ipv4_address and ipv4_prefix (and only static has them)", ErrClientValidation, i.Name)
	}

	if (i.IPv6Type == "static") != (i.IPv6Address != "") || (i.IPv6Address != "") != (i.IPv6Prefix != "") {
		return fmt.Errorf("%w, interface %s: static IPv6 needs ipv6_address and ipv6_prefix (and only static has them)", ErrClientValidation, i.Name)
	}

	if i.IPv6Type != "dhcp6" && (i.DHCP6PDLength != "" || i.DHCP6PrefixOnly || i.DHCP6SendHint || i.DHCP6UseIPv4 || i.DHCP6WithoutRA) {
		return fmt.Errorf("%w, interface %s: the dhcp6_* options need ipv6_type dhcp6", ErrClientValidation, i.Name)
	}

	if _, err := pdLenToConfig(i.DHCP6PDLength); err != nil {
		return err
	}

	if (i.IPv6Type == "track6") != (i.Track6Interface != "") || (i.Track6PrefixID != "" && i.IPv6Type != "track6") {
		return fmt.Errorf("%w, interface %s: ipv6_type track6 needs track6_interface (and only track6 has track6_*)", ErrClientValidation, i.Name)
	}

	if _, err := prefixIDToConfig(i.Track6PrefixID); err != nil {
		return err
	}

	return nil
}

func (i Interface) request() configItemRequest {
	req := configKindIface.request(i.Name)

	ipaddr := i.IPv4Type
	switch i.IPv4Type {
	case "static":
		ipaddr = i.IPv4Address
	case "none":
		ipaddr = ""
	}

	ipaddrv6 := i.IPv6Type
	switch i.IPv6Type {
	case "static":
		ipaddrv6 = i.IPv6Address
	case "none":
		ipaddrv6 = ""
	}

	req.Set = map[string]any{
		"if": i.Device, "descr": i.Description, "ipaddr": setOrNil(ipaddr), "subnet": setOrNil(i.IPv4Prefix),
		"gateway": setOrNil(i.IPv4Gateway), "ipaddrv6": setOrNil(ipaddrv6), "subnetv6": setOrNil(i.IPv6Prefix),
		"gatewayv6": setOrNil(i.IPv6Gateway), "mtu": setOrNil(i.MTU), "mss": setOrNil(i.MSS), "spoofmac": setOrNil(i.SpoofMAC),
	}
	req.Flags = map[string]bool{"enable": i.Enabled, "blockpriv": i.BlockPrivate, "blockbogons": i.BlockBogons,
		"dhcp6prefixonly": i.DHCP6PrefixOnly, "dhcp6-ia-pd-send-hint": i.DHCP6SendHint, "dhcp6usev4iface": i.DHCP6UseIPv4,
		"dhcp6withoutra": i.DHCP6WithoutRA}

	pd, _ := pdLenToConfig(i.DHCP6PDLength)
	prefixID, _ := prefixIDToConfig(i.Track6PrefixID)
	req.Set["dhcp6-ia-pd-len"] = setOrNil(pd)
	req.Set["track6-interface"] = setOrNil(i.Track6Interface)
	req.Set["track6-prefix-id"] = setOrNil(prefixID)

	return req
}

func (pf *Client) GetInterface(ctx context.Context, name string) (*Interface, error) {
	item, err := pf.getIfaceItem(ctx, configKindIface, name)
	if err != nil {
		return nil, err
	}

	i := parseInterface(name, item)

	return &i, nil
}

// SetInterface saves the interface and queues it the way the Interfaces page does; ApplyInterfaceChanges applies it.
func (pf *Client) SetInterface(ctx context.Context, i Interface) (*Interface, error) {
	if err := i.validate(); err != nil {
		return nil, fmt.Errorf("%w interface, %w", ErrUpdateOperationFailed, err)
	}

	if err := pf.setIfaceItem(ctx, i.request()); err != nil {
		return nil, err
	}

	return pf.GetInterface(ctx, i.Name)
}

// ApplyInterfaceChanges presses Apply on Interfaces, which reconfigures every queued interface.
func (pf *Client) ApplyInterfaceChanges(ctx context.Context) error {
	return pf.postApply(ctx, "interfaces.php")
}

// ---------------------------------------------------------------- DHCPv4 server settings

// DHCPv4Server holds the DHCP server settings of one interface. Static mappings are a separate resource.
type DHCPv4Server struct {
	Interface        string
	Enabled          bool
	RangeFrom        string
	RangeTo          string
	DNSServers       []string
	WINSServers      []string
	NTPServers       []string
	Gateway          string
	Domain           string
	DomainSearchList string
	DefaultLeaseTime string
	MaxLeaseTime     string
	DenyUnknown      string // "", "enabled" (deny unknown clients) or "class"
	StaticARP        bool
}

func (DHCPv4Server) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivDHCPServer},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivDHCPServer},
	}
}

func parseDHCPv4Server(iface string, item map[string]json.RawMessage) DHCPv4Server {
	rng := rawObject(item, "range")

	return DHCPv4Server{
		Interface: iface, Enabled: rawFlag(item, "enable"), RangeFrom: rawString(rng, "from"), RangeTo: rawString(rng, "to"),
		DNSServers: rawStrings(item, "dnsserver"), WINSServers: rawStrings(item, "winsserver"), NTPServers: rawStrings(item, "ntpserver"),
		Gateway: rawString(item, "gateway"), Domain: rawString(item, "domain"), DomainSearchList: rawString(item, "domainsearchlist"),
		DefaultLeaseTime: rawString(item, "defaultleasetime"), MaxLeaseTime: rawString(item, "maxleasetime"),
		DenyUnknown: rawString(item, "denyunknown"), StaticARP: rawFlag(item, "staticarp"),
	}
}

func (d DHCPv4Server) request() configItemRequest {
	req := configKindDHCPd.request(d.Interface)

	var rng any
	if d.RangeFrom != "" || d.RangeTo != "" {
		rng = map[string]string{"from": d.RangeFrom, "to": d.RangeTo}
	}

	req.Set = map[string]any{
		"range": rng, "dnsserver": listOrNil(d.DNSServers), "winsserver": listOrNil(d.WINSServers),
		"ntpserver": listOrNil(d.NTPServers), "gateway": setOrNil(d.Gateway), "domain": setOrNil(d.Domain),
		"domainsearchlist": setOrNil(d.DomainSearchList), "defaultleasetime": setOrNil(d.DefaultLeaseTime),
		"maxleasetime": setOrNil(d.MaxLeaseTime), "denyunknown": setOrNil(d.DenyUnknown),
	}
	req.Flags = map[string]bool{"enable": d.Enabled, "staticarp": d.StaticARP}

	return req
}

func (pf *Client) GetDHCPv4Server(ctx context.Context, iface string) (*DHCPv4Server, error) {
	defer pf.read(&pf.mutexes.ConfigItems)()

	item, err := pf.getConfigItem(ctx, configKindDHCPd, iface)
	if err != nil {
		return nil, fmt.Errorf("%w dhcp server, %w", ErrGetOperationFailed, err)
	}

	d := parseDHCPv4Server(iface, item)

	return &d, nil
}

func (pf *Client) SetDHCPv4Server(ctx context.Context, d DHCPv4Server) (*DHCPv4Server, error) {
	if d.Interface == "" || (d.Enabled && (d.RangeFrom == "" || d.RangeTo == "")) {
		return nil, fmt.Errorf("%w dhcp server, %w, an enabled server needs range_from and range_to", ErrUpdateOperationFailed, ErrClientValidation)
	}

	unlock := pf.write(&pf.mutexes.ConfigItems)

	_, err := pf.setConfigItem(ctx, d.request())

	unlock()

	if err != nil {
		return nil, fmt.Errorf("%w dhcp server, %w", ErrUpdateOperationFailed, err)
	}

	return pf.GetDHCPv4Server(ctx, d.Interface)
}

// ListInterfaceNames returns the assigned interface names, sorted.
func (pf *Client) ListInterfaceNames(ctx context.Context) ([]string, error) {
	raw, err := pf.listConfigItems(ctx, configKindIface)
	if err != nil {
		return nil, err
	}

	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}

	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}

	sort.Strings(names)

	return names, nil
}

// ---------------------------------------------------------------- gateway groups

// GatewayGroup is a failover / load-balance group of gateways (System > Routing > Gateway Groups). Members on
// the same tier share load; a higher tier is used only when every lower tier is out.
type GatewayGroup struct {
	Name               string
	Members            []GatewayGroupMember
	Trigger            string
	KeepFailoverStates string
	Description        string
}

type GatewayGroupMember struct {
	Gateway   string
	Tier      int
	VirtualIP string // "address" = the interface address
}

var GatewayGroupTriggers = []string{"down", "downloss", "downlatency", "downlosslatency"} //nolint:gochecknoglobals

func (GatewayGroup) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivSystemGatewayGroups},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivSystemGatewayGroups},
		Delete: []string{PrivDiagnosticsCommand, PrivSystemGatewayGroups},
	}
}

func parseGatewayGroup(item map[string]json.RawMessage) GatewayGroup {
	g := GatewayGroup{Name: rawString(item, "name"), Trigger: rawString(item, "trigger"),
		KeepFailoverStates: rawString(item, "keep_failover_states"), Description: rawString(item, "descr")}

	for _, it := range rawStrings(item, "item") {
		parts := strings.SplitN(it, "|", 3)
		m := GatewayGroupMember{Gateway: parts[0], VirtualIP: "address"}

		if len(parts) > 1 {
			m.Tier, _ = strconv.Atoi(parts[1])
		}

		if len(parts) > 2 && parts[2] != "" {
			m.VirtualIP = parts[2]
		}

		g.Members = append(g.Members, m)
	}

	return g
}

func (g GatewayGroup) validate() error {
	if !aliasNameRe.MatchString(g.Name) {
		return fmt.Errorf("%w, gateway group name %q: letters, digits and _ (up to 31)", ErrClientValidation, g.Name)
	}

	if len(g.Members) == 0 {
		return fmt.Errorf("%w, gateway group %s needs at least one member", ErrClientValidation, g.Name)
	}

	seen := map[string]bool{}

	for _, m := range g.Members {
		if m.Tier < 1 || m.Tier > 5 {
			return fmt.Errorf("%w, gateway group %s: %s tier must be 1-5", ErrClientValidation, g.Name, m.Gateway)
		}

		if seen[m.Gateway] {
			return fmt.Errorf("%w, gateway group %s lists %s twice", ErrClientValidation, g.Name, m.Gateway)
		}

		seen[m.Gateway] = true
	}

	if !inList(g.Trigger, GatewayGroupTriggers) {
		return fmt.Errorf("%w, trigger %q: one of %v", ErrClientValidation, g.Trigger, GatewayGroupTriggers)
	}

	if g.KeepFailoverStates != "" && g.KeepFailoverStates != "keep" && g.KeepFailoverStates != "kill" {
		return fmt.Errorf("%w, keep_failover_states %q: 'keep', 'kill' or unset", ErrClientValidation, g.KeepFailoverStates)
	}

	return nil
}

func (g GatewayGroup) request() configItemRequest {
	req := configKindGWGroup.request(g.Name)

	items := make([]string, 0, len(g.Members))
	for _, m := range g.Members {
		vip := m.VirtualIP
		if vip == "" {
			vip = "address"
		}

		items = append(items, fmt.Sprintf("%s|%d|%s", m.Gateway, m.Tier, vip))
	}

	req.Set = map[string]any{"item": items, "trigger": g.Trigger, "keep_failover_states": setOrNil(g.KeepFailoverStates),
		"descr": setOrNil(g.Description)}

	return req
}

func (pf *Client) GetGatewayGroup(ctx context.Context, name string) (*GatewayGroup, error) {
	defer pf.read(&pf.mutexes.ConfigItems)()

	item, err := pf.getConfigItem(ctx, configKindGWGroup, name)
	if err != nil {
		return nil, fmt.Errorf("%w gateway group, %w", ErrGetOperationFailed, err)
	}

	g := parseGatewayGroup(item)

	return &g, nil
}

func (pf *Client) SetGatewayGroup(ctx context.Context, g GatewayGroup) (*GatewayGroup, error) {
	if err := g.validate(); err != nil {
		return nil, err
	}

	defer pf.write(&pf.mutexes.ConfigItems)()

	// A member pfSense doesn't know is saved without complaint but routes nothing, so check first.
	var known []string
	if err := pf.executePHPCommand(ctx, gatewayNamesCommand, &known); err != nil {
		return nil, fmt.Errorf("%w gateway names, %w", ErrGetOperationFailed, err)
	}

	if err := g.checkMembers(known); err != nil {
		return nil, err
	}

	if _, err := pf.setConfigItem(ctx, g.request()); err != nil {
		return nil, fmt.Errorf("%w gateway group, %w", ErrCreateOperationFailed, err)
	}

	item, err := pf.getConfigItem(ctx, configKindGWGroup, g.Name)
	if err != nil {
		return nil, fmt.Errorf("%w gateway group, %w", ErrGetOperationFailed, err)
	}

	got := parseGatewayGroup(item)

	return &got, nil
}

// gatewayNamesCommand lists every gateway pfSense knows, the automatic dynamic ones (VPN clients) included.
const gatewayNamesCommand = "(function () { print_r(json_encode(array_values(array_map('strval', array_keys(get_gateways()))))); })();"

func (g GatewayGroup) checkMembers(known []string) error {
	for _, m := range g.Members {
		if !inList(m.Gateway, known) {
			return fmt.Errorf("%w, gateway group %s: pfSense has no gateway %q (it has %s)", ErrClientValidation, g.Name, m.Gateway,
				strings.Join(known, ", "))
		}
	}

	if inList(g.Name, known) {
		return fmt.Errorf("%w, gateway group name %s is already a gateway's name", ErrClientValidation, g.Name)
	}

	return nil
}

// DeleteGatewayGroup is refused while rules, routes, the default gateway or a VPN/DynDNS uses the group (the GUI
// instead silently strips the gateway from rules, which would change where their traffic goes).
func (pf *Client) DeleteGatewayGroup(ctx context.Context, name string) error {
	defer pf.write(&pf.mutexes.ConfigItems)()

	if err := pf.deleteConfigItem(ctx, configKindGWGroup, name); err != nil {
		return fmt.Errorf("%w gateway group, %w", ErrDeleteOperationFailed, err)
	}

	return nil
}

// ApplyGatewayGroupChanges presses Apply on System > Routing > Gateway Groups (routing, filter reload, OpenVPN
// resync for changed groups).
func (pf *Client) ApplyGatewayGroupChanges(ctx context.Context) error {
	return pf.postApply(ctx, "system_gateway_groups.php")
}

// gatewayRenameCommand renames a gateway in place and moves every reference with it (pfSense's own save
// doesn't): firewall rules, static routes, gateway group members, the default gateways and interfaces.
// Refused when the old name doesn't exist or the new one is already a gateway or group.
const gatewayRenameCommand = "(function () { $in = json_decode(base64_decode('%s'), true); $old = $in['from']; $new = $in['to']; " +
	"$items = config_get_path('gateways/gateway_item', []); $idx = null; " +
	"foreach ($items as $i => $gw) { if (($gw['name'] ?? '') === $new) { print_r(json_encode(['ok' => false, 'error' => 'a gateway named ' . $new . ' already exists'])); return; } " +
	"if (($gw['name'] ?? '') === $old) { $idx = $i; } } " +
	"foreach (config_get_path('gateways/gateway_group', []) as $gg) { if (($gg['name'] ?? '') === $new) { print_r(json_encode(['ok' => false, 'error' => 'a gateway group named ' . $new . ' already exists'])); return; } } " +
	"if ($idx === null) { print_r(json_encode(['ok' => false, 'error' => 'no gateway named ' . $old])); return; } " +
	"$moved = []; config_set_path('gateways/gateway_item/' . $idx . '/name', $new); " +
	"foreach (config_get_path('filter/rule', []) as $i => $r) { if (($r['gateway'] ?? '') === $old) { config_set_path('filter/rule/' . $i . '/gateway', $new); $moved[] = 'rule ' . ($r['descr'] ?? $i); } } " +
	"foreach (config_get_path('staticroutes/route', []) as $i => $r) { if (($r['gateway'] ?? '') === $old) { config_set_path('staticroutes/route/' . $i . '/gateway', $new); $moved[] = 'route ' . ($r['network'] ?? $i); } } " +
	"foreach (config_get_path('gateways/gateway_group', []) as $i => $gg) { $its = (array) ($gg['item'] ?? []); $ch = false; " +
	"foreach ($its as $j => $it) { if (strpos($it, $old . '|') === 0) { $its[$j] = $new . substr($it, strlen($old)); $ch = true; } } " +
	"if ($ch) { config_set_path('gateways/gateway_group/' . $i . '/item', $its); mark_subsystem_dirty('gwgroup.' . $gg['name']); $moved[] = 'group ' . $gg['name']; } } " +
	"foreach (['defaultgw4', 'defaultgw6'] as $d) { if (config_get_path('gateways/' . $d, '') === $old) { config_set_path('gateways/' . $d, $new); $moved[] = $d; } } " +
	"foreach (config_get_path('interfaces', []) as $n => $c) { foreach (['gateway', 'gatewayv6'] as $f) { if (($c[$f] ?? '') === $old) { config_set_path('interfaces/' . $n . '/' . $f, $new); $moved[] = 'interface ' . $n; } } } " +
	"if (!write_config('Terraform: gateway ' . $old . ' renamed to ' . $new)) { print_r(json_encode(['ok' => false, 'error' => 'write_config failed'])); return; } " +
	"mark_subsystem_dirty('staticroutes'); print_r(json_encode(['ok' => true, 'moved' => $moved])); })();"

func gatewayRenamePHP(from, to string) string {
	data, _ := json.Marshal(map[string]string{"from": from, "to": to})

	return fmt.Sprintf(gatewayRenameCommand, base64.StdEncoding.EncodeToString(data))
}

// RenameGateway renames a gateway and updates rules, routes, groups, default gateways and interfaces that use it.
func (pf *Client) RenameGateway(ctx context.Context, from, to string) ([]string, error) {
	if !aliasNameRe.MatchString(to) {
		return nil, fmt.Errorf("%w, gateway name %q: letters, digits and _ (up to 31)", ErrClientValidation, to)
	}

	var resp struct {
		OK    bool     `json:"ok"`
		Error string   `json:"error"`
		Moved []string `json:"moved"`
	}

	unlock := pf.write(&pf.mutexes.ConfigItems)
	err := pf.executePHPCommand(ctx, gatewayRenamePHP(from, to), &resp)

	unlock()

	if err != nil {
		return nil, fmt.Errorf("%w gateway rename, %w", ErrUpdateOperationFailed, err)
	}

	if !resp.OK {
		return nil, fmt.Errorf("%w gateway rename, %w: %s", ErrUpdateOperationFailed, ErrServerValidation, resp.Error)
	}

	return resp.Moved, nil
}
